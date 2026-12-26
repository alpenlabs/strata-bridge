//! Schema v1 to v2: deposit participation.
//!
//! v2 changes two tables; every other row is copied unchanged.
//!
//! - Deposits: `DepositState` gains `Registered` as its first variant, so every v1 variant moves
//!   one index down and keeps its fields (v1 `Created` is v2 `Accepted`). v1 `Skipped` carried no
//!   reason and was only ever written for a full deposit cap, so it becomes
//!   `Skipped(SkipReason::CapReached)`.
//! - Graphs: `GraphState::Created` gains `awaiting_participation` as its last field. No v1 graph
//!   waited for a participation decision, so it is `false`.
//!
//! A state machine row is its context, its configuration and then its state. The step decodes the
//! context and configuration with the frozen v1 types below to find where the state starts, reads
//! the state's variant index, and rewrites only that index and, for the two changed variants,
//! their payload. Every other payload is already a valid v2 payload. The caller decodes each
//! converted row strictly with the v2 types, which checks the payloads too.

use std::{collections::BTreeMap, num::NonZeroU16};

use bitcoin::{Amount, FeeRate, Network, OutPoint, hashes::sha256};
use bitcoin_bosd::Descriptor;
use serde::de::DeserializeOwned;
use strata_bridge_db::fdb::dirs::SubSpaceId;
use strata_bridge_primitives::{
    covenant::CovenantId,
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, DepositIdx, GraphIdx, OperatorIdx},
};
use strata_bridge_tx_graph::game_graph::{AdminMultisig, ProtocolParams};
use strata_l1_txfmt::MagicBytes;
use strata_predicate::PredicateKey;

use super::step::{MigratedRow, Step, StepError};

/// Frozen copies of the v1 types that precede a state in a deposit or graph row, as tuples in
/// field order (postcard encodes a struct as its fields in order). Types from other crates are
/// used as they are: a change to one of them changes the stored encoding and needs its own step.
mod v1 {
    use super::*;

    /// `DepositSMCtx`: covenant, deposit index, deposit request outpoint, deposit outpoint,
    /// operator table.
    pub(super) type DepositSMCtx = (CovenantId, DepositIdx, OutPoint, OutPoint, OperatorTable);

    /// `DepositSMCfg`: network, cooperative payout timeout, deposit amount, operator fee, magic
    /// bytes, recovery delay, sweep fee rate.
    pub(super) type DepositSMCfg = (Network, u64, Amount, Amount, MagicBytes, u16, FeeRate);

    /// `GraphSMCtx`: covenant, graph index, deposit outpoint, stake outpoint, unstaking image,
    /// operator table.
    pub(super) type GraphSMCtx = (
        CovenantId,
        GraphIdx,
        OutPoint,
        OutPoint,
        sha256::Hash,
        OperatorTable,
    );

    /// `GraphSMCfg`: game graph parameters, operator fee, admin multisig, payout descriptors,
    /// bridge proof predicate, counterproof predicate, proof delay, proof retry interval,
    /// counterproof delay.
    pub(super) type GraphSMCfg = (
        ProtocolParams,
        Amount,
        AdminMultisig,
        BTreeMap<OperatorIdx, Descriptor>,
        PredicateKey,
        PredicateKey,
        u16,
        NonZeroU16,
        u16,
    );

    /// Number of `DepositState` variants.
    pub(super) const DEPOSIT_STATES: u32 = 15;

    /// Index of `DepositState::Skipped`, a unit variant.
    pub(super) const DEPOSIT_SKIPPED: u32 = 14;

    /// Index of `GraphState::Created { last_block_height }`.
    pub(super) const GRAPH_CREATED: u32 = 0;
}

/// Index of `SkipReason::CapReached` in v2.
const V2_SKIP_REASON_CAP_REACHED: u32 = 0;

/// The step from schema v1 to v2.
#[derive(Debug)]
pub(crate) struct V1ToV2;

impl Step for V1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }

    fn migrate_row(
        &self,
        table: SubSpaceId,
        key: &[u8],
        value: &[u8],
    ) -> Result<MigratedRow, StepError> {
        let value = match table {
            SubSpaceId::Deposits => migrate_deposit(value)?,
            SubSpaceId::Graphs => migrate_graph(value)?,
            _ => value.to_vec(),
        };
        Ok(Some((key.to_vec(), value)))
    }
}

/// Converts a v1 deposit row.
fn migrate_deposit(value: &[u8]) -> Result<Vec<u8>, StepError> {
    let (prefix, index, payload) = split_row::<(v1::DepositSMCtx, v1::DepositSMCfg)>(value)?;
    let mut row = prefix.to_vec();
    match index {
        v1::DEPOSIT_SKIPPED => {
            if !payload.is_empty() {
                return Err(StepError(
                    "v1 Skipped deposit state has trailing bytes".into(),
                ));
            }
            push_varint(&mut row, v1::DEPOSIT_SKIPPED + 1);
            push_varint(&mut row, V2_SKIP_REASON_CAP_REACHED);
        }
        index if index < v1::DEPOSIT_STATES => {
            push_varint(&mut row, index + 1);
            row.extend_from_slice(payload);
        }
        index => {
            return Err(StepError(format!(
                "v1 deposit state index {index} does not exist"
            )));
        }
    }
    Ok(row)
}

/// Converts a v1 graph row.
fn migrate_graph(value: &[u8]) -> Result<Vec<u8>, StepError> {
    let (_, index, payload) = split_row::<(v1::GraphSMCtx, v1::GraphSMCfg)>(value)?;
    if index != v1::GRAPH_CREATED {
        return Ok(value.to_vec());
    }
    let (_, rest) = postcard::take_from_bytes::<BitcoinBlockHeight>(payload)
        .map_err(|err| StepError(format!("v1 Created graph state does not decode: {err}")))?;
    if !rest.is_empty() {
        return Err(StepError(
            "v1 Created graph state has trailing bytes".into(),
        ));
    }
    // `Created` is the last field of the row, so the new field goes at the end:
    // `awaiting_participation: false`.
    let mut row = value.to_vec();
    row.push(0);
    Ok(row)
}

/// Splits a state machine row into the bytes of its context and configuration, decoded as
/// `Prefix`, its state's variant index, and the state's payload.
fn split_row<Prefix: DeserializeOwned>(value: &[u8]) -> Result<(&[u8], u32, &[u8]), StepError> {
    let (_, state) = postcard::take_from_bytes::<Prefix>(value).map_err(|err| {
        StepError(format!(
            "v1 context or configuration does not decode: {err}"
        ))
    })?;
    let prefix = &value[..value.len() - state.len()];
    let (index, payload) = postcard::take_from_bytes::<u32>(state)
        .map_err(|err| StepError(format!("v1 state index does not decode: {err}")))?;
    Ok((prefix, index, payload))
}

/// Appends `value` as postcard encodes a variant index.
fn push_varint(row: &mut Vec<u8>, value: u32) {
    row.extend(postcard::to_allocvec(&value).expect("a u32 always encodes"));
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZero,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bitcoin::{Txid, hashes::Hash, relative};
    use serde::Serialize;
    use strata_bridge_db::{
        fdb::{
            cfg::Config,
            client::{FdbClient, boot_network},
            row_spec::{
                deposits::DepositStateKey, graphs::GraphStateKey, kv::PackableKey,
                meta::SchemaRecord,
            },
        },
        schema::SCHEMA_VERSION,
        traits::BridgeDb,
    };
    use strata_bridge_sm::{
        deposit::{
            config::DepositSMCfg as DepositCfg,
            context::DepositSMCtx as DepositCtx,
            machine::DepositSM,
            state::{DepositState, SkipReason},
        },
        graph::{
            config::GraphSMCfg as GraphCfg, context::GraphSMCtx as GraphCtx, machine::GraphSM,
            state::GraphState,
        },
    };
    use strata_bridge_test_utils::{
        bitcoin::generate_xonly_pubkey,
        bridge_fixtures::{TEST_SWEEP_FEE_RATE, random_p2tr_desc, test_operator_table},
    };
    use strata_bridge_tx_graph::transactions::{
        deposit::build_test_deposit_tx, prelude::DepositData,
    };

    use super::*;
    use crate::migrations::{self, Outcome, STEPS, step::chain};

    fn deposit_sm(state: DepositState) -> DepositSM {
        let operator_table = test_operator_table(3, 0);
        DepositSM {
            context: DepositCtx {
                covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
                deposit_idx: 7,
                deposit_request_outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
                deposit_outpoint: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
                operator_table,
            },
            cfg: Arc::new(DepositCfg {
                network: Network::Regtest,
                cooperative_payout_timeout_blocks: 144,
                deposit_amount: Amount::from_sat(1_000_000_000),
                operator_fee: Amount::from_sat(1_000),
                magic_bytes: [0x54, 0x45, 0x53, 0x54].into(),
                recovery_delay: 1_008,
                sweep_fee_rate: TEST_SWEEP_FEE_RATE,
            }),
            state,
        }
    }

    fn graph_sm(state: GraphState) -> GraphSM {
        let operator_table = test_operator_table(3, 0);
        GraphSM {
            context: GraphCtx {
                covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
                graph_idx: GraphIdx {
                    deposit: 7,
                    operator: 1,
                },
                deposit_outpoint: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
                stake_outpoint: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
                unstaking_image: sha256::Hash::from_byte_array([4; 32]),
                operator_table,
            },
            cfg: Arc::new(GraphCfg {
                game_graph_params: ProtocolParams {
                    network: Network::Regtest,
                    magic_bytes: [0x54, 0x45, 0x53, 0x54].into(),
                    contest_timelock: relative::Height::from_height(45),
                    proof_timelock: relative::Height::from_height(15),
                    ack_timelock: relative::Height::from_height(35),
                    nack_timelock: relative::Height::from_height(30),
                    contested_payout_timelock: relative::Height::from_height(60),
                    counterproof_n_data: NonZero::new(128 + 4).unwrap(),
                    deposit_amount: Amount::from_sat(1_000_000_000),
                    stake_amount: Amount::from_sat(100_000_000),
                },
                operator_fee: Amount::from_sat(1_000),
                admin: AdminMultisig {
                    pubkeys: vec![generate_xonly_pubkey()],
                    threshold: 1,
                },
                payout_descs: BTreeMap::from([(0, random_p2tr_desc())]),
                bridge_proof_predicate: PredicateKey::always_accept(),
                counterproof_predicate: PredicateKey::always_accept(),
                proof_delay_blocks: 0,
                proof_retry_blocks: NonZero::new(6).unwrap(),
                counterproof_delay_blocks: 0,
            }),
            state,
        }
    }

    /// A v1 row: the machine's context and configuration, then a v1 state written by hand.
    fn v1_row(context_and_cfg: &impl Serialize, v1_state: &[u8]) -> Vec<u8> {
        let mut row = postcard::to_allocvec(context_and_cfg).unwrap();
        row.extend_from_slice(v1_state);
        row
    }

    fn v1_deposit_row(sm: &DepositSM, v1_state: &[u8]) -> Vec<u8> {
        v1_row(&(&sm.context, &*sm.cfg), v1_state)
    }

    fn v1_graph_row(sm: &GraphSM, v1_state: &[u8]) -> Vec<u8> {
        v1_row(&(&sm.context, &*sm.cfg), v1_state)
    }

    fn migrate(table: SubSpaceId, value: &[u8]) -> Result<Vec<u8>, StepError> {
        let (key, value) = V1ToV2
            .migrate_row(table, b"key", value)?
            .expect("the step drops no row");
        assert_eq!(key, b"key");
        Ok(value)
    }

    /// v1 index and fields, by hand.
    fn v1_state(index: u8, fields: &impl Serialize) -> Vec<u8> {
        [vec![index], postcard::to_allocvec(fields).unwrap()].concat()
    }

    #[test]
    fn steps_reach_this_schema_from_v1() {
        let chain = chain(STEPS, 1, SCHEMA_VERSION).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].source_version(), 1);
        assert_eq!(chain[1].source_version(), 2);
    }

    #[test]
    fn deposit_states_move_one_index_down_and_keep_their_fields() {
        let txid = Txid::from_byte_array([9; 32]);
        let deposit_tx = build_test_deposit_tx(
            &test_operator_table(3, 0),
            DepositData {
                deposit_idx: 7,
                deposit_request_outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
                magic_bytes: [0x54, 0x45, 0x53, 0x54].into(),
            },
            Amount::from_sat(1_001_000_000),
        );
        let claim_txids = BTreeMap::from([(0u32, txid)]);
        let cases = [
            // v1 index 0: Created { deposit_transaction, last_block_height, claim_txids }, now
            // Accepted.
            (
                v1_state(0, &(&deposit_tx, 300u64, &claim_txids)),
                DepositState::Accepted {
                    deposit_transaction: deposit_tx.clone(),
                    last_block_height: 300,
                    claim_txids: claim_txids.clone(),
                },
            ),
            // v1 index 4: Deposited { last_block_height }.
            (
                v1_state(4, &300u64),
                DepositState::Deposited {
                    last_block_height: 300,
                },
            ),
            // v1 index 9: CooperativePathFailed { assignee, fulfillment_txid, last_block_height }.
            (
                v1_state(9, &(2u32, txid, 300u64)),
                DepositState::CooperativePathFailed {
                    last_block_height: 300,
                    assignee: 2,
                    fulfillment_txid: txid,
                },
            ),
            // v1 index 10: Spent { fulfillment_txid, assignee }.
            (
                v1_state(10, &(Some(txid), Some(2u32))),
                DepositState::Spent {
                    fulfillment_txid: Some(txid),
                    assignee: Some(2),
                },
            ),
            // v1 index 11: Aborted.
            (vec![11], DepositState::Aborted),
        ];
        for (v1_state, state) in cases {
            let expected = deposit_sm(state);
            let migrated =
                migrate(SubSpaceId::Deposits, &v1_deposit_row(&expected, &v1_state)).unwrap();
            assert_eq!(migrated, postcard::to_allocvec(&expected).unwrap());
            assert_eq!(
                postcard::from_bytes::<DepositSM>(&migrated).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn a_v1_skip_becomes_a_cap_skip() {
        let expected = deposit_sm(DepositState::Skipped(SkipReason::CapReached));
        let migrated = migrate(SubSpaceId::Deposits, &v1_deposit_row(&expected, &[14])).unwrap();
        assert_eq!(migrated, postcard::to_allocvec(&expected).unwrap());
        assert_eq!(
            postcard::from_bytes::<DepositSM>(&migrated).unwrap(),
            expected
        );
    }

    #[test]
    fn deposit_rows_that_are_not_v1_are_refused() {
        let sm = deposit_sm(DepositState::Aborted);
        for v1_state in [&[15][..], &[14, 0], &[]] {
            assert!(
                migrate(SubSpaceId::Deposits, &v1_deposit_row(&sm, v1_state)).is_err(),
                "{v1_state:?}"
            );
        }
        let row = v1_deposit_row(&sm, &[11]);
        assert!(migrate(SubSpaceId::Deposits, &row[..row.len() / 2]).is_err());
    }

    #[test]
    fn a_v1_created_graph_is_not_waiting() {
        let expected = graph_sm(GraphState::Created {
            last_block_height: 300,
            awaiting_participation: false,
        });
        let migrated = migrate(
            SubSpaceId::Graphs,
            &v1_graph_row(&expected, &v1_state(0, &300u64)),
        )
        .unwrap();
        assert_eq!(migrated, postcard::to_allocvec(&expected).unwrap());
        assert_eq!(
            postcard::from_bytes::<GraphSM>(&migrated).unwrap(),
            expected
        );
    }

    #[test]
    fn other_graph_states_are_copied_unchanged() {
        let txid = Txid::from_byte_array([9; 32]);
        let sm = graph_sm(GraphState::Created {
            last_block_height: 300,
            awaiting_participation: false,
        });
        // v1 `Withdrawn { claim_txid, payout_txid }`.
        let row = v1_graph_row(&sm, &v1_state(14, &(txid, txid)));
        assert_eq!(migrate(SubSpaceId::Graphs, &row).unwrap(), row);
    }

    #[test]
    fn graph_rows_that_are_not_v1_are_refused() {
        let sm = graph_sm(GraphState::Created {
            last_block_height: 300,
            awaiting_participation: false,
        });
        // A v2 `Created` row already carries the new field.
        let v2_row = postcard::to_allocvec(&sm).unwrap();
        assert!(migrate(SubSpaceId::Graphs, &v2_row).is_err());
        assert!(migrate(SubSpaceId::Graphs, &v1_graph_row(&sm, &[0])).is_err());
    }

    #[test]
    fn other_tables_are_copied_unchanged() {
        for table in [
            SubSpaceId::Signatures,
            SubSpaceId::Stakes,
            SubSpaceId::ClaimFundingReservations,
            SubSpaceId::StakeFundingReservations,
            SubSpaceId::FulfillmentFunds,
            SubSpaceId::OperatorSet,
            SubSpaceId::SafeHarbour,
        ] {
            assert_eq!(migrate(table, b"any bytes").unwrap(), b"any bytes");
        }
    }

    /// v1 rows of every converted kind go through the migrate runner to v2, which this build
    /// opens and reads back.
    #[tokio::test]
    async fn the_runner_migrates_v1_deposits_and_graphs_to_this_schema() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let config = Config {
            root_directory: format!("test-migrate-v1-to-v2-{suffix}"),
            ..Default::default()
        };
        let _guard = boot_network(&config).unwrap();

        let skipped = deposit_sm(DepositState::Skipped(SkipReason::CapReached));
        let mut aborted = deposit_sm(DepositState::Aborted);
        aborted.context.deposit_idx += 1;
        let graph = graph_sm(GraphState::Created {
            last_block_height: 300,
            awaiting_participation: false,
        });

        let source = FdbClient::create_version(config.clone(), 1).await.unwrap();
        let dirs = source.dirs();
        let deposit_key = |sm: &DepositSM| {
            DepositStateKey {
                deposit_idx: sm.context.deposit_idx,
            }
            .pack(dirs)
            .unwrap()
        };
        let graph_key = GraphStateKey::from(graph.context.graph_idx)
            .pack(dirs)
            .unwrap();
        source
            .write_raw_rows(&[
                (deposit_key(&skipped), v1_deposit_row(&skipped, &[14])),
                (deposit_key(&aborted), v1_deposit_row(&aborted, &[11])),
                (graph_key, v1_graph_row(&graph, &v1_state(0, &300u64))),
            ])
            .await
            .unwrap();
        source
            .set_schema_record(SchemaRecord {
                version: 1,
                migrated_from: None,
                written_by: "test".to_string(),
            })
            .await
            .unwrap();

        let Outcome::Applied(report) = migrations::migrate(&config, STEPS, true).await.unwrap()
        else {
            panic!("v1 data migrates");
        };
        assert_eq!((report.source, report.target), (1, SCHEMA_VERSION));
        let written: u64 = report.tables.iter().map(|table| table.written).sum();
        assert_eq!(written, 3);

        let current = FdbClient::open_version(config.clone(), SCHEMA_VERSION)
            .await
            .unwrap();
        assert_eq!(
            current.check_schema().await.unwrap().version,
            SCHEMA_VERSION
        );
        for expected in [skipped, aborted] {
            let stored = current
                .get_deposit_state(expected.context.deposit_idx)
                .await
                .unwrap();
            assert_eq!(stored, Some(expected));
        }
        let stored = current
            .get_graph_state(graph.context.graph_idx)
            .await
            .unwrap();
        assert_eq!(stored, Some(graph));
    }
}
