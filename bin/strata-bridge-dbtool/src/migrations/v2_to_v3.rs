//! Schema v2 to v3: what a graph records about its reimbursement.
//!
//! v3 changes the state in graph rows; every other row is copied unchanged.
//!
//! - `Claimed`, `Contested`, `BridgeProofPosted`, `BridgeProofTimedout`, `CounterProofPosted`,
//!   `Acked` and `Aborted` gain `payout_blocker`, what blocked the payout. No v2 state recorded it,
//!   so it is `None`.
//! - `BridgeProofTimedout` and `Acked` gain `payout_connector_spent`, which v2 dropped on entering
//!   them, so it is `None`.
//! - `AllNackd` and `Acked` gain `contest_txid`. The step rebuilds the graph to find it.
//! - `AllNackd` gains `final_nack_txid` and `Acked` gains `counterproof_ack_txid`. The rebuilt
//!   graph does not tell which transaction was confirmed, so they record the all-zero txid.
//! - `Withdrawn` gains `payout_kind` and `Slashed` gains `contest_txid`. Neither state keeps the
//!   data to rebuild its graph from, so they record sentinels: an uncontested payout, and the
//!   all-zero txid.
//!
//! The step decodes a whole row with the frozen v2 types, converts its state variant by variant,
//! and encodes it with this build's own types.

use std::sync::Arc;

use bitcoin::{Txid, hashes::Hash};
use strata_bridge_db::fdb::dirs::SubSpaceId;
use strata_bridge_sm::graph::{
    config::GraphSMCfg,
    context::GraphSMCtx,
    machine::{GraphSM, generate_game_graph},
    state::{GraphState, PayoutKind},
};
use strata_bridge_tx_graph::game_graph::DepositParams;

use super::{
    frozen::v2,
    step::{MigratedRow, Step, StepError},
};

/// Converts schema v2 rows to schema v3.
#[derive(Debug)]
pub(crate) struct V2ToV3;

impl Step for V2ToV3 {
    fn source_version(&self) -> u32 {
        2
    }

    fn migrate_row(
        &self,
        table: SubSpaceId,
        key: &[u8],
        value: &[u8],
    ) -> Result<MigratedRow, StepError> {
        let value = match table {
            SubSpaceId::Graphs => migrate_graph(value)?,
            _ => value.to_vec(),
        };
        Ok(Some((key.to_vec(), value)))
    }
}

fn migrate_graph(bytes: &[u8]) -> Result<Vec<u8>, StepError> {
    let (
        v2::GraphSM {
            context,
            cfg,
            state,
        },
        rest,
    ) = postcard::take_from_bytes::<v2::GraphSM>(bytes)
        .map_err(|err| StepError(format!("not a schema v2 graph: {err}")))?;
    if !rest.is_empty() {
        return Err(StepError(format!(
            "{} bytes follow the schema v2 graph",
            rest.len()
        )));
    }
    let context = migrate_context(context);
    let cfg = migrate_cfg(cfg);
    let state = migrate_state(&cfg, &context, state)?;
    postcard::to_allocvec(&GraphSM {
        context,
        cfg: Arc::new(cfg),
        state,
    })
    .map_err(|err| StepError(format!("the schema v3 graph does not encode: {err}")))
}

/// Converts a v2 graph configuration, which v3 keeps as it is.
fn migrate_cfg(cfg: v2::GraphSMCfg) -> GraphSMCfg {
    let v2::GraphSMCfg {
        game_graph_params,
        operator_fee,
        admin,
        payout_descs,
        bridge_proof_predicate,
        counterproof_predicate,
        proof_delay_blocks,
        proof_retry_blocks,
        counterproof_delay_blocks,
    } = cfg;
    GraphSMCfg {
        game_graph_params,
        operator_fee,
        admin,
        payout_descs,
        bridge_proof_predicate,
        counterproof_predicate,
        proof_delay_blocks,
        proof_retry_blocks,
        counterproof_delay_blocks,
    }
}

/// Converts a v2 graph context, which v3 keeps as it is.
fn migrate_context(context: v2::GraphSMCtx) -> GraphSMCtx {
    let v2::GraphSMCtx {
        covenant,
        graph_idx,
        deposit_outpoint,
        stake_outpoint,
        unstaking_image,
        operator_table,
    } = context;
    GraphSMCtx {
        covenant,
        graph_idx,
        deposit_outpoint,
        stake_outpoint,
        unstaking_image,
        operator_table,
    }
}

/// Converts a v2 graph state.
fn migrate_state(
    cfg: &GraphSMCfg,
    context: &GraphSMCtx,
    state: v2::GraphState,
) -> Result<GraphState, StepError> {
    Ok(match state {
        v2::GraphState::Created {
            last_block_height,
            awaiting_participation,
        } => GraphState::Created {
            last_block_height,
            awaiting_participation,
        },
        v2::GraphState::GraphGenerated {
            last_block_height,
            graph_data,
            graph_summary,
        } => GraphState::GraphGenerated {
            last_block_height,
            graph_data,
            graph_summary,
        },
        v2::GraphState::AdaptorsVerified {
            last_block_height,
            graph_data,
            graph_summary,
            pubnonces,
        } => GraphState::AdaptorsVerified {
            last_block_height,
            graph_data,
            graph_summary,
            pubnonces,
        },
        v2::GraphState::NoncesCollected {
            last_block_height,
            graph_data,
            graph_summary,
            pubnonces,
            agg_nonces,
            partial_signatures,
            stake_spent,
        } => GraphState::NoncesCollected {
            last_block_height,
            graph_data,
            graph_summary,
            pubnonces,
            agg_nonces,
            partial_signatures,
            stake_spent,
        },
        v2::GraphState::GraphSigned {
            last_block_height,
            graph_data,
            graph_summary,
            agg_nonces,
            signatures,
            stake_spent,
        } => GraphState::GraphSigned {
            last_block_height,
            graph_data,
            graph_summary,
            agg_nonces,
            signatures,
            stake_spent,
        },
        v2::GraphState::Assigned {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            assignee,
            deadline,
            recipient_desc,
            stake_spent,
        } => GraphState::Assigned {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            assignee,
            deadline,
            recipient_desc,
            stake_spent,
        },
        v2::GraphState::Fulfilled {
            last_block_height,
            graph_data,
            graph_summary,
            coop_payout_failed,
            assignee,
            signatures,
            fulfillment_txid,
            fulfillment_block_height,
            stake_spent,
        } => GraphState::Fulfilled {
            last_block_height,
            graph_data,
            graph_summary,
            coop_payout_failed,
            assignee,
            signatures,
            fulfillment_txid,
            fulfillment_block_height,
            stake_spent,
        },
        v2::GraphState::Claimed {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            fulfillment_block_height,
            claim_block_height,
            stake_spent,
            payout_connector_spent,
        } => GraphState::Claimed {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            fulfillment_block_height,
            claim_block_height,
            stake_spent,
            payout_connector_spent,
            payout_blocker: None,
        },
        v2::GraphState::Contested {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            fulfillment_block_height,
            contest_block_height,
            last_bridge_proof_attempt_height,
            stake_spent,
            payout_connector_spent,
        } => GraphState::Contested {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            fulfillment_block_height,
            contest_block_height,
            last_bridge_proof_attempt_height,
            stake_spent,
            payout_connector_spent,
            payout_blocker: None,
        },
        v2::GraphState::BridgeProofPosted {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            contest_block_height,
            bridge_proof_txid,
            bridge_proof_block_height,
            stake_spent,
            payout_connector_spent,
        } => GraphState::BridgeProofPosted {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            contest_block_height,
            bridge_proof_txid,
            bridge_proof_block_height,
            stake_spent,
            payout_connector_spent,
            payout_blocker: None,
        },
        v2::GraphState::BridgeProofTimedout {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            contest_block_height,
            expected_slash_txid,
            claim_txid,
        } => GraphState::BridgeProofTimedout {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            contest_block_height,
            expected_slash_txid,
            claim_txid,
            payout_connector_spent: None,
            payout_blocker: None,
        },
        v2::GraphState::CounterProofPosted {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            contest_block_height,
            refuted_bridge_proof_txid,
            counterproofs_and_confs,
            counterproof_nacks,
            last_bridge_proof_attempt_height,
            stake_spent,
            payout_connector_spent,
        } => GraphState::CounterProofPosted {
            last_block_height,
            graph_data,
            graph_summary,
            signatures,
            fulfillment_txid,
            contest_block_height,
            refuted_bridge_proof_txid,
            counterproofs_and_confs,
            counterproof_nacks,
            last_bridge_proof_attempt_height,
            stake_spent,
            payout_connector_spent,
            payout_blocker: None,
        },
        v2::GraphState::AllNackd {
            last_block_height,
            graph_data,
            signatures,
            claim_txid,
            fulfillment_txid,
            contest_block_height,
            expected_payout_txid,
            possible_slash_txid,
        } => GraphState::AllNackd {
            contest_txid: rebuilt_contest_txid(cfg, context, &graph_data, claim_txid)?,
            last_block_height,
            graph_data,
            signatures,
            claim_txid,
            final_nack_txid: Txid::all_zeros(),
            fulfillment_txid,
            contest_block_height,
            expected_payout_txid,
            possible_slash_txid,
        },
        v2::GraphState::Acked {
            last_block_height,
            graph_data,
            signatures,
            contest_block_height,
            expected_slash_txid,
            claim_txid,
            fulfillment_txid,
        } => GraphState::Acked {
            contest_txid: rebuilt_contest_txid(cfg, context, &graph_data, claim_txid)?,
            last_block_height,
            graph_data,
            signatures,
            contest_block_height,
            expected_slash_txid,
            claim_txid,
            counterproof_ack_txid: Txid::all_zeros(),
            fulfillment_txid,
            payout_connector_spent: None,
            payout_blocker: None,
        },
        v2::GraphState::Withdrawn {
            claim_txid,
            payout_txid,
        } => GraphState::Withdrawn {
            claim_txid,
            payout_txid,
            payout_kind: PayoutKind::Uncontested,
        },
        v2::GraphState::Slashed {
            claim_txid,
            slash_txid,
        } => GraphState::Slashed {
            claim_txid,
            slash_txid,
            contest_txid: Txid::all_zeros(),
        },
        v2::GraphState::Aborted { claim_txid, reason } => GraphState::Aborted {
            claim_txid,
            reason,
            payout_blocker: None,
        },
    })
}

/// The contest txid of the graph rebuilt from `cfg`, `context` and `graph_data`, which must claim
/// with `claim_txid`.
fn rebuilt_contest_txid(
    cfg: &GraphSMCfg,
    context: &GraphSMCtx,
    graph_data: &DepositParams,
    claim_txid: Txid,
) -> Result<Txid, StepError> {
    let summary = generate_game_graph(cfg, context, graph_data)
        .map_err(|err| StepError(format!("the graph does not rebuild: {err}")))?
        .summarize();
    if summary.claim != claim_txid {
        return Err(StepError(format!(
            "the rebuilt graph's claim is {}, not the stored claim {claim_txid}",
            summary.claim
        )));
    }
    Ok(summary.contest)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        num::NonZero,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bitcoin::{Amount, Network, OutPoint, hashes::sha256, relative};
    use strata_bridge_db::{
        fdb::{
            cfg::Config,
            client::{FdbClient, boot_network},
            row_spec::{
                graphs::{GraphStateKey, GraphStateRowSpec},
                kv::PackableKey,
                meta::SchemaRecord,
            },
        },
        schema::decode_value_strict,
    };
    use strata_bridge_primitives::{covenant::CovenantId, types::GraphIdx};
    use strata_bridge_sm::graph::state::AbortReason;
    use strata_bridge_test_utils::{
        bitcoin::generate_xonly_pubkey,
        bridge_fixtures::{random_p2tr_desc, test_operator_table},
    };
    use strata_bridge_tx_graph::game_graph::{AdminMultisig, GameGraphSummary, ProtocolParams};
    use strata_predicate::PredicateKey;

    use super::*;
    use crate::migrations::{
        STEPS,
        runner::{Outcome, migrate_to},
    };

    const N_OPERATORS: usize = 3;
    const KEY: &[u8] = b"graph key";

    /// A graph whose stored data rebuilds into `summary`.
    struct Graph {
        context: v2::GraphSMCtx,
        cfg: v2::GraphSMCfg,
        graph_data: DepositParams,
        summary: GameGraphSummary,
    }

    impl Graph {
        fn new() -> Self {
            let operator_table = test_operator_table(N_OPERATORS, 0);
            let deposit_outpoint = OutPoint::new(txid(0xd0), 0);
            let context = v2::GraphSMCtx {
                covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
                graph_idx: GraphIdx {
                    deposit: 7,
                    operator: 1,
                },
                deposit_outpoint,
                stake_outpoint: OutPoint::new(txid(0x5a), 1),
                unstaking_image: sha256::Hash::all_zeros(),
                operator_table,
            };
            let cfg = v2::GraphSMCfg {
                game_graph_params: ProtocolParams {
                    network: Network::Regtest,
                    magic_bytes: [0x54, 0x45, 0x53, 0x54].into(),
                    contest_timelock: relative::Height::from_height(45),
                    proof_timelock: relative::Height::from_height(15),
                    ack_timelock: relative::Height::from_height(35),
                    nack_timelock: relative::Height::from_height(30),
                    contested_payout_timelock: relative::Height::from_height(60),
                    counterproof_n_data: NonZero::new(128).unwrap(),
                    deposit_amount: Amount::from_sat(1_000_000_000),
                    stake_amount: Amount::from_sat(100_000_000),
                },
                operator_fee: Amount::from_sat(1_000),
                admin: AdminMultisig {
                    pubkeys: vec![generate_xonly_pubkey()],
                    threshold: 1,
                },
                payout_descs: (0..N_OPERATORS as u32)
                    .map(|idx| (idx, random_p2tr_desc()))
                    .collect(),
                bridge_proof_predicate: PredicateKey::always_accept(),
                counterproof_predicate: PredicateKey::always_accept(),
                proof_delay_blocks: 0,
                proof_retry_blocks: NonZero::new(6).unwrap(),
                counterproof_delay_blocks: 0,
            };
            let graph_data = DepositParams {
                game_index: NonZero::new(1).unwrap(),
                claim_funds: OutPoint::new(txid(0xcf), 0),
                deposit_outpoint,
                adaptor_pubkeys: (1..N_OPERATORS).map(|_| generate_xonly_pubkey()).collect(),
                fault_pubkeys: (1..N_OPERATORS).map(|_| generate_xonly_pubkey()).collect(),
            };
            let summary = generate_game_graph(
                &migrate_cfg(cfg.clone()),
                &migrate_context(context.clone()),
                &graph_data,
            )
            .expect("the test graph builds")
            .summarize();
            Self {
                context,
                cfg,
                graph_data,
                summary,
            }
        }

        fn encode(&self, state: v2::GraphState) -> Vec<u8> {
            postcard::to_allocvec(&v2::GraphSM {
                context: self.context.clone(),
                cfg: self.cfg.clone(),
                state,
            })
            .unwrap()
        }

        /// Migrates a graph row holding `state` and returns the v2 state it becomes.
        fn migrate(&self, state: v2::GraphState) -> GraphState {
            let (key, value) = V2ToV3
                .migrate_row(SubSpaceId::Graphs, KEY, &self.encode(state))
                .expect("the row migrates")
                .expect("graph rows are kept");
            assert_eq!(key, KEY, "the key is unchanged");
            let sm: GraphSM =
                decode_value_strict(&value).expect("the migrated row decodes strictly at v3");
            assert_eq!(
                sm.context,
                migrate_context(self.context.clone()),
                "the context is unchanged"
            );
            assert_eq!(
                *sm.cfg,
                migrate_cfg(self.cfg.clone()),
                "the config is unchanged"
            );
            sm.state
        }
    }

    fn txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    /// `testdata/graphs_v2.txt` holds graph rows encoded by the schema v2 types of commit
    /// fd9a2659a6233f3ab1e271c70021b412644608c2, one `state hex` pair per line. Each expected v3
    /// row is an edit of its v2 bytes, so neither side follows a change to this build's types.
    /// A failure here means that a stored type changed: freeze its old form in `frozen`, and
    /// leave the rows and edits as they are.
    #[test]
    fn stored_v2_rows_gain_only_the_v3_fields() {
        /// The contest txid that the same commit computed for the graph in the rows.
        const CONTEST_TXID: &str =
            "386d21defbd7f47d6a01c78dfde9d17e89753ef05ca62c1622dd7eec91334832";
        /// Encoded lengths of a txid, which starts with its length, of `Some(txid)`, and of a
        /// block height below 128.
        const TXID_LEN: usize = 1 + 32;
        const SOME_TXID_LEN: usize = 1 + TXID_LEN;
        const HEIGHT_LEN: usize = 1;

        const ZERO_TXID: &[u8] = &[0; 32];

        /// `row` with `txids` inserted before its last `tail_len` bytes.
        fn insert_txids(row: &[u8], tail_len: usize, txids: &[&[u8]]) -> Vec<u8> {
            let (head, tail) = row.split_at(row.len() - tail_len);
            let txids: Vec<u8> = txids
                .iter()
                .flat_map(|txid| [&[32], *txid].concat())
                .collect();
            [head, &txids, tail].concat()
        }

        let contest_txid = hex::decode(CONTEST_TXID).unwrap();
        for line in include_str!("testdata/graphs_v2.txt").lines() {
            let (state, v2_row) = line.split_once(' ').unwrap();
            let v2_row = hex::decode(v2_row).unwrap();
            let expected = match state {
                "Created" => v2_row.clone(),
                // Ends with `payout_blocker: None`.
                "Claimed" | "Contested" | "BridgeProofPosted" | "CounterProofPosted"
                | "Aborted" => [&v2_row[..], &[0]].concat(),
                // Ends with `payout_connector_spent: None` and `payout_blocker: None`.
                "BridgeProofTimedout" => [&v2_row[..], &[0, 0]].concat(),
                // `contest_txid` and the all-zero `final_nack_txid` go before `fulfillment_txid`,
                // `contest_block_height`, `expected_payout_txid` and `possible_slash_txid`.
                "AllNackd" => insert_txids(
                    &v2_row,
                    SOME_TXID_LEN + HEIGHT_LEN + 2 * TXID_LEN,
                    &[&contest_txid, ZERO_TXID],
                ),
                // `contest_txid` and the all-zero `counterproof_ack_txid` go before
                // `fulfillment_txid`, and the row ends with `payout_connector_spent: None` and
                // `payout_blocker: None`.
                "Acked" => {
                    let mut row = insert_txids(&v2_row, SOME_TXID_LEN, &[&contest_txid, ZERO_TXID]);
                    row.extend([0, 0]);
                    row
                }
                // Ends with `payout_kind: PayoutKind::Uncontested`.
                "Withdrawn" => [&v2_row[..], &[0]].concat(),
                // The all-zero `contest_txid` goes before `slash_txid`.
                "Slashed" => insert_txids(&v2_row, TXID_LEN, &[ZERO_TXID]),
                state => panic!("no v3 edit is given for {state}"),
            };
            let (_, migrated) = V2ToV3
                .migrate_row(SubSpaceId::Graphs, KEY, &v2_row)
                .unwrap_or_else(|err| panic!("the stored {state} row migrates: {err}"))
                .expect("graph rows are kept");
            assert_eq!(
                hex::encode(migrated),
                hex::encode(expected),
                "the stored {state} row gains only its v3 fields"
            );
        }
    }

    #[test]
    fn states_that_track_a_payout_blocker_record_none() {
        let graph = Graph::new();
        let graph_data = graph.graph_data.clone();
        let graph_summary = graph.summary.clone();
        let cases = [
            (
                v2::GraphState::Claimed {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    fulfillment_block_height: Some(101),
                    claim_block_height: 102,
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                },
                GraphState::Claimed {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    fulfillment_block_height: Some(101),
                    claim_block_height: 102,
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                    payout_blocker: None,
                },
            ),
            (
                v2::GraphState::Contested {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    fulfillment_block_height: Some(101),
                    contest_block_height: 103,
                    last_bridge_proof_attempt_height: Some(104),
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                },
                GraphState::Contested {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    fulfillment_block_height: Some(101),
                    contest_block_height: 103,
                    last_bridge_proof_attempt_height: Some(104),
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                    payout_blocker: None,
                },
            ),
            (
                v2::GraphState::BridgeProofPosted {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    contest_block_height: 103,
                    bridge_proof_txid: txid(4),
                    bridge_proof_block_height: 105,
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                },
                GraphState::BridgeProofPosted {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    contest_block_height: 103,
                    bridge_proof_txid: txid(4),
                    bridge_proof_block_height: 105,
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                    payout_blocker: None,
                },
            ),
            (
                v2::GraphState::BridgeProofTimedout {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    contest_block_height: 103,
                    expected_slash_txid: txid(5),
                    claim_txid: txid(6),
                },
                GraphState::BridgeProofTimedout {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    contest_block_height: 103,
                    expected_slash_txid: txid(5),
                    claim_txid: txid(6),
                    payout_connector_spent: None,
                    payout_blocker: None,
                },
            ),
            (
                v2::GraphState::CounterProofPosted {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    contest_block_height: 103,
                    refuted_bridge_proof_txid: Some(txid(4)),
                    counterproofs_and_confs: BTreeMap::new(),
                    counterproof_nacks: BTreeMap::from([(2, txid(7))]),
                    last_bridge_proof_attempt_height: Some(104),
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                },
                GraphState::CounterProofPosted {
                    last_block_height: 110,
                    graph_data: graph_data.clone(),
                    graph_summary: graph_summary.clone(),
                    signatures: vec![],
                    fulfillment_txid: Some(txid(1)),
                    contest_block_height: 103,
                    refuted_bridge_proof_txid: Some(txid(4)),
                    counterproofs_and_confs: BTreeMap::new(),
                    counterproof_nacks: BTreeMap::from([(2, txid(7))]),
                    last_bridge_proof_attempt_height: Some(104),
                    stake_spent: Some(txid(2)),
                    payout_connector_spent: Some(txid(3)),
                    payout_blocker: None,
                },
            ),
            (
                v2::GraphState::Aborted {
                    claim_txid: Some(txid(6)),
                    reason: AbortReason::PayoutConnectorSpent {
                        spending_txid: txid(3),
                    },
                },
                GraphState::Aborted {
                    claim_txid: Some(txid(6)),
                    reason: AbortReason::PayoutConnectorSpent {
                        spending_txid: txid(3),
                    },
                    payout_blocker: None,
                },
            ),
        ];
        for (stored, expected) in cases {
            assert_eq!(
                graph.migrate(stored),
                expected,
                "a v2 state gains no payout blocker"
            );
        }
    }

    #[test]
    fn all_nackd_and_acked_record_the_contest_txid_of_their_rebuilt_graph() {
        let graph = Graph::new();
        let claim_txid = graph.summary.claim;
        let contest_txid = graph.summary.contest;
        assert_ne!(
            contest_txid,
            Txid::all_zeros(),
            "the rebuilt contest txid is not the sentinel"
        );

        let all_nackd = v2::GraphState::AllNackd {
            last_block_height: 110,
            graph_data: graph.graph_data.clone(),
            signatures: vec![],
            claim_txid,
            fulfillment_txid: Some(txid(1)),
            contest_block_height: 103,
            expected_payout_txid: txid(8),
            possible_slash_txid: txid(9),
        };
        assert_eq!(
            graph.migrate(all_nackd.clone()),
            GraphState::AllNackd {
                last_block_height: 110,
                graph_data: graph.graph_data.clone(),
                signatures: vec![],
                claim_txid,
                fulfillment_txid: Some(txid(1)),
                contest_block_height: 103,
                expected_payout_txid: txid(8),
                possible_slash_txid: txid(9),
                contest_txid,
                final_nack_txid: Txid::all_zeros(),
            },
            "AllNackd records the contest txid of its graph, and no final NACK"
        );

        assert_eq!(
            graph.migrate(v2::GraphState::Acked {
                last_block_height: 110,
                graph_data: graph.graph_data.clone(),
                signatures: vec![],
                contest_block_height: 103,
                expected_slash_txid: txid(5),
                claim_txid,
                fulfillment_txid: Some(txid(1)),
            }),
            GraphState::Acked {
                last_block_height: 110,
                graph_data: graph.graph_data.clone(),
                signatures: vec![],
                contest_block_height: 103,
                expected_slash_txid: txid(5),
                claim_txid,
                fulfillment_txid: Some(txid(1)),
                contest_txid,
                counterproof_ack_txid: Txid::all_zeros(),
                payout_connector_spent: None,
                payout_blocker: None,
            },
            "Acked records the contest txid of its graph, and no ACK or connector spend"
        );

        let row = graph.encode(all_nackd);
        assert_eq!(
            V2ToV3.migrate_row(SubSpaceId::Graphs, KEY, &row),
            V2ToV3.migrate_row(SubSpaceId::Graphs, KEY, &row),
            "rebuilding the graph is deterministic"
        );
    }

    #[test]
    fn a_graph_that_rebuilds_with_another_claim_is_refused() {
        let graph = Graph::new();
        let row = graph.encode(v2::GraphState::Acked {
            last_block_height: 110,
            graph_data: graph.graph_data.clone(),
            signatures: vec![],
            contest_block_height: 103,
            expected_slash_txid: txid(5),
            claim_txid: txid(6),
            fulfillment_txid: Some(txid(1)),
        });
        let err = V2ToV3
            .migrate_row(SubSpaceId::Graphs, KEY, &row)
            .unwrap_err();
        assert!(err.0.contains("claim"), "the error names the claim: {err}");
    }

    #[test]
    fn withdrawn_and_slashed_record_sentinels() {
        let graph = Graph::new();
        assert_eq!(
            graph.migrate(v2::GraphState::Withdrawn {
                claim_txid: txid(6),
                payout_txid: txid(8),
            }),
            GraphState::Withdrawn {
                claim_txid: txid(6),
                payout_txid: txid(8),
                payout_kind: PayoutKind::Uncontested,
            },
            "Withdrawn records an uncontested payout"
        );
        assert_eq!(
            graph.migrate(v2::GraphState::Slashed {
                claim_txid: txid(6),
                slash_txid: txid(9),
            }),
            GraphState::Slashed {
                claim_txid: txid(6),
                slash_txid: txid(9),
                contest_txid: Txid::all_zeros(),
            },
            "Slashed records the all-zero contest txid"
        );
    }

    #[test]
    fn unchanged_states_keep_their_bytes() {
        let graph = Graph::new();
        let graph_data = graph.graph_data.clone();
        let graph_summary = graph.summary.clone();
        let states = [
            v2::GraphState::Created {
                last_block_height: 110,
                awaiting_participation: true,
            },
            v2::GraphState::GraphGenerated {
                last_block_height: 110,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
            },
            v2::GraphState::AdaptorsVerified {
                last_block_height: 110,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                pubnonces: BTreeMap::new(),
            },
            v2::GraphState::NoncesCollected {
                last_block_height: 110,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                pubnonces: BTreeMap::new(),
                agg_nonces: vec![],
                partial_signatures: BTreeMap::new(),
                stake_spent: Some(txid(2)),
            },
            v2::GraphState::GraphSigned {
                last_block_height: 110,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                agg_nonces: None,
                signatures: vec![],
                stake_spent: Some(txid(2)),
            },
            v2::GraphState::Assigned {
                last_block_height: 110,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: vec![],
                assignee: 2,
                deadline: 120,
                recipient_desc: random_p2tr_desc(),
                stake_spent: Some(txid(2)),
            },
            v2::GraphState::Fulfilled {
                last_block_height: 110,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                coop_payout_failed: true,
                assignee: 2,
                signatures: vec![],
                fulfillment_txid: txid(1),
                fulfillment_block_height: 101,
                stake_spent: Some(txid(2)),
            },
        ];
        for state in states {
            let row = graph.encode(state.clone());
            assert_eq!(
                V2ToV3.migrate_row(SubSpaceId::Graphs, KEY, &row),
                Ok(Some((KEY.to_vec(), row))),
                "{state:?} is stored the same at v2 and v3"
            );
        }
    }

    #[test]
    fn malformed_graph_rows_are_refused() {
        let graph = Graph::new();
        let mut trailing = graph.encode(v2::GraphState::Created {
            last_block_height: 110,
            awaiting_participation: false,
        });
        trailing.push(0);
        for row in [vec![0xff; 4], trailing] {
            assert!(
                V2ToV3.migrate_row(SubSpaceId::Graphs, KEY, &row).is_err(),
                "{} is not a v2 graph",
                hex::encode(&row)
            );
        }
    }

    #[test]
    fn rows_of_other_tables_pass_through() {
        for table in [
            SubSpaceId::Signatures,
            SubSpaceId::Deposits,
            SubSpaceId::Stakes,
            SubSpaceId::ClaimFundingReservations,
            SubSpaceId::StakeFundingReservations,
            SubSpaceId::FulfillmentFunds,
            SubSpaceId::OperatorSet,
            SubSpaceId::SafeHarbour,
        ] {
            assert_eq!(
                V2ToV3.migrate_row(table, KEY, b"value"),
                Ok(Some((KEY.to_vec(), b"value".to_vec()))),
                "{table} rows are unchanged"
            );
        }
    }

    #[tokio::test]
    async fn migrating_v2_data_stores_v3_graphs() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let config = Config {
            root_directory: format!("test-v2-to-v3-{suffix}"),
            ..Default::default()
        };
        let _guard = boot_network(&config).unwrap();
        let graph = Graph::new();
        let created = GraphIdx {
            deposit: 7,
            operator: 0,
        };
        let all_nackd = GraphIdx {
            deposit: 7,
            operator: 1,
        };
        let withdrawn = GraphIdx {
            deposit: 7,
            operator: 2,
        };

        let source = FdbClient::create_version(config.clone(), 2).await.unwrap();
        let row = |idx: GraphIdx, state| {
            (
                GraphStateKey::from(idx).pack(source.dirs()).unwrap(),
                graph.encode(state),
            )
        };
        source
            .write_raw_rows(&[
                row(
                    created,
                    v2::GraphState::Created {
                        last_block_height: 110,
                        awaiting_participation: true,
                    },
                ),
                row(
                    all_nackd,
                    v2::GraphState::AllNackd {
                        last_block_height: 110,
                        graph_data: graph.graph_data.clone(),
                        signatures: vec![],
                        claim_txid: graph.summary.claim,
                        fulfillment_txid: Some(txid(1)),
                        contest_block_height: 103,
                        expected_payout_txid: txid(8),
                        possible_slash_txid: txid(9),
                    },
                ),
                row(
                    withdrawn,
                    v2::GraphState::Withdrawn {
                        claim_txid: txid(6),
                        payout_txid: txid(8),
                    },
                ),
            ])
            .await
            .unwrap();
        source
            .set_schema_record(SchemaRecord {
                version: 2,
                migrated_from: Some(1),
                written_by: "test".to_string(),
            })
            .await
            .unwrap();

        let outcome = migrate_to(&config, STEPS, 3, true).await.unwrap();
        assert!(
            matches!(outcome, Outcome::Applied(_)),
            "the migration applies: {outcome:?}"
        );

        let target = FdbClient::open_version(config.clone(), 3).await.unwrap();
        let state = |idx: GraphIdx| {
            let target = &target;
            async move {
                target
                    .basic_get::<GraphStateRowSpec>(idx.into())
                    .await
                    .unwrap()
                    .expect("the graph is stored at v3")
                    .state
            }
        };
        assert_eq!(
            state(created).await,
            GraphState::Created {
                last_block_height: 110,
                awaiting_participation: true,
            },
            "Created is unchanged"
        );
        assert_eq!(
            state(all_nackd).await,
            GraphState::AllNackd {
                last_block_height: 110,
                graph_data: graph.graph_data.clone(),
                signatures: vec![],
                claim_txid: graph.summary.claim,
                fulfillment_txid: Some(txid(1)),
                contest_block_height: 103,
                expected_payout_txid: txid(8),
                possible_slash_txid: txid(9),
                contest_txid: graph.summary.contest,
                final_nack_txid: Txid::all_zeros(),
            },
            "AllNackd records the contest txid of its graph"
        );
        assert_eq!(
            state(withdrawn).await,
            GraphState::Withdrawn {
                claim_txid: txid(6),
                payout_txid: txid(8),
                payout_kind: PayoutKind::Uncontested,
            },
            "Withdrawn records an uncontested payout"
        );
    }
}
