//! Schema v2 to v3: the fulfillment height replaces the cooperative payout deadline.
//!
//! v3 changes three states of a deposit row; every other row is copied unchanged.
//!
//! - `Fulfilled` loses `cooperative_payout_deadline`, its last field. It already stores
//!   `fulfillment_height`.
//! - `PayoutDescriptorReceived` and `PayoutNoncesCollected` store `fulfillment_height` where they
//!   stored `cooperative_payment_deadline`. v2 wrote that deadline as the fulfillment height plus
//!   the timeout in the row's own configuration and never rewrote either, so the height is the
//!   deadline minus that timeout.
//!
//! The step rewrites only the changed field and copies the bytes around it. The caller decodes
//! each converted row strictly with the v3 types, which checks the rest of the payload.

use bitcoin::Txid;
use serde::de::DeserializeOwned;
use strata_bridge_db::fdb::dirs::SubSpaceId;
use strata_bridge_primitives::types::{BitcoinBlockHeight, OperatorIdx};
use strata_bridge_tx_graph::transactions::prelude::CooperativePayoutTx;

use super::step::{MigratedRow, SplitRow, Step, StepError, push_varint, split_row};

/// Frozen copies of the v2 types this step decodes, as tuples in field order.
mod v2 {
    use super::*;
    // Neither type changed in v2.
    pub(super) use crate::migrations::v1_to_v2::v1::{DepositSMCfg, DepositSMCtx};

    /// Index of `DepositState::Fulfilled`.
    pub(super) const DEPOSIT_FULFILLED: u32 = 7;

    /// Index of `DepositState::PayoutDescriptorReceived`.
    pub(super) const DEPOSIT_PAYOUT_DESCRIPTOR_RECEIVED: u32 = 8;

    /// Index of `DepositState::PayoutNoncesCollected`.
    pub(super) const DEPOSIT_PAYOUT_NONCES_COLLECTED: u32 = 9;

    /// `Fulfilled`: last block height, assignee, fulfillment txid, fulfillment height,
    /// cooperative payout deadline.
    pub(super) type Fulfilled = (
        BitcoinBlockHeight,
        OperatorIdx,
        Txid,
        BitcoinBlockHeight,
        BitcoinBlockHeight,
    );

    /// The fields of `PayoutDescriptorReceived` before its deadline: last block height,
    /// assignee, fulfillment txid.
    pub(super) type PayoutDescriptorReceivedHead = (BitcoinBlockHeight, OperatorIdx, Txid);

    /// The fields of `PayoutNoncesCollected` before its deadline: last block height, assignee,
    /// fulfillment txid, cooperative payout transaction.
    pub(super) type PayoutNoncesCollectedHead =
        (BitcoinBlockHeight, OperatorIdx, Txid, CooperativePayoutTx);
}

/// The step from schema v2 to v3.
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
            SubSpaceId::Deposits => migrate_deposit(value)?,
            _ => value.to_vec(),
        };
        Ok(Some((key.to_vec(), value)))
    }
}

/// Converts a v2 deposit row.
fn migrate_deposit(value: &[u8]) -> Result<Vec<u8>, StepError> {
    let SplitRow {
        prefix: (_, cfg),
        prefix_bytes,
        index,
        payload,
    } = split_row::<(v2::DepositSMCtx, v2::DepositSMCfg)>(value)?;
    let (_, cooperative_payout_timeout, ..) = cfg;

    let payload = match index {
        v2::DEPOSIT_FULFILLED => {
            let (fields, rest) = take::<v2::Fulfilled>(payload, "Fulfilled")?;
            if !rest.is_empty() {
                return Err(StepError(
                    "v2 Fulfilled deposit state has trailing bytes".into(),
                ));
            }
            let (last_block_height, assignee, fulfillment_txid, fulfillment_height, _deadline) =
                fields;
            encode(&(
                last_block_height,
                assignee,
                fulfillment_txid,
                fulfillment_height,
            ))
        }
        v2::DEPOSIT_PAYOUT_DESCRIPTOR_RECEIVED => {
            deadline_to_fulfillment_height::<v2::PayoutDescriptorReceivedHead>(
                payload,
                cooperative_payout_timeout,
                "PayoutDescriptorReceived",
            )?
        }
        v2::DEPOSIT_PAYOUT_NONCES_COLLECTED => {
            deadline_to_fulfillment_height::<v2::PayoutNoncesCollectedHead>(
                payload,
                cooperative_payout_timeout,
                "PayoutNoncesCollected",
            )?
        }
        _ => return Ok(value.to_vec()),
    };

    let mut row = prefix_bytes.to_vec();
    push_varint(&mut row, index);
    row.extend(payload);
    Ok(row)
}

/// Rewrites the deadline that follows the fields `Head` of a `state` payload as the fulfillment
/// height it was computed from, and copies every other byte.
fn deadline_to_fulfillment_height<Head: DeserializeOwned>(
    payload: &[u8],
    cooperative_payout_timeout: u64,
    state: &str,
) -> Result<Vec<u8>, StepError> {
    let (_, after_head) = take::<Head>(payload, state)?;
    let head = &payload[..payload.len() - after_head.len()];
    let (deadline, rest) = take::<BitcoinBlockHeight>(after_head, state)?;
    let fulfillment_height = deadline
        .checked_sub(cooperative_payout_timeout)
        .ok_or_else(|| {
            StepError(format!(
                "v2 {state} deposit state has cooperative payout deadline {deadline}, earlier \
                 than its timeout of {cooperative_payout_timeout} blocks"
            ))
        })?;
    Ok([head, &encode(&fulfillment_height), rest].concat())
}

/// Decodes a `T` from the start of a `state` payload and returns it with the bytes after it.
fn take<'a, T: DeserializeOwned>(
    payload: &'a [u8],
    state: &str,
) -> Result<(T, &'a [u8]), StepError> {
    postcard::take_from_bytes(payload)
        .map_err(|err| StepError(format!("v2 {state} deposit state does not decode: {err}")))
}

fn encode(fields: &impl serde::Serialize) -> Vec<u8> {
    postcard::to_allocvec(fields).expect("heights, indexes and txids always encode")
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bitcoin::{Amount, Network, OutPoint, hashes::Hash};
    use serde::Serialize;
    use strata_bridge_connectors::prelude::NOfNConnector;
    use strata_bridge_db::{
        fdb::{
            cfg::Config,
            client::{FdbClient, boot_network},
            row_spec::{deposits::DepositStateKey, kv::PackableKey, meta::SchemaRecord},
        },
        schema::SCHEMA_VERSION,
        traits::BridgeDb,
    };
    use strata_bridge_primitives::covenant::CovenantId;
    use strata_bridge_sm::deposit::{
        config::DepositSMCfg, context::DepositSMCtx, machine::DepositSM, state::DepositState,
    };
    use strata_bridge_test_utils::{
        bridge_fixtures::{TEST_SWEEP_FEE_RATE, random_p2tr_desc, test_operator_table},
        musig2::{generate_agg_nonce, generate_partial_signature, generate_pubnonce},
    };
    use strata_bridge_tx_graph::transactions::prelude::CooperativePayoutData;

    use super::*;
    use crate::migrations::{self, Outcome, STEPS};

    const TIMEOUT: u64 = 144;
    const LAST_BLOCK_HEIGHT: u64 = 310;
    const FULFILLMENT_HEIGHT: u64 = 300;
    const ASSIGNEE: OperatorIdx = 2;

    fn txid() -> Txid {
        Txid::from_byte_array([9; 32])
    }

    fn deposit_sm(state: DepositState) -> DepositSM {
        let operator_table = test_operator_table(3, 0);
        DepositSM {
            context: DepositSMCtx {
                covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
                deposit_idx: 7,
                deposit_request_outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
                deposit_outpoint: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
                operator_table,
            },
            cfg: Arc::new(DepositSMCfg {
                network: Network::Regtest,
                cooperative_payout_timeout_blocks: TIMEOUT,
                deposit_amount: Amount::from_sat(1_000_000_000),
                operator_fee: Amount::from_sat(1_000),
                magic_bytes: [0x54, 0x45, 0x53, 0x54].into(),
                recovery_delay: 1_008,
                sweep_fee_rate: TEST_SWEEP_FEE_RATE,
            }),
            state,
        }
    }

    fn cooperative_payout_tx() -> CooperativePayoutTx {
        let operator_table = test_operator_table(3, 0);
        CooperativePayoutTx::new(
            CooperativePayoutData {
                deposit_outpoint: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
            },
            NOfNConnector::new(
                Network::Regtest,
                operator_table.aggregated_btc_key().into(),
                Amount::from_sat(1_000_000_000),
            ),
            random_p2tr_desc(),
        )
    }

    fn fulfilled() -> DepositState {
        DepositState::Fulfilled {
            last_block_height: LAST_BLOCK_HEIGHT,
            assignee: ASSIGNEE,
            fulfillment_txid: txid(),
            fulfillment_height: FULFILLMENT_HEIGHT,
        }
    }

    /// A v2 row: the machine's context and configuration, then a v2 state written by hand as its
    /// index and fields.
    fn v2_row(sm: &DepositSM, index: u8, fields: &impl Serialize) -> Vec<u8> {
        let mut row = postcard::to_allocvec(&(&sm.context, &*sm.cfg)).unwrap();
        row.push(index);
        row.extend(postcard::to_allocvec(fields).unwrap());
        row
    }

    fn v2_fulfilled_row(sm: &DepositSM) -> Vec<u8> {
        let fields = (
            LAST_BLOCK_HEIGHT,
            ASSIGNEE,
            txid(),
            FULFILLMENT_HEIGHT,
            FULFILLMENT_HEIGHT + TIMEOUT,
        );
        v2_row(sm, 7, &fields)
    }

    fn migrate(table: SubSpaceId, value: &[u8]) -> Result<Vec<u8>, StepError> {
        let (key, value) = V2ToV3
            .migrate_row(table, b"key", value)?
            .expect("the step drops no row");
        assert_eq!(key, b"key");
        Ok(value)
    }

    fn assert_migrates_to(v2_row: &[u8], expected: &DepositSM) {
        let migrated = migrate(SubSpaceId::Deposits, v2_row).unwrap();
        assert_eq!(migrated, postcard::to_allocvec(expected).unwrap());
        assert_eq!(
            &postcard::from_bytes::<DepositSM>(&migrated).unwrap(),
            expected
        );
    }

    #[test]
    fn a_fulfilled_deposit_drops_its_deadline() {
        let expected = deposit_sm(fulfilled());
        assert_migrates_to(&v2_fulfilled_row(&expected), &expected);
    }

    #[test]
    fn a_payout_descriptor_received_deposit_stores_its_fulfillment_height() {
        let cooperative_payout_tx = cooperative_payout_tx();
        let payout_nonces = BTreeMap::from([(0u32, generate_pubnonce())]);
        let expected = deposit_sm(DepositState::PayoutDescriptorReceived {
            last_block_height: LAST_BLOCK_HEIGHT,
            assignee: ASSIGNEE,
            fulfillment_txid: txid(),
            fulfillment_height: FULFILLMENT_HEIGHT,
            cooperative_payout_tx: cooperative_payout_tx.clone(),
            payout_nonces: payout_nonces.clone(),
        });
        let fields = (
            LAST_BLOCK_HEIGHT,
            ASSIGNEE,
            txid(),
            FULFILLMENT_HEIGHT + TIMEOUT,
            &cooperative_payout_tx,
            &payout_nonces,
        );
        assert_migrates_to(&v2_row(&expected, 8, &fields), &expected);
    }

    #[test]
    fn a_payout_nonces_collected_deposit_stores_its_fulfillment_height() {
        let cooperative_payout_tx = cooperative_payout_tx();
        let payout_nonces = BTreeMap::from([(0u32, generate_pubnonce())]);
        let payout_aggregated_nonce = generate_agg_nonce();
        let payout_partial_signatures = BTreeMap::from([(1u32, generate_partial_signature())]);
        let expected = deposit_sm(DepositState::PayoutNoncesCollected {
            last_block_height: LAST_BLOCK_HEIGHT,
            assignee: ASSIGNEE,
            fulfillment_txid: txid(),
            cooperative_payout_tx: cooperative_payout_tx.clone(),
            fulfillment_height: FULFILLMENT_HEIGHT,
            payout_nonces: payout_nonces.clone(),
            payout_aggregated_nonce: payout_aggregated_nonce.clone(),
            payout_partial_signatures: payout_partial_signatures.clone(),
        });
        let fields = (
            LAST_BLOCK_HEIGHT,
            ASSIGNEE,
            txid(),
            &cooperative_payout_tx,
            FULFILLMENT_HEIGHT + TIMEOUT,
            &payout_nonces,
            &payout_aggregated_nonce,
            &payout_partial_signatures,
        );
        assert_migrates_to(&v2_row(&expected, 9, &fields), &expected);
    }

    #[test]
    fn other_deposit_states_are_copied_unchanged() {
        for state in [
            DepositState::Deposited {
                last_block_height: LAST_BLOCK_HEIGHT,
            },
            DepositState::CooperativePathFailed {
                last_block_height: LAST_BLOCK_HEIGHT,
                assignee: ASSIGNEE,
                fulfillment_txid: txid(),
            },
            DepositState::Aborted,
        ] {
            let row = postcard::to_allocvec(&deposit_sm(state)).unwrap();
            assert_eq!(migrate(SubSpaceId::Deposits, &row).unwrap(), row);
        }
    }

    #[test]
    fn deposit_rows_that_are_not_v2_are_refused() {
        let sm = deposit_sm(fulfilled());
        // A v3 `Fulfilled` row has no deadline to drop.
        let v3_row = postcard::to_allocvec(&sm).unwrap();
        assert!(migrate(SubSpaceId::Deposits, &v3_row).is_err());

        let mut trailing = v2_fulfilled_row(&sm);
        trailing.push(0);
        assert!(migrate(SubSpaceId::Deposits, &trailing).is_err());

        let row = v2_fulfilled_row(&sm);
        assert!(migrate(SubSpaceId::Deposits, &row[..row.len() / 2]).is_err());
    }

    #[test]
    fn a_deadline_earlier_than_the_timeout_is_refused() {
        let sm = deposit_sm(fulfilled());
        let fields = (LAST_BLOCK_HEIGHT, ASSIGNEE, txid(), TIMEOUT - 1);
        let err = migrate(SubSpaceId::Deposits, &v2_row(&sm, 8, &fields)).unwrap_err();
        assert!(err.0.contains("earlier than its timeout"), "{err}");
    }

    #[test]
    fn other_tables_are_copied_unchanged() {
        for table in [
            SubSpaceId::Signatures,
            SubSpaceId::Stakes,
            SubSpaceId::Graphs,
            SubSpaceId::ClaimFundingReservations,
            SubSpaceId::StakeFundingReservations,
            SubSpaceId::FulfillmentFunds,
            SubSpaceId::OperatorSet,
            SubSpaceId::SafeHarbour,
        ] {
            assert_eq!(migrate(table, b"any bytes").unwrap(), b"any bytes");
        }
    }

    /// A v2 row goes through the migrate runner to v3, which this build opens and reads back.
    #[tokio::test]
    async fn the_runner_migrates_v2_deposits_to_this_schema() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let config = Config {
            root_directory: format!("test-migrate-v2-to-v3-{suffix}"),
            ..Default::default()
        };
        let _guard = boot_network(&config).unwrap();

        let expected = deposit_sm(fulfilled());
        let source = FdbClient::create_version(config.clone(), 2).await.unwrap();
        let key = DepositStateKey {
            deposit_idx: expected.context.deposit_idx,
        }
        .pack(source.dirs())
        .unwrap();
        source
            .write_raw_rows(&[(key, v2_fulfilled_row(&expected))])
            .await
            .unwrap();
        source
            .set_schema_record(SchemaRecord {
                version: 2,
                migrated_from: None,
                written_by: "test".to_string(),
            })
            .await
            .unwrap();

        let Outcome::Applied(report) = migrations::migrate(&config, STEPS, true).await.unwrap()
        else {
            panic!("v2 data migrates");
        };
        assert_eq!((report.source, report.target), (2, SCHEMA_VERSION));

        let current = FdbClient::open_version(config.clone(), SCHEMA_VERSION)
            .await
            .unwrap();
        let stored = current
            .get_deposit_state(expected.context.deposit_idx)
            .await
            .unwrap();
        assert_eq!(stored, Some(expected));
    }
}
