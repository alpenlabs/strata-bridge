//! Schema v1 to v2: deposit participation.
//!
//! v2 changes the deposits table; every other row is copied unchanged.
//!
//! - Deposits: `DepositState::Skipped` gains a `SkipReason`. v1 `Skipped` carried no reason and was
//!   only ever written for a full deposit cap, so it becomes `Skipped(SkipReason::CapReached)`.
//!   Every other state keeps its index and fields.
//!
//! A state machine row is its context, its configuration and then its state. The step decodes the
//! context and configuration with the frozen v1 types below to find where the state starts, reads
//! the state's variant index, and rewrites only that index and, for the changed variant, its
//! payload. Every other payload is already a valid v2 payload. The caller decodes each converted
//! row strictly with the v2 types, which checks the payloads too.

use bitcoin::{Amount, FeeRate, Network, OutPoint};
use serde::de::DeserializeOwned;
use strata_bridge_db::fdb::dirs::SubSpaceId;
use strata_bridge_primitives::{
    covenant::CovenantId, operator_table::OperatorTable, types::DepositIdx,
};
use strata_l1_txfmt::MagicBytes;

use super::step::{MigratedRow, Step, StepError};

/// Frozen copies of the v1 types that precede a state in a deposit row, as tuples in field order
/// (postcard encodes a struct as its fields in order). Types from other crates are used as they
/// are: a change to one of them changes the stored encoding and needs its own step.
mod v1 {
    use super::*;

    /// `DepositSMCtx`: covenant, deposit index, deposit request outpoint, deposit outpoint,
    /// operator table.
    pub(super) type DepositSMCtx = (CovenantId, DepositIdx, OutPoint, OutPoint, OperatorTable);

    /// `DepositSMCfg`: network, cooperative payout timeout, deposit amount, operator fee, magic
    /// bytes, recovery delay, sweep fee rate.
    pub(super) type DepositSMCfg = (Network, u64, Amount, Amount, MagicBytes, u16, FeeRate);

    /// Number of `DepositState` variants.
    pub(super) const DEPOSIT_STATES: u32 = 15;

    /// Index of `DepositState::Skipped`, a unit variant.
    pub(super) const DEPOSIT_SKIPPED: u32 = 14;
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
            push_varint(&mut row, v1::DEPOSIT_SKIPPED);
            push_varint(&mut row, V2_SKIP_REASON_CAP_REACHED);
        }
        index if index < v1::DEPOSIT_STATES => {
            push_varint(&mut row, index);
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
    use std::{collections::BTreeMap, sync::Arc};

    use bitcoin::{Txid, hashes::Hash};
    use serde::Serialize;
    use strata_bridge_db::schema::SCHEMA_VERSION;
    use strata_bridge_sm::deposit::{
        config::DepositSMCfg as DepositCfg,
        context::DepositSMCtx as DepositCtx,
        machine::DepositSM,
        state::{DepositState, SkipReason},
    };
    use strata_bridge_test_utils::bridge_fixtures::{TEST_SWEEP_FEE_RATE, test_operator_table};
    use strata_bridge_tx_graph::transactions::{
        deposit::build_test_deposit_tx, prelude::DepositData,
    };

    use super::*;
    use crate::migrations::{STEPS, step::chain};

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

    /// A v1 row: the machine's context and configuration, then a v1 state written by hand.
    fn v1_row(context_and_cfg: &impl Serialize, v1_state: &[u8]) -> Vec<u8> {
        let mut row = postcard::to_allocvec(context_and_cfg).unwrap();
        row.extend_from_slice(v1_state);
        row
    }

    fn v1_deposit_row(sm: &DepositSM, v1_state: &[u8]) -> Vec<u8> {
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
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].source_version(), 1);
    }

    #[test]
    fn deposit_states_keep_their_index_and_fields() {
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
    fn other_tables_are_copied_unchanged() {
        for table in [
            SubSpaceId::Signatures,
            SubSpaceId::Graphs,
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
}
