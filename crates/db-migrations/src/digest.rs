//! A digest of the protocol-level part of migrated data, for operators to compare.
//!
//! Every operator migrating the same protocol state must arrive at the same digest. Fields that
//! legitimately differ between operators are left out: each node's own index in its operator
//! tables, local timeouts and proof pacing, how far each state machine has progressed, and the
//! wallet funding rows.

use serde::Serialize;
use sha2::{Digest, Sha256};
use strata_bridge_db::fdb::{dirs::SubSpaceId, row_spec::kv::SerializableValue};
use strata_bridge_sm::{
    deposit::machine::DepositSM,
    graph::{config::GraphSMCfg, machine::GraphSM},
    operator_set::OperatorSetSM,
    stake::machine::StakeSM,
};

/// Hashes the protocol-level projection of `rows`, given as table, key without its subspace
/// prefix, and value encoded at this build's schema. Returns the digest as hex.
pub fn digest_rows(rows: &[(SubSpaceId, Vec<u8>, Vec<u8>)]) -> Result<String, String> {
    let mut sorted: Vec<_> = rows.iter().collect();
    sorted.sort_by(|a, b| (table_name(a.0), &a.1).cmp(&(table_name(b.0), &b.1)));

    let mut hasher = Sha256::new();
    for (table, key, value) in sorted {
        let Some(projection) = project(*table, value)? else {
            continue;
        };
        for part in [table_name(*table).as_bytes(), key, &projection] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn table_name(table: SubSpaceId) -> &'static str {
    table.into()
}

/// The protocol-level part of one row, or `None` for rows that are local to each operator.
fn project(table: SubSpaceId, value: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let name = table_name(table);
    let decode_err = |err| format!("{name} row does not decode: {err:?}");
    let projection = match table {
        SubSpaceId::Deposits => {
            let sm = DepositSM::deserialize(value).map_err(decode_err)?;
            let (ctx, cfg) = (sm.context(), sm.cfg());
            encode(&(
                ctx.covenant,
                ctx.deposit_idx,
                ctx.deposit_request_outpoint,
                ctx.deposit_outpoint,
                ctx.operator_table.clone().into_public(),
                cfg.network,
                cfg.deposit_amount,
                cfg.operator_fee,
                cfg.magic_bytes,
                cfg.recovery_delay,
                cfg.sweep_fee_rate,
            ))?
        }
        SubSpaceId::Graphs => {
            let sm = GraphSM::deserialize(value).map_err(decode_err)?;
            let ctx = sm.context();
            // Each operator sets its own proof pacing, so it stays out of the digest.
            let GraphSMCfg {
                game_graph_params,
                operator_fee,
                admin,
                payout_descs,
                bridge_proof_predicate,
                counterproof_predicate,
                proof_delay_blocks: _,
                proof_retry_blocks: _,
                counterproof_delay_blocks: _,
            } = sm.cfg().as_ref();
            encode(&(
                ctx.covenant,
                ctx.graph_idx,
                ctx.deposit_outpoint,
                ctx.stake_outpoint,
                ctx.unstaking_image,
                ctx.operator_table.clone().into_public(),
                (
                    game_graph_params,
                    operator_fee,
                    admin,
                    payout_descs,
                    bridge_proof_predicate,
                    counterproof_predicate,
                ),
            ))?
        }
        SubSpaceId::Stakes => {
            let sm = StakeSM::deserialize(value).map_err(decode_err)?;
            let ctx = sm.context();
            encode(&(
                ctx.stake_key(),
                ctx.operator_table().clone().into_public(),
                sm.cfg().as_ref(),
            ))?
        }
        SubSpaceId::OperatorSet => {
            let sm = OperatorSetSM::deserialize(value).map_err(decode_err)?;
            encode(&(sm.current_covenant(), sm.pending_updates()))?
        }
        SubSpaceId::SafeHarbour => value.to_vec(),
        SubSpaceId::Signatures
        | SubSpaceId::ClaimFundingReservations
        | SubSpaceId::StakeFundingReservations
        | SubSpaceId::FulfillmentFunds
        | SubSpaceId::Meta => return Ok(None),
    };
    Ok(Some(projection))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, String> {
    postcard::to_allocvec(value).map_err(|err| format!("projection does not encode: {err}"))
}
