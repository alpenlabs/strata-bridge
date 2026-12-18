//! A digest of the protocol-level part of migrated data, for operators to compare.
//!
//! Every operator migrating the same protocol state must arrive at the same digest. Each table
//! registers what of its rows is protocol-level in [`TABLES`]; the rows of a table that registers
//! nothing are local to each operator and stay out of the digest.
//!
//! The protocol-level state still moves with each block a node processes, so digests compare only
//! between nodes that stopped at the same height: [`digest_height`] reports it.

use anyhow::{Result, anyhow};
use sha2::{Digest, Sha256};
use strata_bridge_db::{
    fdb::{
        dirs::SubSpaceId,
        row_spec::{kv::KVRowSpec, operator_set::OperatorSetRowSpec},
    },
    schema::{TABLES, decode_value_strict},
};

/// Hashes the protocol-level projection of `rows`, given as table, key without its subspace
/// prefix, and value encoded at this build's schema. Returns the digest as hex.
pub(super) fn digest_rows(rows: &[(SubSpaceId, Vec<u8>, Vec<u8>)]) -> Result<String> {
    let mut sorted: Vec<_> = rows.iter().collect();
    sorted.sort_by(|a, b| (table_name(a.0), &a.1).cmp(&(table_name(b.0), &b.1)));

    let mut hasher = Sha256::new();
    for (table, key, value) in sorted {
        let name = table_name(*table);
        let registered = TABLES.iter().find(|entry| entry.subspace == *table);
        let Some(project) = registered.and_then(|entry| entry.protocol_projection) else {
            continue;
        };
        let projection = project(value).map_err(|err| anyhow!("{name} row: {err}"))?;
        for part in [name.as_bytes(), key, &projection] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Returns the last block height the operator set in `rows` processed, or `None` when `rows` hold
/// no operator set.
pub(super) fn digest_height(rows: &[(SubSpaceId, Vec<u8>, Vec<u8>)]) -> Result<Option<u64>> {
    let Some((_, _, value)) = rows
        .iter()
        .find(|(table, ..)| *table == SubSpaceId::OperatorSet)
    else {
        return Ok(None);
    };
    let operator_set = decode_value_strict::<<OperatorSetRowSpec as KVRowSpec>::Value>(value)
        .map_err(|err| anyhow!("{} row: {err}", table_name(SubSpaceId::OperatorSet)))?;
    Ok(Some(operator_set.last_block_height()))
}

fn table_name(table: SubSpaceId) -> &'static str {
    table.into()
}
