//! Checking the rows of a stored schema version against this build's types.

use anyhow::{Result, anyhow};
use strata_bridge_db::{
    fdb::{client::FdbClient, dirs::SubSpaceId},
    schema::{SCHEMA_VERSION, TABLES},
};

use super::step::{MigratedRow, Step, chain};

/// One table's rows at an older schema version, checked by migrating each.
#[derive(Debug)]
pub(crate) struct TableCheck {
    /// Table name.
    pub(crate) table: &'static str,
    /// Rows stored.
    pub(crate) rows: u64,
    /// Rows that do not migrate.
    pub(crate) failed: u64,
    /// The first of those rows, as hex key and reason, in key order.
    pub(crate) failures: Vec<(String, String)>,
}

/// Checks every row stored at schema `version` strictly once converted through `steps` to
/// [`SCHEMA_VERSION`], writing nothing. The subspaces in `missing`, which `source` does not hold,
/// are reported with no rows. Every failing row is counted, but only the first `max_listed` of a
/// table are kept, so damaged data cannot exhaust memory.
pub(crate) async fn check_version(
    source: &FdbClient,
    version: u32,
    steps: &[&dyn Step],
    missing: &[SubSpaceId],
    max_listed: usize,
) -> Result<Vec<TableCheck>> {
    let chain = chain(steps, version, SCHEMA_VERSION).map_err(|err| anyhow!("{err}"))?;
    let mut checks = Vec::with_capacity(TABLES.len());
    for table in TABLES {
        let name: &'static str = table.subspace.into();
        let prefix = (table.dir)(source.dirs()).bytes().to_vec();
        let mut check = TableCheck {
            table: name,
            rows: 0,
            failed: 0,
            failures: Vec::new(),
        };
        if missing.contains(&table.subspace) {
            checks.push(check);
            continue;
        }
        source
            .for_each_raw_row(table.dir, |key, value| {
                check.rows += 1;
                let result =
                    convert_row(table.subspace, &prefix, key, value, &chain).and_then(|row| {
                        let Some((suffix, value)) = row else {
                            return Ok(());
                        };
                        let key = [prefix.as_slice(), &suffix].concat();
                        (table.check_row)(source.dirs(), &key, &value)
                            .map_err(|err| err.to_string())
                    });
                if let Err(err) = result {
                    check.failed += 1;
                    if check.failures.len() < max_listed {
                        check.failures.push((hex::encode(key), err));
                    }
                }
            })
            .await
            .map_err(|err| anyhow!("failed to read {name}: {err:?}"))?;
        checks.push(check);
    }
    Ok(checks)
}

/// Converts one stored row through `chain`.
pub(super) fn convert_row(
    table: SubSpaceId,
    prefix: &[u8],
    key: &[u8],
    value: &[u8],
    chain: &[&dyn Step],
) -> Result<MigratedRow, String> {
    let suffix = key
        .strip_prefix(prefix)
        .ok_or_else(|| "row outside its subspace".to_string())?;
    let mut row = Some((suffix.to_vec(), value.to_vec()));
    for step in chain {
        let Some((key, value)) = row else { break };
        row = step
            .migrate_row(table, &key, &value)
            .map_err(|err| err.to_string())?;
    }
    Ok(row)
}
