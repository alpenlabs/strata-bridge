//! Copying stored data forward to this build's schema version.

use anyhow::{Result, anyhow, bail};
use foundationdb::directory::DirectoryError;
use serde::Serialize;
use strata_bridge_db::{
    fdb::{
        cfg::Config,
        client::FdbClient,
        dirs::SubSpaceId,
        row_spec::{
            kv::SerializableValue,
            meta::{Fence, FenceRowSpec, FirstOpen, MetaKey, SchemaRecord},
        },
    },
    schema::{SCHEMA_VERSION, TABLES},
};

use crate::{
    digest::digest_rows,
    step::{MigratedRow, Step, chain},
};

/// Rows written per transaction, matching the page size of the reads.
const ROWS_PER_TRANSACTION: usize = 64;

/// Rows read and written for one table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TableCount {
    /// Table name.
    pub table: &'static str,
    /// Rows read from the source.
    pub read: u64,
    /// Rows the steps kept, and that were (or would be) written to the target.
    pub written: u64,
}

/// What a migration did, or would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationReport {
    /// Schema version the data was read at.
    pub source: u32,
    /// Schema version the data was written at.
    pub target: u32,
    /// Row counts per table.
    pub tables: Vec<TableCount>,
    /// Digest of the protocol-level part of the migrated data.
    pub digest: String,
}

/// The result of [`migrate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// The data is already at this build's schema version.
    Current {
        /// The stored schema version.
        version: u32,
    },
    /// A dry run: nothing was written.
    Planned(MigrationReport),
    /// The data was copied forward.
    Applied(MigrationReport),
}

/// Migrates the stored data to [`SCHEMA_VERSION`], or with `write` unset, only reports what it
/// would do.
///
/// Every row is converted once before anything is written, so data that does not migrate is
/// reported while the source is still usable. The source is then sealed and read again for
/// copying, so a node still writing to it fails instead of losing its writes. The target's
/// schema record is written last; a target without one is an interrupted migration, and running
/// this again redoes the copy from the sealed, unchanged source.
pub async fn migrate(config: &Config, steps: &[&dyn Step], write: bool) -> Result<Outcome> {
    migrate_to(config, steps, SCHEMA_VERSION, write).await
}

/// [`migrate`] to schema version `target`.
pub(crate) async fn migrate_to(
    config: &Config,
    steps: &[&dyn Step],
    target: u32,
    write: bool,
) -> Result<Outcome> {
    let versions = stored_versions(config).await?;

    if versions.contains(&target) {
        let current = open_partial(config, target).await?;
        if current.schema_record().await.map_err(meta_err)?.is_some() {
            return Ok(Outcome::Current { version: target });
        }
    }

    let Some(&source) = versions.iter().rev().find(|version| **version < target) else {
        if versions.iter().any(|version| *version > target) {
            bail!("the stored data is newer than this release's schema v{target}");
        }
        if versions.contains(&target) {
            bail!(
                "schema v{target} has no version record: run \"strata-bridge-dbtool status\" to \
                 see how to record it"
            );
        }
        bail!("there is no data to migrate: run \"strata-bridge-dbtool init\" for a fresh node");
    };
    let source_client = open_version(config, source).await?;
    let Some(record) = source_client.schema_record().await.map_err(meta_err)? else {
        if source == 1 {
            bail!(
                "schema v1 has no version record: record it with \"strata-bridge-dbtool init \
                 --adopt --write\" first"
            );
        }
        bail!(
            "schema v{source} has no version record, so a migration to it did not finish: \
             finish or undo it with the release that reads v{source}"
        );
    };
    if record.version != source {
        bail!("the v{source} directory records schema v{}", record.version);
    }
    let fence = source_client.fence().await.map_err(meta_err)?;
    if let Some(fence) = &fence
        && fence.target_version != target
    {
        bail!(
            "schema v{source} was sealed for a migration to v{}, not v{target}",
            fence.target_version
        );
    }
    let chain = chain(steps, source, target).map_err(|err| anyhow!("{err}"))?;

    let (mut rows, mut report) = plan(&source_client, &chain, source, target).await?;
    if !write {
        return Ok(Outcome::Planned(report));
    }

    if fence.is_none() {
        source_client
            .basic_set::<FenceRowSpec>(
                MetaKey::Fence,
                Fence {
                    target_version: target,
                    sealed_by: written_by(),
                },
            )
            .await
            .map_err(meta_err)?;
        // A node may have written between the read above and the seal; nothing can now.
        drop(rows);
        (rows, report) = plan(&source_client, &chain, source, target).await?;
    }

    // An interrupted run may have left rows that this one would not write.
    if versions.contains(&target) {
        open_partial(config, target)
            .await?
            .remove_data()
            .await
            .map_err(|err| anyhow!("failed to delete the unfinished v{target} data: {err:?}"))?;
    }
    let target_client = FdbClient::create_version(config.clone(), target)
        .await
        .map_err(|err| anyhow!("failed to create the v{target} directories: {err:?}"))?;
    for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
        let packed: Vec<_> = chunk
            .iter()
            .map(|(table, key, value)| {
                let prefix = table_dir(&target_client, *table).bytes();
                ([prefix, key.as_slice()].concat(), value.clone())
            })
            .collect();
        target_client
            .write_raw_rows(&packed)
            .await
            .map_err(|err| anyhow!("failed to write v{target} rows: {err:?}"))?;
    }

    verify(&target_client, &report.tables).await?;
    target_client
        .set_schema_record(SchemaRecord {
            version: target,
            migrated_from: Some(source),
            written_by: written_by(),
        })
        .await
        .map_err(meta_err)?;

    Ok(Outcome::Applied(report))
}

/// Discards a migration to [`SCHEMA_VERSION`] whose result no node has opened yet: deletes the
/// migrated data, if any was written, and unseals the source. Returns what was (or would be)
/// done.
pub async fn undo(config: &Config, write: bool) -> Result<String> {
    undo_to(config, SCHEMA_VERSION, write).await
}

/// [`undo`] of a migration to schema version `target`.
pub(crate) async fn undo_to(config: &Config, target: u32, write: bool) -> Result<String> {
    if target == 1 {
        bail!("schema v1 is the oldest layout; there is no migration to undo");
    }
    let versions = stored_versions(config).await?;
    let source = versions
        .iter()
        .rev()
        .copied()
        .find(|version| *version < target)
        .ok_or_else(|| anyhow!("there is no older schema version to return to"))?;
    let source_client = open_version(config, source).await?;
    match source_client.fence().await.map_err(meta_err)? {
        Some(fence) if fence.target_version == target => {}
        _ => bail!("schema v{source} is not sealed for a migration to v{target}"),
    }

    // A migration that failed after sealing wrote no target; only the seal is left to remove.
    if !versions.contains(&target) {
        if write {
            source_client.clear_fence().await.map_err(meta_err)?;
        }
        return Ok(format!("unseal schema v{source}; no v{target} data exists"));
    }

    let target_client = open_partial(config, target).await?;
    let already_opened = |first_open: FirstOpen| {
        anyhow!(
            "{} has already run on the v{target} data, so the sealed source is stale; undo is no \
             longer safe",
            first_open.opened_by
        )
    };
    if let Some(first_open) = target_client.first_open().await.map_err(meta_err)? {
        return Err(already_opened(first_open));
    }
    if write {
        let opened = target_client
            .discard_unopened(&source_client)
            .await
            .map_err(|err| anyhow!("failed to delete the v{target} data: {err:?}"))?;
        if let Some(raw) = opened {
            return Err(already_opened(
                FirstOpen::deserialize(&raw).map_err(meta_err)?,
            ));
        }
    }
    Ok(format!(
        "delete the v{target} data and unseal schema v{source}"
    ))
}

/// Deletes the data of an older schema `version` that a completed migration copied forward and
/// a node has since run on. Returns what was (or would be) done.
pub async fn prune(config: &Config, version: u32, write: bool) -> Result<String> {
    prune_to(config, SCHEMA_VERSION, version, write).await
}

/// [`prune`] for a build at schema version `current`.
pub(crate) async fn prune_to(
    config: &Config,
    current: u32,
    version: u32,
    write: bool,
) -> Result<String> {
    if version >= current {
        bail!("only schema versions older than this release's v{current} can be pruned");
    }
    let versions = stored_versions(config).await?;
    if !versions.contains(&version) {
        bail!("there is no v{version} data");
    }
    if !versions.contains(&current) {
        bail!("the migration to v{current} has not completed");
    }
    let current_client = open_version(config, current).await?;
    if current_client
        .schema_record()
        .await
        .map_err(meta_err)?
        .is_none()
    {
        bail!("the migration to v{current} has not completed");
    }
    if current_client
        .first_open()
        .await
        .map_err(meta_err)?
        .is_none()
    {
        bail!(
            "no node has started on the v{current} data yet, so \"undo\" may still need the \
             older data: start the new release first"
        );
    }
    let old = open_version(config, version).await?;
    if old.fence().await.map_err(meta_err)?.is_none() {
        bail!("schema v{version} is not sealed, so it may still be live");
    }

    let summary = format!("delete the sealed v{version} data");
    if write {
        old.remove_data()
            .await
            .map_err(|err| anyhow!("failed to delete the v{version} data: {err:?}"))?;
    }
    Ok(summary)
}

/// A migrated row: table, key without its subspace prefix, and value at the target schema.
type Row = (SubSpaceId, Vec<u8>, Vec<u8>);

/// One table's rows at an older schema version, checked by migrating each.
#[derive(Debug)]
pub struct TableCheck {
    /// Table name.
    pub table: &'static str,
    /// Rows stored.
    pub rows: u64,
    /// Rows that do not migrate, as hex key and reason, in key order.
    pub failures: Vec<(String, String)>,
}

/// Checks every row stored at schema `version` strictly once converted through `steps` to
/// [`SCHEMA_VERSION`], writing nothing. The subspaces in `missing`, which `source` does not hold,
/// are reported with no rows.
pub async fn check_version(
    source: &FdbClient,
    version: u32,
    steps: &[&dyn Step],
    missing: &[SubSpaceId],
) -> Result<Vec<TableCheck>> {
    let chain = chain(steps, version, SCHEMA_VERSION).map_err(|err| anyhow!("{err}"))?;
    let mut checks = Vec::with_capacity(TABLES.len());
    for table in TABLES {
        let name: &'static str = table.subspace.into();
        let prefix = (table.dir)(source.dirs()).bytes().to_vec();
        let mut check = TableCheck {
            table: name,
            rows: 0,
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
                    check.failures.push((hex(key), err));
                }
            })
            .await
            .map_err(|err| anyhow!("failed to read {name}: {err:?}"))?;
        checks.push(check);
    }
    Ok(checks)
}

/// Converts one stored row through `chain`.
fn convert_row(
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

/// Converts every row of `source` and reports the counts and digest of the result.
async fn plan(
    source: &FdbClient,
    chain: &[&dyn Step],
    source_version: u32,
    target: u32,
) -> Result<(Vec<Row>, MigrationReport)> {
    let (rows, tables) = convert(source, chain, target).await?;
    let digest = digest_rows(&rows).map_err(|err| anyhow!(err))?;
    let report = MigrationReport {
        source: source_version,
        target,
        tables,
        digest,
    };
    Ok((rows, report))
}

/// Reads every row of `source` and converts it through `chain`, checking each resulting key and
/// value strictly against this build's types.
async fn convert(
    source: &FdbClient,
    chain: &[&dyn Step],
    target: u32,
) -> Result<(Vec<Row>, Vec<TableCount>)> {
    let mut rows = Vec::new();
    let mut counts = Vec::with_capacity(TABLES.len());
    for table in TABLES {
        let name: &'static str = table.subspace.into();
        let prefix = (table.dir)(source.dirs()).bytes().to_vec();
        let mut raw = Vec::new();
        source
            .for_each_raw_row(table.dir, |key, value| {
                raw.push((key.to_vec(), value.to_vec()))
            })
            .await
            .map_err(|err| anyhow!("failed to read {name}: {err:?}"))?;

        let mut count = TableCount {
            table: name,
            read: raw.len() as u64,
            written: 0,
        };
        for (key, value) in raw {
            let row = convert_row(table.subspace, &prefix, &key, &value, chain)
                .map_err(|err| anyhow!("{name} row {}: {err}", hex(&key)))?;
            let Some((suffix, value)) = row else { continue };
            let migrated_key = [prefix.as_slice(), &suffix].concat();
            (table.check_row)(source.dirs(), &migrated_key, &value).map_err(|err| {
                anyhow!(
                    "{name} row {} does not match schema v{target} after migrating: {err}",
                    hex(&key)
                )
            })?;
            count.written += 1;
            rows.push((table.subspace, suffix, value));
        }
        counts.push(count);
    }
    Ok((rows, counts))
}

/// Re-reads the target and requires every row to check strictly, in the expected numbers.
async fn verify(target: &FdbClient, expected: &[TableCount]) -> Result<()> {
    for (table, expected) in TABLES.iter().zip(expected) {
        let mut rows = 0u64;
        let mut failure = None;
        target
            .for_each_raw_row(table.dir, |key, value| {
                rows += 1;
                if failure.is_none()
                    && let Err(err) = (table.check_row)(target.dirs(), key, value)
                {
                    failure = Some(format!("{}: {err}", hex(key)));
                }
            })
            .await
            .map_err(|err| anyhow!("failed to re-read {}: {err:?}", expected.table))?;
        if let Some(failure) = failure {
            bail!("migrated {} row {failure}", expected.table);
        }
        if rows != expected.written {
            bail!(
                "migrated {} holds {rows} rows, expected {}",
                expected.table,
                expected.written
            );
        }
    }
    Ok(())
}

fn table_dir(client: &FdbClient, table: SubSpaceId) -> &foundationdb::directory::DirectorySubspace {
    let entry = TABLES
        .iter()
        .find(|entry| entry.subspace == table)
        .expect("every migrated row belongs to a registered table");
    (entry.dir)(client.dirs())
}

/// Opens the existing directories of schema `version`.
pub async fn open_version(config: &Config, version: u32) -> Result<FdbClient> {
    FdbClient::open_version(config.clone(), version)
        .await
        .map_err(|err| match err.narrow::<DirectoryError, _>() {
            Ok(DirectoryError::DirectoryDoesNotExists) => anyhow!(
                "the schema v{version} data under {} is missing some of its subspaces, so this \
                 release cannot read it",
                config.root_directory
            ),
            Ok(err) => anyhow!("failed to open the v{version} directories: {err:?}"),
            Err(err) => anyhow!("failed to open the v{version} directories: {err:?}"),
        })
}

/// Opens the existing directory of schema `version` and whichever of its subspaces exist.
async fn open_partial(config: &Config, version: u32) -> Result<FdbClient> {
    FdbClient::open_partial(config.clone(), version)
        .await
        .map_err(|err| anyhow!("failed to open the v{version} directories: {err:?}"))
}

async fn stored_versions(config: &Config) -> Result<Vec<u32>> {
    FdbClient::stored_versions(config)
        .await
        .map_err(|err| anyhow!("failed to list stored schema versions: {err:?}"))
}

fn meta_err(err: impl std::fmt::Debug) -> anyhow::Error {
    anyhow!("failed to access the meta records: {err:?}")
}

fn written_by() -> String {
    concat!("strata-bridge-db-migrations ", env!("CARGO_PKG_VERSION")).to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
