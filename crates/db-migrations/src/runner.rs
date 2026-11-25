//! Copying stored data forward to this build's schema version.

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use strata_bridge_db::{
    fdb::{
        cfg::Config,
        client::FdbClient,
        dirs::SubSpaceId,
        row_spec::meta::{Fence, FenceRowSpec, MetaKey, SchemaRecord},
    },
    schema::{SCHEMA_VERSION, TABLES},
};

use crate::{
    digest::digest_rows,
    step::{Step, chain},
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
    UpToDate {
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
/// The source is sealed before it is read for copying, so a node still writing to it fails
/// instead of losing its writes. The target's schema record is written last; a target without
/// one is an interrupted migration, and running this again redoes the copy from the sealed,
/// unchanged source.
pub async fn migrate(config: &Config, steps: &[&dyn Step], write: bool) -> Result<Outcome> {
    let target = SCHEMA_VERSION;
    let versions = FdbClient::stored_versions(config)
        .await
        .map_err(|err| anyhow!("failed to list stored schema versions: {err:?}"))?;

    if versions.contains(&target) {
        let current = open(config, target).await?;
        if current.schema_record().await.map_err(meta_err)?.is_some() {
            return Ok(Outcome::UpToDate { version: target });
        }
    }

    let Some(&source) = versions.iter().rev().find(|version| **version < target) else {
        if versions.iter().any(|version| *version > target) {
            bail!("the stored data is newer than this release's schema v{target}");
        }
        bail!("there is no data to migrate: run \"strata-bridge-dbtool init\" for a fresh node");
    };
    let source_client = open(config, source).await?;
    let record = source_client
        .schema_record()
        .await
        .map_err(meta_err)?
        .ok_or_else(|| {
            anyhow!(
                "schema v{source} has no version record: record it with \
                 \"strata-bridge-dbtool init --adopt --write\" using the release that wrote it"
            )
        })?;
    if record.version != source {
        bail!("the v{source} directory records schema v{}", record.version);
    }
    if let Some(fence) = source_client.fence().await.map_err(meta_err)?
        && fence.target_version != target
    {
        bail!(
            "schema v{source} was sealed for a migration to v{}, not v{target}",
            fence.target_version
        );
    }
    let chain = chain(steps, source, target).map_err(|err| anyhow!("{err}"))?;

    if !write {
        let (rows, tables) = convert(&source_client, &chain).await?;
        let digest = digest_rows(&rows).map_err(|err| anyhow!(err))?;
        return Ok(Outcome::Planned(MigrationReport {
            source,
            target,
            tables,
            digest,
        }));
    }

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
    let (rows, tables) = convert(&source_client, &chain).await?;
    let digest = digest_rows(&rows).map_err(|err| anyhow!(err))?;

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

    verify(&target_client, &tables).await?;
    target_client
        .set_schema_record(SchemaRecord {
            version: target,
            migrated_from: Some(source),
            written_by: written_by(),
        })
        .await
        .map_err(meta_err)?;

    Ok(Outcome::Applied(MigrationReport {
        source,
        target,
        tables,
        digest,
    }))
}

/// Discards a migration to [`SCHEMA_VERSION`] whose result no node has opened yet: deletes the
/// migrated data and unseals the source. Returns what was (or would be) done.
pub async fn undo(config: &Config, write: bool) -> Result<String> {
    let target = SCHEMA_VERSION;
    if target == 1 {
        bail!("schema v1 is the oldest layout; there is no migration to undo");
    }
    let versions = FdbClient::stored_versions(config)
        .await
        .map_err(|err| anyhow!("failed to list stored schema versions: {err:?}"))?;
    if !versions.contains(&target) {
        bail!("there is no v{target} data to undo");
    }
    let target_client = open(config, target).await?;
    if let Some(first_open) = target_client.first_open().await.map_err(meta_err)? {
        bail!(
            "{} has already run on the v{target} data, so the sealed source is stale; undo is no \
             longer safe",
            first_open.opened_by
        );
    }
    let source = versions
        .iter()
        .rev()
        .copied()
        .find(|version| *version < target)
        .ok_or_else(|| anyhow!("there is no older schema version to return to"))?;
    let source_client = open(config, source).await?;
    match source_client.fence().await.map_err(meta_err)? {
        Some(fence) if fence.target_version == target => {}
        _ => bail!("schema v{source} is not sealed for a migration to v{target}"),
    }

    let summary = format!("delete the v{target} data and unseal schema v{source}");
    if write {
        target_client
            .remove_data()
            .await
            .map_err(|err| anyhow!("failed to delete the v{target} data: {err:?}"))?;
        source_client.clear_fence().await.map_err(meta_err)?;
    }
    Ok(summary)
}

/// Deletes the data of an older schema `version` that a completed migration copied forward.
/// Returns what was (or would be) done.
pub async fn prune(config: &Config, version: u32, write: bool) -> Result<String> {
    if version >= SCHEMA_VERSION {
        bail!("only schema versions older than this release's v{SCHEMA_VERSION} can be pruned");
    }
    let versions = FdbClient::stored_versions(config)
        .await
        .map_err(|err| anyhow!("failed to list stored schema versions: {err:?}"))?;
    if !versions.contains(&version) {
        bail!("there is no v{version} data");
    }
    let current = open(config, SCHEMA_VERSION).await?;
    if current.schema_record().await.map_err(meta_err)?.is_none() {
        bail!("the migration to v{SCHEMA_VERSION} has not completed");
    }
    let old = open(config, version).await?;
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

/// Reads every row of `source` and converts it through `chain`, checking each result strictly
/// against this build's types.
async fn convert(source: &FdbClient, chain: &[&dyn Step]) -> Result<(Vec<Row>, Vec<TableCount>)> {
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
            let suffix = key
                .strip_prefix(prefix.as_slice())
                .with_context(|| format!("{name} row outside its subspace"))?
                .to_vec();
            let mut row = Some((suffix, value));
            for step in chain {
                let Some((key, value)) = row else { break };
                row = step
                    .migrate_row(table.subspace, &key, &value)
                    .map_err(|err| anyhow!("{name} row {}: {err}", hex(&key)))?;
            }
            let Some((key, value)) = row else { continue };
            (table.check_value)(&value).map_err(|err| {
                anyhow!(
                    "{name} row {} does not match schema v{SCHEMA_VERSION} after migrating: {err}",
                    hex(&key)
                )
            })?;
            count.written += 1;
            rows.push((table.subspace, key, value));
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

async fn open(config: &Config, version: u32) -> Result<FdbClient> {
    FdbClient::open_version(config.clone(), version)
        .await
        .map_err(|err| anyhow!("failed to open the v{version} directories: {err:?}"))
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
