//! `strata-bridge-dbtool`: inspects and maintains the bridge node's FoundationDB state.
//!
//! It reads the bridge's own config file, so it always targets the same cluster and root
//! directory as the node. Reads need no flag; every command that writes does nothing without
//! `--write`.

mod migrations;
mod report;

use std::{fs, path::PathBuf, process::ExitCode};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, crate_version};
use foundationdb::directory::DirectoryError;
use serde::Deserialize;
use strata_bridge_db::{
    fdb::{
        cfg::Config as FdbConfig,
        client::{FdbClient, boot_network},
        row_spec::meta::SchemaRecord,
    },
    schema::SCHEMA_VERSION,
};

use crate::{
    migrations::{Outcome, STEPS, check_version},
    report::{Report, Scan},
};

/// Release that writes records, as stored in them.
const WRITTEN_BY: &str = concat!("strata-bridge-dbtool ", env!("CARGO_PKG_VERSION"));

/// Inspects and maintains the bridge node's database.
#[derive(Debug, Parser)]
#[command(name = "strata-bridge-dbtool", version = crate_version!())]
struct Cli {
    /// The bridge node's config file.
    #[arg(long, short, default_value = "config.toml")]
    config: PathBuf,

    /// Print machine-readable JSON instead of text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Summarise what is stored: version record, tables, row counts and whether every row
    /// decodes strictly.
    Status,
    /// Check every stored row strictly and list the ones that fail. Exits non-zero on failure.
    Verify,
    /// Create a fresh database at this release's schema, or record the schema of an existing
    /// database written before version records existed.
    Init {
        /// Record the version of an existing database written before version records existed,
        /// instead of creating a new one. Every row must first check strictly.
        #[arg(long)]
        adopt: bool,
        /// Apply the change. Without it, only print what would happen.
        #[arg(long)]
        write: bool,
    },
    /// Copy the stored data forward to this release's schema. Does nothing when it is already
    /// there. Stop the bridge first.
    Migrate {
        /// Apply the migration. Without it, only report what it would do.
        #[arg(long)]
        write: bool,
    },
    /// Discard a migration no node has started on yet, returning to the data it copied.
    Undo {
        /// Apply the change. Without it, only print what would happen.
        #[arg(long)]
        write: bool,
    },
    /// Delete the data of an older schema version that a completed migration copied forward.
    Prune {
        /// The schema version to delete.
        #[arg(long)]
        version: u32,
        /// Apply the change. Without it, only print what would happen.
        #[arg(long)]
        write: bool,
    },
}

/// The part of the bridge config this tool reads.
#[derive(Debug, Deserialize)]
struct BridgeConfig {
    db: FdbConfig,
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let raw = fs::read_to_string(&cli.config)
        .with_context(|| format!("failed to read {}", cli.config.display()))?;
    let config: BridgeConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse {}", cli.config.display()))?;

    let _guard = boot_network(&config.db).map_err(|err| anyhow!("failed to boot FDB: {err}"))?;

    match cli.command {
        Command::Status => {
            inspect(&config.db).await?.print_status(cli.json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify => {
            let report = inspect(&config.db).await?;
            report.print_verify(cli.json)?;
            Ok(if report.all_rows_strict() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Init { adopt, write } => {
            init(config.db, adopt, write).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Migrate { write } => run_migrate(&config.db, write, cli.json).await,
        Command::Undo { write } => {
            print_summary(&migrations::undo(&config.db, write).await?, write);
            Ok(ExitCode::SUCCESS)
        }
        Command::Prune { version, write } => {
            print_summary(&migrations::prune(&config.db, version, write).await?, write);
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_migrate(config: &FdbConfig, write: bool, json: bool) -> Result<ExitCode> {
    let outcome = migrations::migrate(config, STEPS, write).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(ExitCode::SUCCESS);
    }
    let report = match &outcome {
        Outcome::Current { version } => {
            println!("already at schema v{version}; nothing to do");
            return Ok(ExitCode::SUCCESS);
        }
        Outcome::Planned(report) | Outcome::Applied(report) => report,
    };
    println!(
        "source: schema v{}   target: schema v{}",
        report.source, report.target
    );
    for table in &report.tables {
        println!(
            "  {:<28} {:>9} read  {:>9} written",
            table.table, table.read, table.written
        );
    }
    match report.height {
        Some(height) => println!("digest: {}   at block height {height}", report.digest),
        None => println!("digest: {}   (no operator set stored)", report.digest),
    }
    match outcome {
        Outcome::Applied(_) => println!(
            "migrated and verified; schema v{} is sealed and kept until pruned. Compare the \
             digest with the other operators at the same block height before starting the \
             new release",
            report.source
        ),
        _ => println!("dry run: nothing was written; re-run with --write to migrate"),
    }
    Ok(ExitCode::SUCCESS)
}

fn print_summary(summary: &str, write: bool) {
    if write {
        println!("done: {summary}");
    } else {
        println!("would {summary}; re-run with --write to apply");
    }
}

/// Opens the bridge's directories without creating anything, or returns `None` when they do not
/// exist.
async fn open(config: FdbConfig) -> Result<Option<FdbClient>> {
    match FdbClient::open_existing(config).await {
        Ok(client) => Ok(Some(client)),
        Err(err) => match err.narrow::<DirectoryError, _>() {
            Ok(DirectoryError::DirectoryDoesNotExists) => Ok(None),
            Ok(other) => Err(anyhow!("failed to open directories: {other:?}")),
            Err(other) => Err(anyhow!("failed to connect: {other:?}")),
        },
    }
}

/// Scans the data of this release's schema, or else of the newest older one.
async fn inspect(config: &FdbConfig) -> Result<Report> {
    let versions = stored_versions(config).await?;
    let scan = match versions
        .iter()
        .rev()
        .find(|version| **version <= SCHEMA_VERSION)
    {
        Some(&version) => {
            let client = open_partial(config, version).await?;
            Scan::Opened(
                version,
                report::scan(&client, version).await?,
                report::read_meta(&client).await?,
            )
        }
        None => Scan::RootMissing,
    };
    Ok(Report::new(config, scan, versions))
}

async fn init(config: FdbConfig, adopt: bool, write: bool) -> Result<()> {
    if adopt {
        return adopt_v1(&config, write).await;
    }
    let root = config.root_directory.clone();
    if let Some(client) = open(config.clone()).await?
        && let Some(stored) = read_record(&client).await?
    {
        println!(
            "root directory {root} is already initialized at schema v{}; nothing to do",
            stored.version
        );
        return Ok(());
    }
    if !stored_versions(&config).await?.is_empty() {
        bail!(
            "root directory {root} already holds data: run \"strata-bridge-dbtool status\" to \
             see how to prepare it"
        );
    }
    if !write {
        println!("would create root directory {root} at schema v{SCHEMA_VERSION}");
        println!("re-run with --write to apply");
        return Ok(());
    }
    let client = FdbClient::create_or_open(config)
        .await
        .map_err(|err| anyhow!("failed to create directories: {err:?}"))?;
    set_record(&client, SCHEMA_VERSION).await?;
    println!("created root directory {root} at schema v{SCHEMA_VERSION}");
    Ok(())
}

/// Records schema v1 for data written before version records existed, once every row checks.
async fn adopt_v1(config: &FdbConfig, write: bool) -> Result<()> {
    let root = &config.root_directory;
    if !stored_versions(config).await?.contains(&1) {
        bail!("root directory {root} holds no schema v1 data, so there is nothing to adopt");
    }
    let client = open_version(config, 1).await?;
    if let Some(stored) = read_record(&client).await? {
        println!(
            "root directory {root} is already recorded at schema v{}; nothing to do",
            stored.version
        );
        return Ok(());
    }
    let checks = check_version(&client, 1, STEPS, &[], 0).await?;
    if checks.iter().any(|check| check.failed > 0) {
        bail!(
            "some rows do not match schema v1, so this database cannot be adopted: run \
             \"strata-bridge-dbtool verify\" to list them"
        );
    }
    if !write {
        println!("every row matches schema v1; would record schema v1 for root directory {root}");
        println!("re-run with --write to apply");
        return Ok(());
    }
    // Creating only adds the missing meta subspace; the data subspaces exist.
    let client = FdbClient::create_version(config.clone(), 1)
        .await
        .map_err(|err| anyhow!("failed to create the meta subspace: {err:?}"))?;
    set_record(&client, 1).await?;
    println!("recorded schema v1 for root directory {root}");
    Ok(())
}

async fn read_record(client: &FdbClient) -> Result<Option<SchemaRecord>> {
    client
        .schema_record()
        .await
        .map_err(|err| anyhow!("failed to read the schema record: {err:?}"))
}

/// Opens the existing directories of schema `version`.
async fn open_version(config: &FdbConfig, version: u32) -> Result<FdbClient> {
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
async fn open_partial(config: &FdbConfig, version: u32) -> Result<FdbClient> {
    FdbClient::open_partial(config.clone(), version)
        .await
        .map_err(|err| anyhow!("failed to open the v{version} directories: {err:?}"))
}

async fn stored_versions(config: &FdbConfig) -> Result<Vec<u32>> {
    FdbClient::stored_versions(config)
        .await
        .map_err(|err| anyhow!("failed to list stored schema versions: {err:?}"))
}

async fn set_record(client: &FdbClient, version: u32) -> Result<()> {
    client
        .set_schema_record(SchemaRecord {
            version,
            migrated_from: None,
            written_by: WRITTEN_BY.to_string(),
        })
        .await
        .map_err(|err| anyhow!("failed to write the schema record: {err:?}"))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use foundationdb::directory::{Directory, DirectoryLayer};

    use super::*;

    fn test_config(name: &str) -> FdbConfig {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        FdbConfig {
            root_directory: format!("test-dbtool-{name}-{suffix}"),
            ..Default::default()
        }
    }

    /// Creates v1 data as written before version records existed: every data subspace directly
    /// under the root, and no meta.
    async fn create_unversioned_v1(config: &FdbConfig) {
        let client = FdbClient::create_version(config.clone(), 1).await.unwrap();
        let trx = client.create_transaction().unwrap();
        DirectoryLayer::default()
            .remove(&trx, &[config.root_directory.clone(), "meta".to_string()])
            .await
            .unwrap();
        trx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn init_adopts_unversioned_v1_data_only_when_asked() {
        let config = test_config("adopt");
        let guard = boot_network(&config).unwrap();
        create_unversioned_v1(&config).await;

        let err = init(config.clone(), false, true).await.unwrap_err();
        assert!(err.to_string().contains("status"), "{err}");
        assert_eq!(FdbClient::stored_versions(&config).await.unwrap(), vec![1]);

        init(config.clone(), true, false).await.unwrap();
        let v1 = FdbClient::open_version(config.clone(), 1).await.unwrap();
        assert!(v1.dirs().meta.is_none(), "a dry run writes nothing");

        init(config.clone(), true, true).await.unwrap();
        let v1 = FdbClient::open_version(config.clone(), 1).await.unwrap();
        let record = v1.schema_record().await.unwrap().unwrap();
        assert_eq!((record.version, record.migrated_from), (1, None));
        assert_eq!(FdbClient::stored_versions(&config).await.unwrap(), vec![1]);

        let report = inspect(&config).await.unwrap();
        assert_eq!(report.scanned_schema, Some(1));
        assert!(report.all_rows_strict());

        drop(v1);
        drop(guard);
    }
}
