//! `strata-bridge-dbtool`: inspects and maintains the bridge node's FoundationDB state.
//!
//! It reads the bridge's own config file, so it always targets the same cluster and root
//! directory as the node. Reads need no flag; every command that writes does nothing without
//! `--write`.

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
use strata_bridge_db_migrations::{Outcome, Step};

use crate::report::{Report, Scan};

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
        /// Record the version of an existing database instead of creating a new one. Every row
        /// must first check strictly against this release's layout.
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
        Command::Migrate { write } => return run_migrate(&config.db, write, cli.json).await,
        Command::Undo { write } => {
            print_summary(
                &strata_bridge_db_migrations::undo(&config.db, write).await?,
                write,
            );
            return Ok(ExitCode::SUCCESS);
        }
        Command::Prune { version, write } => {
            print_summary(
                &strata_bridge_db_migrations::prune(&config.db, version, write).await?,
                write,
            );
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }

    let client = open(config.db.clone()).await?;
    match cli.command {
        Command::Status => {
            inspect(&config.db, client.as_ref())
                .await?
                .print_status(cli.json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify => {
            let report = inspect(&config.db, client.as_ref()).await?;
            report.print_verify(cli.json)?;
            Ok(if report.all_rows_strict() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Init { adopt, write } => {
            init(config.db, client, adopt, write).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Migrate { .. } | Command::Undo { .. } | Command::Prune { .. } => {
            unreachable!("handled before opening")
        }
    }
}

async fn run_migrate(config: &FdbConfig, write: bool, json: bool) -> Result<ExitCode> {
    let steps = strata_bridge_db_migrations::registered_steps();
    let steps: Vec<&dyn Step> = steps.iter().map(AsRef::as_ref).collect();
    let outcome = strata_bridge_db_migrations::migrate(config, &steps, write).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(ExitCode::SUCCESS);
    }
    let report = match &outcome {
        Outcome::UpToDate { version } => {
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
    println!("digest: {}", report.digest);
    match outcome {
        Outcome::Applied(_) => println!(
            "migrated and verified; schema v{} is sealed and kept until pruned. Compare the \
             digest with the other operators before starting the new release",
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

async fn inspect(config: &FdbConfig, client: Option<&FdbClient>) -> Result<Report> {
    let scan = match client {
        Some(client) => Scan::Opened(
            report::scan(client).await?,
            report::read_meta(client).await?,
        ),
        None => Scan::RootMissing,
    };
    let versions = FdbClient::stored_versions(config)
        .await
        .map_err(|err| anyhow!("failed to list stored schema versions: {err:?}"))?;
    Ok(Report::new(config, scan, versions))
}

async fn init(
    config: FdbConfig,
    existing: Option<FdbClient>,
    adopt: bool,
    write: bool,
) -> Result<()> {
    let root = config.root_directory.clone();
    let record = SchemaRecord {
        version: SCHEMA_VERSION,
        migrated_from: None,
        written_by: WRITTEN_BY.to_string(),
    };

    let Some(existing) = existing else {
        if adopt {
            bail!("root directory {root} does not exist, so there is nothing to adopt");
        }
        if !write {
            println!("would create root directory {root} at schema v{SCHEMA_VERSION}");
            println!("re-run with --write to apply");
            return Ok(());
        }
        let client = FdbClient::create_or_open(config)
            .await
            .map_err(|err| anyhow!("failed to create directories: {err:?}"))?;
        set_record(&client, record).await?;
        println!("created root directory {root} at schema v{SCHEMA_VERSION}");
        return Ok(());
    };

    if let Some(stored) = existing
        .schema_record()
        .await
        .map_err(|err| anyhow!("failed to read the schema record: {err:?}"))?
    {
        println!(
            "root directory {root} is already initialized at schema v{}; nothing to do",
            stored.version
        );
        return Ok(());
    }

    if !adopt {
        bail!(
            "root directory {root} exists but has no schema version record, so it was written \
             before version records existed. Check it with \"strata-bridge-dbtool status\", then \
             record its version with \"strata-bridge-dbtool init --adopt --write\""
        );
    }

    let report = inspect(&config, Some(&existing)).await?;
    if !report.all_rows_strict() {
        bail!(
            "some rows do not match schema v{SCHEMA_VERSION}, so this database cannot be adopted \
             as v{SCHEMA_VERSION}: run \"strata-bridge-dbtool verify\" to list them"
        );
    }
    if !write {
        println!(
            "every row matches schema v{SCHEMA_VERSION}; would record schema v{SCHEMA_VERSION} \
             for root directory {root}"
        );
        println!("re-run with --write to apply");
        return Ok(());
    }
    // Opening with creation only adds the missing meta subspace; the data subspaces exist.
    let client = FdbClient::create_or_open(config)
        .await
        .map_err(|err| anyhow!("failed to create the meta subspace: {err:?}"))?;
    set_record(&client, record).await?;
    println!("recorded schema v{SCHEMA_VERSION} for root directory {root}");
    Ok(())
}

async fn set_record(client: &FdbClient, record: SchemaRecord) -> Result<()> {
    client
        .set_schema_record(record)
        .await
        .map_err(|err| anyhow!("failed to write the schema record: {err:?}"))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use foundationdb::directory::{Directory, DirectoryLayer};

    use super::*;

    /// A database written before version records existed has every data subspace but no meta.
    #[tokio::test]
    async fn init_adopts_an_unversioned_database_only_when_asked() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let config = FdbConfig {
            root_directory: format!("test-dbtool-adopt-{suffix}"),
            ..Default::default()
        };
        let (client, guard) = FdbClient::setup(config.clone()).await.unwrap();
        let trx = client.create_transaction().unwrap();
        DirectoryLayer::default()
            .remove(&trx, &[config.root_directory.clone(), "meta".to_string()])
            .await
            .unwrap();
        trx.commit().await.unwrap();

        let unversioned = FdbClient::open_existing(config.clone()).await.unwrap();
        assert!(unversioned.dirs().meta.is_none());
        assert!(
            init(config.clone(), Some(unversioned), false, true)
                .await
                .is_err()
        );

        let unversioned = FdbClient::open_existing(config.clone()).await.unwrap();
        init(config.clone(), Some(unversioned), true, false)
            .await
            .unwrap();
        let still_unversioned = FdbClient::open_existing(config.clone()).await.unwrap();
        assert!(
            still_unversioned.dirs().meta.is_none(),
            "a dry run writes nothing"
        );

        init(config.clone(), Some(still_unversioned), true, true)
            .await
            .unwrap();
        let adopted = FdbClient::open_existing(config.clone()).await.unwrap();
        assert_eq!(
            adopted.check_schema().await.unwrap().version,
            SCHEMA_VERSION
        );

        drop(client);
        drop(adopted);
        drop(guard);
    }
}
