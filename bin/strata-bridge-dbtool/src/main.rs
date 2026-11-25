//! `strata-bridge-dbtool`: inspects and maintains the bridge node's FoundationDB state.
//!
//! It reads the bridge's own config file, so it always targets the same cluster and root
//! directory as the node. Reads need no flag; nothing in this version writes.

mod report;

use std::{fs, path::PathBuf, process::ExitCode};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, crate_version};
use foundationdb::directory::DirectoryError;
use serde::Deserialize;
use strata_bridge_db::fdb::{
    cfg::Config as FdbConfig,
    client::{FdbClient, boot_network},
};

use crate::report::{Report, Scan};

/// Inspects the bridge node's database.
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
    /// Summarise what is stored: tables, row counts and whether every row decodes strictly.
    Status,
    /// Check every stored row strictly and list the ones that fail. Exits non-zero on failure.
    Verify,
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

    let _guard =
        boot_network(&config.db).map_err(|err| anyhow::anyhow!("failed to boot FDB: {err}"))?;
    let scan = match open(config.db.clone()).await? {
        Some(client) => Scan::Opened(report::scan(&client).await?),
        None => Scan::RootMissing,
    };
    let report = Report::new(&config.db, scan);

    match cli.command {
        Command::Status => {
            report.print_status(cli.json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify => {
            report.print_verify(cli.json)?;
            Ok(if report.all_rows_strict() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

/// Opens the bridge's directories without creating anything, or returns `None` when the root
/// directory does not exist.
async fn open(config: FdbConfig) -> Result<Option<FdbClient>> {
    match FdbClient::open_partial(config).await {
        Ok(opened) => Ok(Some(opened)),
        Err(err) => match err.narrow::<DirectoryError, _>() {
            Ok(DirectoryError::DirectoryDoesNotExists) => Ok(None),
            Ok(other) => Err(anyhow::anyhow!("failed to open directories: {other:?}")),
            Err(other) => Err(anyhow::anyhow!("failed to connect: {other:?}")),
        },
    }
}
