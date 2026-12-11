//! Scanning the stored tables and printing what was found.

use std::fmt::Write as _;

use anyhow::{Result, anyhow};
use serde::Serialize;
use strata_bridge_db::{
    fdb::{
        cfg::Config as FdbConfig,
        client::FdbClient,
        row_spec::meta::{Fence, FirstOpen, SchemaRecord},
    },
    schema::{SCHEMA_VERSION, TABLES},
};

use crate::migrations::{STEPS, check_version};

/// Failing rows listed per table; the rest are only counted.
const MAX_LISTED_FAILURES: usize = 20;

/// What a scan found.
#[derive(Debug)]
pub(crate) enum Scan {
    /// The configured root directory does not exist.
    RootMissing,
    /// The data of a schema version was found and every table it holds was scanned.
    Opened(u32, Vec<TableReport>, MetaRecords),
}

/// The meta records of an opened root.
#[derive(Debug, Default, Serialize)]
pub(crate) struct MetaRecords {
    schema: Option<SchemaRecord>,
    fence: Option<Fence>,
    first_open: Option<FirstOpen>,
}

/// Reads the meta records.
pub(crate) async fn read_meta(client: &FdbClient) -> Result<MetaRecords> {
    Ok(MetaRecords {
        schema: client
            .schema_record()
            .await
            .map_err(|err| anyhow!("failed to read the schema record: {err:?}"))?,
        fence: client
            .fence()
            .await
            .map_err(|err| anyhow!("failed to read the fence: {err:?}"))?,
        first_open: client
            .first_open()
            .await
            .map_err(|err| anyhow!("failed to read the first-open record: {err:?}"))?,
    })
}

/// One table's scan result.
#[derive(Debug, Serialize)]
pub(crate) struct TableReport {
    name: &'static str,
    codec: &'static str,
    missing: bool,
    rows: u64,
    failed: u64,
    failures: Vec<RowFailure>,
}

/// A row that failed the strict check.
#[derive(Debug, Serialize)]
struct RowFailure {
    key: String,
    error: String,
}

/// Scans every table stored at schema `version` that exists, checking each row strictly once
/// migrated to this release's schema.
pub(crate) async fn scan(client: &FdbClient, version: u32) -> Result<Vec<TableReport>> {
    let missing = &client.dirs().missing;
    let checks = check_version(client, version, STEPS, missing, MAX_LISTED_FAILURES).await?;
    Ok(TABLES
        .iter()
        .zip(checks)
        .map(|(table, check)| TableReport {
            name: check.table,
            codec: table.codec.as_str(),
            missing: missing.contains(&table.subspace),
            rows: check.rows,
            failed: check.failed,
            failures: check
                .failures
                .into_iter()
                .map(|(key, error)| RowFailure { key, error })
                .collect(),
        })
        .collect())
}

/// Everything printed by `status` and `verify`.
#[derive(Debug, Serialize)]
pub(crate) struct Report {
    tool_version: &'static str,
    target_schema: u32,
    cluster_file: String,
    root_directory: String,
    root_exists: bool,
    stored_versions: Vec<u32>,
    pub(crate) scanned_schema: Option<u32>,
    detected_schema: Option<String>,
    meta: MetaRecords,
    tables: Vec<TableReport>,
}

impl Report {
    pub(crate) fn new(config: &FdbConfig, scan: Scan, stored_versions: Vec<u32>) -> Self {
        let (scanned_schema, tables, meta) = match scan {
            Scan::RootMissing => (None, Vec::new(), MetaRecords::default()),
            Scan::Opened(version, tables, meta) => (Some(version), tables, meta),
        };
        let mut report = Self {
            tool_version: env!("CARGO_PKG_VERSION"),
            target_schema: SCHEMA_VERSION,
            cluster_file: config.cluster_file_path.display().to_string(),
            root_directory: config.root_directory.clone(),
            root_exists: scanned_schema.is_some(),
            stored_versions,
            scanned_schema,
            detected_schema: None,
            meta,
            tables,
        };
        report.detected_schema = report.detect_schema();
        report
    }

    /// The recorded version, or without a record, the scanned version when every row checks.
    fn detect_schema(&self) -> Option<String> {
        let version = self.scanned_schema?;
        if let Some(record) = &self.meta.schema {
            let origin = match record.migrated_from {
                Some(from) => format!("migrated from v{from}"),
                None => "written".to_string(),
            };
            return Some(format!(
                "v{} ({origin} by {})",
                record.version, record.written_by
            ));
        }
        Some(if self.all_rows_strict() {
            format!("v{version} (no version record yet)")
        } else {
            format!("unknown: some tables or rows do not match schema v{version}")
        })
    }

    /// Whether the root exists with every table, and every stored row passed the strict check.
    pub(crate) fn all_rows_strict(&self) -> bool {
        self.root_exists
            && self
                .tables
                .iter()
                .all(|table| !table.missing && table.failed == 0)
    }

    pub(crate) fn print_status(&self, json: bool) -> Result<()> {
        if json {
            return print_json(self);
        }
        let mut out = self.header();
        if self.root_exists {
            out.push('\n');
            for table in &self.tables {
                let check = if table.missing {
                    "missing".to_string()
                } else if table.failed == 0 {
                    "ok".to_string()
                } else {
                    format!("{} failing", table.failed)
                };
                writeln!(
                    out,
                    "  {:<28} {:>9} rows  {:<9}  {check}",
                    table.name, table.rows, table.codec
                )?;
            }
            out.push('\n');
            writeln!(out, "{}", self.next_step())?;
        }
        print!("{out}");
        Ok(())
    }

    pub(crate) fn print_verify(&self, json: bool) -> Result<()> {
        if json {
            return print_json(self);
        }
        let mut out = self.header();
        for table in self.tables.iter().filter(|table| table.missing) {
            writeln!(out, "\n{}: missing", table.name)?;
        }
        for table in self.tables.iter().filter(|table| table.failed > 0) {
            writeln!(
                out,
                "\n{}: {} of {} rows fail",
                table.name, table.failed, table.rows
            )?;
            for failure in &table.failures {
                writeln!(out, "  key {}: {}", failure.key, failure.error)?;
            }
            let unlisted = table.failed - table.failures.len() as u64;
            if unlisted > 0 {
                writeln!(out, "  ... and {unlisted} more")?;
            }
        }
        if self.root_exists {
            let total: u64 = self.tables.iter().map(|table| table.rows).sum();
            writeln!(
                out,
                "\n{}",
                if self.all_rows_strict() {
                    format!("all {total} rows check strictly")
                } else {
                    "verification failed".to_string()
                }
            )?;
        }
        print!("{out}");
        Ok(())
    }

    fn header(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "cluster:  {}", self.cluster_file);
        let _ = writeln!(out, "root:     {}", self.root_directory);
        let _ = writeln!(
            out,
            "tool:     strata-bridge-dbtool {}, schema v{}",
            self.tool_version, self.target_schema
        );
        if !self.stored_versions.is_empty() {
            let versions: Vec<String> = self
                .stored_versions
                .iter()
                .map(|version| format!("v{version}"))
                .collect();
            let _ = writeln!(out, "versions: {}", versions.join(", "));
        }
        match &self.detected_schema {
            Some(schema) => {
                let _ = writeln!(out, "stored:   {schema}");
                if let Some(version) = self.scanned_schema
                    && version < SCHEMA_VERSION
                {
                    let _ = writeln!(
                        out,
                        "checked:  v{version} rows migrated to v{SCHEMA_VERSION}, nothing written"
                    );
                }
                if let Some(fence) = &self.meta.fence {
                    let _ = writeln!(
                        out,
                        "sealed:   by {}, copied to v{}",
                        fence.sealed_by, fence.target_version
                    );
                }
                if let Some(first_open) = &self.meta.first_open {
                    let _ = writeln!(
                        out,
                        "opened:   first by {} at unix {}",
                        first_open.opened_by, first_open.unix_secs
                    );
                }
            }
            None => match self.stored_versions.last() {
                Some(newer) => {
                    let _ = writeln!(
                        out,
                        "stored:   nothing at v{SCHEMA_VERSION}; data at newer schema v{newer}: \
                         use the release that wrote it"
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "stored:   nothing, the root directory does not exist (nothing was \
                         created)"
                    );
                }
            },
        }
        out
    }

    fn next_step(&self) -> String {
        let version = self.scanned_schema.unwrap_or(SCHEMA_VERSION);
        // Only v1 data predates version records.
        let unfinished = (self.meta.schema.is_none() && version > 1)
            || self.meta.fence.as_ref().is_some_and(|fence| {
                version < SCHEMA_VERSION && fence.target_version == SCHEMA_VERSION
            });
        if unfinished {
            return format!(
                "a migration to schema v{SCHEMA_VERSION} did not finish: run \
                 \"strata-bridge-dbtool migrate --write\" again"
            );
        }
        if let Some(fence) = &self.meta.fence {
            return format!(
                "sealed: this data was copied to schema v{}; start the release that reads it",
                fence.target_version
            );
        }
        if !self.all_rows_strict() {
            return format!(
                "some tables or rows do not match schema v{version}: run \
                 \"strata-bridge-dbtool verify\" to list them"
            );
        }
        match &self.meta.schema {
            None => {
                let then = if version < SCHEMA_VERSION {
                    ", then \"strata-bridge-dbtool migrate\""
                } else {
                    ""
                };
                format!(
                    "every row matches schema v{version}, but no version is recorded: run \
                     \"strata-bridge-dbtool init --adopt --write\" to record it{then}"
                )
            }
            Some(record) if record.version == SCHEMA_VERSION => {
                "ready: this release can start on this database".to_string()
            }
            Some(record) if record.version < SCHEMA_VERSION => format!(
                "schema v{} is older than this release's v{SCHEMA_VERSION}: run \
                 \"strata-bridge-dbtool migrate\"",
                record.version
            ),
            Some(record) => format!(
                "schema v{} is newer than this release's v{SCHEMA_VERSION}: use the release \
                 that wrote it",
                record.version
            ),
        }
    }
}

fn print_json(report: &Report) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use bitcoin_bosd::Descriptor;
    use strata_asm_bridge_types::SafeHarborAddress;
    use strata_bridge_db::fdb::row_spec::{
        deposits::DepositStateKey,
        kv::{PackableKey, SerializableValue},
        safe_harbour::SafeHarbourKey,
    };

    use super::*;

    #[tokio::test]
    async fn scan_counts_rows_and_reports_the_ones_that_fail() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let config = FdbConfig {
            root_directory: format!("test-dbtool-scan-{suffix}"),
            ..Default::default()
        };
        let (client, guard) = FdbClient::setup(config.clone()).await.unwrap();

        let address = SafeHarborAddress::try_from(Descriptor::new_p2tr(&[2u8; 32]).unwrap())
            .expect("p2tr accepted");
        let trx = client.create_transaction().unwrap();
        trx.set(
            &SafeHarbourKey.pack(client.dirs()).unwrap(),
            &SerializableValue::serialize(&address).unwrap(),
        );
        let bad_deposits = MAX_LISTED_FAILURES as u32 + 1;
        for deposit_idx in 0..bad_deposits {
            let key = DepositStateKey { deposit_idx };
            trx.set(&key.pack(client.dirs()).unwrap(), &[0xff]);
        }
        trx.commit().await.unwrap();

        let report = Report::new(
            &config,
            Scan::Opened(
                SCHEMA_VERSION,
                scan(&client, SCHEMA_VERSION).await.unwrap(),
                read_meta(&client).await.unwrap(),
            ),
            vec![1],
        );
        let table = |name: &str| {
            report
                .tables
                .iter()
                .find(|table| table.name == name)
                .unwrap()
        };
        assert_eq!(
            (table("safe_harbour").rows, table("safe_harbour").failed),
            (1, 0)
        );
        let deposits = table("deposits");
        assert_eq!(
            (deposits.rows, deposits.failed),
            (bad_deposits as u64, bad_deposits as u64)
        );
        assert_eq!(deposits.failures.len(), MAX_LISTED_FAILURES);

        // The scan itself keeps no more failures than asked for, while counting them all.
        let checks = check_version(&client, SCHEMA_VERSION, STEPS, &[], 0)
            .await
            .unwrap();
        let uncapped = checks.iter().find(|check| check.table == "deposits");
        let counted = uncapped.map(|check| (check.failed, check.failures.len()));
        assert_eq!(counted, Some((bad_deposits as u64, 0)));
        assert_eq!(table("graphs").rows, 0);
        assert!(!report.all_rows_strict());
        assert!(
            report
                .detected_schema
                .as_deref()
                .unwrap()
                .starts_with("unknown")
        );

        let trx = client.create_transaction().unwrap();
        for deposit_idx in 0..bad_deposits {
            let key = DepositStateKey { deposit_idx };
            trx.clear(&key.pack(client.dirs()).unwrap());
        }
        trx.commit().await.unwrap();
        let report = Report::new(
            &config,
            Scan::Opened(
                SCHEMA_VERSION,
                scan(&client, SCHEMA_VERSION).await.unwrap(),
                read_meta(&client).await.unwrap(),
            ),
            vec![1],
        );
        assert!(report.all_rows_strict());
        assert_eq!(
            report.detected_schema,
            Some(format!("v{SCHEMA_VERSION} (no version record yet)"))
        );

        drop(client);
        drop(guard);
    }
}
