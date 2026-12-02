//! Migrating the bridge's stored state from one schema version to the next.
//!
//! A migration copies the data of an older schema version forward into the directory of this
//! build's [`SCHEMA_VERSION`](strata_bridge_db::schema::SCHEMA_VERSION), converting every row
//! through a chain of [`Step`]s. The source is sealed first and never rewritten, so it stays
//! available for rollback until it is pruned.

mod digest;
mod runner;
mod step;
mod v1_to_v2;

pub use digest::digest_rows;
pub use runner::{
    MigrationReport, Outcome, TableCheck, TableCount, check_version, migrate, prune, undo,
};
pub use step::{MigratedRow, STEPS, Step, StepError};

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use foundationdb::{
        directory::{Directory, DirectoryLayer},
        tuple::pack,
    };
    use strata_bridge_db::{
        fdb::{
            LAYER_ID,
            cfg::Config,
            client::{FdbClient, boot_network},
            dirs::SubSpaceId,
            meta::SchemaCheckError,
            row_spec::meta::SchemaRecord,
        },
        schema::{SCHEMA_VERSION, TABLES},
    };

    use super::*;

    /// Reads rows stored at schema v0 as the current layout, which is what a step that changes
    /// nothing does.
    struct Unchanged;

    impl Step for Unchanged {
        fn source_version(&self) -> u32 {
            SCHEMA_VERSION - 1
        }

        fn migrate_row(
            &self,
            _table: SubSpaceId,
            key: &[u8],
            value: &[u8],
        ) -> Result<MigratedRow, StepError> {
            Ok(Some((key.to_vec(), value.to_vec())))
        }
    }

    fn test_config(name: &str) -> Config {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Config {
            root_directory: format!("{name}-{suffix}"),
            ..Default::default()
        }
    }

    /// The golden rows of `table` recorded at schema `version`, with their file stems.
    pub(crate) fn golden_rows(version: u32, table: &str) -> Vec<(String, Vec<u8>)> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../db/golden")
            .join(format!("v{version}"))
            .join(table);
        let mut paths: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        paths
            .into_iter()
            .map(|path| {
                let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
                let hex = fs::read_to_string(path).unwrap();
                let hex = hex.trim();
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                (stem, bytes)
            })
            .collect()
    }

    /// Writes the golden deposit, graph, operator set and safe harbour rows of `version` into
    /// `target`. Returns how many rows were written.
    async fn write_golden_rows(target: &FdbClient, version: u32) -> u64 {
        let table_dir = |table: SubSpaceId| {
            let entry = TABLES.iter().find(|entry| entry.subspace == table).unwrap();
            (entry.dir)(target.dirs()).bytes().to_vec()
        };
        let first = |table| golden_rows(version, table).remove(0).1;
        let mut rows = Vec::new();
        for (idx, (_, value)) in golden_rows(version, "deposits").into_iter().enumerate() {
            let key = pack(&(idx as u32,));
            rows.push(([table_dir(SubSpaceId::Deposits), key].concat(), value));
        }
        for (idx, (_, value)) in golden_rows(version, "graphs").into_iter().enumerate() {
            let key = pack(&(idx as u32, 0u32));
            rows.push(([table_dir(SubSpaceId::Graphs), key].concat(), value));
        }
        let operator_set = [table_dir(SubSpaceId::OperatorSet), pack(&(1u32,))].concat();
        rows.push((operator_set, first("operator_set")));
        rows.push((table_dir(SubSpaceId::SafeHarbour), first("safe_harbour")));
        target.write_raw_rows(&rows).await.unwrap();
        rows.len() as u64
    }

    /// Writes golden rows of the current layout into a directory recorded as the previous
    /// schema version.
    async fn seed_previous_version(config: &Config) -> u64 {
        // A real database's root is created with the bridge's layer before any version beneath
        // it.
        let db =
            foundationdb::Database::new(Some(&config.cluster_file_path.to_string_lossy())).unwrap();
        let root = vec![config.root_directory.clone()];
        db.run(|trx, _| {
            let root = root.clone();
            async move {
                DirectoryLayer::default()
                    .create_or_open(&trx, &root, None, Some(LAYER_ID))
                    .await
                    .unwrap();
                Ok(())
            }
        })
        .await
        .unwrap();
        let source = FdbClient::create_version(config.clone(), SCHEMA_VERSION - 1)
            .await
            .unwrap();
        let seeded = write_golden_rows(&source, SCHEMA_VERSION).await;
        source
            .set_schema_record(SchemaRecord {
                version: SCHEMA_VERSION - 1,
                migrated_from: None,
                written_by: "test".to_string(),
            })
            .await
            .unwrap();
        seeded
    }

    fn written(report: &MigrationReport) -> u64 {
        report.tables.iter().map(|table| table.written).sum()
    }

    #[tokio::test]
    async fn migrating_copies_forward_seals_the_source_and_prunes() {
        let config = test_config("test-migrate");
        let _guard = boot_network(&config).unwrap();
        let seeded = seed_previous_version(&config).await;
        let steps: [&dyn Step; 1] = [&Unchanged];

        let Outcome::Planned(planned) = migrate(&config, &steps, false).await.unwrap() else {
            panic!("a dry run plans");
        };
        assert_eq!(written(&planned), seeded);
        assert_eq!(
            FdbClient::stored_versions(&config).await.unwrap(),
            vec![SCHEMA_VERSION - 1],
            "a dry run writes nothing"
        );

        let Outcome::Applied(applied) = migrate(&config, &steps, true).await.unwrap() else {
            panic!("a write migrates");
        };
        assert_eq!(applied.digest, planned.digest);
        assert_eq!(written(&applied), seeded);

        let current = FdbClient::open_existing(config.clone()).await.unwrap();
        let record = current.check_schema().await.unwrap();
        assert_eq!(record.migrated_from, Some(SCHEMA_VERSION - 1));
        let sealed = FdbClient::open_version(config.clone(), SCHEMA_VERSION - 1)
            .await
            .unwrap();
        assert!(matches!(
            sealed.check_schema().await,
            Err(SchemaCheckError::Sealed(_))
        ));

        assert_eq!(
            migrate(&config, &steps, true).await.unwrap(),
            Outcome::UpToDate {
                version: SCHEMA_VERSION
            }
        );

        prune(&config, SCHEMA_VERSION - 1, true).await.unwrap();
        assert_eq!(
            FdbClient::stored_versions(&config).await.unwrap(),
            vec![SCHEMA_VERSION]
        );
    }

    #[tokio::test]
    async fn an_interrupted_migration_completes_when_run_again() {
        let config = test_config("test-migrate-resume");
        let _guard = boot_network(&config).unwrap();
        let seeded = seed_previous_version(&config).await;
        let steps: [&dyn Step; 1] = [&Unchanged];

        // A run that sealed the source and created the target, then stopped before finishing.
        let source = FdbClient::open_version(config.clone(), SCHEMA_VERSION - 1)
            .await
            .unwrap();
        source
            .basic_set::<strata_bridge_db::fdb::row_spec::meta::FenceRowSpec>(
                strata_bridge_db::fdb::row_spec::meta::MetaKey::Fence,
                strata_bridge_db::fdb::row_spec::meta::Fence {
                    target_version: SCHEMA_VERSION,
                    sealed_by: "interrupted".to_string(),
                },
            )
            .await
            .unwrap();
        FdbClient::create_version(config.clone(), SCHEMA_VERSION)
            .await
            .unwrap();
        let interrupted = FdbClient::open_existing(config.clone()).await.unwrap();
        assert!(matches!(
            interrupted.check_schema().await,
            Err(SchemaCheckError::NoVersionRecord)
        ));

        let Outcome::Applied(applied) = migrate(&config, &steps, true).await.unwrap() else {
            panic!("the migration completes");
        };
        assert_eq!(written(&applied), seeded);
        let current = FdbClient::open_existing(config.clone()).await.unwrap();
        current.check_schema().await.unwrap();
    }

    #[tokio::test]
    async fn migrating_without_a_step_fails_before_writing() {
        let config = test_config("test-migrate-nostep");
        let _guard = boot_network(&config).unwrap();
        seed_previous_version(&config).await;

        let err = migrate(&config, &[], true).await.unwrap_err();
        assert!(err.to_string().contains("no migration step"), "{err}");
        let source = FdbClient::open_version(config.clone(), SCHEMA_VERSION - 1)
            .await
            .unwrap();
        assert!(
            source.fence().await.unwrap().is_none(),
            "nothing was sealed"
        );
    }

    /// The v1 golden rows, written as a node did before version records existed.
    async fn seed_unversioned_v1(config: &Config) -> (FdbClient, u64) {
        let source = FdbClient::create_version(config.clone(), 1).await.unwrap();
        let seeded = write_golden_rows(&source, 1).await;
        (source, seeded)
    }

    #[tokio::test]
    async fn v1_data_is_checked_then_migrated_by_the_registered_steps() {
        let config = test_config("test-migrate-v1");
        let _guard = boot_network(&config).unwrap();
        let (source, seeded) = seed_unversioned_v1(&config).await;

        let checks = check_version(&source, 1, STEPS).await.unwrap();
        assert_eq!(checks.iter().map(|check| check.rows).sum::<u64>(), seeded);
        assert!(checks.iter().all(|check| check.failures.is_empty()));

        let err = migrate(&config, STEPS, true).await.unwrap_err();
        assert!(err.to_string().contains("init --adopt --write"), "{err}");

        source
            .set_schema_record(SchemaRecord {
                version: 1,
                migrated_from: None,
                written_by: "test".to_string(),
            })
            .await
            .unwrap();
        let Outcome::Applied(applied) = migrate(&config, STEPS, true).await.unwrap() else {
            panic!("a write migrates");
        };
        assert_eq!((applied.source, applied.target), (1, SCHEMA_VERSION));
        assert_eq!(written(&applied), seeded);
        let current = FdbClient::open_existing(config.clone()).await.unwrap();
        assert_eq!(current.check_schema().await.unwrap().migrated_from, Some(1));
    }

    #[tokio::test]
    async fn checking_a_version_lists_the_rows_that_do_not_migrate() {
        let config = test_config("test-check-v1");
        let _guard = boot_network(&config).unwrap();
        let (source, _) = seed_unversioned_v1(&config).await;
        let deposits = TABLES
            .iter()
            .find(|entry| entry.subspace == SubSpaceId::Deposits)
            .unwrap();
        let mut bad = (deposits.dir)(source.dirs()).bytes().to_vec();
        bad.extend(pack(&(999u32,)));
        source.write_raw_rows(&[(bad, vec![0xff])]).await.unwrap();

        let checks = check_version(&source, 1, STEPS).await.unwrap();
        let failing: Vec<_> = checks
            .iter()
            .filter(|check| !check.failures.is_empty())
            .collect();
        assert_eq!(failing.len(), 1);
        assert_eq!(failing[0].table, "deposits");
        assert_eq!(failing[0].failures.len(), 1);
    }
}
