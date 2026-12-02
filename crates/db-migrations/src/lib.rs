//! Migrating the bridge's stored state from one schema version to the next.
//!
//! A migration copies the data of an older schema version forward into the directory of this
//! build's [`SCHEMA_VERSION`](strata_bridge_db::schema::SCHEMA_VERSION), converting every row
//! through a chain of [`Step`]s. The source is sealed first and never rewritten, so it stays
//! available for rollback until it is pruned.

mod digest;
mod runner;
mod step;

pub use digest::digest_rows;
pub use runner::{
    MigrationReport, Outcome, TableCheck, TableCount, check_version, migrate, open_version, prune,
    undo,
};
pub use step::{MigratedRow, STEPS, Step, StepError};

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use bitcoin::{OutPoint, Txid, hashes::Hash};
    use foundationdb::directory::{Directory, DirectoryLayer};
    use strata_bridge_db::{
        fdb::{
            LAYER_ID,
            cfg::Config,
            client::{FdbClient, boot_network},
            dirs::SubSpaceId,
            meta::SchemaCheckError,
            row_spec::{
                funds::{WithdrawalFundingKey, WithdrawalFundingRowSpec, WithdrawalFundingValue},
                meta::SchemaRecord,
            },
        },
        schema::SCHEMA_VERSION,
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

    /// Writes withdrawal-funding rows into `target`. Returns how many rows were written.
    async fn write_rows(target: &FdbClient) -> u64 {
        const ROWS: u32 = 3;
        for deposit_idx in 0..ROWS {
            let outpoint = OutPoint::new(Txid::all_zeros(), deposit_idx);
            target
                .basic_set::<WithdrawalFundingRowSpec>(
                    WithdrawalFundingKey { deposit_idx },
                    WithdrawalFundingValue(vec![outpoint]),
                )
                .await
                .unwrap();
        }
        u64::from(ROWS)
    }

    /// Writes rows into a directory recorded as the previous schema version.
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
        let seeded = write_rows(&source).await;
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
            Outcome::Current {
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
}
