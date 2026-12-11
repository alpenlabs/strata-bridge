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
    use strata_bridge_db::fdb::{
        cfg::Config,
        client::{FdbClient, boot_network},
        dirs::SubSpaceId,
        meta::SchemaCheckError,
        row_spec::{
            funds::{WithdrawalFundingKey, WithdrawalFundingRowSpec, WithdrawalFundingValue},
            meta::{Fence, FenceRowSpec, MetaKey, SchemaRecord},
        },
    };

    use super::*;
    use crate::runner::{migrate_to, prune_to, undo_to};

    /// The tests migrate schema v1, stored directly under the root, to a v2 directory beneath
    /// it: the layout of the first real migration.
    const SOURCE: u32 = 1;
    const TARGET: u32 = 2;

    /// A v1 to v2 step that changes nothing.
    struct Unchanged;

    impl Step for Unchanged {
        fn source_version(&self) -> u32 {
            SOURCE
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

    /// A v1 to v2 step that cannot convert any row.
    struct Failing;

    impl Step for Failing {
        fn source_version(&self) -> u32 {
            SOURCE
        }

        fn migrate_row(
            &self,
            _table: SubSpaceId,
            _key: &[u8],
            _value: &[u8],
        ) -> Result<MigratedRow, StepError> {
            Err(StepError("unconvertible".to_string()))
        }
    }

    const STEPS: [&dyn Step; 1] = [&Unchanged];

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

    async fn write_row(target: &FdbClient, deposit_idx: u32) {
        let outpoint = OutPoint::new(Txid::all_zeros(), deposit_idx);
        target
            .basic_set::<WithdrawalFundingRowSpec>(
                WithdrawalFundingKey { deposit_idx },
                WithdrawalFundingValue(vec![outpoint]),
            )
            .await
            .unwrap();
    }

    /// Creates recorded v1 data. Returns how many rows it holds.
    async fn seed_source(config: &Config) -> u64 {
        const ROWS: u32 = 3;
        let source = FdbClient::create_version(config.clone(), SOURCE)
            .await
            .unwrap();
        for deposit_idx in 0..ROWS {
            write_row(&source, deposit_idx).await;
        }
        source
            .set_schema_record(SchemaRecord {
                version: SOURCE,
                migrated_from: None,
                written_by: "test".to_string(),
            })
            .await
            .unwrap();
        u64::from(ROWS)
    }

    async fn open(config: &Config, version: u32) -> FdbClient {
        FdbClient::open_version(config.clone(), version)
            .await
            .unwrap()
    }

    async fn seal(config: &Config) {
        open(config, SOURCE)
            .await
            .basic_set::<FenceRowSpec>(
                MetaKey::Fence,
                Fence {
                    target_version: TARGET,
                    sealed_by: "interrupted".to_string(),
                },
            )
            .await
            .unwrap();
    }

    async fn is_sealed(config: &Config) -> bool {
        open(config, SOURCE).await.fence().await.unwrap().is_some()
    }

    async fn stored(config: &Config) -> Vec<u32> {
        FdbClient::stored_versions(config).await.unwrap()
    }

    fn written(report: &MigrationReport) -> u64 {
        report.tables.iter().map(|table| table.written).sum()
    }

    async fn apply(config: &Config) -> MigrationReport {
        let Outcome::Applied(applied) = migrate_to(config, &STEPS, TARGET, true).await.unwrap()
        else {
            panic!("a write migrates");
        };
        applied
    }

    #[tokio::test]
    async fn migrating_copies_forward_seals_the_source_and_prunes() {
        let config = test_config("test-migrate");
        let _guard = boot_network(&config).unwrap();
        let seeded = seed_source(&config).await;

        let Outcome::Planned(planned) = migrate_to(&config, &STEPS, TARGET, false).await.unwrap()
        else {
            panic!("a dry run plans");
        };
        assert_eq!(written(&planned), seeded);
        assert_eq!(stored(&config).await, vec![SOURCE]);
        assert!(!is_sealed(&config).await, "a dry run writes nothing");

        let applied = apply(&config).await;
        assert_eq!(applied.digest, planned.digest);
        assert_eq!(written(&applied), seeded);

        let current = open(&config, TARGET).await;
        let record = current.schema_record().await.unwrap().unwrap();
        assert_eq!(
            (record.version, record.migrated_from),
            (TARGET, Some(SOURCE))
        );
        assert!(matches!(
            open(&config, SOURCE).await.check_schema().await,
            Err(SchemaCheckError::Sealed(_))
        ));
        assert_eq!(
            migrate_to(&config, &STEPS, TARGET, true).await.unwrap(),
            Outcome::Current { version: TARGET }
        );

        let err = prune_to(&config, TARGET, SOURCE, true).await.unwrap_err();
        assert!(err.to_string().contains("no node has started"), "{err}");
        assert_eq!(stored(&config).await, vec![SOURCE, TARGET]);

        current.record_first_open("node").await.unwrap();
        prune_to(&config, TARGET, SOURCE, true).await.unwrap();
        assert_eq!(stored(&config).await, vec![TARGET]);
        assert_eq!(
            migrate_to(&config, &STEPS, TARGET, true).await.unwrap(),
            Outcome::Current { version: TARGET }
        );
    }

    #[tokio::test]
    async fn an_interrupted_migration_completes_when_run_again() {
        let config = test_config("test-migrate-resume");
        let _guard = boot_network(&config).unwrap();
        let seeded = seed_source(&config).await;

        // A run that sealed the source and wrote a row this run does not produce, then stopped
        // before recording the version.
        seal(&config).await;
        let interrupted = FdbClient::create_version(config.clone(), TARGET)
            .await
            .unwrap();
        write_row(&interrupted, 99).await;
        assert!(interrupted.schema_record().await.unwrap().is_none());

        assert_eq!(written(&apply(&config).await), seeded);
        let current = open(&config, TARGET).await;
        assert!(current.schema_record().await.unwrap().is_some());
        let leftover = current
            .basic_get::<WithdrawalFundingRowSpec>(WithdrawalFundingKey { deposit_idx: 99 })
            .await
            .unwrap();
        assert!(leftover.is_none(), "the interrupted run's rows are gone");
    }

    #[tokio::test]
    async fn a_migration_that_cannot_convert_leaves_the_source_unsealed() {
        let config = test_config("test-migrate-fails");
        let _guard = boot_network(&config).unwrap();
        seed_source(&config).await;

        let err = migrate_to(&config, &[], TARGET, true).await.unwrap_err();
        assert!(err.to_string().contains("no migration step"), "{err}");
        let err = migrate_to(&config, &[&Failing], TARGET, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unconvertible"), "{err}");

        assert!(!is_sealed(&config).await, "nothing was sealed");
        assert_eq!(stored(&config).await, vec![SOURCE]);
    }

    #[tokio::test]
    async fn undo_deletes_the_migrated_data_and_unseals_the_source() {
        let config = test_config("test-undo");
        let _guard = boot_network(&config).unwrap();
        let seeded = seed_source(&config).await;
        apply(&config).await;

        undo_to(&config, TARGET, false).await.unwrap();
        assert_eq!(stored(&config).await, vec![SOURCE, TARGET]);
        assert!(is_sealed(&config).await, "a dry run writes nothing");

        undo_to(&config, TARGET, true).await.unwrap();
        assert_eq!(stored(&config).await, vec![SOURCE]);
        let source = open(&config, SOURCE).await;
        assert_eq!(source.check_schema().await.unwrap().version, SOURCE);
        write_row(&source, 50).await;

        // The source migrates again, with the row written since.
        assert_eq!(written(&apply(&config).await), seeded + 1);
    }

    #[tokio::test]
    async fn undo_unseals_a_source_whose_migration_wrote_nothing() {
        let config = test_config("test-undo-sealed-only");
        let _guard = boot_network(&config).unwrap();
        seed_source(&config).await;

        let err = undo_to(&config, TARGET, true).await.unwrap_err();
        assert!(err.to_string().contains("not sealed"), "{err}");

        seal(&config).await;
        undo_to(&config, TARGET, true).await.unwrap();
        assert!(!is_sealed(&config).await);
        assert_eq!(stored(&config).await, vec![SOURCE]);
    }

    #[tokio::test]
    async fn undo_prevents_later_start_and_started_node_prevents_undo() {
        let config = test_config("test-undo-node");
        let _guard = boot_network(&config).unwrap();
        seed_source(&config).await;

        // A client opened before undo cannot claim data that undo removed.
        apply(&config).await;
        let node = open(&config, TARGET).await;
        undo_to(&config, TARGET, true).await.unwrap();
        assert!(matches!(
            node.record_first_open("node").await,
            Err(SchemaCheckError::NoVersionRecord)
        ));

        // Once a node has started, undo refuses and changes nothing.
        apply(&config).await;
        open(&config, TARGET)
            .await
            .record_first_open("node")
            .await
            .unwrap();
        let err = undo_to(&config, TARGET, true).await.unwrap_err();
        assert!(err.to_string().contains("already run"), "{err}");
        assert_eq!(stored(&config).await, vec![SOURCE, TARGET]);
        assert!(is_sealed(&config).await);
    }
}
