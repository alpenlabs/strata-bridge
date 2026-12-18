//! Reading and writing the schema version record and migration markers.

use std::{
    fmt::{self, Display},
    time::{SystemTime, UNIX_EPOCH},
};

use foundationdb::{FdbBindingError, FdbError, directory::DirectoryError};
use terrors::OneOf;

use crate::{
    fdb::{
        cfg::Config,
        client::FdbClient,
        errors::LayerError,
        row_spec::{
            kv::{PackableKey, SerializableValue},
            meta::{
                Fence, FenceRowSpec, FirstOpen, FirstOpenRowSpec, MetaKey, SchemaRecord,
                SchemaRecordRowSpec,
            },
        },
    },
    schema::SCHEMA_VERSION,
};

/// Error type of the meta accessors.
pub type MetaError = OneOf<(FdbBindingError, LayerError)>;

/// Why a node may not run on the stored data.
#[derive(Debug)]
pub enum SchemaCheckError {
    /// The database predates version records.
    NoVersionRecord,
    /// The data is at an older schema and must be migrated first.
    Older(u32),
    /// The data is at a newer schema, written by a later release.
    Newer(u32),
    /// A migration copied the data forward and sealed it.
    Sealed(Fence),
    /// Reading the meta records failed.
    Db(MetaError),
}

impl Display for SchemaCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoVersionRecord => write!(
                f,
                "the database has no schema version record: run \
                 \"strata-bridge-dbtool status\" to see how to record it"
            ),
            Self::Older(stored) => write!(
                f,
                "the database is at schema v{stored} but this release needs \
                 v{SCHEMA_VERSION}: run \"strata-bridge-dbtool migrate\" from this release"
            ),
            Self::Newer(stored) => write!(
                f,
                "the database is at schema v{stored}, newer than this release's \
                 v{SCHEMA_VERSION}: run the release that wrote it"
            ),
            Self::Sealed(fence) => write!(
                f,
                "the database was sealed by {} after copying it to schema v{}: start the \
                 release that reads v{}",
                fence.sealed_by, fence.target_version, fence.target_version
            ),
            Self::Db(err) => write!(f, "failed to read the schema version record: {err:?}"),
        }
    }
}

impl std::error::Error for SchemaCheckError {}

/// Why [`FdbClient::initialize`] did not create a database.
#[derive(Debug)]
pub enum InitError {
    /// The root directory already holds data of these schema versions.
    Populated {
        /// The configured root directory.
        root: String,
        /// The schema versions stored under it.
        versions: Vec<u32>,
    },
    /// Listing the stored versions, or creating the directories and record, failed.
    Directories(OneOf<(FdbBindingError, FdbError, DirectoryError)>),
    /// Encoding the schema version record failed.
    Record(LayerError),
}

impl Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Populated { root, versions } => {
                let versions: Vec<_> = versions.iter().map(|v| format!("v{v}")).collect();
                write!(
                    f,
                    "root directory {root} already holds data of schema {}: run \
                     \"strata-bridge-dbtool status\" to see how to prepare it",
                    versions.join(", ")
                )
            }
            Self::Directories(err) => write!(f, "failed to set up the directories: {err:?}"),
            Self::Record(err) => write!(f, "failed to encode the schema version record: {err:?}"),
        }
    }
}

impl std::error::Error for InitError {}

impl FdbClient {
    /// Fails with [`InitError::Populated`] if the root holds data of any schema version.
    pub async fn ensure_unpopulated(config: &Config) -> Result<(), InitError> {
        let versions = Self::stored_versions(config)
            .await
            .map_err(InitError::Directories)?;
        if !versions.is_empty() {
            return Err(InitError::Populated {
                root: config.root_directory.clone(),
                versions,
            });
        }
        Ok(())
    }

    /// Creates a database at [`SCHEMA_VERSION`] unless the root holds data.
    pub async fn initialize(config: Config, written_by: &str) -> Result<Self, InitError> {
        // Two callers that both pass this check write the same directories and record.
        Self::ensure_unpopulated(&config).await?;
        let record = SchemaRecord {
            version: SCHEMA_VERSION,
            migrated_from: None,
            written_by: written_by.to_string(),
        }
        .serialize()
        .map_err(LayerError::failed_to_serialize_value)
        .map_err(InitError::Record)?;
        Self::create_recorded(config, &record)
            .await
            .map_err(InitError::Directories)
    }

    /// Reads the schema version record, or `None` if there is none.
    pub async fn schema_record(&self) -> Result<Option<SchemaRecord>, MetaError> {
        if self.dirs().meta.is_none() {
            return Ok(None);
        }
        self.basic_get::<SchemaRecordRowSpec>(MetaKey::Schema).await
    }

    /// Writes the schema version record.
    pub async fn set_schema_record(&self, record: SchemaRecord) -> Result<(), MetaError> {
        self.basic_set::<SchemaRecordRowSpec>(MetaKey::Schema, record)
            .await
    }

    /// Reads the fence, or `None` if the data is not sealed.
    pub async fn fence(&self) -> Result<Option<Fence>, MetaError> {
        if self.dirs().meta.is_none() {
            return Ok(None);
        }
        self.basic_get::<FenceRowSpec>(MetaKey::Fence).await
    }

    /// Reads when a node first opened this data, or `None` if none has.
    pub async fn first_open(&self) -> Result<Option<FirstOpen>, MetaError> {
        if self.dirs().meta.is_none() {
            return Ok(None);
        }
        self.basic_get::<FirstOpenRowSpec>(MetaKey::FirstOpen).await
    }

    /// Records that a node of release `opened_by` opened this data, unless one already did.
    ///
    /// The same transaction requires the version record to be present and the data unsealed.
    /// A migration undo that deleted this data after [`Self::check_schema`] passed therefore
    /// fails the node here instead of letting it run on data that is gone.
    pub async fn record_first_open(&self, opened_by: &str) -> Result<(), SchemaCheckError> {
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default();
        let first_open = FirstOpen {
            opened_by: opened_by.to_string(),
            unix_secs,
        }
        .serialize()
        .map_err(LayerError::failed_to_serialize_value)
        .map_err(|err| SchemaCheckError::Db(OneOf::new(err)))?;
        let keys = [MetaKey::Schema, MetaKey::Fence, MetaKey::FirstOpen]
            .map(|key| key.pack(self.dirs()).ok());
        let [Some(schema_key), Some(fence_key), Some(first_open_key)] = keys else {
            return Err(SchemaCheckError::NoVersionRecord);
        };

        let (recorded, fence) = self
            .transact(
                (schema_key, fence_key, first_open_key, first_open),
                |trx, (schema_key, fence_key, first_open_key, first_open)| {
                    Box::pin(async move {
                        let recorded = trx.get(schema_key, false).await?.is_some();
                        let fence = trx.get(fence_key, false).await?.map(|raw| raw.to_vec());
                        if recorded
                            && fence.is_none()
                            && trx.get(first_open_key, false).await?.is_none()
                        {
                            trx.set(first_open_key, first_open);
                        }
                        Ok((recorded, fence))
                    })
                },
            )
            .await
            .map_err(SchemaCheckError::Db)?;

        if let Some(fence) = fence {
            let fence = Fence::deserialize(&fence)
                .map_err(LayerError::failed_to_deserialize_value)
                .map_err(|err| SchemaCheckError::Db(OneOf::new(err)))?;
            return Err(SchemaCheckError::Sealed(fence));
        }
        if !recorded {
            return Err(SchemaCheckError::NoVersionRecord);
        }
        Ok(())
    }

    /// Checks that a node of this release may run on the stored data: it must carry a version
    /// record at [`SCHEMA_VERSION`] and must not be sealed.
    pub async fn check_schema(&self) -> Result<SchemaRecord, SchemaCheckError> {
        if let Some(fence) = self.fence().await.map_err(SchemaCheckError::Db)? {
            return Err(SchemaCheckError::Sealed(fence));
        }
        let record = self
            .schema_record()
            .await
            .map_err(SchemaCheckError::Db)?
            .ok_or(SchemaCheckError::NoVersionRecord)?;
        match record.version.cmp(&SCHEMA_VERSION) {
            std::cmp::Ordering::Less => Err(SchemaCheckError::Older(record.version)),
            std::cmp::Ordering::Greater => Err(SchemaCheckError::Newer(record.version)),
            std::cmp::Ordering::Equal => Ok(record),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use bitcoin::{Txid, hashes::Hash};
    use secp256k1::schnorr::Signature;

    use super::*;
    use crate::{fdb::cfg::Config, traits::BridgeDb, types::WriteBatch};

    fn record(version: u32) -> SchemaRecord {
        SchemaRecord {
            version,
            migrated_from: None,
            written_by: "test".to_string(),
        }
    }

    #[tokio::test]
    async fn nodes_run_only_on_unsealed_data_at_this_schema() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-schema-check-{suffix}"),
            ..Default::default()
        })
        .await
        .unwrap();

        assert!(matches!(
            client.check_schema().await,
            Err(SchemaCheckError::NoVersionRecord)
        ));
        client
            .set_schema_record(record(SCHEMA_VERSION + 1))
            .await
            .unwrap();
        assert!(matches!(
            client.check_schema().await,
            Err(SchemaCheckError::Newer(_))
        ));
        client
            .set_schema_record(record(SCHEMA_VERSION - 1))
            .await
            .unwrap();
        assert!(matches!(
            client.check_schema().await,
            Err(SchemaCheckError::Older(_))
        ));
        client
            .set_schema_record(record(SCHEMA_VERSION))
            .await
            .unwrap();
        assert_eq!(client.check_schema().await.unwrap(), record(SCHEMA_VERSION));
        client.persist_batch(&WriteBatch::new()).await.unwrap();

        client.record_first_open("first").await.unwrap();
        client.record_first_open("second").await.unwrap();
        assert_eq!(
            client.first_open().await.unwrap().unwrap().opened_by,
            "first"
        );

        client
            .basic_set::<FenceRowSpec>(
                MetaKey::Fence,
                Fence {
                    target_version: SCHEMA_VERSION + 1,
                    sealed_by: "test".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            client.check_schema().await,
            Err(SchemaCheckError::Sealed(_))
        ));
        let err = client.persist_batch(&WriteBatch::new()).await.unwrap_err();
        assert!(matches!(
            err.narrow::<LayerError, _>(),
            Ok(LayerError::Sealed)
        ));

        // Writes outside a batch are fenced too; meta records stay writable.
        let sealed_writes = [
            client
                .set_signature(
                    0,
                    Txid::all_zeros(),
                    0,
                    Signature::from_slice(&[1; 64]).unwrap(),
                )
                .await,
            client
                .get_or_set_withdrawal_funding_outpoints(0, vec![])
                .await
                .map(drop),
            client.delete_deposit_state(0).await,
            client.delete_deposit(0).await,
            client.delete_operator(0).await,
        ];
        for result in sealed_writes {
            assert!(matches!(
                result.unwrap_err().narrow::<LayerError, _>(),
                Ok(LayerError::Sealed)
            ));
        }
        client
            .set_schema_record(record(SCHEMA_VERSION))
            .await
            .unwrap();

        client.clear().await.unwrap().unwrap();
        drop(client);
        drop(guard);
    }
}
