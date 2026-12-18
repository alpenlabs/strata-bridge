//! Base client for interacting with the FoundationDB database.

use std::pin::Pin;

use foundationdb::{
    Database, FdbBindingError, FdbError, KeySelector, RangeOption, TransactOption, Transaction,
    api::{FdbApiBuilder, NetworkAutoStop},
    directory::{Directory, DirectoryError, DirectoryLayer, DirectorySubspace},
    options::{NetworkOption, StreamingMode},
};
use strata_bridge_primitives::types::{DepositIdx, OperatorIdx};
use terrors::OneOf;

use crate::{
    fdb::{
        cfg::Config,
        dirs::{Directories, SUBSPACES},
        errors::{LayerError, TransactionError},
        row_spec::{
            deposits::DepositStateKey,
            kv::{KVRowSpec, PackableKey, SerializableValue},
            meta::MetaKey,
        },
    },
    schema::{SCHEMA_VERSION, data_path},
    types::FundingAssignment,
};

/// Fails with [`LayerError::Sealed`] if a migration has sealed the data.
///
/// The read is not a snapshot read, so it conflicts with a concurrent seal: the caller either
/// commits before the seal, where the migration's later read finds the write, or fails. Every
/// transaction that mutates node data must call this before it writes.
pub(super) async fn ensure_unsealed(
    trx: &Transaction,
    fence_key: Option<&[u8]>,
) -> Result<(), TransactionError> {
    let Some(fence_key) = fence_key else {
        return Ok(());
    };
    if trx.get(fence_key, false).await?.is_some() {
        return Err(TransactionError::Layer(LayerError::Sealed));
    }
    Ok(())
}

/// Removes the directories at `path` and all data in them. For a version-1 path, which is the
/// root itself, only its subspaces are removed. A failure aborts the transaction.
async fn remove_dirs(trx: &Transaction, path: &[String]) -> Result<(), FdbBindingError> {
    let layer = DirectoryLayer::default();
    let paths: Vec<Vec<String>> = if path.len() == 1 {
        SUBSPACES
            .iter()
            .map(|subspace| [path, &[subspace.to_string()]].concat())
            .collect()
    } else {
        vec![path.to_vec()]
    };
    for path in paths {
        layer
            .remove_if_exists(trx, &path)
            .await
            .map_err(|err| FdbBindingError::CustomError(format!("{err:?}").into()))?;
    }
    Ok(())
}

type DecodedRows<RS> = Vec<(<RS as KVRowSpec>::Key, <RS as KVRowSpec>::Value)>;

/// The main entity for interacting with the FoundationDB database.
pub struct FdbClient {
    db: Database,
    dirs: Directories,
    /// Directory path of the opened schema version.
    path: Vec<String>,
    transact_options: TransactOption,
}

impl std::fmt::Debug for FdbClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FdbClient").finish()
    }
}

/// How connecting treats the root directory and its subspaces.
///
/// None of the modes opens a root that belongs to another layer.
#[derive(Debug, Clone, Copy)]
enum DirectoryMode<'a> {
    /// Creates whatever is missing, then opens everything.
    CreateOrOpen,
    /// [`Self::CreateOrOpen`], then writes this encoded schema record in the same transaction.
    CreateRecorded(&'a [u8]),
    /// Opens the full layout without creating anything; fails if the root or any data
    /// subspace is missing. The meta subspace is optional.
    OpenExisting,
    /// Opens the root and whichever subspaces exist without creating anything; fails only if the
    /// root is missing. The absent subspaces are listed in [`Directories::missing`].
    OpenPartial,
}

/// Why [`FdbClient::discard_unopened`] left the data in place, with the raw record that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscardRefusal {
    /// A node has opened the data: its first-open record.
    Opened(Vec<u8>),
    /// A migration to a later version has sealed the data: its fence.
    Sealed(Vec<u8>),
}

/// A struct that must be dropped before the program exits.
/// This is not required if the program aborts.
///
/// This contains the FoundationDB handle for stopping the network thread.
#[must_use = "MustDrop must be manually dropped before the program exits"]
#[expect(dead_code)]
pub struct MustDrop(NetworkAutoStop);

impl std::fmt::Debug for MustDrop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MustDrop").finish()
    }
}

/// Boots the FoundationDB client network, applying the TLS settings from `config`.
///
/// # Panics
///
/// Like [`FdbClient::setup`], this can only be called once per process.
pub fn boot_network(config: &Config) -> Result<MustDrop, FdbError> {
    let mut network_builder = FdbApiBuilder::default()
        .build()
        .expect("fdb api initialized");

    if let Some(tls_config) = &config.tls {
        network_builder = network_builder
            .set_option(NetworkOption::TLSCertPath(
                tls_config.cert_path.to_string_lossy().to_string(),
            ))?
            .set_option(NetworkOption::TLSKeyPath(
                tls_config.key_path.to_string_lossy().to_string(),
            ))?
            .set_option(NetworkOption::TLSCaPath(
                tls_config.ca_path.to_string_lossy().to_string(),
            ))?;
        if let Some(verify_peers) = &tls_config.verify_peers {
            network_builder = network_builder.set_option(NetworkOption::TLSVerifyPeers(
                verify_peers.clone().into_bytes(),
            ))?;
        }
    }

    let guard = unsafe { network_builder.boot() }?;
    Ok(MustDrop(guard))
}

impl FdbClient {
    /// Boots the network and sets up the database with all the correct directories.
    ///
    /// # Panics
    ///
    /// This function can only be called **once per process**. Calling it a second time will panic
    /// with the message `"the fdb select api version can only be run once per process"`.
    ///
    /// This is because [`FdbApiBuilder::build()`](foundationdb::api::FdbApiBuilder::build) uses a
    /// global [`AtomicBool`](std::sync::atomic::AtomicBool) to ensure the FDB API version selection
    /// and network initialization only happens once. If you need multiple database connections,
    /// reuse the [`FdbClient`] instance returned from the first call.
    pub async fn setup(
        config: Config,
    ) -> Result<(Self, MustDrop), OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        let guard = boot_network(&config).map_err(OneOf::new)?;
        let client = Self::create_or_open(config).await?;
        Ok((client, guard))
    }

    /// Opens the directories of this build's schema version, creating any that are missing. The
    /// network must already be booted with [`boot_network`].
    pub async fn create_or_open(
        config: Config,
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        Self::connect(config, SCHEMA_VERSION, DirectoryMode::CreateOrOpen).await
    }

    /// Opens the existing directories of this build's schema version without creating any. The
    /// network must already be booted with [`boot_network`].
    ///
    /// Fails with [`DirectoryError::DirectoryDoesNotExists`] when the directory or one of its
    /// data subspaces is missing, and with [`DirectoryError::IncompatibleLayer`] when it belongs
    /// to another layer.
    pub async fn open_existing(
        config: Config,
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        Self::connect(config, SCHEMA_VERSION, DirectoryMode::OpenExisting).await
    }

    /// Opens the existing directory of schema `version` and whichever of its subspaces exist,
    /// without creating any. [`Directories::missing`] lists the others. The network must already
    /// be booted with [`boot_network`].
    ///
    /// Fails with [`DirectoryError::DirectoryDoesNotExists`] only when the version's directory is
    /// missing.
    pub async fn open_partial(
        config: Config,
        version: u32,
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        Self::connect(config, version, DirectoryMode::OpenPartial).await
    }

    /// Opens the existing directories of schema `version` without creating any.
    pub async fn open_version(
        config: Config,
        version: u32,
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        Self::connect(config, version, DirectoryMode::OpenExisting).await
    }

    /// Opens the directories of schema `version`, creating any that are missing.
    pub async fn create_version(
        config: Config,
        version: u32,
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        Self::connect(config, version, DirectoryMode::CreateOrOpen).await
    }

    /// Creates this build's directories and writes the encoded `schema_record` in one transaction.
    pub(super) async fn create_recorded(
        config: Config,
        schema_record: &[u8],
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        Self::connect(
            config,
            SCHEMA_VERSION,
            DirectoryMode::CreateRecorded(schema_record),
        )
        .await
    }

    async fn connect(
        config: Config,
        version: u32,
        mode: DirectoryMode<'_>,
    ) -> Result<Self, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        let db =
            Database::new(Some(&config.cluster_file_path.to_string_lossy())).map_err(OneOf::new)?;

        let path = data_path(&config.root_directory, version);
        let dirs = db
            .run(|trx, _| {
                let path = path.clone();
                async move {
                    Ok(match mode {
                        DirectoryMode::CreateOrOpen => Directories::setup(&trx, &path).await,
                        DirectoryMode::CreateRecorded(record) => {
                            Directories::setup(&trx, &path).await.inspect(|dirs| {
                                let key = MetaKey::Schema
                                    .pack(dirs)
                                    .expect("setup always creates the meta subspace");
                                trx.set(&key, record);
                            })
                        }
                        DirectoryMode::OpenExisting => Directories::open(&trx, &path).await,
                        DirectoryMode::OpenPartial => Directories::open_partial(&trx, &path).await,
                    })
                }
            })
            .await
            .map_err(OneOf::new)?
            .map_err(OneOf::new)?;
        Ok(Self {
            db,
            dirs,
            path,
            transact_options: config.retry.into_transact_options(),
        })
    }

    /// Whether the configured root directory exists, whatever it holds.
    pub async fn root_exists(
        config: &Config,
    ) -> Result<bool, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        let db =
            Database::new(Some(&config.cluster_file_path.to_string_lossy())).map_err(OneOf::new)?;
        let root = vec![config.root_directory.clone()];
        db.run(|trx, _| {
            let root = root.clone();
            async move { Ok(DirectoryLayer::default().exists(&trx, &root).await) }
        })
        .await
        .map_err(OneOf::new)?
        .map_err(OneOf::new)
    }

    /// Lists the schema versions that have data directories under the configured root, in
    /// ascending order. Empty when the root does not exist. Version 1 is listed when any of its
    /// subspaces sits directly under the root, so an incomplete v1 layout is not taken for none.
    pub async fn stored_versions(
        config: &Config,
    ) -> Result<Vec<u32>, OneOf<(FdbBindingError, FdbError, DirectoryError)>> {
        let db =
            Database::new(Some(&config.cluster_file_path.to_string_lossy())).map_err(OneOf::new)?;
        let root = vec![config.root_directory.clone()];
        let children = db
            .run(|trx, _| {
                let root = root.clone();
                async move {
                    let layer = DirectoryLayer::default();
                    Ok(match layer.exists(&trx, &root).await {
                        Ok(true) => layer.list(&trx, &root).await,
                        Ok(false) => Ok(Vec::new()),
                        Err(err) => Err(err),
                    })
                }
            })
            .await
            .map_err(OneOf::new)?
            .map_err(OneOf::new)?;
        let mut versions: Vec<u32> = children
            .iter()
            .filter_map(|name| name.strip_prefix('v')?.parse().ok())
            .collect();
        let is_v1_subspace = |name: &String| SUBSPACES.iter().any(|sub| sub.to_string() == *name);
        if children.iter().any(is_v1_subspace) {
            versions.push(1);
        }
        versions.sort_unstable();
        versions.dedup();
        Ok(versions)
    }

    /// Writes raw key/value pairs in one transaction. Keys must already carry this client's
    /// subspace prefixes.
    pub async fn write_raw_rows(&self, rows: &[(Vec<u8>, Vec<u8>)]) -> Result<(), FdbBindingError> {
        self.db
            .run(|trx, _| async move {
                for (key, value) in rows {
                    trx.set(key, value);
                }
                Ok(())
            })
            .await
    }

    /// Removes the fence, so nodes may write to this data again.
    pub async fn clear_fence(&self) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let key = MetaKey::Fence
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;
        self.db
            .run(|trx, _| {
                let key = key.clone();
                async move {
                    trx.clear(&key);
                    Ok(())
                }
            })
            .await
            .map_err(OneOf::new)
    }

    /// Deletes every directory of this client's schema version and all data in them.
    ///
    /// For version 1, whose data sits directly under the root, only its subspaces are removed,
    /// leaving the root and any later versions beneath it.
    pub async fn remove_data(self) -> Result<(), FdbBindingError> {
        let path = self.path.clone();
        self.db
            .run(|trx, _| {
                let path = path.clone();
                async move { remove_dirs(&trx, &path).await }
            })
            .await
    }

    /// Deletes this version's data and clears the fence of `source`, the data it was migrated
    /// from, unless a node has opened this data or a later migration has sealed it: then nothing
    /// changes and the reason is returned.
    ///
    /// All of it is one transaction. The deletion and the unsealing cannot be left half done,
    /// and a node starting at the same time either records its first open before this commits,
    /// which makes this refuse, or finds the version record gone and fails
    /// [`Self::record_first_open`]. A later migration that seals this data before this commits
    /// makes this refuse.
    pub async fn discard_unopened(
        self,
        source: &Self,
    ) -> Result<Option<DiscardRefusal>, FdbBindingError> {
        let path = self.path.clone();
        let first_open_key = MetaKey::FirstOpen.pack(&self.dirs).ok();
        let own_fence_key = self.fence_key();
        let source_fence_key = source.fence_key();
        self.db
            .run(|trx, _| {
                let path = path.clone();
                let first_open_key = first_open_key.clone();
                let own_fence_key = own_fence_key.clone();
                let source_fence_key = source_fence_key.clone();
                async move {
                    if let Some(key) = &first_open_key
                        && let Some(first_open) = trx.get(key, false).await?
                    {
                        return Ok(Some(DiscardRefusal::Opened(first_open.to_vec())));
                    }
                    if let Some(key) = &own_fence_key
                        && let Some(fence) = trx.get(key, false).await?
                    {
                        return Ok(Some(DiscardRefusal::Sealed(fence.to_vec())));
                    }
                    remove_dirs(&trx, &path).await?;
                    if let Some(key) = &source_fence_key {
                        trx.clear(key);
                    }
                    Ok(None)
                }
            })
            .await
    }

    /// Returns the bridge's opened directories.
    pub const fn dirs(&self) -> &Directories {
        &self.dirs
    }

    /// Clears the database using the root directory.
    #[cfg(test)]
    pub async fn clear(&self) -> Result<Result<bool, DirectoryError>, FdbBindingError> {
        self.db
            .run(|trx, _| async move { Ok(self.dirs.clear(&trx).await) })
            .await
    }

    /// Creates a raw FDB [`Transaction`] for use with `_in` methods.
    ///
    /// The caller is responsible for committing (or dropping) the transaction.
    pub fn create_transaction(&self) -> Result<Transaction, FdbError> {
        self.db.create_trx()
    }

    /// Performs a lightweight cluster-liveness check.
    ///
    /// Fetches a read version, which forces a single round-trip to the FDB cluster without
    /// reading any user keys. This is intended for health probes: it is far cheaper than a
    /// range scan and returns an error when the cluster is unreachable. Note that creating a
    /// transaction alone does not contact the cluster, so the read-version fetch is what
    /// actually verifies connectivity.
    pub async fn health_check(&self) -> Result<(), FdbError> {
        self.db.create_trx()?.get_read_version().await.map(|_| ())
    }

    /// Returns a reference to the client's [`TransactOption`] configuration, which is used for all
    /// transactions initiated via `transact` and the auto-transactional primitives.
    pub const fn transact_options(&self) -> &TransactOption {
        &self.transact_options
    }

    /// Runs an async closure inside `Database::transact_boxed` with the
    /// configured retry/timeout options.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let deposit_key = DepositStateKey { deposit_idx: 0 }
    ///     .pack(client.dirs())
    ///     .map_err(LayerError::failed_to_pack_key)
    ///     .map_err(OneOf::new)?;
    /// let result = client.transact(deposit_key, |trx, data| {
    ///     Box::pin(async move {
    ///         let slice: Vec<u8> = trx.get(data.as_ref(), true).await?;
    ///         Ok(slice.to_vec())
    ///     })
    /// }).await?;
    /// ```
    pub(super) async fn transact<D, T>(
        &self,
        data: D,
        txn: impl for<'a> FnMut(
            &'a Transaction,
            &'a mut D,
        ) -> Pin<
            Box<dyn Future<Output = Result<T, TransactionError>> + Send + 'a>,
        > + Send,
    ) -> Result<T, OneOf<(FdbBindingError, LayerError)>>
    where
        D: Send,
        T: Send,
    {
        self.db
            .transact_boxed(data, txn, self.transact_options.clone())
            .await
            .map_err(Into::into)
    }

    /// Packed key of the fence, or `None` for a database without a meta subspace.
    pub(super) fn fence_key(&self) -> Option<Vec<u8>> {
        MetaKey::Fence.pack(&self.dirs).ok()
    }

    /// Fence key to check before writing `key`, or `None` when the write is not fenced.
    ///
    /// Meta records hold the fence itself and a migration's own bookkeeping, so they stay
    /// writable on sealed data.
    fn fence_key_for(&self, key: &[u8]) -> Option<Vec<u8>> {
        let meta = self.dirs.meta.as_ref()?;
        if meta.is_start_of(key) {
            return None;
        }
        self.fence_key()
    }

    // ── Auto-transactional primitives ───────────────────────────────

    /// Basic generic set operation.
    pub async fn basic_set<RS: KVRowSpec>(
        &self,
        key: RS::Key,
        value: RS::Value,
    ) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;
        let serialized = value
            .serialize()
            .map_err(LayerError::failed_to_serialize_value)
            .map_err(OneOf::new)?;

        let fence = self.fence_key_for(packed.as_ref());
        self.transact((packed, serialized, fence), |trx, data| {
            Box::pin(async move {
                ensure_unsealed(trx, data.2.as_deref()).await?;
                trx.set(data.0.as_ref(), data.1.as_ref());
                Ok(())
            })
        })
        .await
    }

    /// Basic generic get operation.
    pub async fn basic_get<RS: KVRowSpec>(
        &self,
        key: RS::Key,
    ) -> Result<Option<RS::Value>, OneOf<(FdbBindingError, LayerError)>> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;

        let raw = self
            .transact(packed, |trx, data| {
                Box::pin(async move {
                    let slice = trx.get(data.as_ref(), true).await?;
                    Ok(slice.map(|s| s.to_vec()))
                })
            })
            .await?;

        let Some(bytes) = raw else {
            return Ok(None);
        };
        let value = RS::Value::deserialize(&bytes)
            .map_err(LayerError::failed_to_deserialize_value)
            .map_err(OneOf::new)?;
        Ok(Some(value))
    }

    /// Basic generic first-writer-wins assignment operation.
    pub async fn basic_get_or_set_assignment<RS: KVRowSpec>(
        &self,
        key: RS::Key,
        value: RS::Value,
    ) -> Result<FundingAssignment<RS::Value>, OneOf<(FdbBindingError, LayerError)>> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;
        let serialized = value
            .serialize()
            .map_err(LayerError::failed_to_serialize_value)
            .map_err(OneOf::new)?;

        let fence = self.fence_key_for(packed.as_ref());
        let existing = self
            .transact((packed, serialized, fence), |trx, data| {
                Box::pin(async move {
                    ensure_unsealed(trx, data.2.as_deref()).await?;
                    let existing = trx.get(data.0.as_ref(), false).await?;
                    if existing.is_none() {
                        trx.set(data.0.as_ref(), data.1.as_ref());
                    }
                    Ok(existing.map(|s| s.to_vec()))
                })
            })
            .await?;

        let Some(bytes) = existing else {
            return Ok(FundingAssignment::Created(value));
        };

        let value = RS::Value::deserialize(&bytes)
            .map_err(LayerError::failed_to_deserialize_value)
            .map_err(OneOf::new)?;

        Ok(FundingAssignment::Existing(value))
    }

    /// Basic generic range-scan that returns all key-value pairs in a subspace.
    pub async fn basic_get_all<RS: KVRowSpec>(
        &self,
        subspace_fn: impl Fn(&Directories) -> &DirectorySubspace,
    ) -> Result<Vec<(RS::Key, RS::Value)>, OneOf<(FdbBindingError, LayerError)>> {
        let subspace = subspace_fn(&self.dirs);
        let (begin, end) = subspace.range();

        let raw_kvs = self
            .transact((begin, end), |trx, data| {
                Box::pin(async move {
                    let mut opt = RangeOption::from((data.0.clone(), data.1.clone()));
                    // WantAll is a transfer hint that requests large batches
                    // up-front, but does not guarantee all results in a single
                    // response. We must still paginate via `next_range`.
                    opt.mode = StreamingMode::WantAll;
                    let mut kvs = Vec::new();
                    loop {
                        let result = trx.get_range(&opt, 1, false).await?;
                        kvs.extend(
                            result
                                .iter()
                                .map(|kv| (kv.key().to_vec(), kv.value().to_vec())),
                        );
                        match opt.next_range(&result) {
                            Some(next) => opt = next,
                            None => break,
                        }
                    }
                    Ok(kvs)
                })
            })
            .await?;

        let mut results = Vec::with_capacity(raw_kvs.len());
        for (key_bytes, value_bytes) in &raw_kvs {
            let key = RS::Key::unpack(&self.dirs, key_bytes)
                .map_err(LayerError::failed_to_unpack_key)
                .map_err(OneOf::new)?;
            let value = RS::Value::deserialize(value_bytes)
                .map_err(LayerError::failed_to_deserialize_value)
                .map_err(OneOf::new)?;
            results.push((key, value));
        }

        Ok(results)
    }

    /// Basic generic delete operation.
    pub async fn basic_delete<RS: KVRowSpec>(
        &self,
        key: RS::Key,
    ) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;

        let fence = self.fence_key_for(packed.as_ref());
        self.transact((packed, fence), |trx, data| {
            Box::pin(async move {
                ensure_unsealed(trx, data.1.as_deref()).await?;
                trx.clear(data.0.as_ref());
                Ok(())
            })
        })
        .await
    }

    // ── In-transaction primitives ───────────────────────────────────
    //
    // These accept a `&Transaction` and operate within it without
    // creating or committing their own transaction.  Because
    // `RetryableTransaction` implements `Deref<Target = Transaction>`,
    // they also accept `&RetryableTransaction`.
    // Note that the mutation methods are not async because they only perform an in-memory append to
    // the transaction's mutation buffer, which is a synchronous operation. Any I/O or retry
    // logic is expected to be handled by the caller using a call to `.commit()` on the
    // transaction. The get method is async because it performs an actual read from the database
    // (there is no data in the client to append), which may involve I/O and should be awaited.

    /// Sets a key-value pair within an existing transaction.
    ///
    /// This is synchronous because FDB `set` is a void buffered operation.
    pub fn basic_set_in<RS: KVRowSpec>(
        &self,
        trx: &Transaction,
        key: RS::Key,
        value: RS::Value,
    ) -> Result<(), LayerError> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)?;
        let serialized = value
            .serialize()
            .map_err(LayerError::failed_to_serialize_value)?;
        trx.set(packed.as_ref(), serialized.as_ref());
        Ok(())
    }

    /// Gets a value within an existing transaction.
    pub async fn basic_get_in<RS: KVRowSpec>(
        &self,
        trx: &Transaction,
        key: RS::Key,
    ) -> Result<Option<RS::Value>, OneOf<(FdbBindingError, LayerError)>> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;
        let Some(bytes) = trx
            .get(packed.as_ref(), true)
            .await
            .map_err(FdbBindingError::from)
            .map_err(OneOf::new)?
        else {
            return Ok(None);
        };
        let value = RS::Value::deserialize(&bytes)
            .map_err(LayerError::failed_to_deserialize_value)
            .map_err(OneOf::new)?;
        Ok(Some(value))
    }

    /// Reads and decodes one bounded page per transaction at independent read versions.
    pub(super) async fn read_rows_paged<RS: KVRowSpec>(
        &self,
        subspace_fn: impl Fn(&Directories) -> &DirectorySubspace,
    ) -> Result<DecodedRows<RS>, OneOf<(FdbBindingError, LayerError)>> {
        let mut rows = Vec::new();
        self.read_raw_pages(subspace_fn(&self.dirs).range(), |page| {
            rows.extend(self.decode_rows::<RS>(page)?);
            Ok(())
        })
        .await?;
        Ok(rows)
    }

    /// Visits every stored row of a subspace as raw key and value bytes, one bounded page per
    /// transaction at independent read versions.
    ///
    /// Unlike a plain subspace range, this includes a row stored at the subspace prefix itself,
    /// which is where an empty-tuple singleton key such as the safe-harbour row lives. Pages are
    /// not a consistent snapshot of the whole subspace unless no writer runs during the scan.
    pub async fn for_each_raw_row(
        &self,
        subspace_fn: impl Fn(&Directories) -> &DirectorySubspace,
        mut visit: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let subspace = subspace_fn(&self.dirs);
        let (_, end) = subspace.range();
        self.read_raw_pages((subspace.bytes().to_vec(), end), |page| {
            for (key, value) in &page {
                visit(key, value);
            }
            Ok(())
        })
        .await
    }

    async fn read_raw_pages(
        &self,
        (begin, end): (Vec<u8>, Vec<u8>),
        mut on_page: impl FnMut(Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), LayerError>,
    ) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let mut options = RangeOption::from((begin, end));
        options.limit = Some(64);
        options.target_bytes = 1_000_000;
        options.mode = StreamingMode::WantAll;
        loop {
            let page = self
                .transact(options.clone(), |trx, options| {
                    Box::pin(async move {
                        let result = trx.get_range(options, 1, true).await?;
                        Ok(result
                            .iter()
                            .map(|kv| (kv.key().to_vec(), kv.value().to_vec()))
                            .collect::<Vec<_>>())
                    })
                })
                .await?;
            let Some((last_key, _)) = page.last() else {
                break;
            };
            // Resume strictly after the last returned key, including when FDB returns fewer
            // rows than requested. Each page has its own retry and read-version lifetime.
            options.begin = KeySelector::first_greater_than(last_key.clone());
            on_page(page).map_err(OneOf::new)?;
        }
        Ok(())
    }

    /// Decodes rows outside the transaction's read-version lifetime.
    fn decode_rows<RS: KVRowSpec>(
        &self,
        rows: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<DecodedRows<RS>, LayerError> {
        rows.into_iter()
            .map(|(key, value)| {
                let key =
                    RS::Key::unpack(&self.dirs, &key).map_err(LayerError::failed_to_unpack_key)?;
                let value = RS::Value::deserialize(&value)
                    .map_err(LayerError::failed_to_deserialize_value)?;
                Ok((key, value))
            })
            .collect()
    }

    /// Deletes a key within an existing transaction.
    ///
    /// This is synchronous because FDB `clear` is a void buffered operation.
    pub fn basic_delete_in<RS: KVRowSpec>(
        &self,
        trx: &Transaction,
        key: RS::Key,
    ) -> Result<(), LayerError> {
        let packed = key
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)?;
        trx.clear(packed.as_ref());
        Ok(())
    }

    // ── Cascading delete primitives ───────────────────────────────────
    // These perform multiple deletes within a single transaction to maintain consistency between
    // related data. They are expected to be infrequent but may involve large range clears.

    /// Atomically deletes a deposit state and all associated graph states in a
    /// single FDB transaction.
    pub async fn delete_deposit_cascade(
        &self,
        deposit_idx: DepositIdx,
    ) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let deposit_key = DepositStateKey { deposit_idx }
            .pack(&self.dirs)
            .map_err(LayerError::failed_to_pack_key)
            .map_err(OneOf::new)?;

        let (graph_begin, graph_end) = self.dirs.graphs.subspace(&(deposit_idx,)).range();

        let fence = self.fence_key();
        self.transact((deposit_key, graph_begin, graph_end, fence), |trx, data| {
            Box::pin(async move {
                ensure_unsealed(trx, data.3.as_deref()).await?;
                trx.clear(data.0.as_ref());
                trx.clear_range(&data.1, &data.2);
                Ok(())
            })
        })
        .await
    }

    /// Atomically deletes all graph states associated with a particular operator.
    ///
    /// Since `operator_idx` is the second tuple element in the graph_states key
    /// `(deposit_idx, operator_idx)`, this requires a full scan + filter rather
    /// than a prefix range clear.
    ///
    /// This is wasteful but should be infrequent as this should only be invoked for garbage
    /// collection purposes after an operator is removed.
    pub async fn delete_operator_cascade(
        &self,
        operator_idx: OperatorIdx,
    ) -> Result<(), OneOf<(FdbBindingError, LayerError)>> {
        let graphs = self.dirs.graphs.clone();
        let (begin, end) = graphs.range();

        let fence = self.fence_key();
        self.transact((begin, end, graphs, operator_idx, fence), |trx, data| {
            Box::pin(async move {
                ensure_unsealed(trx, data.4.as_deref()).await?;
                let mut opt = RangeOption::from((data.0.clone(), data.1.clone()));
                // WantAll is a transfer hint that requests large batches
                // up-front, but does not guarantee all results in a single
                // response. We must still paginate via `next_range`.
                opt.mode = StreamingMode::WantAll;
                loop {
                    let result = trx.get_range(&opt, 1, false).await?;

                    for kv in result.iter() {
                        let (_, op_idx) = data
                            .2
                            .unpack::<(u32, u32)>(kv.key())
                            .map_err(LayerError::failed_to_unpack_key)
                            .map_err(TransactionError::Layer)?;
                        if op_idx == data.3 {
                            trx.clear(kv.key());
                        }
                    }

                    match opt.next_range(&result) {
                        Some(next) => opt = next,
                        None => break,
                    }
                }

                Ok(())
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use super::*;
    use crate::{fdb::dirs::SubSpaceId, traits::BridgeDb};

    #[tokio::test]
    async fn range_reads_retry_expired_versions_and_respect_retry_budgets() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (mut client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-range-retry-{suffix}"),
            ..Default::default()
        })
        .await
        .unwrap();
        for (retry_limit, time_out, expected_attempts) in [
            (Some(5), Some(Duration::from_secs(5)), 2),
            (Some(1), Some(Duration::from_secs(5)), 1),
            (Some(5), Some(Duration::ZERO), 1),
        ] {
            client.transact_options.retry_limit = retry_limit;
            client.transact_options.time_out = time_out;
            let attempts = AtomicUsize::new(0);
            let result = client
                .transact((&client, &attempts), |trx, (client, attempts)| {
                    Box::pin(async move {
                        if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                            // An actual FDB range read at an expired version must retry at a fresh
                            // version; retaining the old version would fail every attempt.
                            trx.set_read_version(1);
                        }
                        let options = RangeOption::from(client.dirs.deposits.range());
                        let result = trx.get_range(&options, 1, true).await?;
                        Ok(result.len())
                    })
                })
                .await;
            assert_eq!(attempts.load(Ordering::SeqCst), expected_attempts);
            assert_eq!(result.is_ok(), expected_attempts == 2);
        }
        client.clear().await.unwrap().unwrap();
        drop(client);
        drop(guard);
    }

    #[tokio::test]
    async fn opening_partial_directories_reports_the_missing_ones() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = format!("test-open-partial-{suffix}");
        let (client, guard) = FdbClient::setup(Config {
            root_directory: root.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

        let (missing, opened) = client
            .db
            .run(|trx, _| {
                let root = root.clone();
                let dirs = &client.dirs;
                async move {
                    foundationdb::directory::Directory::remove(
                        &dirs.root,
                        &trx,
                        &[SubSpaceId::Graphs.to_string()],
                    )
                    .await
                    .unwrap();
                    let missing = Directories::open_partial(&trx, std::slice::from_ref(&root))
                        .await
                        .unwrap()
                        .missing;
                    Ok((
                        missing,
                        Directories::open(&trx, std::slice::from_ref(&root))
                            .await
                            .map(|_| ()),
                    ))
                }
            })
            .await
            .unwrap();
        assert_eq!(missing, [SubSpaceId::Graphs]);
        assert!(matches!(
            opened,
            Err(DirectoryError::DirectoryDoesNotExists)
        ));

        client.clear().await.unwrap().unwrap();
        drop(client);
        drop(guard);
    }

    #[tokio::test]
    async fn opening_existing_directories_never_creates_them() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = format!("test-open-existing-{suffix}");
        let (client, guard) = FdbClient::setup(Config {
            root_directory: root.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

        let opened = client
            .db
            .run(|trx, _| {
                let root = root.clone();
                async move { Ok(Directories::open(&trx, &[root]).await) }
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(opened.deposits.bytes(), client.dirs.deposits.bytes());

        let missing = format!("{root}-missing");
        let result = client
            .db
            .run(|trx, _| {
                let missing = missing.clone();
                async move { Ok(Directories::open(&trx, &[missing]).await.map(|_| ())) }
            })
            .await
            .unwrap();
        assert!(
            matches!(result, Err(DirectoryError::DirectoryDoesNotExists)),
            "{result:?}"
        );
        let created = client
            .db
            .run(|trx, _| {
                let missing = missing.clone();
                async move {
                    Ok(foundationdb::directory::Directory::exists(
                        &foundationdb::directory::DirectoryLayer::default(),
                        &trx,
                        &[missing],
                    )
                    .await)
                }
            })
            .await
            .unwrap()
            .unwrap();
        assert!(!created, "opening a missing root must not create it");

        client.clear().await.unwrap().unwrap();
        drop(client);
        drop(guard);
    }

    #[tokio::test]
    async fn raw_scan_visits_every_row_across_pages() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-raw-scan-{suffix}"),
            ..Default::default()
        })
        .await
        .unwrap();
        let trx = client.create_transaction().unwrap();
        for deposit_idx in 0..200 {
            let key = DepositStateKey { deposit_idx }.pack(&client.dirs).unwrap();
            trx.set(&key, &[deposit_idx as u8]);
        }
        trx.commit().await.unwrap();

        let mut seen = Vec::new();
        client
            .for_each_raw_row(|dirs| &dirs.deposits, |_, value| seen.push(value[0]))
            .await
            .unwrap();
        assert_eq!(seen, (0..200).map(|idx| idx as u8).collect::<Vec<_>>());

        client.clear().await.unwrap().unwrap();
        drop(client);
        drop(guard);
    }

    #[tokio::test]
    async fn recovery_reports_malformed_rows_instead_of_returning_partial_state() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-snapshot-malformed-{suffix}"),
            ..Default::default()
        })
        .await
        .unwrap();
        let trx = client.create_transaction().unwrap();
        let key = DepositStateKey { deposit_idx: 0 }
            .pack(&client.dirs)
            .unwrap();
        trx.set(&key, &[255]);
        trx.commit().await.unwrap();
        assert!(client.get_persisted_state().await.is_err());
        client.clear().await.unwrap().unwrap();
        drop(client);
        drop(guard);
    }
}
