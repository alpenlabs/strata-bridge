//! Operator wallet chain data sync module
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Debug,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bdk_bitcoind_rpc::{
    bitcoincore_rpc::{self, jsonrpc, Auth, RpcApi},
    BitcoindRpcErrorExt, BlockEvent, Emitter,
};
use bdk_wallet::{
    bitcoin::{consensus::encode, Block, Transaction, Txid},
    chain::CheckPoint,
};
use thiserror::Error;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use tracing::{debug, warn};

use crate::persist::{PersistedWallet, WalletStore};

/// A message sent from a sync task to the syncer
#[derive(Debug)]
pub enum WalletUpdate {
    /// A newly emitted block from [`Emitter`].
    NewBlock(BlockEvent<Block>),
    /// The node's mempool.
    Mempool {
        /// Every transaction in the mempool.
        txids: HashSet<Txid>,
        /// Every transaction of `txids`, along with the unix time of this sighting. The time only
        /// orders conflicting unconfirmed transactions, which one mempool never holds together, so
        /// the time of the fetch serves.
        txs: Vec<(Transaction, u64)>,
    },
}

/// The sending half that a sync task reports through.
pub type UpdateSender = UnboundedSender<WalletUpdate>;

/// A sync backend because the internal trait isn't object safe
#[derive(Debug, Clone)]
pub enum Backend {
    /// Synchronous bitcoin core RPC client
    BitcoinCore(Arc<bitcoincore_rpc::Client>),
}

impl Backend {
    /// The height of the backend's best chain.
    pub async fn height(&self) -> Result<u32, SyncError> {
        match self {
            Backend::BitcoinCore(client) => with_bitcoin_core(client.clone(), |client| {
                // Heights fit u32 long past any chain this runs against.
                client.get_block_count().map(|height| height as u32)
            })
            .await
            .map_err(|e| (Box::new(e) as BoxedErr).into()),
        }
    }

    /// Syncs a wallet using the configured backend.
    ///
    /// Pulls new blocks + mempool state and applies them to the wallet's view. Block-derived
    /// changes are persisted to `store` every `persist_every_blocks` blocks, each as a single
    /// persist call, so a crash between two calls resumes from the last one. A failed persist
    /// returns `Err` with the changes still staged for the next attempt. Mempool state is applied
    /// in memory only; only confirmed transactions are persisted.
    ///
    /// Returns the transaction ids in the node's mempool, which the caller keeps to tell a live
    /// unconfirmed transaction from one reorged out of the chain. The whole mempool is fetched and
    /// applied on every sync, so a transaction that becomes relevant to the wallet after its first
    /// sighting is still picked up.
    pub async fn sync_wallet<P: WalletStore>(
        &self,
        wallet: &mut PersistedWallet<P>,
        store: &mut P,
        persist_every_blocks: NonZeroU32,
    ) -> Result<HashSet<Txid>, SyncError> {
        let last_cp = wallet.latest_checkpoint();
        debug!(
            tip_height = last_cp.height(),
            "syncing wallet from checkpoint"
        );
        let (tx, mut rx) = unbounded_channel();

        let handle = match self {
            Backend::BitcoinCore(arc) => {
                let client = arc.clone();
                tokio::spawn(async move { sync_wallet_bitcoin_core(client, last_cp, tx).await })
            }
        };

        let mut applied_since_persist = 0u32;
        let mut mempool = HashSet::new();
        while let Some(update) = rx.recv().await {
            match update {
                WalletUpdate::NewBlock(ev) => {
                    let height = ev.block_height();
                    let connected_to = ev.connected_to();
                    wallet
                        .apply_block_connected_to(&ev.block, height, connected_to)
                        .expect("block to be added");
                    stage_anchored_txs(wallet);
                    applied_since_persist += 1;
                    if applied_since_persist >= persist_every_blocks.get() {
                        persist(wallet, store).await?;
                        applied_since_persist = 0;
                    }
                }
                WalletUpdate::Mempool { txids, txs } => {
                    // Commit the blocks, then apply the mempool and drop everything it staged: a
                    // persisted unconfirmed transaction could never be evicted, and the stream of
                    // them is unbounded.
                    persist(wallet, store).await?;
                    mempool = txids;
                    wallet.apply_unconfirmed_txs(txs);
                    let _ = wallet.take_staged();
                }
            }
        }

        // Persist what the loop applied since the last commit before surfacing an emitter
        // failure, so a failed attempt never discards durable progress.
        persist(wallet, store).await?;

        handle.await.expect("thread to be fine")?;
        Ok(mempool)
    }
}

/// Stages the transaction behind every anchor the wallet has staged.
///
/// `TxGraph::insert_tx` yields nothing for a transaction the wallet already holds, so a block
/// confirming one seen earlier in the mempool stages only its anchor. Mempool state is not
/// persisted, so without this the store would hold an anchor whose transaction is missing, and the
/// checkpoint above it would stop the block being scanned again.
fn stage_anchored_txs<P: WalletStore>(wallet: &mut PersistedWallet<P>) {
    let Some(stage) = wallet.staged() else { return };
    let staged: BTreeSet<Txid> = stage
        .tx_graph
        .txs
        .iter()
        .map(|tx| tx.compute_txid())
        .collect();
    let missing: Vec<_> = stage
        .tx_graph
        .anchors
        .iter()
        .map(|(_, txid)| *txid)
        .filter(|txid| !staged.contains(txid))
        .filter_map(|txid| wallet.tx_graph().get_tx(txid))
        .collect();
    if let Some(stage) = wallet.staged_mut() {
        stage.tx_graph.txs.extend(missing);
    }
}

/// Writes the wallet's staged changeset to `store` if there is one.
async fn persist<P: WalletStore>(
    wallet: &mut PersistedWallet<P>,
    store: &mut P,
) -> Result<(), SyncError> {
    let persisted = wallet
        .persist_async(store)
        .await
        .map_err(|e| SyncError(Box::new(e)))?;
    if persisted {
        debug!(
            tip_height = wallet.latest_checkpoint().height(),
            "persisted staged wallet state"
        );
    }
    Ok(())
}

type BoxedErrInner = dyn Debug + Send + Sync;
type BoxedErr = Box<BoxedErrInner>;

/// A generic error that happened during sync
#[derive(Debug)]
pub struct SyncError(BoxedErr);

impl std::ops::Deref for SyncError {
    type Target = BoxedErrInner;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl From<BoxedErr> for SyncError {
    fn from(err: BoxedErr) -> Self {
        Self(err)
    }
}

async fn sync_wallet_bitcoin_core(
    client: Arc<bitcoincore_rpc::Client>,
    last_cp: CheckPoint,
    send_update: UpdateSender,
) -> Result<(), SyncError> {
    {
        let client = client.clone();
        async move {
            let start_height = scan_start_height(&last_cp);
            with_bitcoin_core(client, move |client| -> Result<(), BitcoinCoreSyncError> {
                let mut emitter = Emitter::new(client, last_cp, start_height);
                if emit_blocks(&mut emitter, &send_update)? == Emitted::ReceiverGone {
                    return Ok(());
                }
                // The snapshot is good only for the tip it was read at. A block found during the
                // read takes transactions out of the snapshot, and a reorg puts them back into the
                // node's mempool, so a repeat reads it again. The mempool then applies last, and
                // no block follows it in this sync. `Emitter::mempool` cannot serve here: a second
                // call of it suppresses the transactions it already emitted, and the txid set
                // must be the whole mempool each time.
                let Some(mempool) = mempool_at_tip(
                    || fetch_mempool(client, unix_now()),
                    || Ok(emit_blocks(&mut emitter, &send_update)?),
                )?
                else {
                    return Ok(());
                };
                if send_update.send(mempool).is_err() {
                    warn!("sync receiver dropped, discarding the mempool snapshot");
                }
                Ok(())
            })
            .await
        }
    }
    .await
    .map_err(|e| (Box::new(e) as BoxedErr).into())
}

/// The node reads that a mempool snapshot takes.
trait MempoolSource {
    /// The id of every transaction in the mempool.
    fn mempool_txids(&self) -> Result<Vec<Txid>, bitcoincore_rpc::Error>;

    /// The transaction of each of `txids`, in that order, or `None` where the node no longer has
    /// it. A node with `txindex` also returns a transaction that confirmed after the listing, and
    /// the block that confirmed it makes the snapshot read the mempool again.
    fn mempool_txs(
        &self,
        txids: &[Txid],
    ) -> Result<Vec<Option<Transaction>>, bitcoincore_rpc::Error>;
}

impl MempoolSource for bitcoincore_rpc::Client {
    fn mempool_txids(&self) -> Result<Vec<Txid>, bitcoincore_rpc::Error> {
        self.get_raw_mempool()
    }

    /// One JSON-RPC batch of `getrawtransaction` calls, one per id. The batch is one round trip
    /// and one request against the node's work queue, whatever its size.
    fn mempool_txs(
        &self,
        txids: &[Txid],
    ) -> Result<Vec<Option<Transaction>>, bitcoincore_rpc::Error> {
        if txids.is_empty() {
            return Ok(Vec::new());
        }
        let client = self.get_jsonrpc_client();
        let params = txids
            .iter()
            .map(|txid| serde_json::value::to_raw_value(&[txid]))
            .collect::<Result<Vec<_>, _>>()?;
        let requests: Vec<jsonrpc::Request<'_>> = params
            .iter()
            .map(|param| client.build_request("getrawtransaction", Some(param)))
            .collect();
        client
            .send_batch(&requests)?
            .into_iter()
            .map(mempool_tx_of)
            .collect()
    }
}

/// The transaction in one slot of a batched `getrawtransaction`, or `None` where the node answered
/// that it no longer has it. A slot with no response is a batch of the wrong size.
fn mempool_tx_of(
    response: Option<jsonrpc::Response>,
) -> Result<Option<Transaction>, bitcoincore_rpc::Error> {
    let Some(response) = response else {
        return Err(jsonrpc::Error::WrongBatchResponseSize.into());
    };
    match response.result::<String>() {
        Ok(hex) => Ok(Some(encode::deserialize_hex(&hex)?)),
        Err(e) => {
            let e = bitcoincore_rpc::Error::from(e);
            if e.is_not_found_error() {
                Ok(None)
            } else {
                Err(e)
            }
        }
    }
}

/// The current unix time in seconds, or `0` for a clock set before the epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs())
}

/// Listings that one mempool read takes at most. A read whose last listing still misses a
/// transaction fails.
const MAX_MEMPOOL_LISTINGS: usize = 8;

/// Transactions that one fetch asks the node for at most.
const MEMPOOL_FETCH_BATCH: NonZeroUsize = NonZeroUsize::new(100).expect("a batch holds an entry");

/// How long the node client waits on one request: a round trip plus a lookup of every entry in a
/// batch, since the node answers a batch only after it has executed every call in it.
const NODE_RPC_TIMEOUT: Duration = Duration::from_secs(15)
    .saturating_add(Duration::from_millis(500).saturating_mul(MEMPOOL_FETCH_BATCH.get() as u32));

/// A client of the node at `url` whose request timeout holds a full fetch batch.
pub fn bitcoin_core_client(
    url: &str,
    auth: Auth,
) -> Result<bitcoincore_rpc::Client, bitcoincore_rpc::Error> {
    let (user, pass) = auth.get_user_pass()?;
    let mut transport = jsonrpc::simple_http::SimpleHttpTransport::builder()
        .url(url)
        .map_err(jsonrpc::Error::from)?
        .timeout(NODE_RPC_TIMEOUT);
    if let Some(user) = user {
        transport = transport.auth(user, pass);
    }
    Ok(bitcoincore_rpc::Client::from_jsonrpc(
        jsonrpc::Client::with_transport(transport.build()),
    ))
}

/// Reads the mempool of `source` and fetches every transaction in it, each stamped `now`. BDK takes
/// the conflicting transaction seen last as canonical. The transactions are asked for
/// [`MEMPOOL_FETCH_BATCH`] at a time.
///
/// A transaction that leaves the mempool between the listing and its fetch is not in the result.
/// A replacement of it can enter after the listing, and a snapshot without either reads the output
/// they both spend as unspent. A fetch that misses therefore lists the mempool again and fetches
/// every transaction of the new listing that no fetch has returned yet, a missed one included. The
/// result is the first listing with no miss, so a transaction that left before it is not in the
/// result either. A transaction that enters with no miss is no different from one that enters
/// after the read.
fn fetch_mempool(
    source: &impl MempoolSource,
    now: u64,
) -> Result<WalletUpdate, BitcoinCoreSyncError> {
    fetch_mempool_in_batches(source, now, MEMPOOL_FETCH_BATCH)
}

/// [`fetch_mempool`] with the transactions of a listing asked for `batch` at a time. A miss inside
/// a batch does not stop the batches of its listing: the listing is read in full, so the next
/// listing asks only for what is still missing.
fn fetch_mempool_in_batches(
    source: &impl MempoolSource,
    now: u64,
    batch: NonZeroUsize,
) -> Result<WalletUpdate, BitcoinCoreSyncError> {
    let mut fetched = HashMap::new();
    for _ in 0..MAX_MEMPOOL_LISTINGS {
        let listing = source.mempool_txids()?;
        let unfetched: Vec<Txid> = listing
            .iter()
            .filter(|txid| !fetched.contains_key(*txid))
            .copied()
            .collect();
        let mut missed = false;
        for asked in unfetched.chunks(batch.get()) {
            let answered = source.mempool_txs(asked)?;
            if answered.len() != asked.len() {
                return Err(BitcoinCoreSyncError::BatchShape {
                    asked: asked.len(),
                    answered: answered.len(),
                });
            }
            for (txid, tx) in asked.iter().zip(answered) {
                match tx {
                    Some(tx) => {
                        fetched.insert(*txid, tx);
                    }
                    None => missed = true,
                }
            }
        }
        if !missed {
            let txs = listing
                .iter()
                .filter_map(|txid| fetched.remove(txid))
                .map(|tx| (tx, now))
                .collect();
            let txids = listing.into_iter().collect();
            return Ok(WalletUpdate::Mempool { txids, txs });
        }
    }
    Err(BitcoinCoreSyncError::MempoolUnsettled)
}

/// Why a sync against bitcoind failed.
#[derive(Debug, Error)]
enum BitcoinCoreSyncError {
    /// A node call failed.
    #[error("bitcoind call: {0}")]
    Rpc(#[from] bitcoincore_rpc::Error),
    /// Transactions kept leaving the mempool between a listing and their fetch, for every
    /// listing that one read takes.
    #[error("the mempool kept losing transactions during {MAX_MEMPOOL_LISTINGS} listings")]
    MempoolUnsettled,
    /// A fetch answered a different number of transactions than it was asked for.
    #[error("a mempool fetch of {asked} transactions answered {answered}")]
    BatchShape {
        /// Transactions the fetch asked for.
        asked: usize,
        /// Slots the node answered with.
        answered: usize,
    },
}

/// Reads the mempool with `read_mempool` until `emit_blocks` finds no block after a read, and
/// returns that last read. `None` when the receiver gave up on this attempt.
fn mempool_at_tip<T, E>(
    mut read_mempool: impl FnMut() -> Result<T, E>,
    mut emit_blocks: impl FnMut() -> Result<Emitted, E>,
) -> Result<Option<T>, E> {
    loop {
        let mempool = read_mempool()?;
        match emit_blocks()? {
            Emitted::NoBlocks => return Ok(Some(mempool)),
            Emitted::Blocks => {}
            Emitted::ReceiverGone => return Ok(None),
        }
    }
}

/// What one [`emit_blocks`] call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Emitted {
    /// The emitter had no block left.
    NoBlocks,
    /// The emitter sent at least one block.
    Blocks,
    /// The receiver gave up on this attempt (e.g. a persist failure).
    ReceiverGone,
}

/// Sends every block that `emitter` has left. A dropped receiver stops the emission without a
/// panic.
fn emit_blocks(
    emitter: &mut Emitter<'_, bitcoincore_rpc::Client>,
    send_update: &UpdateSender,
) -> Result<Emitted, bitcoincore_rpc::Error> {
    let mut emitted = Emitted::NoBlocks;
    while let Some(ev) = emitter.next_block()? {
        let height = ev.block_height();
        if send_update.send(WalletUpdate::NewBlock(ev)).is_err() {
            warn!(height, "sync receiver dropped, stopping block emission");
            return Ok(Emitted::ReceiverGone);
        }
        emitted = Emitted::Blocks;
    }
    Ok(emitted)
}

/// Height the emitter may skip forward to when its agreement point lies below it: the wallet's
/// lowest non-genesis checkpoint, or 0 for a genesis-only chain.
///
/// Not the tip: after a reorg that leaves the node's chain shorter than the tip, a tip-based start
/// makes the emitter skip the replacement blocks once the chain regrows, leaving stale blocks in
/// the local chain.
fn scan_start_height(tip: &CheckPoint) -> u32 {
    tip.iter()
        .map(|cp| cp.height())
        .filter(|height| *height > 0)
        .last()
        .unwrap_or(0)
}

async fn with_bitcoin_core<T, E, F>(client: Arc<bitcoincore_rpc::Client>, func: F) -> Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnOnce(&bitcoincore_rpc::Client) -> Result<T, E> + Send + 'static,
{
    let handle = tokio::task::spawn_blocking(move || func(&client));
    handle.await.expect("thread should be fine")
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        collections::{HashMap, VecDeque},
        num::NonZeroUsize,
    };

    use bdk_wallet::bitcoin::{absolute::LockTime, consensus::encode, transaction::Version};

    use super::*;

    /// A distinct transaction per `tag`.
    fn tx(tag: u32) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(tag),
            input: Vec::new(),
            output: Vec::new(),
        }
    }

    /// A node whose mempool listings play back in order. The last listing repeats, and a
    /// transaction absent from `txs` reads as gone. A transaction in `gone_on_first_fetch` reads
    /// as gone once, then as present. Every batch asked of it is recorded in `batches`.
    #[derive(Default)]
    struct ScriptedMempool {
        listings: RefCell<VecDeque<Vec<Txid>>>,
        txs: HashMap<Txid, Transaction>,
        gone_on_first_fetch: RefCell<HashSet<Txid>>,
        batches: RefCell<Vec<Vec<Txid>>>,
        fail_fetch: bool,
        /// Answer every batch one slot short.
        short_batch: bool,
    }

    impl ScriptedMempool {
        fn new(listings: Vec<Vec<Txid>>, txs: &[&Transaction]) -> Self {
            Self {
                listings: RefCell::new(listings.into()),
                txs: txs
                    .iter()
                    .map(|tx| (tx.compute_txid(), (*tx).clone()))
                    .collect(),
                ..Self::default()
            }
        }

        /// Every transaction asked for, in the order asked.
        fn fetches(&self) -> Vec<Txid> {
            self.batches.borrow().iter().flatten().copied().collect()
        }

        /// The size of every batch asked, in the order asked.
        fn batch_sizes(&self) -> Vec<usize> {
            self.batches.borrow().iter().map(Vec::len).collect()
        }
    }

    impl MempoolSource for ScriptedMempool {
        fn mempool_txids(&self) -> Result<Vec<Txid>, bitcoincore_rpc::Error> {
            let mut listings = self.listings.borrow_mut();
            let listing = if listings.len() > 1 {
                listings.pop_front()
            } else {
                listings.front().cloned()
            };
            Ok(listing.unwrap_or_default())
        }

        fn mempool_txs(
            &self,
            txids: &[Txid],
        ) -> Result<Vec<Option<Transaction>>, bitcoincore_rpc::Error> {
            if self.fail_fetch {
                return Err(bitcoincore_rpc::Error::ReturnedError("injected".into()));
            }
            self.batches.borrow_mut().push(txids.to_vec());
            let mut txs: Vec<Option<Transaction>> = txids
                .iter()
                .map(|txid| {
                    if self.gone_on_first_fetch.borrow_mut().remove(txid) {
                        return None;
                    }
                    self.txs.get(txid).cloned()
                })
                .collect();
            if self.short_batch {
                txs.pop();
            }
            Ok(txs)
        }
    }

    fn unpack(update: WalletUpdate) -> (HashSet<Txid>, Vec<(Transaction, u64)>) {
        match update {
            WalletUpdate::Mempool { txids, txs } => (txids, txs),
            WalletUpdate::NewBlock(_) => panic!("a mempool read yields a mempool update"),
        }
    }

    /// A batch slot holding `hex` as its result.
    fn slot_with_result(hex: &str) -> jsonrpc::Response {
        jsonrpc::Response {
            result: Some(serde_json::value::to_raw_value(hex).expect("a string is JSON")),
            error: None,
            id: serde_json::Value::from(0),
            jsonrpc: Some("2.0".into()),
        }
    }

    /// A batch slot holding an RPC error of `code`.
    fn slot_with_error(code: i32) -> jsonrpc::Response {
        jsonrpc::Response {
            result: None,
            error: Some(jsonrpc::error::RpcError {
                code,
                message: "injected".into(),
                data: None,
            }),
            id: serde_json::Value::from(0),
            jsonrpc: Some("2.0".into()),
        }
    }

    #[test]
    fn a_slot_with_a_result_is_the_transaction() {
        let expected = tx(1);
        let hex = encode::serialize_hex(&expected);
        let got = mempool_tx_of(Some(slot_with_result(&hex))).expect("a transaction");
        assert_eq!(
            got,
            Some(expected),
            "the slot decodes to the transaction it carries"
        );
    }

    #[test]
    fn a_slot_the_node_does_not_have_is_a_miss() {
        let got = mempool_tx_of(Some(slot_with_error(-5))).expect("a miss is not an error");
        assert_eq!(
            got, None,
            "code -5 is the node saying it no longer has the transaction"
        );
    }

    #[test]
    fn a_slot_with_another_error_fails_the_fetch() {
        assert!(
            mempool_tx_of(Some(slot_with_error(-32603))).is_err(),
            "an internal error is not a missing transaction"
        );
    }

    #[test]
    fn a_slot_without_a_response_fails_the_fetch() {
        assert!(
            mempool_tx_of(None).is_err(),
            "a request the node did not answer is not a missing transaction"
        );
    }

    /// A regtest node with mature coinbase in its own wallet.
    fn node() -> corepc_node::Node {
        let node = corepc_node::Node::with_conf("bitcoind", &corepc_node::Conf::default())
            .expect("bitcoind must start");
        let address = node.client.new_address().expect("miner address");
        node.client
            .generate_to_address(101, &address)
            .expect("mine blocks");
        node
    }

    /// A payment from the node's own wallet, left in its mempool.
    fn pay(client: &bitcoincore_rpc::Client) -> Txid {
        let address = client
            .get_new_address(None, None)
            .expect("an address")
            .require_network(bdk_wallet::bitcoin::Network::Regtest)
            .expect("a regtest address");
        client
            .send_to_address(
                &address,
                bdk_wallet::bitcoin::Amount::from_sat(100_000),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .expect("a payment")
    }

    /// The batched fetch against a node: every mempool entry comes back, and an id the node does
    /// not have reads as a miss through the same wire path.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_node_answers_a_batch_with_its_mempool_and_misses() {
        let node = node();
        let client = bitcoin_core_client(
            &node.rpc_url(),
            bitcoincore_rpc::Auth::CookieFile(node.params.cookie_file.clone()),
        )
        .expect("rpc client");
        let (first, second) = (pay(&client), pay(&client));
        let unknown = tx(1).compute_txid();

        let answered = client
            .mempool_txs(&[first, second, unknown])
            .expect("the batch is answered");
        assert_eq!(
            answered
                .iter()
                .map(|tx| tx.as_ref().map(Transaction::compute_txid))
                .collect::<Vec<_>>(),
            [Some(first), Some(second), None],
            "each slot answers its own id, and the unknown id is a miss"
        );

        let (txids, _) = unpack(fetch_mempool(&client, 0).expect("a snapshot"));
        assert_eq!(
            txids,
            HashSet::from([first, second]),
            "the snapshot holds the node's mempool"
        );
    }

    /// Reads `node` with batches of `batch` entries at most.
    fn read_in_batches(node: &ScriptedMempool, batch: usize) -> HashSet<Txid> {
        let batch = NonZeroUsize::new(batch).expect("a test batch is not empty");
        unpack(fetch_mempool_in_batches(node, 0, batch).expect("read")).0
    }

    #[test]
    fn a_listing_is_fetched_in_batches_of_the_given_size() {
        let txs: Vec<Transaction> = (1..=5).map(tx).collect();
        let listing: Vec<Txid> = txs.iter().map(Transaction::compute_txid).collect();
        let node = ScriptedMempool::new(vec![listing.clone()], &txs.iter().collect::<Vec<_>>());
        let txids = read_in_batches(&node, 2);
        assert_eq!(
            txids,
            listing.iter().copied().collect::<HashSet<_>>(),
            "every listed transaction is in the snapshot"
        );
        assert_eq!(
            node.batch_sizes(),
            [2, 2, 1],
            "the listing goes out in full batches and one remainder"
        );
        assert_eq!(
            node.fetches(),
            listing,
            "the batches keep the listing order"
        );
    }

    #[test]
    fn a_listing_of_full_batches_sends_no_empty_batch() {
        let txs: Vec<Transaction> = (1..=4).map(tx).collect();
        let listing: Vec<Txid> = txs.iter().map(Transaction::compute_txid).collect();
        let node = ScriptedMempool::new(vec![listing], &txs.iter().collect::<Vec<_>>());
        read_in_batches(&node, 2);
        assert_eq!(
            node.batch_sizes(),
            [2, 2],
            "an exact multiple of the batch size sends no trailing empty batch"
        );
    }

    /// A miss inside a batch does not stop the batches of that listing, and the next listing
    /// fetches only the missed and the new transactions.
    #[test]
    fn a_miss_inside_a_batch_fetches_only_the_missed_and_new_entries() {
        let (a, back, c, newcomer) = (tx(1), tx(2), tx(3), tx(4));
        let node = ScriptedMempool {
            gone_on_first_fetch: RefCell::new(HashSet::from([back.compute_txid()])),
            ..ScriptedMempool::new(
                vec![
                    vec![a.compute_txid(), back.compute_txid(), c.compute_txid()],
                    vec![
                        a.compute_txid(),
                        back.compute_txid(),
                        c.compute_txid(),
                        newcomer.compute_txid(),
                    ],
                ],
                &[&a, &back, &c, &newcomer],
            )
        };
        let txids = read_in_batches(&node, 2);
        assert_eq!(
            txids,
            HashSet::from([
                a.compute_txid(),
                back.compute_txid(),
                c.compute_txid(),
                newcomer.compute_txid()
            ]),
            "the second listing completes the snapshot"
        );
        assert_eq!(
            node.batches.borrow().as_slice(),
            [
                vec![a.compute_txid(), back.compute_txid()],
                vec![c.compute_txid()],
                vec![back.compute_txid(), newcomer.compute_txid()],
            ],
            "the miss finishes the listing, and the relist asks only for what is not fetched"
        );
    }

    #[test]
    fn a_relist_with_nothing_left_to_fetch_sends_no_batch() {
        let (a, gone) = (tx(1), tx(2));
        let node = ScriptedMempool::new(
            vec![
                vec![a.compute_txid(), gone.compute_txid()],
                vec![a.compute_txid()],
            ],
            &[&a],
        );
        let txids = read_in_batches(&node, 2);
        assert_eq!(
            txids,
            HashSet::from([a.compute_txid()]),
            "the snapshot is the relist"
        );
        assert_eq!(
            node.batch_sizes(),
            [2],
            "a relist whose every entry is fetched asks the node for nothing"
        );
    }

    #[test]
    fn a_batch_answered_short_fails_the_read() {
        let (a, b) = (tx(1), tx(2));
        let node = ScriptedMempool {
            short_batch: true,
            ..ScriptedMempool::new(vec![vec![a.compute_txid(), b.compute_txid()]], &[&a, &b])
        };
        let batch = NonZeroUsize::new(2).expect("non-zero");
        assert!(
            matches!(
                fetch_mempool_in_batches(&node, 0, batch),
                Err(BitcoinCoreSyncError::BatchShape {
                    asked: 2,
                    answered: 1
                })
            ),
            "a batch with a slot missing is not a snapshot"
        );
    }

    #[test]
    fn a_snapshot_holds_every_transaction_stamped_with_the_read_time() {
        let (a, b) = (tx(1), tx(2));
        let node = ScriptedMempool::new(vec![vec![a.compute_txid(), b.compute_txid()]], &[&a, &b]);
        let (txids, txs) = unpack(fetch_mempool(&node, 42).expect("read"));
        assert_eq!(
            txids,
            HashSet::from([a.compute_txid(), b.compute_txid()]),
            "every listed transaction is in the snapshot"
        );
        assert_eq!(
            txs,
            vec![(a, 42), (b, 42)],
            "each transaction carries the time of the read"
        );
    }

    #[test]
    fn a_transaction_gone_before_its_fetch_is_left_out() {
        let (a, gone) = (tx(1), tx(2));
        let node = ScriptedMempool::new(
            vec![
                vec![gone.compute_txid(), a.compute_txid()],
                vec![a.compute_txid()],
            ],
            &[&a],
        );
        let (txids, txs) = unpack(fetch_mempool(&node, 0).expect("read"));
        assert_eq!(
            txids,
            HashSet::from([a.compute_txid()]),
            "the snapshot names only fetched transactions"
        );
        assert_eq!(txs.len(), 1, "the gone transaction is not applied");
    }

    /// A replaces-B race: the listing names A, B replaces A before A's fetch, and the listing
    /// never named B. Without B the output that both spend reads unspent.
    #[test]
    fn a_transaction_gone_before_its_fetch_lists_the_mempool_again() {
        let (other, replaced, replacement) = (tx(1), tx(2), tx(3));
        let node = ScriptedMempool::new(
            vec![
                vec![other.compute_txid(), replaced.compute_txid()],
                vec![other.compute_txid(), replacement.compute_txid()],
            ],
            &[&other, &replacement],
        );
        let (txids, _) = unpack(fetch_mempool(&node, 0).expect("read"));
        assert_eq!(
            txids,
            HashSet::from([other.compute_txid(), replacement.compute_txid()]),
            "the second listing brings in the replacement"
        );
        assert_eq!(
            node.fetches(),
            [
                other.compute_txid(),
                replaced.compute_txid(),
                replacement.compute_txid()
            ],
            "the second listing fetches only what the first did not name"
        );
    }

    /// A transaction fetched for one listing can leave before the next. The snapshot is the last
    /// listing, so the outputs of the transaction that left do not read as spendable.
    #[test]
    fn the_snapshot_is_the_last_listing() {
        let (kept, left, missed, newcomer) = (tx(1), tx(2), tx(3), tx(4));
        let node = ScriptedMempool::new(
            vec![
                vec![
                    kept.compute_txid(),
                    left.compute_txid(),
                    missed.compute_txid(),
                ],
                vec![kept.compute_txid(), newcomer.compute_txid()],
            ],
            &[&kept, &left, &newcomer],
        );
        let (txids, txs) = unpack(fetch_mempool(&node, 0).expect("read"));
        let expected = HashSet::from([kept.compute_txid(), newcomer.compute_txid()]);
        assert_eq!(
            txids, expected,
            "the snapshot names what the last listing names"
        );
        assert_eq!(
            txs.iter()
                .map(|(tx, _)| tx.compute_txid())
                .collect::<HashSet<_>>(),
            expected,
            "the snapshot applies what the last listing names"
        );
    }

    /// A fetch can miss a transaction that the mempool takes back before the next listing. That
    /// listing names it again, and without it the output it spends reads unspent.
    #[test]
    fn a_missed_transaction_listed_again_is_fetched_again() {
        let back = tx(1);
        let node = ScriptedMempool {
            gone_on_first_fetch: RefCell::new(HashSet::from([back.compute_txid()])),
            ..ScriptedMempool::new(vec![vec![back.compute_txid()]], &[&back])
        };
        let (txids, _) = unpack(fetch_mempool(&node, 0).expect("read"));
        assert_eq!(
            txids,
            HashSet::from([back.compute_txid()]),
            "the second listing fetches the transaction again"
        );
    }

    #[test]
    fn a_mempool_that_keeps_losing_transactions_fails_the_read() {
        let gone: Vec<Vec<Txid>> = (0..=MAX_MEMPOOL_LISTINGS)
            .map(|tag| vec![tx(tag as u32).compute_txid()])
            .collect();
        let node = ScriptedMempool::new(gone, &[]);
        assert!(
            fetch_mempool(&node, 0).is_err(),
            "a read that never settles fails instead of returning a partial snapshot"
        );
    }

    #[test]
    fn a_failed_fetch_fails_the_read() {
        let a = tx(1);
        let node = ScriptedMempool {
            fail_fetch: true,
            ..ScriptedMempool::new(vec![vec![a.compute_txid()]], &[&a])
        };
        assert!(
            fetch_mempool(&node, 0).is_err(),
            "an RPC failure is not a missing transaction"
        );
    }

    /// Plays back `emissions` in order and counts the mempool reads.
    fn read_at_tip(emissions: &[Emitted]) -> (Result<Option<usize>, ()>, usize) {
        let mut reads = 0;
        let mut emissions = emissions.iter().copied();
        let result = mempool_at_tip(
            || {
                reads += 1;
                Ok(reads)
            },
            || Ok(emissions.next().expect("an emission per read")),
        );
        (result, reads)
    }

    #[test]
    fn a_quiet_tip_takes_the_first_read() {
        let (result, reads) = read_at_tip(&[Emitted::NoBlocks]);
        assert_eq!(result, Ok(Some(1)), "the first read stands");
        assert_eq!(reads, 1, "no block, so no second read");
    }

    #[test]
    fn a_block_during_the_read_reads_the_mempool_again() {
        let (result, reads) = read_at_tip(&[Emitted::Blocks, Emitted::Blocks, Emitted::NoBlocks]);
        assert_eq!(result, Ok(Some(3)), "the read after the last block stands");
        assert_eq!(reads, 3, "each block forces a new read");
    }

    #[test]
    fn a_dropped_receiver_ends_the_read_without_a_snapshot() {
        let (result, reads) = read_at_tip(&[Emitted::Blocks, Emitted::ReceiverGone]);
        assert_eq!(result, Ok(None), "nothing is left to receive a snapshot");
        assert_eq!(reads, 2, "the read stops at the dropped receiver");
    }
}
