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
    bitcoin::{consensus::encode, Block, BlockHash, OutPoint, ScriptBuf, Transaction, Txid},
    chain::CheckPoint,
};
use thiserror::Error;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use tracing::{debug, warn};

use crate::persist::{PersistedWallet, WalletStore};

/// The mempool transactions that concern a set of wallets, as one read found them.
///
/// A transaction is in it when it spends an outpoint of the [`MempoolQuery`] that the read
/// answers, or an output that another transaction in it pays to a script of that query. A payment
/// to a wallet that spends none of these is not in it: the wallets see such a payment once a block
/// holds it.
#[derive(Debug)]
pub(crate) struct MempoolSnapshot {
    /// The transactions that the read found in the mempool. A wallet keeps these to tell a live
    /// unconfirmed transaction from one that left the mempool or was reorged out of the chain.
    pub(crate) txids: HashSet<Txid>,
    /// Every transaction of `txids`, along with the unix time of this sighting. BDK takes the
    /// conflicting transaction seen last as canonical, and one mempool never holds two that
    /// conflict, so the time of the read serves.
    pub(crate) txs: Vec<(Arc<Transaction>, u64)>,
}

/// What a mempool read asks the node about on behalf of a set of wallets.
#[derive(Debug, Default)]
pub(crate) struct MempoolQuery {
    /// The script of each wallet.
    pub(crate) scripts: Vec<ScriptBuf>,
    /// The outpoints whose mempool spenders the wallets need.
    pub(crate) outpoints: Vec<OutPoint>,
}

impl MempoolQuery {
    /// Adds what `other` asks about.
    pub(crate) fn merge(&mut self, other: Self) {
        self.scripts.extend(other.scripts);
        self.outpoints.extend(other.outpoints);
    }
}

/// The sending half that a block emission reports through.
type BlockSender = UnboundedSender<BlockEvent<Block>>;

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

    /// The hash of the tip of the backend's best chain.
    pub(crate) async fn tip_hash(&self) -> Result<BlockHash, SyncError> {
        match self {
            Backend::BitcoinCore(client) => {
                with_bitcoin_core(client.clone(), |client| client.tip_hash())
                    .await
                    .map_err(|e| (Box::new(e) as BoxedErr).into())
            }
        }
    }

    /// Applies to `wallet` every block that the backend holds past the wallet's checkpoint.
    ///
    /// The changes are persisted to `store` every `persist_every_blocks` blocks, each as a single
    /// persist call, so a crash between two calls resumes from the last one. A failed persist
    /// returns `Err` with the changes still staged for the next attempt.
    pub async fn sync_blocks<P: WalletStore>(
        &self,
        wallet: &mut PersistedWallet<P>,
        store: &mut P,
        persist_every_blocks: NonZeroU32,
    ) -> Result<(), SyncError> {
        let last_cp = wallet.latest_checkpoint();
        debug!(
            tip_height = last_cp.height(),
            "syncing wallet from checkpoint"
        );
        let (tx, mut rx) = unbounded_channel();

        let handle = match self {
            Backend::BitcoinCore(arc) => {
                let client = arc.clone();
                tokio::spawn(async move { emit_bitcoin_core_blocks(client, last_cp, tx).await })
            }
        };

        let mut applied_since_persist = 0u32;
        while let Some(ev) = rx.recv().await {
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

        // Persist what the loop applied since the last commit before surfacing an emitter
        // failure, so a failed attempt never discards durable progress.
        persist(wallet, store).await?;

        handle.await.expect("thread to be fine")
    }

    /// Reads from the backend's mempool what `query` asks about, for wallets whose view of the
    /// chain ends at `tip`.
    ///
    /// `None` when the backend's tip is not `tip` once the read is done. A block found during the
    /// read takes transactions out of the mempool, and a reorg puts them back, so such a read
    /// describes no tip that the wallets are at.
    pub(crate) async fn mempool_at(
        &self,
        tip: BlockHash,
        query: MempoolQuery,
    ) -> Result<Option<MempoolSnapshot>, SyncError> {
        match self {
            Backend::BitcoinCore(client) => with_bitcoin_core(client.clone(), move |client| {
                mempool_at_tip(client, tip, &query, unix_now())
            })
            .await
            .map_err(|e| (Box::new(e) as BoxedErr).into()),
        }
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

/// Sends through `send_block` every block that the node holds past `last_cp`.
async fn emit_bitcoin_core_blocks(
    client: Arc<bitcoincore_rpc::Client>,
    last_cp: CheckPoint,
    send_block: BlockSender,
) -> Result<(), SyncError> {
    let start_height = scan_start_height(&last_cp);
    with_bitcoin_core(client, move |client| {
        let mut emitter = Emitter::new(client, last_cp, start_height);
        emit_blocks(&mut emitter, &send_block)
    })
    .await
    .map_err(|e| (Box::new(e) as BoxedErr).into())
}

/// The node reads that a mempool read takes.
trait MempoolSource {
    /// The hash of the tip of the node's best chain.
    fn tip_hash(&self) -> Result<BlockHash, bitcoincore_rpc::Error>;

    /// The mempool transaction that spends each of `outpoints`, in that order, or `None` where
    /// none does.
    fn mempool_spenders(
        &self,
        outpoints: &[OutPoint],
    ) -> Result<Vec<Option<Txid>>, bitcoincore_rpc::Error>;

    /// The transaction of each of `txids`, in that order, or `None` where the node no longer has
    /// it. A node with `txindex` also returns a transaction that a block holds.
    fn mempool_txs(
        &self,
        txids: &[Txid],
    ) -> Result<Vec<Option<Transaction>>, bitcoincore_rpc::Error>;
}

impl MempoolSource for bitcoincore_rpc::Client {
    fn tip_hash(&self) -> Result<BlockHash, bitcoincore_rpc::Error> {
        self.get_best_block_hash()
    }

    /// One `gettxspendingprevout` call, which the node answers from its index of the outpoints
    /// that its mempool spends.
    fn mempool_spenders(
        &self,
        outpoints: &[OutPoint],
    ) -> Result<Vec<Option<Txid>>, bitcoincore_rpc::Error> {
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }
        let asked: Vec<serde_json::Value> = outpoints
            .iter()
            .map(|outpoint| {
                serde_json::json!({ "txid": outpoint.txid.to_string(), "vout": outpoint.vout })
            })
            .collect();
        // The typed surface of the client does not cover `gettxspendingprevout`, so call it raw.
        let entries: Vec<serde_json::Value> = self.call("gettxspendingprevout", &[asked.into()])?;
        spenders_of(outpoints, &entries)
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

/// The mempool spender that each entry of a `gettxspendingprevout` answer names, or `None` where
/// the entry names none. Entry `i` must be about outpoint `i` of `outpoints`: an answer of another
/// length, or an entry about another outpoint, is refused.
///
/// A node that indexes the spenders of confirmed outputs also names a spender that a block holds,
/// and gives the hash of that block. Such an entry names no mempool spender.
fn spenders_of(
    outpoints: &[OutPoint],
    entries: &[serde_json::Value],
) -> Result<Vec<Option<Txid>>, bitcoincore_rpc::Error> {
    if entries.len() != outpoints.len() {
        return Err(bitcoincore_rpc::Error::UnexpectedStructure);
    }
    outpoints
        .iter()
        .zip(entries)
        .map(|(outpoint, entry)| {
            let txid = entry["txid"].as_str().and_then(|txid| txid.parse().ok());
            let vout = entry["vout"].as_u64();
            if txid != Some(outpoint.txid) || vout != Some(u64::from(outpoint.vout)) {
                return Err(bitcoincore_rpc::Error::UnexpectedStructure);
            }
            if !entry["blockhash"].is_null() {
                return Ok(None);
            }
            match &entry["spendingtxid"] {
                serde_json::Value::Null => Ok(None),
                spender => spender
                    .as_str()
                    .and_then(|spender| spender.parse().ok())
                    .map(Some)
                    .ok_or(bitcoincore_rpc::Error::UnexpectedStructure),
            }
        })
        .collect()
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

/// Rounds that one mempool read takes at most, each a spender lookup and a fetch. A round follows
/// a chain of unconfirmed transactions one step, or asks again about a spender that left. The
/// node holds no chain this long, so a read that needs more is chasing spends that keep
/// changing. Such a read fails.
const MAX_MEMPOOL_ROUNDS: usize = 100;

/// Outpoints that one spender lookup asks the node about at most.
const SPENDER_LOOKUP_BATCH: NonZeroUsize =
    NonZeroUsize::new(1_000).expect("a lookup holds an outpoint");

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

/// Reads from the mempool of `source` what `query` asks about, each transaction stamped `now`.
///
/// A round asks which mempool transactions spend the outpoints it has, and fetches those
/// transactions. An output of a fetched transaction that pays a script of `query` is an outpoint
/// for the next round, so the read follows a chain of spends to its end and crosses from one
/// wallet into another.
///
/// The node can lose a spender between naming it and its fetch, and a replacement can take its
/// place. The outpoints that named a lost spender are therefore asked about again, so the result
/// never reads an outpoint as unspent on the word of a transaction that is gone.
fn wallet_mempool(
    source: &impl MempoolSource,
    query: &MempoolQuery,
    now: u64,
) -> Result<MempoolSnapshot, BitcoinCoreSyncError> {
    wallet_mempool_in_batches(
        source,
        query,
        now,
        SPENDER_LOOKUP_BATCH,
        MEMPOOL_FETCH_BATCH,
    )
}

/// [`wallet_mempool`] with the outpoints of a round asked about `lookup_batch` at a time, and its
/// transactions asked for `fetch_batch` at a time.
fn wallet_mempool_in_batches(
    source: &impl MempoolSource,
    query: &MempoolQuery,
    now: u64,
    lookup_batch: NonZeroUsize,
    fetch_batch: NonZeroUsize,
) -> Result<MempoolSnapshot, BitcoinCoreSyncError> {
    let mut asked: HashSet<OutPoint> = HashSet::new();
    let mut outpoints: Vec<OutPoint> = query
        .outpoints
        .iter()
        .copied()
        .filter(|outpoint| asked.insert(*outpoint))
        .collect();
    let mut txids: HashSet<Txid> = HashSet::new();
    let mut txs = Vec::new();

    for _ in 0..MAX_MEMPOOL_ROUNDS {
        // The spenders that this round has yet to fetch, in the order the node named them, and
        // the outpoints that named each.
        let mut named: Vec<Txid> = Vec::new();
        let mut named_by: HashMap<Txid, Vec<OutPoint>> = HashMap::new();
        for lookup in outpoints.chunks(lookup_batch.get()) {
            let spenders = source.mempool_spenders(lookup)?;
            ensure_answered(lookup.len(), spenders.len())?;
            for (outpoint, spender) in lookup.iter().zip(spenders) {
                let Some(spender) = spender.filter(|spender| !txids.contains(spender)) else {
                    continue;
                };
                let namers = named_by.entry(spender).or_default();
                if namers.is_empty() {
                    named.push(spender);
                }
                namers.push(*outpoint);
            }
        }
        outpoints.clear();

        for fetch in named.chunks(fetch_batch.get()) {
            let fetched = source.mempool_txs(fetch)?;
            ensure_answered(fetch.len(), fetched.len())?;
            for (txid, tx) in fetch.iter().zip(fetched) {
                let Some(tx) = tx else {
                    outpoints.extend(named_by.remove(txid).into_iter().flatten());
                    continue;
                };
                let paid = (0u32..)
                    .zip(&tx.output)
                    .filter(|(_, output)| query.scripts.contains(&output.script_pubkey))
                    .map(|(vout, _)| OutPoint::new(*txid, vout))
                    .filter(|outpoint| asked.insert(*outpoint));
                outpoints.extend(paid);
                txids.insert(*txid);
                txs.push((Arc::new(tx), now));
            }
        }

        if outpoints.is_empty() {
            return Ok(MempoolSnapshot { txids, txs });
        }
    }
    Err(BitcoinCoreSyncError::MempoolUnsettled)
}

/// Fails unless the node answered as many entries as a call asked for.
const fn ensure_answered(asked: usize, answered: usize) -> Result<(), BitcoinCoreSyncError> {
    if asked == answered {
        Ok(())
    } else {
        Err(BitcoinCoreSyncError::BatchShape { asked, answered })
    }
}

/// Why a sync against bitcoind failed.
#[derive(Debug, Error)]
enum BitcoinCoreSyncError {
    /// A node call failed.
    #[error("bitcoind call: {0}")]
    Rpc(#[from] bitcoincore_rpc::Error),
    /// The mempool transactions that spend the wallets' outputs kept changing, for every round
    /// that one read takes.
    #[error("the mempool spends of the wallets kept changing during {MAX_MEMPOOL_ROUNDS} rounds")]
    MempoolUnsettled,
    /// A node call answered a different number of entries than it was asked for.
    #[error("a mempool call for {asked} entries answered {answered}")]
    BatchShape {
        /// Entries the call asked for.
        asked: usize,
        /// Entries the node answered with.
        answered: usize,
    },
}

/// What `query` asks about in the mempool of `source`, each transaction stamped `now`, or `None`
/// when the tip of `source` is not `tip` once the read is done.
fn mempool_at_tip(
    source: &impl MempoolSource,
    tip: BlockHash,
    query: &MempoolQuery,
    now: u64,
) -> Result<Option<MempoolSnapshot>, BitcoinCoreSyncError> {
    let snapshot = wallet_mempool(source, query, now)?;
    Ok((source.tip_hash()? == tip).then_some(snapshot))
}

/// Sends every block that `emitter` has left. A dropped receiver stops the emission without a
/// panic.
fn emit_blocks(
    emitter: &mut Emitter<'_, bitcoincore_rpc::Client>,
    send_block: &BlockSender,
) -> Result<(), bitcoincore_rpc::Error> {
    while let Some(ev) = emitter.next_block()? {
        let height = ev.block_height();
        if send_block.send(ev).is_err() {
            warn!(height, "sync receiver dropped, stopping block emission");
            break;
        }
    }
    Ok(())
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
    use std::{cell::RefCell, collections::VecDeque, num::NonZeroUsize};

    use bdk_wallet::bitcoin::{
        absolute::LockTime, consensus::encode, hashes::Hash, transaction::Version, Amount, TxIn,
        TxOut,
    };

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

    /// A distinct block hash per `tag`.
    fn block_hash(tag: u8) -> BlockHash {
        BlockHash::from_byte_array([tag; 32])
    }

    /// A distinct outpoint per `tag`, of a transaction that a block holds.
    fn coin(tag: u8) -> OutPoint {
        OutPoint::new(Txid::from_byte_array([tag; 32]), 0)
    }

    /// A distinct script per `tag`.
    fn script(tag: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51, tag])
    }

    /// A transaction that spends `inputs` and pays each of `outputs`.
    fn spend(inputs: &[OutPoint], outputs: &[&ScriptBuf]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|previous_output| TxIn {
                    previous_output: *previous_output,
                    ..TxIn::default()
                })
                .collect(),
            output: outputs
                .iter()
                .map(|script| TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: (*script).clone(),
                })
                .collect(),
        }
    }

    /// Output `vout` of `tx`.
    fn output(tx: &Transaction, vout: u32) -> OutPoint {
        OutPoint::new(tx.compute_txid(), vout)
    }

    /// A node whose mempool plays back in order: every call sees the next of `mempools`, and the
    /// last one stays. Every lookup and every fetch asked of it is recorded. Its tip is the block
    /// that [`block_hash`] gives for `tip`.
    #[derive(Default)]
    struct ScriptedMempool {
        tip: u8,
        mempools: RefCell<VecDeque<Vec<Transaction>>>,
        lookups: RefCell<Vec<Vec<OutPoint>>>,
        fetches: RefCell<Vec<Vec<Txid>>>,
        fail_lookup: bool,
        fail_fetch: bool,
        /// Answer every lookup one entry short.
        short_lookup: bool,
        /// Answer every fetch one entry short.
        short_fetch: bool,
    }

    impl ScriptedMempool {
        /// A node whose mempool holds `txs` throughout.
        fn holding(txs: &[&Transaction]) -> Self {
            Self::playing(vec![txs.to_vec()])
        }

        fn playing(mempools: Vec<Vec<&Transaction>>) -> Self {
            Self {
                mempools: RefCell::new(
                    mempools
                        .into_iter()
                        .map(|txs| txs.into_iter().cloned().collect())
                        .collect(),
                ),
                ..Self::default()
            }
        }

        /// The mempool that the next call sees.
        fn next_mempool(&self) -> Vec<Transaction> {
            let mut mempools = self.mempools.borrow_mut();
            let mempool = if mempools.len() > 1 {
                mempools.pop_front()
            } else {
                mempools.front().cloned()
            };
            mempool.unwrap_or_default()
        }
    }

    impl MempoolSource for ScriptedMempool {
        fn tip_hash(&self) -> Result<BlockHash, bitcoincore_rpc::Error> {
            Ok(block_hash(self.tip))
        }

        fn mempool_spenders(
            &self,
            outpoints: &[OutPoint],
        ) -> Result<Vec<Option<Txid>>, bitcoincore_rpc::Error> {
            if self.fail_lookup {
                return Err(bitcoincore_rpc::Error::ReturnedError("injected".into()));
            }
            self.lookups.borrow_mut().push(outpoints.to_vec());
            let mempool = self.next_mempool();
            let mut spenders: Vec<Option<Txid>> = outpoints
                .iter()
                .map(|outpoint| {
                    mempool
                        .iter()
                        .find(|tx| {
                            tx.input
                                .iter()
                                .any(|input| input.previous_output == *outpoint)
                        })
                        .map(Transaction::compute_txid)
                })
                .collect();
            if self.short_lookup {
                spenders.pop();
            }
            Ok(spenders)
        }

        fn mempool_txs(
            &self,
            txids: &[Txid],
        ) -> Result<Vec<Option<Transaction>>, bitcoincore_rpc::Error> {
            if self.fail_fetch {
                return Err(bitcoincore_rpc::Error::ReturnedError("injected".into()));
            }
            self.fetches.borrow_mut().push(txids.to_vec());
            let mempool = self.next_mempool();
            let mut txs: Vec<Option<Transaction>> = txids
                .iter()
                .map(|txid| {
                    mempool
                        .iter()
                        .find(|tx| tx.compute_txid() == *txid)
                        .cloned()
                })
                .collect();
            if self.short_fetch {
                txs.pop();
            }
            Ok(txs)
        }
    }

    /// A query for one wallet that owns `script` and asks about `outpoints`.
    fn query(script: &ScriptBuf, outpoints: &[OutPoint]) -> MempoolQuery {
        MempoolQuery {
            scripts: vec![script.clone()],
            outpoints: outpoints.to_vec(),
        }
    }

    /// The ids of `txs`.
    fn ids(txs: &[&Transaction]) -> HashSet<Txid> {
        txs.iter().map(|tx| tx.compute_txid()).collect()
    }

    fn unpack(snapshot: MempoolSnapshot) -> (HashSet<Txid>, Vec<(Transaction, u64)>) {
        let txs = snapshot
            .txs
            .into_iter()
            .map(|(tx, seen_at)| (Arc::unwrap_or_clone(tx), seen_at))
            .collect();
        (snapshot.txids, txs)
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

    /// An answer entry of `gettxspendingprevout` about `outpoint`.
    fn entry(outpoint: OutPoint, spender: Option<Txid>) -> serde_json::Value {
        let mut entry = serde_json::json!({
            "txid": outpoint.txid.to_string(),
            "vout": outpoint.vout,
        });
        if let Some(spender) = spender {
            entry["spendingtxid"] = spender.to_string().into();
        }
        entry
    }

    #[test]
    fn an_entry_names_the_spender_of_its_outpoint_or_none() {
        let spender = tx(1).compute_txid();
        let got = spenders_of(
            &[coin(1), coin(2)],
            &[entry(coin(1), Some(spender)), entry(coin(2), None)],
        )
        .expect("a well-formed answer");
        assert_eq!(
            got,
            [Some(spender), None],
            "an entry without a spending txid is an outpoint that the mempool does not spend"
        );
    }

    #[test]
    fn an_entry_whose_spender_a_block_holds_names_no_mempool_spender() {
        let mut confirmed = entry(coin(1), Some(tx(1).compute_txid()));
        confirmed["blockhash"] = BlockHash::all_zeros().to_string().into();
        let got = spenders_of(&[coin(1)], &[confirmed]).expect("a well-formed answer");
        assert_eq!(
            got,
            [None],
            "a spender that the node reports in a block is not in its mempool"
        );
    }

    #[test]
    fn an_answer_of_another_length_fails_the_lookup() {
        assert!(
            spenders_of(&[coin(1), coin(2)], &[entry(coin(1), None)]).is_err(),
            "a missing entry is not an unspent outpoint"
        );
    }

    #[test]
    fn an_entry_about_another_outpoint_fails_the_lookup() {
        let spender = tx(1).compute_txid();
        assert!(
            spenders_of(&[coin(1)], &[entry(coin(2), Some(spender))]).is_err(),
            "a spender is not taken for an outpoint that the entry does not name"
        );
    }

    #[test]
    fn an_entry_with_a_malformed_spender_fails_the_lookup() {
        let mut malformed = entry(coin(1), None);
        malformed["spendingtxid"] = "not a txid".into();
        assert!(
            spenders_of(&[coin(1)], &[malformed]).is_err(),
            "a spender that does not parse is not an unspent outpoint"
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

    /// The lookup and the batched fetch against a node. The node names the mempool spender of an
    /// outpoint and none for an outpoint that nothing spends, and an id it does not have reads as
    /// a miss through the same wire path.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_node_answers_with_its_mempool_spenders_and_misses() {
        let node = node();
        let client = bitcoin_core_client(
            &node.rpc_url(),
            bitcoincore_rpc::Auth::CookieFile(node.params.cookie_file.clone()),
        )
        .expect("rpc client");
        let (first, second) = (pay(&client), pay(&client));
        let unknown = tx(1).compute_txid();

        let fetched = client
            .mempool_txs(&[first, second, unknown])
            .expect("the batch is answered");
        assert_eq!(
            fetched
                .iter()
                .map(|tx| tx.as_ref().map(Transaction::compute_txid))
                .collect::<Vec<_>>(),
            [Some(first), Some(second), None],
            "each slot answers its own id, and the unknown id is a miss"
        );

        let spent = fetched[0].as_ref().expect("the first payment").input[0].previous_output;
        let unspent = OutPoint::new(second, 0);
        assert_eq!(
            client
                .mempool_spenders(&[unspent, spent])
                .expect("the lookup is answered"),
            [None, Some(first)],
            "each entry answers its own outpoint, and nothing spends an output of the last payment"
        );

        let snapshot = wallet_mempool(
            &client,
            &MempoolQuery {
                scripts: Vec::new(),
                outpoints: vec![spent],
            },
            0,
        )
        .expect("a read");
        assert_eq!(
            snapshot.txids,
            HashSet::from([first]),
            "the read holds the spender of the outpoint it asked about and nothing else"
        );
    }

    /// Reads `node` with lookups and fetches of `batch` entries at most.
    fn read_in_batches(
        node: &ScriptedMempool,
        query: &MempoolQuery,
        batch: usize,
    ) -> Result<MempoolSnapshot, BitcoinCoreSyncError> {
        let batch = NonZeroUsize::new(batch).expect("a test batch is not empty");
        wallet_mempool_in_batches(node, query, 0, batch, batch)
    }

    #[test]
    fn a_spender_of_a_wallet_output_is_read() {
        let wallet = script(1);
        let spender = spend(&[coin(1)], &[&script(9)]);
        let node = ScriptedMempool::holding(&[&spender]);
        let (txids, txs) =
            unpack(wallet_mempool(&node, &query(&wallet, &[coin(1), coin(2)]), 42).expect("read"));
        assert_eq!(
            txids,
            ids(&[&spender]),
            "the read names the transaction that spends the wallet's output"
        );
        assert_eq!(
            txs,
            vec![(spender, 42)],
            "the transaction carries the time of the read"
        );
    }

    #[test]
    fn a_chain_of_unconfirmed_spends_is_followed_to_its_end() {
        let wallet = script(1);
        let first = spend(&[coin(1)], &[&script(9), &wallet]);
        let second = spend(&[output(&first, 1)], &[&wallet]);
        let node = ScriptedMempool::holding(&[&first, &second]);
        let snapshot = wallet_mempool(&node, &query(&wallet, &[coin(1)]), 0).expect("read");
        assert_eq!(
            snapshot.txids,
            ids(&[&first, &second]),
            "the spender of an output that the first spender pays the wallet is read too"
        );
        assert_eq!(
            node.lookups.borrow().as_slice(),
            [
                vec![coin(1)],
                vec![output(&first, 1)],
                vec![output(&second, 0)]
            ],
            "each round asks only about the wallet outputs that the round before found"
        );
    }

    /// A transfer spends an output of one wallet and pays the other, and the read follows what the
    /// other wallet does with it.
    #[test]
    fn a_payment_from_one_wallet_to_another_is_followed_across() {
        let (general, reserved) = (script(1), script(2));
        let transfer = spend(&[coin(1)], &[&reserved]);
        let onward = spend(&[output(&transfer, 0)], &[&script(9)]);
        let node = ScriptedMempool::holding(&[&transfer, &onward]);
        let query = MempoolQuery {
            scripts: vec![general, reserved],
            outpoints: vec![coin(1)],
        };
        let snapshot = wallet_mempool(&node, &query, 0).expect("read");
        assert_eq!(
            snapshot.txids,
            ids(&[&transfer, &onward]),
            "the read crosses from the wallet that pays into the wallet that is paid"
        );
    }

    #[test]
    fn a_payment_that_spends_no_wallet_output_is_not_read() {
        let wallet = script(1);
        let outside = spend(&[coin(7)], &[&wallet]);
        let node = ScriptedMempool::holding(&[&outside]);
        let snapshot = wallet_mempool(&node, &query(&wallet, &[coin(1)]), 0).expect("read");
        assert!(
            snapshot.txids.is_empty(),
            "nothing leads from the wallet's outpoints to a payment from outside"
        );
        assert!(
            node.fetches.borrow().is_empty(),
            "a lookup that names no spender fetches nothing"
        );
    }

    #[test]
    fn a_spender_that_left_before_its_fetch_is_left_out() {
        let wallet = script(1);
        let left = spend(&[coin(1)], &[&wallet]);
        let node = ScriptedMempool::playing(vec![vec![&left], vec![]]);
        let snapshot = wallet_mempool(&node, &query(&wallet, &[coin(1)]), 0).expect("read");
        assert!(
            snapshot.txids.is_empty(),
            "a transaction that the node no longer has is not live"
        );
        assert_eq!(
            node.lookups.borrow().as_slice(),
            [vec![coin(1)], vec![coin(1)]],
            "the outpoint that named the lost spender is asked about again"
        );
    }

    /// The lookup names a spender, and its replacement takes its place before the fetch. Without
    /// the replacement the output that both spend reads unspent.
    #[test]
    fn a_replaced_spender_gives_way_to_its_replacement() {
        let wallet = script(1);
        let replaced = spend(&[coin(1)], &[&wallet]);
        let replacement = spend(&[coin(1)], &[&wallet, &wallet]);
        let node = ScriptedMempool::playing(vec![vec![&replaced], vec![&replacement]]);
        let snapshot = wallet_mempool(&node, &query(&wallet, &[coin(1)]), 0).expect("read");
        assert_eq!(
            snapshot.txids,
            ids(&[&replacement]),
            "the second lookup of the outpoint brings in the replacement"
        );
        assert_eq!(
            node.fetches.borrow().as_slice(),
            [
                vec![replaced.compute_txid()],
                vec![replacement.compute_txid()]
            ],
            "the lost spender is fetched once"
        );
    }

    #[test]
    fn a_spender_of_several_outpoints_is_fetched_once() {
        let wallet = script(1);
        let first = spend(&[coin(1)], &[&wallet]);
        let both = spend(&[coin(2), output(&first, 0)], &[&script(9)]);
        let node = ScriptedMempool::holding(&[&first, &both]);
        let snapshot =
            wallet_mempool(&node, &query(&wallet, &[coin(1), coin(2)]), 0).expect("read");
        assert_eq!(
            snapshot.txids,
            ids(&[&first, &both]),
            "both spenders are read"
        );
        assert_eq!(
            node.fetches.borrow().as_slice(),
            [vec![first.compute_txid(), both.compute_txid()]],
            "a later round that names a fetched transaction again does not fetch it again"
        );
    }

    #[test]
    fn a_query_without_outpoints_asks_the_node_for_nothing() {
        let node = ScriptedMempool::holding(&[]);
        let snapshot = wallet_mempool(&node, &query(&script(1), &[]), 0).expect("read");
        assert!(snapshot.txids.is_empty(), "an empty wallet has no spenders");
        assert!(
            node.lookups.borrow().is_empty() && node.fetches.borrow().is_empty(),
            "a wallet without outputs costs no request"
        );
    }

    #[test]
    fn a_round_goes_out_in_batches_of_the_given_size() {
        let wallet = script(1);
        let coins: Vec<OutPoint> = (1..=5).map(coin).collect();
        let spenders: Vec<Transaction> = coins
            .iter()
            .map(|coin| spend(&[*coin], &[&script(9)]))
            .collect();
        let node = ScriptedMempool::holding(&spenders.iter().collect::<Vec<_>>());
        let snapshot = read_in_batches(&node, &query(&wallet, &coins), 2).expect("read");
        assert_eq!(
            snapshot.txids,
            ids(&spenders.iter().collect::<Vec<_>>()),
            "every spender is read"
        );
        assert_eq!(
            node.lookups
                .borrow()
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            [2, 2, 1],
            "the outpoints go out in full lookups and one remainder"
        );
        assert_eq!(
            node.fetches
                .borrow()
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            [2, 2, 1],
            "the spenders go out in full fetches and one remainder"
        );
    }

    #[test]
    fn a_round_of_full_batches_sends_no_empty_batch() {
        let wallet = script(1);
        let coins: Vec<OutPoint> = (1..=4).map(coin).collect();
        let spenders: Vec<Transaction> = coins
            .iter()
            .map(|coin| spend(&[*coin], &[&script(9)]))
            .collect();
        let node = ScriptedMempool::holding(&spenders.iter().collect::<Vec<_>>());
        read_in_batches(&node, &query(&wallet, &coins), 2).expect("read");
        assert_eq!(
            node.lookups.borrow().len(),
            2,
            "an exact multiple of the batch size sends no trailing empty lookup"
        );
        assert_eq!(
            node.fetches.borrow().len(),
            2,
            "an exact multiple of the batch size sends no trailing empty fetch"
        );
    }

    #[test]
    fn a_lookup_answered_short_fails_the_read() {
        let node = ScriptedMempool {
            short_lookup: true,
            ..ScriptedMempool::holding(&[])
        };
        assert!(
            matches!(
                wallet_mempool(&node, &query(&script(1), &[coin(1), coin(2)]), 0),
                Err(BitcoinCoreSyncError::BatchShape {
                    asked: 2,
                    answered: 1
                })
            ),
            "a lookup with an entry missing does not say which outpoint is unspent"
        );
    }

    #[test]
    fn a_fetch_answered_short_fails_the_read() {
        let (a, b) = (
            spend(&[coin(1)], &[&script(9)]),
            spend(&[coin(2)], &[&script(9)]),
        );
        let node = ScriptedMempool {
            short_fetch: true,
            ..ScriptedMempool::holding(&[&a, &b])
        };
        assert!(
            matches!(
                wallet_mempool(&node, &query(&script(1), &[coin(1), coin(2)]), 0),
                Err(BitcoinCoreSyncError::BatchShape {
                    asked: 2,
                    answered: 1
                })
            ),
            "a fetch with a slot missing does not say which transaction is gone"
        );
    }

    #[test]
    fn a_failed_lookup_fails_the_read() {
        let node = ScriptedMempool {
            fail_lookup: true,
            ..ScriptedMempool::holding(&[])
        };
        assert!(
            wallet_mempool(&node, &query(&script(1), &[coin(1)]), 0).is_err(),
            "an RPC failure is not an unspent outpoint"
        );
    }

    #[test]
    fn a_failed_fetch_fails_the_read() {
        let spender = spend(&[coin(1)], &[&script(9)]);
        let node = ScriptedMempool {
            fail_fetch: true,
            ..ScriptedMempool::holding(&[&spender])
        };
        assert!(
            wallet_mempool(&node, &query(&script(1), &[coin(1)]), 0).is_err(),
            "an RPC failure is not a missing transaction"
        );
    }

    #[test]
    fn spenders_that_keep_leaving_fail_the_read() {
        let spender = spend(&[coin(1)], &[&script(9)]);
        let node = ScriptedMempool::playing(
            (0..MAX_MEMPOOL_ROUNDS)
                .flat_map(|_| [vec![&spender], vec![]])
                .chain([vec![&spender]])
                .collect(),
        );
        assert!(
            matches!(
                wallet_mempool(&node, &query(&script(1), &[coin(1)]), 0),
                Err(BitcoinCoreSyncError::MempoolUnsettled)
            ),
            "a read that never settles fails instead of reading the outpoint as unspent"
        );
    }

    #[test]
    fn a_read_that_ends_at_the_tip_it_was_asked_for_stands() {
        let spender = spend(&[coin(1)], &[&script(9)]);
        let node = ScriptedMempool {
            tip: 7,
            ..ScriptedMempool::holding(&[&spender])
        };
        let snapshot = mempool_at_tip(&node, block_hash(7), &query(&script(1), &[coin(1)]), 0)
            .expect("read")
            .expect("the tip did not move");
        assert_eq!(
            snapshot.txids,
            ids(&[&spender]),
            "the snapshot is the mempool at that tip"
        );
    }

    #[test]
    fn a_read_that_ends_at_another_tip_is_dropped() {
        let spender = spend(&[coin(1)], &[&script(9)]);
        let node = ScriptedMempool {
            tip: 8,
            ..ScriptedMempool::holding(&[&spender])
        };
        assert!(
            mempool_at_tip(&node, block_hash(7), &query(&script(1), &[coin(1)]), 0)
                .expect("read")
                .is_none(),
            "a mempool read across a block describes neither tip"
        );
    }
}
