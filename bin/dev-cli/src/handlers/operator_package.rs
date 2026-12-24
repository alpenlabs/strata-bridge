//! Packages whose CPFP child the operator's general wallet funds. The wallet of the bitcoin node
//! takes no part.

use std::{
    collections::{BTreeSet, VecDeque},
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bitcoin::{
    consensus::encode::serialize_hex,
    key::TapTweak,
    sighash::{Prevouts, SighashCache},
    Block, FeeRate, Network, Psbt, TapSighashType, Transaction, TxOut, Witness,
};
use bitcoincore_rpc::{json::EstimateMode, Client, RpcApi};
use bitcoind_async_client::{
    error::ClientError,
    traits::{Broadcaster, Reader},
    Client as AsyncClient,
};
use btc_tracker::{
    client::{BlockFetcher, BtcNotifyClient},
    config::BtcNotifyConfig,
    cpfp::{BumpOutcome, CpfpBumper, CpfpStrategy, DeadlineClass, FirstBump},
    event::TxStatus,
    tx_driver::TxDriver,
};
use operator_wallet::{
    sync::Backend, BlockId, GeneralCustody, OperatorWallet, OperatorWalletConfig, ReplacedChild,
    SqliteStore, WalletKind,
};
use secp256k1::{Keypair, Message, SECP256K1};
use serde_json::{json, Value};
use strata_bridge_key_deriv::WalletKeys;
use strata_bridge_primitives::cpfp::ChildSpend;
use tracing::{info, warn};

use super::cpfp::{fee_paid, package_fee_rate};

/// The highest fee rate that a package pays.
const MAX_PACKAGE_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_unchecked(200);

/// The number of blocks within which a package should confirm.
const CONFIRMATION_TARGET_BLOCKS: u16 = 1;

/// How often the [`TxDriver`] looks at an unconfirmed package.
const BUMP_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The number of blocks between two saves of a wallet scan, which is the most that an interrupted
/// scan repeats.
const SCAN_SAVE_INTERVAL_BLOCKS: NonZeroU32 =
    NonZeroU32::new(100).expect("the save interval must be non-zero");

/// How many times a wallet scan is retried after an error. With [`SCAN_RETRY_DELAY`] before each
/// retry, a scan waits about five minutes for a node that is out of reach.
const SCAN_RETRIES: u32 = 150;

/// The wait before each retry of a wallet scan. It does not grow, so a scan resumes as soon as the
/// node is back.
const SCAN_RETRY_DELAY: Duration = Duration::from_secs(2);

/// The reasons for which a node rejects a transaction whose only fault is its fee.
const FEE_REJECT_REASONS: [&str; 2] = ["min relay fee not met", "mempool min fee not met"];

/// Where the general wallet of an operator finds its funds.
pub(crate) struct WalletScan {
    /// The network of the bitcoin node.
    pub(crate) network: Network,
    /// The directory of the wallet stores. Each wallet has a directory of its own in it.
    pub(crate) wallet_dir: PathBuf,
    /// The first block to scan for a wallet without a store. Funds received below it stay
    /// invisible. A wallet with a store resumes from the last block that it scanned.
    pub(crate) from_height: u64,
    /// The depth at which the bridge treats a transaction as final.
    pub(crate) bury_depth: usize,
}

/// A signed parent and the signed child that pays its fee.
pub(crate) struct Package {
    /// The parent, then the child.
    txs: [Transaction; 2],
    strategy: CpfpStrategy,
}

impl Package {
    /// Attaches a child to `parent` that spends its keyed anchor `anchor` with `anchor_keypair`,
    /// and that confirmed outputs of the general wallet of `wallet_keys` fund.
    pub(crate) async fn fund(
        client: Client,
        parent: Transaction,
        anchor: ChildSpend,
        anchor_keypair: &Keypair,
        wallet_keys: &WalletKeys,
        scan: WalletScan,
    ) -> Result<Self> {
        let strategy = CpfpStrategy {
            spend: anchor,
            parent_fee: fee_paid(&client, &parent)?,
            deadline: DeadlineClass::NoDeadline,
            first_bump: FirstBump::AtPublish,
        };
        let fee_rate = next_block_fee_rate(&client)?;
        let general_address = wallet_keys.general_p2tr_address(scan.network);
        info!(%general_address, "scanning the general wallet");

        let mut wallet = open_wallet(Arc::new(client), wallet_keys, &scan).await?;
        wallet.sync().await.context("syncing the general wallet")?;
        let (funded, _inputs) = wallet
            .build_cpfp_child(
                &parent,
                strategy.parent_fee,
                &strategy.spend,
                fee_rate,
                MAX_PACKAGE_FEE_RATE,
                ReplacedChild::default(),
            )
            .with_context(|| {
                format!("funding the CPFP child from the general wallet {general_address}")
            })?;
        // No other transaction of this process selects from the wallet, so the lease can go.
        let (psbt, _lease) = funded.into_parts();
        let child = sign_child(psbt, &strategy.spend, anchor_keypair, &wallet_keys.general)?;
        info!(child_txid = %child.compute_txid(), %fee_rate, "funded the CPFP child");

        Ok(Self {
            txs: [parent, child],
            strategy,
        })
    }

    /// The transactions as a JSON array of hex strings, the parent first.
    pub(crate) fn to_hex(&self) -> Value {
        json!(self.txs.each_ref().map(serialize_hex))
    }

    /// Fails if the mempool of `client` finds a fault in the package other than the fee of the
    /// parent. Faults in the witness of a parent that pays no fee, and in its child, go unseen.
    pub(crate) fn check(&self, client: &Client) -> Result<()> {
        let verdicts: Vec<Value> = client
            .call("testmempoolaccept", &[self.to_hex()])
            .context("testing the package against the mempool")?;
        if verdicts.len() != self.txs.len() {
            bail!("the node did not judge the whole package: {verdicts:?}");
        }
        // The node judges each transaction by its own fee, so it always rejects a parent that pays
        // none.
        for verdict in &verdicts {
            let fault = ["package-error", "reject-reason"]
                .into_iter()
                .find_map(|field| verdict[field].as_str())
                .filter(|reason| !FEE_REJECT_REASONS.contains(reason));
            if let Some(reason) = fault {
                bail!("the mempool rejects {}: {reason}", verdict["txid"]);
            }
        }
        Ok(())
    }

    /// Submits the package to the node of `client`, and returns once the parent is in its mempool.
    pub(crate) async fn broadcast(self, client: AsyncClient, bury_depth: usize) -> Result<()> {
        let [parent, child] = self.txs;
        let tip = client
            .get_block_count()
            .await
            .context("reading the chain tip")?;
        // The outcome of the submission reports the mempool, so the driver needs no ZMQ endpoint.
        let config = BtcNotifyConfig::default().with_bury_depth(bury_depth);
        let notifications = BtcNotifyClient::new(&config, VecDeque::new())
            .connect(tip, NodeBlocks(client.clone()))
            .await
            .map_err(|e| anyhow!("starting the block notifications: {e}"))?;
        let bumper = Arc::new(SignedChild {
            client: client.clone(),
            child,
            failure: OnceLock::new(),
        });
        TxDriver::with_cpfp(notifications, client, bumper.clone(), BUMP_CHECK_INTERVAL)
            .await
            .drive_with_cpfp(parent, self.strategy, |status| *status != TxStatus::Unknown)
            .await
            // The error of the driver names the rejection of the parent alone, which is certain
            // for a parent that pays no fee.
            .map_err(|err| match bumper.failure.get() {
                Some(failure) => anyhow!("{failure}"),
                None => anyhow!(err).context("driving the package to the mempool"),
            })
    }
}

/// The fee rate that the node expects to confirm in the next block, and at least the rate that its
/// mempool takes. A node with no estimate leaves the latter.
fn next_block_fee_rate(client: &Client) -> Result<FeeRate> {
    let floor = package_fee_rate(client)?;
    let estimate = client
        .estimate_smart_fee(CONFIRMATION_TARGET_BLOCKS, Some(EstimateMode::Economical))
        .context("estimating the fee rate")?
        .fee_rate
        .map(|per_kvb| FeeRate::from_sat_per_kwu(per_kvb.to_sat().div_ceil(4)));
    Ok(estimate
        .map_or(floor, |estimate| estimate.max(floor))
        .min(MAX_PACKAGE_FEE_RATE))
}

/// Opens the wallet of `wallet_keys`, and creates its stores if there are none.
async fn open_wallet(
    client: Arc<Client>,
    wallet_keys: &WalletKeys,
    scan: &WalletScan,
) -> Result<OperatorWallet<SqliteStore>> {
    // A sync fetches the blocks above the checkpoint, so the checkpoint is the parent of the first
    // block to scan. Every fresh store already holds genesis, and an existing one ignores it.
    let checkpoint = match scan.from_height.saturating_sub(1) {
        0 => None,
        height => Some(BlockId {
            hash: client
                .get_block_hash(height)
                .with_context(|| format!("reading the block at height {height}"))?,
            height: u32::try_from(height).context("the scan height is not a block height")?,
        }),
    };
    // A store takes a single descriptor on a single network.
    let stores = scan
        .wallet_dir
        .join(scan.network.to_string())
        .join(wallet_keys.general_p2tr_address(scan.network).to_string());
    info!(stores = %stores.display(), "opening the wallet stores");
    let bury_depth = u32::try_from(scan.bury_depth).context("the bury depth overflows")?;
    OperatorWallet::load_or_create(
        GeneralCustody::SecretService {
            general_key: wallet_keys.general_pubkey(),
            store: SqliteStore::open_in_dir(&stores, WalletKind::General)?,
        },
        wallet_keys.reserved_pubkey(),
        OperatorWalletConfig::new(bury_depth, scan.network)
            .with_persist_every_blocks(SCAN_SAVE_INTERVAL_BLOCKS)
            .with_sync_policy(SCAN_RETRIES, 1, SCAN_RETRY_DELAY),
        Backend::BitcoinCore(client),
        SqliteStore::open_in_dir(&stores, WalletKind::Reserved)?,
        checkpoint,
        BTreeSet::new(),
    )
    .await
    .context("opening the general wallet")
}

/// Signs the anchor input of the child `psbt` with `anchor_keypair` and every other input with
/// `general_keypair`. Each is a key-path spend of a Taproot output with no script tree.
fn sign_child(
    mut psbt: Psbt,
    anchor: &ChildSpend,
    anchor_keypair: &Keypair,
    general_keypair: &Keypair,
) -> Result<Transaction> {
    let prevouts: Vec<TxOut> = psbt
        .iter_funding_utxos()
        .map(|utxo| utxo.cloned())
        .collect::<Result<_, _>>()
        .context("reading the prevouts of the child")?;
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    for (index, input) in psbt.inputs.iter_mut().enumerate() {
        let spends_anchor = psbt.unsigned_tx.input[index].previous_output == anchor.outpoint();
        let keypair = if spends_anchor {
            anchor_keypair
        } else {
            general_keypair
        };
        let sighash = cache
            .taproot_key_spend_signature_hash(
                index,
                &Prevouts::All(&prevouts),
                TapSighashType::Default,
            )
            .context("hashing an input of the child")?;
        let signature = keypair
            .tap_tweak(SECP256K1, None)
            .to_keypair()
            .sign_schnorr(Message::from(sighash));
        input.final_script_witness = Some(Witness::from_slice(&[signature.serialize()]));
    }
    // The child pays the fee of the whole package, so a limit on its own rate does not apply.
    psbt.extract_tx_with_fee_rate_limit(FeeRate::MAX)
        .context("finalizing the child")
}

/// Submits a parent with a child that is already signed. The child is never replaced.
struct SignedChild {
    client: AsyncClient,
    child: Transaction,
    /// Why the package did not go out.
    failure: OnceLock<String>,
}

impl SignedChild {
    /// Records why the package did not go out. The first reason stays.
    fn fail(&self, reason: String) -> BumpOutcome {
        self.failure.get_or_init(|| reason);
        BumpOutcome::Unbumpable
    }
}

#[async_trait]
impl CpfpBumper for SignedChild {
    type State = ();

    async fn bump(
        &self,
        parent: &Transaction,
        _strategy: &CpfpStrategy,
        _state: &mut (),
    ) -> BumpOutcome {
        let package = [parent.clone(), self.child.clone()];
        match self.client.submit_package(&package, None).await {
            Ok(response) if response.package_msg == "success" => BumpOutcome::Submitted,
            Ok(response) => self.fail(format!("the node refused the package: {response:?}")),
            // A lost answer does not mean that the node refused the package.
            Err(err) => {
                let txid = parent.compute_txid();
                match self.client.get_raw_transaction_verbosity_zero(&txid).await {
                    Ok(_) => {
                        warn!(%txid, %err, "the submission failed, but the node holds the parent");
                        BumpOutcome::ParentIsLive
                    }
                    Err(lookup) => self.fail(format!(
                        "submitting the package failed: {err}; looking up its parent {txid} \
                         failed: {lookup}"
                    )),
                }
            }
        }
    }
}

/// Reads blocks from the node for the [`BtcNotifyClient`].
struct NodeBlocks(AsyncClient);

#[async_trait]
impl BlockFetcher for NodeBlocks {
    type Error = ClientError;

    async fn fetch_block(&self, height: u64) -> Result<Block, ClientError> {
        self.0.get_block_at(height).await
    }
}
