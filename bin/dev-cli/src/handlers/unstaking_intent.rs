use std::{env::home_dir, time::Duration};

use anyhow::{bail, Context, Result};
use bitcoin::{
    hashes::{sha256, Hash},
    key::TapTweak,
};
use bitcoincore_rpc::RpcApi;
use bitcoind_async_client::{Auth, Client as AsyncClient};
use secp256k1::{schnorr, XOnlyPublicKey, SECP256K1};
use serde_json::json;
use strata_bridge_common::params::Params;
use strata_bridge_connectors::{prelude::UnstakingIntentWitness, Connector, ParentTx};
use strata_bridge_key_deriv::{Musig2Keys, PreimageIkm, WalletKeys};
use strata_bridge_primitives::{
    covenant::StakeKey, cpfp::ChildSpend, scripts::taproot::TaprootTweak,
};
use strata_bridge_rpc::traits::{
    StrataBridgeControlApiClient, StrataBridgeDaApiClient, StrataBridgeMonitoringApiClient,
};
use strata_bridge_tx_graph::{
    musig_functor::StakeFunctor,
    stake_graph::{StakeData, StakeGraph},
    transactions::PresignedTx,
};
use tracing::info;

use crate::{
    cli,
    handlers::{
        derive_keys,
        operator_package::{Package, WalletScan},
        rpc,
    },
};

const STAKE_TX_INDEX: u32 = 0;

/// Where the stores of the general wallet are by default, below the home directory.
const DEFAULT_WALLET_DIR: &str = ".dev-cli/wallets";

/// Bounds one request to the bitcoin node. The largest replies are a full block and a batch of
/// mempool transactions.
const WALLET_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Post an unstaking intent transaction for the given operator stake graph, or stop before the
/// broadcast in a dry run.
pub(crate) async fn handle_unstaking_intent(args: cli::UnstakingIntentArgs) -> Result<()> {
    let params = Params::from_path(&args.params)?;
    let selected_covenant = args.covenant();
    let operator_keys = derive_keys::derive_operator_keys(&args.seed, params.network)?;
    let preimage_ikm = PreimageIkm::derive(operator_keys.base_xpriv())
        .map_err(|e| anyhow::anyhow!("failed to derive stakechain preimage ikm: {}", e))?;
    let musig2_keys = Musig2Keys::derive(operator_keys.base_xpriv())
        .map_err(|e| anyhow::anyhow!("failed to derive musig2 keys: {}", e))?;

    let wallet_keys = WalletKeys::derive(operator_keys.base_xpriv())
        .map_err(|e| anyhow::anyhow!("failed to derive wallet keys: {}", e))?;

    let get_btc_client = || {
        rpc::get_btc_client_with_timeout(
            &args.btc_args.url,
            args.btc_args.user.clone(),
            args.btc_args.pass.clone(),
            WALLET_RPC_TIMEOUT,
        )
    };
    let btc_client = get_btc_client()?;
    let bridge_rpc_client = rpc::get_bridge_client(&args.bridge_node_url)?;

    if let Err(e) = btc_client.get_blockchain_info() {
        bail!(
            "unable to reach bitcoin node at {}: {}",
            args.btc_args.url,
            e
        );
    }

    if let Err(e) = bridge_rpc_client.get_uptime().await {
        bail!(
            "unable to reach bridge node at {}: {}",
            args.bridge_node_url,
            e
        );
    }

    let covenant = match selected_covenant {
        Some(covenant) => covenant,
        None => {
            bridge_rpc_client
                .get_current_covenant()
                .await
                .map_err(|e| anyhow::anyhow!("failed to fetch the current covenant: {}", e))?
                .ok_or_else(|| anyhow::anyhow!("bridge node has no current covenant"))?
                .covenant
        }
    };
    let stake_key = StakeKey::new(covenant, args.operator_idx);

    info!(%stake_key, "preparing unstaking intent");

    let stake_data = bridge_rpc_client
        .get_stake_data(stake_key)
        .await
        .map_err(|e| anyhow::anyhow!("failed to fetch stake data: {}", e))?;
    let stake_data = match stake_data {
        Some(data) => data,
        None => bail!("no stake data found for stake {}", stake_key),
    };
    if stake_data.context.operator_idx() != args.operator_idx {
        bail!(
            "stake data operator mismatch: requested {}, got {}",
            args.operator_idx,
            stake_data.context.operator_idx()
        );
    }
    info!(operator_idx = args.operator_idx, "fetched stake data");

    let agg_sigs = bridge_rpc_client
        .get_stake_aggregate_signatures(stake_key)
        .await
        .map_err(|e| anyhow::anyhow!("failed to fetch stake aggregate signatures: {}", e))?;
    let agg_sigs = match agg_sigs {
        Some(sigs) => sigs,
        None => bail!(
            "no aggregate stake signatures found for stake {}",
            stake_key
        ),
    };
    if agg_sigs.operator_idx != args.operator_idx {
        bail!(
            "stake aggregate signature operator mismatch: requested {}, got {}",
            args.operator_idx,
            agg_sigs.operator_idx
        );
    }
    info!(
        operator_idx = args.operator_idx,
        "fetched stake aggregate signatures"
    );

    let stake_funds = stake_data.setup.stake_funds;
    let preimage = preimage_ikm.derive_preimage(stake_funds.txid, stake_funds.vout, STAKE_TX_INDEX);
    let preimage_hash = sha256::Hash::hash(&preimage);
    if preimage_hash != stake_data.setup.unstaking_image {
        bail!(
            "derived preimage hash {} does not match stake data unstaking image {}",
            preimage_hash,
            stake_data.setup.unstaking_image
        );
    }
    info!(%stake_funds, %preimage_hash, "derived matching unstaking preimage");

    let setup = stake_data.setup;
    let stake_graph = StakeGraph::new(StakeData {
        protocol: stake_data.protocol,
        setup: setup.clone(),
    });
    let presigned = StakeFunctor::unpack(agg_sigs.signatures)
        .ok_or_else(|| anyhow::anyhow!("invalid aggregate signature count for stake graph"))?;
    verify_n_of_n_signatures(
        &stake_graph.unstaking_intent,
        &presigned.unstaking_intent,
        &setup.n_of_n_pubkey,
    )
    .context("verifying the aggregate signature of the unstaking intent")?;
    verify_n_of_n_signatures(
        &stake_graph.unstaking,
        &presigned.unstaking,
        &setup.n_of_n_pubkey,
    )
    .context("verifying the aggregate signatures of the unstaking transaction")?;
    let witness = UnstakingIntentWitness {
        n_of_n_signature: presigned.unstaking_intent[0],
        unstaking_preimage: preimage,
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "covenant": covenant,
            "setup": setup,
            "txids": {
                "unstaking_intent": stake_graph.unstaking_intent.as_ref().compute_txid(),
                "unstaking": stake_graph.unstaking.as_ref().compute_txid(),
            },
            "aggregate_signatures": presigned,
        }))?
    );

    let anchor_key = stake_graph.unstaking_intent.cpfp_connector().internal_key();
    if anchor_key != musig2_keys.pubkey() {
        bail!("the unstaking intent's anchor is keyed to {anchor_key}, not to the derived key");
    }
    let anchor = ChildSpend::keyed_anchor(stake_graph.unstaking_intent.cpfp_outpoint());
    let unstaking_intent_tx = stake_graph.unstaking_intent.finalize(&witness);
    let txid = unstaking_intent_tx.compute_txid();
    let package = Package::fund(
        get_btc_client()?,
        unstaking_intent_tx,
        anchor,
        &musig2_keys.keypair,
        &wallet_keys,
        WalletScan {
            network: params.network,
            wallet_dir: match args.wallet_dir {
                Some(dir) => dir,
                None => home_dir()
                    .context("there is no home directory; set --wallet-dir")?
                    .join(DEFAULT_WALLET_DIR),
            },
            from_height: args.wallet_scan_height.unwrap_or(params.genesis_height),
            bury_depth: params.protocol.bury_depth,
        },
    )
    .await?;
    package.check(&btc_client)?;

    if args.dry_run {
        info!(%txid, "the unstaking intent can be posted; nothing was broadcast");
        println!("{}", package.to_hex());
        return Ok(());
    }

    let broadcast_client = AsyncClient::new(
        args.btc_args.url.clone(),
        Auth::UserPass(args.btc_args.user.clone(), args.btc_args.pass.clone()),
        None,
        None,
        None,
    )
    .map_err(|e| anyhow::anyhow!("failed to create the broadcast client: {}", e))?;
    package
        .broadcast(broadcast_client, params.protocol.bury_depth)
        .await?;
    info!(
        operator_idx = args.operator_idx,
        %txid,
        "broadcast unstaking intent transaction"
    );

    Ok(())
}

/// Fails unless each of `signatures` signs the input of `tx` at its index for `n_of_n_pubkey`.
fn verify_n_of_n_signatures<const N_INPUTS: usize>(
    tx: &impl PresignedTx<N_INPUTS>,
    signatures: &[schnorr::Signature; N_INPUTS],
    n_of_n_pubkey: &XOnlyPublicKey,
) -> Result<()> {
    for (index, (info, signature)) in tx.signing_info().into_iter().zip(signatures).enumerate() {
        let key = match info.tweak {
            TaprootTweak::Script => *n_of_n_pubkey,
            TaprootTweak::Key { tweak } => n_of_n_pubkey
                .tap_tweak(SECP256K1, tweak)
                .0
                .to_x_only_public_key(),
            TaprootTweak::Bip328Key { .. } => bail!("input {index} takes a BIP-328 key"),
        };
        SECP256K1
            .verify_schnorr(signature, &info.sighash, &key)
            .with_context(|| format!("the signature does not sign input {index}"))?;
    }
    Ok(())
}
