//! Provides initialization of clients related to bitcoin chain interaction.

use std::{collections::VecDeque, time::Duration};

use algebra::retry::{Strategy, retry_with};
use anyhow::{anyhow, ensure};
use bitcoin::{Block, Network};
use bitcoind_async_client::{Auth, Client as BitcoinClient, error::ClientError, traits::Reader};
use btc_tracker::{
    client::{BlockFetcher, BtcNotifyClient, BtcNotifyHealthEvent, Connected},
    config::BtcNotifyConfig,
};

use crate::config::Config;

/// Initializes the Bitcoin RPC client using the provided configuration.
pub(in crate::mode) fn init_btc_rpc_client(config: &Config) -> anyhow::Result<BitcoinClient> {
    let auth = Auth::UserPass(
        config.btc_client.user.to_string(),
        config.btc_client.pass.to_string(),
    );

    BitcoinClient::new(
        config.btc_client.url.to_string(),
        auth,
        config.btc_client.retry_count.map(u16::from),
        config.btc_client.retry_interval,
        None,
    )
    .map_err(|e| anyhow!("could not create bitcoin rpc client due to {e:?}"))
}

/// Verifies that the connected Bitcoin node is on the network configured in bridge params.
pub(in crate::mode) async fn verify_btc_network(
    client: &BitcoinClient,
    configured: Network,
) -> anyhow::Result<()> {
    let connected = client
        .network()
        .await
        .map_err(|e| anyhow!("could not query bitcoin node network due to {e:?}"))?;
    ensure!(
        configured == connected,
        "bitcoin network mismatch: configured {configured}, connected node reports {connected}"
    );
    Ok(())
}

/// Initializes the ZMQ client for subscribing to Bitcoin (on-chain) events, starting from the
/// specified height.
pub(in crate::mode) async fn init_zmq_client(
    config: &Config,
    bury_depth: usize,
    start_height: u64,
    health_observer: impl Fn(BtcNotifyHealthEvent) + Send + Sync + 'static,
) -> anyhow::Result<BtcNotifyClient<Connected>> {
    // We have no awareness of what blocks are unburied at startup, so we start with an empty list.
    let unburied_blocks = VecDeque::new();
    let zmq_cfg = btc_notify_config(config, bury_depth);
    let zmq_client =
        BtcNotifyClient::new(&zmq_cfg, unburied_blocks).with_health_observer(health_observer);

    let btc_rpc_client = init_btc_rpc_client(config)?;
    zmq_client
        .connect(start_height, BtcFetcher(btc_rpc_client.clone()))
        .await
        .map_err(|e| anyhow!("zmq client could not connect to bitcoin node due to {e:?}"))
}

fn btc_notify_config(config: &Config, bury_depth: usize) -> BtcNotifyConfig {
    let mut zmq_cfg = BtcNotifyConfig::default().with_bury_depth(bury_depth);

    if let Some(conn) = &config.btc_zmq.hashblock_connection_string {
        zmq_cfg = zmq_cfg.with_hashblock_connection_string(conn);
    }

    if let Some(conn) = &config.btc_zmq.hashtx_connection_string {
        zmq_cfg = zmq_cfg.with_hashtx_connection_string(conn);
    }

    if let Some(conn) = &config.btc_zmq.rawblock_connection_string {
        zmq_cfg = zmq_cfg.with_rawblock_connection_string(conn);
    }

    if let Some(conn) = &config.btc_zmq.rawtx_connection_string {
        zmq_cfg = zmq_cfg.with_rawtx_connection_string(conn);
    }

    if let Some(conn) = &config.btc_zmq.sequence_connection_string {
        zmq_cfg = zmq_cfg.with_sequence_connection_string(conn);
    }

    if let Some(interval) = config.btc_zmq.heartbeat_interval {
        zmq_cfg = zmq_cfg.with_heartbeat_interval(interval);
    }

    zmq_cfg
}

#[derive(Debug)]
struct BtcFetcher(BitcoinClient);

#[async_trait::async_trait]
impl BlockFetcher for BtcFetcher {
    type Error = ClientError;

    async fn fetch_block(&self, height: u64) -> Result<Block, Self::Error> {
        // TODO: <https://alpenlabs.atlassian.net/browse/STR-2664>
        // Make these retry settings configurable.
        const MAX_RETRIES: usize = 10;
        const INITIAL_DELAY: Duration = Duration::from_secs(1);
        const MAX_DELAY: Duration = Duration::from_secs(60);
        const MULTIPLIER: f64 = 2.0;

        let retry_strategy = Strategy::exponential_backoff(INITIAL_DELAY, MAX_DELAY, MULTIPLIER)
            .with_max_retries(MAX_RETRIES);

        let client = self.0.clone();
        retry_with(retry_strategy, move || {
            let client = client.clone();
            async move { client.get_block_at(height).await }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_config;

    const BURY_DEPTH: usize = 6;

    #[test]
    fn unset_heartbeat_interval_keeps_the_tracker_default() {
        let zmq_cfg = btc_notify_config(&test_config(), BURY_DEPTH);

        assert_eq!(
            zmq_cfg.heartbeat_interval(),
            BtcNotifyConfig::default().heartbeat_interval(),
            "an unset interval must leave the tracker's default in place"
        );
    }

    #[test]
    fn configured_heartbeat_interval_reaches_the_tracker() {
        let interval = Duration::from_secs(5);
        let mut config = test_config();
        config.btc_zmq.heartbeat_interval = Some(interval);

        let zmq_cfg = btc_notify_config(&config, BURY_DEPTH);

        assert_eq!(
            zmq_cfg.heartbeat_interval(),
            interval,
            "a configured interval must be passed to the tracker"
        );
    }
}
