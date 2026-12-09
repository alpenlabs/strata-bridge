//! Mosaic Client
//!
//! JSON-RPC client for interacting with a mosaic instance. Handles tableset
//! lifecycle (setup, deposit, withdrawal), background polling of watched
//! deposits, and event broadcasting.
//!
//! The client is generic over a [`MosaicIdResolver`] which resolves
//! bridge-native identifiers (`OperatorIdx`, `GameIndex`) to mosaic-native
//! ones (`PeerId`, `GameId`). All mosaic-specific input derivation
//! (setup inputs, deposit inputs, withdrawal inputs) is handled internally.
//!
//! # Usage
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! let client = MosaicClient::builder(rpc_client, provider, pov_idx)
//!     .retry_delay(Duration::from_secs(3))
//!     .max_retries(10)
//!     .poll_interval(Duration::from_secs(10))
//!     .build();
//!
//! // Setup a tableset for an operator.
//! client.ensure_mosaic_setup(operator_idx, Role::Garbler).await?;
//!
//! // Initialize a deposit.
//! client.init_garbler_deposit(operator_idx, deposit_idx, sighashes, adaptor_pk).await?;
//!
//! // Subscribe to events and spawn the background poller.
//! let mut events = client.subscribe_events().await;
//! tokio::spawn(client.clone().poll_watched_deposits());
//! ```

use std::{collections::HashMap, sync::Arc, time::Duration};

use algebra::retry::{Strategy, retry_with};
use mosaic_rpc_api::MosaicRpcClient;
use mosaic_rpc_types::{RpcTablesetId, RpcTablesetStatus};
use strata_bridge_primitives::types::{GameIndex, OperatorIdx};
use strata_mosaic_client_api::{MosaicError, MosaicEvent, types::*};
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{debug, error, info};

use crate::util::{DEFAULT_INSTANCE, to_cac_role};

mod client;
mod resolver;
mod task;
pub(crate) mod util;

pub use resolver::*;

type WatchDepositKey = (RpcTablesetId, OperatorIdx, GameIndex);

const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(2);
const DEFAULT_MAX_RETRIES: usize = 5;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Client for interacting with a mosaic instance over JSON-RPC.
///
/// Manages tableset lifecycle, deposit watching, and event broadcasting
/// to subscribed listeners.
#[derive(Debug, Clone)]
pub struct MosaicClient<R: MosaicRpcClient, P: MosaicIdResolver> {
    // rpc client connection to mosaic
    rpc: Arc<R>,
    // resolve operator related data
    provider: P,
    // this operator's own index (point-of-view)
    pov_idx: OperatorIdx,
    // cache of known tableset ids
    tablesets: Arc<RwLock<HashMap<(Role, OperatorIdx), RpcTablesetId>>>,
    // deposits pending adaptor verification watched in background
    watched_deposits: Arc<Mutex<HashMap<WatchDepositKey, usize>>>,
    // channels to send [`MosaicEvent`] from watched deposits
    subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<MosaicEvent>>>>,
    // delay between retries for network errors and some protocol errors.
    retry_delay: Duration,
    // max number of retries
    max_retries: usize,
    // deposit watch task poll interval
    poll_interval: Duration,
}

/// Builder for [`MosaicClient`].
#[derive(Debug)]
pub struct MosaicClientBuilder<R: MosaicRpcClient, Provider: MosaicIdResolver> {
    rpc: Arc<R>,
    provider: Provider,
    pov_idx: OperatorIdx,
    retry_delay: Duration,
    max_retries: usize,
    poll_interval: Duration,
}

impl<R: MosaicRpcClient, P: MosaicIdResolver> MosaicClientBuilder<R, P> {
    /// Create a new builder with the required RPC client and ID provider.
    pub const fn new(client: Arc<R>, provider: P, pov_idx: OperatorIdx) -> Self {
        Self {
            rpc: client,
            provider,
            pov_idx,
            retry_delay: DEFAULT_RETRY_DELAY,
            max_retries: DEFAULT_MAX_RETRIES,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    /// Set the delay between retries for network and protocol errors.
    pub const fn retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Set the maximum number of retries.
    pub const fn max_retries(mut self, max: usize) -> Self {
        self.max_retries = max;
        self
    }

    /// Set the poll interval for watched deposits.
    pub const fn poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Build the [`MosaicClient`].
    pub fn build(self) -> MosaicClient<R, P> {
        MosaicClient {
            rpc: self.rpc,
            provider: self.provider,
            pov_idx: self.pov_idx,
            subscribers: Arc::new(Mutex::new(Vec::new())),
            tablesets: Arc::new(RwLock::new(HashMap::new())),
            watched_deposits: Arc::new(Mutex::new(HashMap::new())),
            retry_delay: self.retry_delay,
            max_retries: self.max_retries,
            poll_interval: self.poll_interval,
        }
    }
}

impl<R: MosaicRpcClient + Send + Sync + 'static, P: MosaicIdResolver> MosaicClient<R, P> {
    /// Create a [`MosaicClientBuilder`].
    pub const fn builder(
        client: Arc<R>,
        provider: P,
        pov_idx: OperatorIdx,
    ) -> MosaicClientBuilder<R, P> {
        MosaicClientBuilder::new(client, provider, pov_idx)
    }

    async fn emit(&self, evt: MosaicEvent) {
        self.subscribers
            .lock()
            .await
            .retain(|subscriber| subscriber.send(evt).is_ok());
    }

    async fn get_tableset_id(
        &self,
        role: Role,
        operator_idx: OperatorIdx,
    ) -> Result<RpcTablesetId, MosaicError> {
        // First check from cache
        if let Some(tableset_id) = self
            .tablesets
            .read()
            .await
            .get(&(role, operator_idx))
            .cloned()
        {
            return Ok(tableset_id);
        };

        let peer_id = self.provider.resolve_peer_id(operator_idx).await?;
        let rpc = self.rpc.clone();
        let tableset_id = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            let rpc_peer_id = peer_id.into();
            async move {
                rpc.get_tableset_id(to_cac_role(role), rpc_peer_id, DEFAULT_INSTANCE.into())
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?;

        // Cache tableset ids for future calls
        self.tablesets
            .write()
            .await
            .insert((role, operator_idx), tableset_id);

        Ok(tableset_id)
    }

    fn default_retry_strategy<T: Send + Sync + 'static>(&self) -> Strategy<T> {
        Strategy::fixed_delay(self.retry_delay).with_max_retries(self.max_retries)
    }

    async fn read_tableset_status(
        &self,
        tableset_id: RpcTablesetId,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<RpcTablesetStatus, MosaicError> {
        let rpc = self.rpc.clone();
        retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_tableset_status(tableset_id)
                    .await
                    .map_err(MosaicError::rpc_error)
                    .and_then(|maybe_status| {
                        maybe_status.ok_or_else(|| MosaicError::SetupMissing(operator_idx, role))
                    })
            }
        })
        .await
    }

    async fn read_completed_adaptor_sigs(
        &self,
        tableset_id: RpcTablesetId,
    ) -> Result<CompletedSignatures, MosaicError> {
        let rpc = self.rpc.clone();
        let completed_sigs = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_completed_adaptor_sigs(tableset_id)
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?
        .into();

        Ok(completed_sigs)
    }

    /// Performs a read-only Mosaic RPC health check.
    pub async fn health_check(&self) -> Result<(), MosaicError> {
        let rpc = self.rpc.clone();
        retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.list_tableset_ids()
                    .await
                    .map(|_| ())
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await
    }

    /// Polls `get_tableset_status` until the tableset is `Consumed`, checking the game
    /// index at each step when one is expected. Returns the `success` flag from the
    /// `Consumed` variant.
    //
    // TODO: <https://alpenlabs.atlassian.net/browse/STR-3754>
    // the Contest/Consumed `deposit` field will become a raw `game_index: u32`.
    async fn poll_until_consumed(
        &self,
        tableset_id: RpcTablesetId,
        operator_idx: OperatorIdx,
        role: Role,
        expected_game_index: Option<GameIndex>,
    ) -> Result<bool, MosaicError> {
        loop {
            let status = self
                .read_tableset_status(tableset_id, operator_idx, role)
                .await?;

            match status {
                RpcTablesetStatus::Incomplete { details } => {
                    error!(%details, "unexpected deposit state");
                    debug_assert!(
                        false,
                        "mosaic deposit sm cannot be in incomplete state at this point"
                    );
                    return Err(MosaicError::UnexpectedDepositState(details));
                }
                RpcTablesetStatus::SetupComplete => {
                    debug!("waiting for transition from SetupComplete");
                    tokio::time::sleep(self.retry_delay).await;
                    continue;
                }
                RpcTablesetStatus::Contest {
                    deposit: game_index,
                } => {
                    let actual_game_index = game_index.into_game_index();
                    if let Some(expected_game_index) =
                        expected_game_index.filter(|expected| *expected != actual_game_index)
                    {
                        error!(
                            expected = %expected_game_index,
                            actual = %actual_game_index,
                            "unexpected game_index being contested"
                        );
                        return Err(MosaicError::UnexpectedDepositContest {
                            expected: expected_game_index.to_string(),
                            actual: actual_game_index.to_string(),
                        });
                    }
                    debug!("waiting for transition from Contest");
                    tokio::time::sleep(self.retry_delay).await;
                    continue;
                }
                RpcTablesetStatus::Consumed {
                    deposit: game_index,
                    success,
                } => {
                    let actual_game_index = game_index.into_game_index();
                    if let Some(expected_game_index) =
                        expected_game_index.filter(|expected| *expected != actual_game_index)
                    {
                        error!(
                            expected = %expected_game_index,
                            actual = %actual_game_index,
                            "unexpected game_index consumed"
                        );
                        return Err(MosaicError::UnexpectedDepositContest {
                            expected: expected_game_index.to_string(),
                            actual: actual_game_index.to_string(),
                        });
                    }
                    info!("setup consumed; signed adaptors should be ready");
                    return Ok(success);
                }
                RpcTablesetStatus::Aborted { reason } => {
                    error!(%reason, "setup aborted");
                    return Err(MosaicError::Aborted(reason));
                }
            }
        }
    }
}
