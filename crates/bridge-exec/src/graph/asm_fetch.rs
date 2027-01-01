//! ASM RPC calls that fetch the inputs of the bridge proof and of the counterproof.

use std::future::Future;

use algebra::retry::retry_with;
use bitcoin::BlockHash;
use bitcoind_async_client::traits::Reader;
use jsonrpsee::core::ClientError;
use strata_bridge_primitives::types::BitcoinBlockHeight;
use strata_btc_types::L1BlockIdBitcoinExt;
use strata_identifiers::L1BlockCommitment;
use thiserror::Error;
use tokio::time::timeout;

use crate::{config::AsmFetchConfig, errors::ExecutorError};

/// Why an ASM RPC call returned no proof input.
#[derive(Debug, Error)]
pub(super) enum AsmFetchError {
    /// The call failed.
    #[error("{0}")]
    Rpc(#[from] ClientError),

    /// The ASM did not answer within [`AsmFetchConfig::request_timeout`].
    #[error("request timed out")]
    Timeout,

    /// The ASM has no value at the anchor block yet.
    #[error("not available yet")]
    Unavailable,
}

impl AsmFetchError {
    /// Whether the same call can succeed a moment later: the ASM was unreachable, or it has not
    /// caught up with the anchor block. An error that the ASM itself returns is its answer.
    const fn is_transient(&self) -> bool {
        match self {
            Self::Timeout | Self::Unavailable => true,
            Self::Rpc(error) => matches!(
                error,
                ClientError::Transport(_)
                    | ClientError::RequestTimeout
                    | ClientError::RestartNeeded(_)
            ),
        }
    }
}

/// Makes the RPC call `fetch`, named `call`, on `client`. Each attempt is bounded by
/// [`AsmFetchConfig::request_timeout`], and a transient failure is retried per
/// [`AsmFetchConfig::retry`].
pub(super) async fn fetch_with_retry<C, T, Fut>(
    client: &C,
    cfg: &AsmFetchConfig,
    call: &'static str,
    fetch: impl Fn(C) -> Fut + Send + 'static,
) -> Result<T, AsmFetchError>
where
    C: Clone + Send + 'static,
    T: Send + 'static,
    Fut: Future<Output = Result<T, AsmFetchError>> + Send + 'static,
{
    let client = client.clone();
    let request_timeout = cfg.request_timeout;
    retry_with(
        cfg.retry
            .strategy(call, |error: &AsmFetchError| error.is_transient()),
        move || {
            let attempt = fetch(client.clone());
            async move {
                timeout(request_timeout, attempt)
                    .await
                    .unwrap_or(Err(AsmFetchError::Timeout))
            }
        },
    )
    .await
}

/// Checks that the `anchor` of a Moho proof is at or above `min_height` and on the chain of our own
/// `bitcoind`, and returns its block hash.
pub(super) async fn verify_moho_anchor(
    bitcoind: &impl Reader,
    anchor: &L1BlockCommitment,
    min_height: BitcoinBlockHeight,
) -> Result<BlockHash, ExecutorError> {
    let height = BitcoinBlockHeight::from(anchor.height());
    let anchor_hash = anchor.blkid().to_block_hash();
    if height < min_height {
        return Err(ExecutorError::AsmRpcErr(format!(
            "moho proof anchor {anchor_hash} at height {height} is below the requested height {min_height}"
        )));
    }

    let canonical_hash = bitcoind.get_block_hash(height).await?;
    if anchor_hash != canonical_hash {
        return Err(ExecutorError::AsmRpcErr(format!(
            "moho proof anchor {anchor_hash} at height {height} is not on our chain, which has {canonical_hash}"
        )));
    }

    Ok(anchor_hash)
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use bitcoin::hashes::Hash;
    use bitcoind_async_client::{Auth, Client as BitcoinClient};
    use corepc_node::Node;
    use jsonrpsee::types::ErrorObject;
    use strata_identifiers::{Buf32, L1BlockId};

    use super::*;
    use crate::retry::ProofRetryConfig;

    const CFG: AsmFetchConfig = AsmFetchConfig {
        request_timeout: Duration::from_millis(50),
        retry: ProofRetryConfig {
            max_retries: 2,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            multiplier: 2,
        },
    };

    /// Runs [`fetch_with_retry`] over `answers`, one per attempt, and returns the result with the
    /// number of attempts made.
    async fn fetch_scripted(
        answers: Vec<Result<u8, AsmFetchError>>,
    ) -> (Result<u8, AsmFetchError>, usize) {
        let answers = Arc::new(Mutex::new(answers.into_iter()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let result = fetch_with_retry(&attempts, &CFG, "scripted", move |attempts| {
            attempts.fetch_add(1, Ordering::SeqCst);
            let answer = answers.lock().unwrap().next().expect("a scripted answer");
            async move { answer }
        })
        .await;
        (result, attempts.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn asm_fetch_retries_until_the_value_is_available() {
        let (result, attempts) = fetch_scripted(vec![
            Err(ClientError::RequestTimeout.into()),
            Err(AsmFetchError::Unavailable),
            Ok(7),
        ])
        .await;

        assert!(matches!(result, Ok(7)), "{result:?}");
        assert_eq!(attempts, 3);
    }

    #[tokio::test]
    async fn asm_fetch_gives_up_after_the_retry_budget() {
        let (result, attempts) = fetch_scripted(vec![
            Err(AsmFetchError::Unavailable),
            Err(AsmFetchError::Unavailable),
            Err(AsmFetchError::Unavailable),
        ])
        .await;

        assert!(matches!(result, Err(AsmFetchError::Unavailable)));
        assert_eq!(attempts, CFG.retry.max_retries + 1);
    }

    #[tokio::test]
    async fn asm_fetch_times_out_an_attempt_and_retries_it() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let result = fetch_with_retry(&attempts, &CFG, "hanging", |attempts| async move {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                std::future::pending::<()>().await;
            }
            Ok(7)
        })
        .await;

        assert!(matches!(result, Ok(7)), "{result:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn asm_fetch_does_not_retry_an_error_the_asm_returns() {
        let rejected = ErrorObject::owned(-32000, "leaf not in the container", None::<()>);
        let (result, attempts) =
            fetch_scripted(vec![Err(ClientError::Call(rejected).into())]).await;

        assert!(matches!(
            result,
            Err(AsmFetchError::Rpc(ClientError::Call(_)))
        ));
        assert_eq!(attempts, 1);
    }

    /// Starts a regtest node with three blocks on top of genesis.
    fn setup_chain() -> (Node, BitcoinClient) {
        let bitcoind = Node::new("bitcoind").expect("bitcoind starts");
        let cookie = bitcoind
            .params
            .get_cookie_values()
            .expect("cookie file reads")
            .expect("cookie file holds credentials");
        let client = BitcoinClient::new(
            bitcoind.rpc_url(),
            Auth::UserPass(cookie.user, cookie.password),
            None,
            None,
            None,
        )
        .expect("rpc client");
        let miner = bitcoind.client.new_address().expect("miner");
        bitcoind
            .client
            .generate_to_address(3, &miner)
            .expect("blocks");
        (bitcoind, client)
    }

    fn anchor(height: u32, hash: BlockHash) -> L1BlockCommitment {
        L1BlockCommitment::new(height, L1BlockId::from(Buf32(hash.to_byte_array())))
    }

    #[tokio::test]
    async fn moho_anchor_on_our_chain_is_accepted() {
        let (_bitcoind, client) = setup_chain();
        let hash = client.get_block_hash(2).await.expect("block 2");

        for min_height in [1, 2] {
            let verified = verify_moho_anchor(&client, &anchor(2, hash), min_height)
                .await
                .expect("the anchor covers the height");
            assert_eq!(verified, hash);
        }
    }

    #[tokio::test]
    async fn moho_anchor_below_the_requested_height_is_rejected() {
        let (_bitcoind, client) = setup_chain();
        let hash = client.get_block_hash(2).await.expect("block 2");

        let result = verify_moho_anchor(&client, &anchor(2, hash), 3).await;

        let Err(ExecutorError::AsmRpcErr(message)) = result else {
            panic!("expected an ASM RPC error, got {result:?}");
        };
        assert!(
            message.contains("below the requested height 3"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn moho_anchor_off_our_chain_is_rejected() {
        let (bitcoind, client) = setup_chain();
        let stale_hash = client.get_block_hash(3).await.expect("block 3");
        bitcoind
            .client
            .invalidate_block(stale_hash)
            .expect("block 3 is reorged out");
        let miner = bitcoind.client.new_address().expect("miner");
        bitcoind
            .client
            .generate_to_address(1, &miner)
            .expect("replacement block");
        let canonical_hash = client.get_block_hash(3).await.expect("new block 3");
        assert_ne!(stale_hash, canonical_hash);

        let result = verify_moho_anchor(&client, &anchor(3, stale_hash), 3).await;

        let Err(ExecutorError::AsmRpcErr(message)) = result else {
            panic!("expected an ASM RPC error, got {result:?}");
        };
        for part in [
            stale_hash.to_string(),
            canonical_hash.to_string(),
            "height 3".to_string(),
        ] {
            assert!(message.contains(&part), "{message}");
        }
    }
}
