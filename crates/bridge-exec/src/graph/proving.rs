//! Proving with retries of the transient failures of the prover network.

use std::future::Future;

use algebra::retry::retry_with;
use strata_bridge_proof_common::{ProofError, prove};
use zkaleido::{ProofReceipt, ZkVmError, ZkVmExecutor, ZkVmHost, ZkVmInputBuilder, ZkVmProgram};

use crate::retry::ProofRetryConfig;

/// Whether the prover network failed a call that can succeed a moment later.
const fn is_transient(error: &ProofError) -> bool {
    matches!(error, ProofError::ZkVm(ZkVmError::NetworkRetryableError(_)))
}

/// Generates a proof for `P` using `host`, proving again per `retry` when a call to the
/// prover network fails transiently.
///
/// A host that proves locally makes no such call, so it proves once.
pub(super) async fn prove_with_retry<P, H>(
    input: P::Input,
    host: H,
    retry: &ProofRetryConfig,
) -> Result<ProofReceipt, ProofError>
where
    P: ZkVmProgram + 'static,
    P::Input: Clone + Send + 'static,
    P::Output: 'static,
    H: ZkVmHost + Clone + Send + Sync + 'static,
    for<'a> <H as ZkVmExecutor>::Input<'a>: ZkVmInputBuilder<'a>,
{
    retry_proving(retry, move || prove::<P, H>(input.clone(), host.clone())).await
}

/// Runs `prove`, and runs it again per `retry` each time it fails transiently.
async fn retry_proving<Fut>(
    retry: &ProofRetryConfig,
    prove: impl FnMut() -> Fut + Send + 'static,
) -> Result<ProofReceipt, ProofError>
where
    Fut: Future<Output = Result<ProofReceipt, ProofError>> + Send + 'static,
{
    retry_with(retry.strategy("prove", is_transient), prove).await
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

    use super::*;

    const RETRY: ProofRetryConfig = ProofRetryConfig {
        max_retries: 3,
        initial_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(2),
        multiplier: 2,
    };

    /// Runs [`retry_proving`] over a proving that fails with `first` and then with a
    /// non-transient error, and returns the number of times it proved.
    async fn provings_after(first: ZkVmError) -> usize {
        let provings = Arc::new(AtomicUsize::new(0));
        let first = Arc::new(Mutex::new(Some(first)));
        let counter = provings.clone();
        let result = retry_proving(&RETRY, move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let error = first
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| ZkVmError::ProofGenerationError("unexecutable".into()));
            async move { Err(ProofError::ZkVm(error)) }
        })
        .await;
        assert!(matches!(
            result,
            Err(ProofError::ZkVm(ZkVmError::ProofGenerationError(_)))
        ));
        provings.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn proves_again_after_a_transient_network_failure() {
        let network = ZkVmError::NetworkRetryableError("unavailable".into());
        assert_eq!(provings_after(network).await, 2);
    }

    #[tokio::test]
    async fn does_not_prove_again_after_a_proving_failure() {
        let failed = ZkVmError::ProofGenerationError("unexecutable".into());
        assert_eq!(provings_after(failed).await, 1);
    }

    #[test]
    fn only_a_retryable_network_error_is_transient() {
        let network = ZkVmError::NetworkRetryableError("unavailable".into());
        assert!(is_transient(&ProofError::ZkVm(network)));

        let failed = ZkVmError::ProofGenerationError("unexecutable".into());
        assert!(!is_transient(&ProofError::ZkVm(failed)));
        assert!(!is_transient(&ProofError::ZkVm(ZkVmError::ProofNotReady)));
    }
}
