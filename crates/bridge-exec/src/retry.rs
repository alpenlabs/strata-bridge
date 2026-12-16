//! Retry settings for the network calls made while preparing and generating a proof.

use std::{fmt::Display, time::Duration};

use algebra::retry::Strategy;
use serde::{Deserialize, Serialize};
use tracing::warn;

/// Bounded exponential backoff applied to a network call made while preparing or generating a
/// proof.
///
/// The budget is per call: a call that succeeds resets it for the next one. A call that exhausts it
/// fails the proof attempt, which the caller's own retry then repeats from scratch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofRetryConfig {
    /// Maximum number of retries of one call after its first attempt. Zero disables the retries.
    pub max_retries: usize,

    /// Delay before the first retry.
    pub initial_delay: Duration,

    /// Upper bound on the delay between two retries.
    pub max_delay: Duration,

    /// Factor by which the delay grows after each retry.
    pub multiplier: u64,
}

impl Default for ProofRetryConfig {
    /// Five retries that wait 1, 2, 4, 8 and 16 seconds, about half a minute per call.
    fn default() -> Self {
        Self {
            max_retries: 5,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            multiplier: 2,
        }
    }
}

impl ProofRetryConfig {
    /// The retry [`Strategy`] for the network call named `call`, which retries only the errors
    /// that `is_retryable` accepts.
    pub fn strategy<E>(&self, call: &'static str, is_retryable: fn(&E) -> bool) -> Strategy<E>
    where
        E: Display + Send + Sync + 'static,
    {
        Strategy::exponential_backoff(
            self.initial_delay,
            self.max_delay,
            self.multiplier as f64,
        )
        .with_max_retries(self.max_retries)
        .retry_if(is_retryable)
        .on_retry(move |error, attempt, delay| {
            warn!(call, %error, attempt, ?delay, "transient failure of a proof network call; retrying");
        })
    }
}
