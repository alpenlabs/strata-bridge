//! Static configuration common to all duty executors.

use std::{sync::Arc, time::Duration};

use bitcoin::{FeeRate, Network};

use crate::{fees::FeeQuoteMemo, retry::ProofRetryConfig};

/// The static configuration for the duty executors.
#[derive(Debug, Clone)]
pub struct ExecutionConfig {
    /// The Bitcoin network to operate on.
    pub network: Network,

    /// The number of blocks before the withdrawal fulfillment deadline after which the operator
    /// will not attempt to perform a fulfillment. This is a safety mechanism.
    pub min_withdrawal_fulfillment_window: u64,

    /// Maximum fee rate for broadcasting transactions. If the estimated fee rate exceeds this,
    /// the transaction will not be broadcast.
    pub maximum_fee_rate: FeeRate,

    /// The target number of claim-funding UTXOs to keep available in the reserved wallet for
    /// each claim-funding amount. When the pool of a graph's amount is exhausted, the duty
    /// dispatcher tops it back up to this size.
    pub funding_uxto_pool_size: usize,

    /// The number of blocks built on top of a transaction's block before it counts as
    /// [`TxStatus::Buried`](btc_tracker::event::TxStatus).
    pub bury_depth: u32,

    /// Fee quote memo that prices the wallet-funded duties through [`FeeQuoteMemo::duty_rate`]. A
    /// frozen quote fails the duty, which retries after the source recovers.
    pub fee_quotes: Arc<FeeQuoteMemo>,

    /// How each ASM RPC call that fetches an input of a bridge proof or of a counterproof is made.
    pub asm_fetch: AsmFetchConfig,

    /// Retries of the proving of a bridge proof or of a counterproof when a call to the prover
    /// network fails transiently. Proving that exhausts them fails the duty, which retries from
    /// scratch.
    pub proof_call_retry: ProofRetryConfig,
}

/// How an ASM RPC call that fetches a proof input is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsmFetchConfig {
    /// Time one attempt of the call may take.
    pub request_timeout: Duration,

    /// Retries of the call. A call that exhausts them fails the duty, which retries from scratch.
    pub retry: ProofRetryConfig,
}
