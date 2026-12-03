//! Error types for the bridge-exec executors.

use bitcoin::{Amount, FeeRate, OutPoint, Txid};
use foundationdb::FdbBindingError;
use strata_bridge_db::fdb::errors::LayerError;
use strata_bridge_primitives::types::GraphIdx;
use terrors::OneOf;
use thiserror::Error;

/// Errors that can occur during executor operations.
#[derive(Debug, Error)]
pub enum ExecutorError {
    /// Error from secret service requests.
    #[error("secret service error: {0:?}")]
    SecretServiceErr(#[from] secret_service_proto::v2::traits::ClientError),

    /// Error from tx driver while submitting/tracking transaction.
    #[error("transaction driver error: {0:?}")]
    TxDriverErr(#[from] btc_tracker::tx_driver::DriveErr),

    /// Our pubkey was not found in the MuSig2 params.
    #[error("our pubkey not in params")]
    OurPubKeyNotInParams,

    /// The partial signature we generated failed self-verification.
    #[error("partial signature self-verification failed")]
    SelfVerifyFailed,

    /// Missing required configuration.
    #[error("missing configuration: {0}")]
    MissingConfig(String),

    /// Wallet-related error.
    #[error("wallet error: {0}")]
    WalletErr(String),

    /// Failed to aggregate partial signatures into final Schnorr signature.
    #[error("signature aggregation failed: {0}")]
    SignatureAggregationFailed(String),

    /// Error from Bitcoin Core RPC.
    #[error("bitcoin rpc error: {0:?}")]
    BitcoinRpcErr(#[from] bitcoind_async_client::error::ClientError),

    /// The claim transaction already exists on chain.
    #[error("claim transaction {0} already exists on chain")]
    ClaimTxAlreadyOnChain(Txid),

    /// The operator's stake outpoint has already been spent on chain — the slash path that backs
    /// this graph is dead, so partial signatures must not be published.
    #[error("stake outpoint {0} already spent on chain")]
    StakeOutPointAlreadySpent(OutPoint),

    /// The claim funding outpoint is spent or unknown to the node.
    #[error("claim funding outpoint {0} is spent or unknown to the node")]
    ClaimFundingOutPointMissing(OutPoint),

    /// No claim-funding reservation is recorded for the graph.
    #[error("no claim funding reservation for graph {0}")]
    ClaimFundingReservationMissing(GraphIdx),

    /// The claim-funding reservation recorded for a graph does not hold the amount its claim
    /// needs.
    #[error("claim funding reservation {outpoint} holds {found}, but the claim needs {expected}")]
    ClaimFundingMismatch {
        /// The reserved outpoint.
        outpoint: OutPoint,
        /// The amount the reservation holds.
        found: Amount,
        /// The amount the graph's claim needs.
        expected: Amount,
    },

    /// Error interacting with the database.
    #[error("database error: {0:?}")]
    DatabaseErr(OneOf<(FdbBindingError, LayerError)>),

    /// Error interacting with the mosaic service.
    #[error("mosaic error: {0}")]
    MosaicErr(String),

    /// Error interacting with the ASM RPC.
    #[error("asm rpc error: {0}")]
    AsmRpcErr(String),

    /// A message could not be sent to peers.
    #[error("p2p error: {0}")]
    P2PErr(#[from] strata_bridge_p2p_service::DispatchError),

    /// Error generating a ZK proof.
    #[error("proof generation error: {0}")]
    ProofErr(#[from] strata_bridge_proof_common::ProofError),

    /// A transaction or its template violates a protocol invariant
    #[error("invalid transaction structure: {0}")]
    InvalidTxStructure(String),

    /// A transaction does not spend every wallet input that its lease holds.
    #[error("transaction {txid} does not spend the leased inputs {missing:?}")]
    LeasedInputsNotSpent {
        /// The transaction.
        txid: Txid,
        /// The leased outpoints that the transaction does not spend.
        missing: Vec<OutPoint>,
    },

    /// The fee rate estimated for a transaction exceeds the maximum allowed by the configuration.
    #[error("fee rate {fee_rate} exceeds maximum of {max}")]
    FeeRateTooHigh {
        /// The fee rate that was estimated for the transaction.
        fee_rate: FeeRate,
        /// The maximum fee rate allowed by the configuration.
        max: FeeRate,
    },

    /// The fee source holds no quote that can price a wallet-funded duty. The duty retries.
    #[error("no fee rate for this duty: {0}")]
    NoDutyFeeRate(#[from] crate::fees::NoDutyFeeRate),
}

impl From<OneOf<(FdbBindingError, LayerError)>> for ExecutorError {
    fn from(err: OneOf<(FdbBindingError, LayerError)>) -> Self {
        ExecutorError::DatabaseErr(err)
    }
}
