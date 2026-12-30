//! Types for the RPC server.

use bitcoin::{Txid, XOnlyPublicKey};
use secp256k1::schnorr::Signature;
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::{
    covenant::CovenantId,
    types::{BitcoinBlockHeight, DepositIdx, GraphIdx, OperatorIdx},
};
use strata_bridge_sm::{graph::context::GraphSMCtx, stake::context::StakeSMCtx};
use strata_bridge_tx_graph::{
    game_graph::{DepositParams, SetupParams},
    stake_graph::{ProtocolParams as StakeProtocolParams, SetupParams as StakeSetupParams},
};

/// Enum representing the status of a bridge operator
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcOperatorStatus {
    /// Operator is online and ready to process transactions.
    Online,

    /// Operator is offline and not processing transactions.
    Offline,
    // TODO: <https://alpenlabs.atlassian.net/browse/STR-2704>
    // Add a `Faulty` status.
}

/// Represents a valid deposit status
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcDepositStatus {
    /// Deposit exists, but minting hasn't happened yet.
    InProgress,

    /// Deposit was not completed and can be reclaimed.
    Reclaimable {
        /// Reason the deposit was not completed.
        reason: String,
    },

    /// Deposit has been fully processed and minted.
    Complete {
        /// Transaction ID of the deposit transaction (DT).
        deposit_txid: Txid,
    },
}

/// Represents a valid withdrawal status
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcWithdrawalStatus {
    /// Withdrawal is assigned or being processed, and no fulfillment transaction is known yet.
    InProgress,

    /// Withdrawal has been fulfilled.
    Complete {
        /// Transaction ID of the operator's withdrawal fulfillment transaction.
        fulfillment_txid: Txid,
    },
}

/// Represents a valid reimbursement status
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcReimbursementStatus {
    /// No reimbursement claim has been observed for this deposit's assigned operator.
    NotStarted,

    /// Reimbursement claim has been observed and is still in a non-terminal game phase.
    InProgress {
        /// Transaction ID of the reimbursement claim transaction.
        claim_txid: Txid,

        /// Current non-terminal phase of the challenge-response game for this claim.
        phase: RpcClaimPhase,

        /// What blocked the payout, if it was blocked.
        payout_blocker: Option<RpcPayoutBlocker>,
    },

    /// Operator was slashed for this reimbursement claim.
    Slashed {
        /// Transaction ID of the slashed reimbursement claim transaction.
        claim_txid: Txid,

        /// Transaction ID of the contest transaction.
        contest_txid: Txid,

        /// Transaction ID of the slash transaction.
        slash_txid: Txid,
    },

    /// Reimbursement claim path was aborted before payout or slashing completed.
    Aborted {
        /// Transaction ID of the aborted reimbursement claim transaction.
        claim_txid: Txid,

        /// What blocked the payout, if it was blocked.
        payout_blocker: Option<RpcPayoutBlocker>,
    },

    /// Reimbursement claim completed and paid out.
    Complete {
        /// Transaction ID of the reimbursed claim transaction.
        claim_txid: Txid,

        /// Transaction ID of the reimbursement payout transaction.
        payout_txid: Txid,

        /// The payout path of the claim.
        payout_kind: RpcPayoutKind,
    },
}

/// The payout path for a reimbursement claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcPayoutKind {
    /// Payout through the uncontested claim path.
    Uncontested,
    /// Payout through the contested claim path.
    Contested,
}

/// Represents deposit transaction details
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcDepositInfo {
    /// Status of the deposit.
    pub status: RpcDepositStatus,

    /// Bridge deposit index.
    pub deposit_idx: DepositIdx,

    /// Transaction ID of the deposit request transaction (DRT).
    pub deposit_request_txid: Txid,
}

/// Represents a valid bridge duty status
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RpcBridgeDutyStatus {
    /// Deposit duty
    Deposit {
        /// Bridge deposit index.
        deposit_idx: DepositIdx,

        /// Transaction ID of the deposit request transaction (DRT).
        deposit_request_txid: Txid,
    },

    /// Withdrawal duty
    Withdrawal {
        /// Bridge deposit index.
        deposit_idx: DepositIdx,

        /// Assigned operator index.
        assigned_operator_idx: OperatorIdx,
    },
}

/// The information about a particular deposit associated with a withdrawal request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcPendingWithdrawalInfo {
    /// The index of the assigned operator.
    pub assigned_operator: OperatorIdx,

    /// The assigned operator's reimbursement claim, if active.
    pub assigned_claim: Option<RpcActiveClaim>,

    /// Claims from non-assigned operators (faulty by definition).
    pub competing_claims: Vec<RpcActiveClaim>,
}

/// A single active reimbursement process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcActiveClaim {
    /// The operator who made this claim.
    pub operator: OperatorIdx,

    /// The claim transaction ID.
    pub claim_txid: Txid,

    /// Whether this operator fulfilled the withdrawal before claiming.
    ///
    /// `false` means the claim is faulty regardless of who made it.
    pub fulfilled: bool,

    /// Current phase of this claim in the challenge-response game.
    pub phase: RpcClaimPhase,

    /// What blocked the payout, if it was blocked.
    pub payout_blocker: Option<RpcPayoutBlocker>,
}

/// Where an active claim sits in the challenge-response game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum RpcClaimPhase {
    /// Claim transaction confirmed on chain.
    Claimed,
    /// Contest transaction confirmed on chain.
    Contested {
        /// Transaction ID of the contest.
        contest_txid: Txid,
    },
    /// Operator's bridge proof posted on chain.
    BridgeProofPosted {
        /// Transaction ID of the contest.
        contest_txid: Txid,
        /// Transaction ID of the bridge proof.
        bridge_proof_txid: Txid,
    },
    /// Bridge proof timeout confirmed on chain.
    BridgeProofTimedout {
        /// Transaction ID of the contest.
        contest_txid: Txid,
        /// Transaction ID of the bridge proof timeout.
        bridge_proof_timeout_txid: Txid,
    },
    /// Counterproofs posted while responses remain unresolved.
    CounterProofPosted {
        /// Transaction ID of the contest.
        contest_txid: Txid,
        /// Transaction ID of the bridge proof, if one has been posted.
        bridge_proof_txid: Option<Txid>,
        /// The confirmed counterproofs, ordered by counterprover.
        counterproofs: Vec<RpcCounterproof>,
    },
    /// Every expected counterproof has been NACKed.
    AllNackd {
        /// Transaction ID of the contest.
        contest_txid: Txid,
        /// Transaction ID of the counterproof NACK that was confirmed last.
        final_nack_txid: Txid,
    },
    /// A counterproof ACK confirmed on chain.
    Acked {
        /// Transaction ID of the contest.
        contest_txid: Txid,
        /// Transaction ID of the counterproof ACK.
        counterproof_ack_txid: Txid,
    },
}

/// What blocked the payout of a reimbursement claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcPayoutBlocker {
    /// The classified payout-blocking paths.
    pub kind: RpcPayoutBlockerKind,

    /// Transaction ID of the spend that blocked the payout.
    pub txid: Txid,
}

/// A confirmed counterproof and the response to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcCounterproof {
    /// The operator who posted the counterproof.
    pub counterprover: OperatorIdx,

    /// Transaction ID of the counterproof.
    pub counterproof_txid: Txid,

    /// Transaction ID of the counterproof NACK, if one has been confirmed.
    pub nack_txid: Option<Txid>,
}

/// The classified paths that prevent a reimbursement payout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcPayoutBlockerKind {
    /// Admin payout connector was spent.
    Admin,
    /// Unstaking payout connector was spent.
    Unstaking,
    /// Both payout connectors were spent.
    AdminAndUnstaking,
}

/// Graph data needed to reconstruct a game graph for a graph instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcGraphData {
    /// Graph state machine context used for graph construction.
    pub context: GraphSMCtx,

    /// Non-protocol setup parameters required to construct the graph.
    pub setup: SetupParams,

    /// Deposit-time parameters required to construct the graph.
    pub deposit: DepositParams,
}

/// Aggregate signatures needed to finalize presigned graph transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcAggregateSignatures {
    /// Graph identifier for the claim.
    pub graph_idx: GraphIdx,

    /// Aggregate Schnorr signatures for the graph.
    pub signatures: Vec<Signature>,
}

/// Stake data needed to reconstruct an operator's stake graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcStakeData {
    /// Stake state machine context used for stake graph construction.
    pub context: StakeSMCtx,

    /// Protocol parameters used to construct the stake graph.
    pub protocol: StakeProtocolParams,

    /// Setup parameters required to construct the stake graph.
    pub setup: StakeSetupParams,
}

/// Aggregate signatures needed to finalize presigned transactions in the stake graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcStakeAggregateSignatures {
    /// Operator whose stake graph the signatures belong to.
    pub operator_idx: OperatorIdx,

    /// Aggregate Schnorr signatures for the stake graph.
    pub signatures: Vec<Signature>,
}

/// Lifecycle state of an operator's stake.
///
/// The variants mirror [`strata_bridge_sm::stake::state::StakeState`] but carry only the
/// information needed for external monitoring: the coarse phase label and, once available, the
/// unstaking transaction id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RpcStakeState {
    /// Initial state; no stake-related transactions have been produced yet.
    Created,

    /// Stake graph has been generated.
    StakeGraphGenerated,

    /// Unstaking musig2 nonces have been collected.
    UnstakingNoncesCollected,

    /// Unstaking musig2 partial signatures have been collected.
    UnstakingSigned,

    /// Stake transaction has been confirmed on-chain.
    Confirmed {
        /// Txid of the confirmed stake transaction.
        stake_txid: Txid,
    },

    /// Unstaking preimage has been revealed on-chain.
    PreimageRevealed,

    /// Unstaking transaction has been confirmed on-chain.
    Unstaked {
        /// Txid of the confirmed unstaking transaction.
        unstaking_txid: Txid,
    },

    /// Stake has been slashed by another operator.
    Slashed {
        /// Txid of the confirmed slash transaction.
        slash_txid: Txid,
    },
}

/// Per-operator stake status.
///
/// The [`RpcStakeState`] discriminator + fields are flattened into this struct, so a `Confirmed`
/// stake serialises as
/// `{"operator_idx": 0, "state": "confirmed", "stake_txid": "…"}` rather than nesting the state
/// under a sub-object. This keeps the JSON readable and easy to parse in consumers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcOperatorStakeInfo {
    /// Aggregate key of the covenant signing set whose stake is being reported.
    pub aggregate_pubkey: XOnlyPublicKey,
    /// The operator this stake belongs to.
    pub operator_idx: OperatorIdx,

    /// Current stake state.
    #[serde(flatten)]
    pub state: RpcStakeState,
}

/// The covenant that is current after the node's last processed block and whether it admits
/// deposits.
///
/// Deposits lock to [`CovenantId::aggregate_pubkey`]. A deposit request is also spendable by
/// that key, but its address commits to the depositor's recovery key, so callers derive it
/// themselves. A ready covenant does not guarantee that a request is still admitted when it is
/// later included in a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcCurrentCovenant {
    /// The last Bitcoin block reflected by this answer.
    pub processed_height: BitcoinBlockHeight,

    /// The covenant after that block.
    pub covenant: CovenantId,

    /// The covenant's members in ascending operator-index order.
    pub members: Vec<OperatorIdx>,

    /// Whether a deposit request addressed to the covenant would be admitted.
    pub admission: RpcCovenantAdmission,
}

/// Whether the current covenant admits new deposits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcCovenantAdmission {
    /// Every member holds a usable stake for the covenant.
    Ready {
        /// The covenant's aggregate key, which deposits lock to.
        aggregate_pubkey: XOnlyPublicKey,
    },

    /// Safe harbour is active, so no new deposits are admitted.
    SafeHarbour,

    /// The node's deposit cap is full, so it would register a new request without taking part in
    /// its deposit.
    DepositCapReached,

    /// Some members lack a usable stake for the covenant.
    Unready {
        /// Each member without a usable stake, in ascending operator-index order.
        shortfalls: Vec<RpcMemberShortfall>,
    },

    /// Some members' usable stakes were read at a different block than the membership.
    ///
    /// The node's view is still settling; ask again later.
    Unsettled {
        /// The members whose stakes are out of step, in ascending operator-index order.
        operators: Vec<OperatorIdx>,
    },
}

/// A member without a usable stake for the current covenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcMemberShortfall {
    /// The member.
    pub operator_idx: OperatorIdx,

    /// Why the member's stake cannot back new deposits.
    pub reason: RpcStakeShortfall,
}

/// Why a member's stake cannot back new deposits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcStakeShortfall {
    /// No stake exists for the member in this covenant.
    Missing,

    /// The stake transaction has not confirmed yet.
    Unconfirmed,

    /// The member has started unstaking, has unstaked, or has been slashed.
    Exited,

    /// The stake was set up for a different membership than the covenant's.
    MembershipMismatch,
}
