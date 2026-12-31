//! The events that are relevant to the Deposit State Machine.
//!
//! Depending upon the exact state that the state machine is in, these events will trigger
//! different transitions and emit duties that need to be performed and messages that need to be
//! propagated.

use bitcoin::Transaction;
use bitcoin_bosd::Descriptor;
use musig2::{PartialSignature, PubNonce};
use strata_bridge_p2p_types::NagRequestPayload;
use strata_bridge_primitives::types::{BitcoinBlockHeight, DepositIdx, OperatorIdx};

use crate::signals::GraphToDeposit;

/// Event signifying that the output of the deposit request was spent by the user instead of the
/// bridge covenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTakeBackEvent {
    /// The transaction that spends the deposit request.
    pub tx: Transaction,
}

/// Nonce received from an operator for the deposit transaction signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceReceivedEvent {
    /// The public nonce provided by the operator
    pub nonce: PubNonce,
    /// The index of the operator who provided the nonce
    pub operator_idx: OperatorIdx,
}

/// Partial signature received from an operator for the deposit transaction signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialReceivedEvent {
    /// The partial signature provided by the operator
    pub partial_sig: PartialSignature,
    /// The index of the operator who provided the partial signature
    pub operator_idx: OperatorIdx,
}

/// Event notifying that the deposit has been confirmed on-chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositConfirmedEvent {
    /// The deposit transaction that has been confirmed on-chain.
    pub deposit_transaction: Transaction,
}

/// Event notifying that the withdrawal request has been assigned to some operator for fulfillment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalAssignedEvent {
    /// The index of the operator assigned to serve the withdrawal request.
    pub assignee: OperatorIdx,
    /// The block height until which the assignment is valid.
    pub deadline: BitcoinBlockHeight,
    /// The user's descriptor where funds are to be sent by the operator.
    pub recipient_desc: Descriptor,
}

/// Event notifying that the fulfillment transaction has been confirmed on-chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FulfillmentConfirmedEvent {
    /// The fulfillment transaction that has been confirmed on-chain
    pub fulfillment_transaction: Transaction,
    /// The block height at which the fulfillment transaction was confirmed.
    pub fulfillment_height: BitcoinBlockHeight,
}

/// Event notifying that the output descriptor of the operator for the cooperative payout has been
/// received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutDescriptorReceivedEvent {
    /// The operator who sent the payout descriptor.
    pub operator_idx: OperatorIdx,
    /// The output descriptor of the operator where the funds for the cooperative payout are to
    /// be received.
    pub operator_desc: Descriptor,
}

/// Event notifying that a pubnonce from some operator for the cooperative payout transaction has
/// been received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutNonceReceivedEvent {
    /// The pubnonce for the cooperative payout transaction that was received.
    pub payout_nonce: PubNonce,
    /// The operator who sent the pubnonce.
    pub operator_idx: OperatorIdx,
}

/// Event notifying that a partial signature from some operator for the cooperative payout
/// transaction has been received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutPartialReceivedEvent {
    /// The partial signature for the cooperative payout transaction that was received.
    pub partial_signature: PartialSignature,
    /// The operator who sent the partial signature.
    pub operator_idx: OperatorIdx,
}

/// Event notifying that the payout has been confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutConfirmedEvent {
    /// The transaction that confirms the payout.
    pub tx: Transaction,
}

/// Event requesting that this deposit be aborted because the safe harbour activated while the
/// deposit is still in the safe abort window (no partial signature gossiped yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeHarbourAbortEvent;

/// Event requesting that this deposit be swept to the frozen safe-harbour descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepRequestedEvent {
    /// The frozen safe-harbour descriptor that the sweep pays out to.
    pub safe_harbour_desc: Descriptor,
}

/// Event notifying that a pubnonce from some operator for the sweep transaction has been
/// received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepNonceReceivedEvent {
    /// The pubnonce for the sweep transaction that was received.
    pub sweep_nonce: PubNonce,
    /// The operator who sent the pubnonce.
    pub operator_idx: OperatorIdx,
}

/// Event notifying that a partial signature from some operator for the sweep transaction has
/// been received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepPartialReceivedEvent {
    /// The partial signature for the sweep transaction that was received.
    pub partial_signature: PartialSignature,
    /// The operator who sent the partial signature.
    pub operator_idx: OperatorIdx,
}

/// Event signalling that a new block has been observed on chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBlockEvent {
    /// The new block height.
    pub block_height: BitcoinBlockHeight,
}

/// Event signalling a retry tick has occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryTickEvent;

/// Event signalling a nag tick has occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NagTickEvent;

/// Event received when another operator nags us for missing data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NagReceivedEvent {
    /// The nag payload describing what's being requested.
    pub payload: NagRequestPayload,
    /// The operator index of the sender.
    pub sender_operator_idx: OperatorIdx,
}

/// This node's decision on taking part in a deposit in `Registered`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParticipationDecidedEvent {
    /// Whether this node takes part. `false` means screening failed.
    pub participate: bool,
}

/// A decision on paying the withdrawal of a deposit in `Assigned`.
///
/// It names only the deposit and the operator. The recipient never changes once it is set, and the
/// deadline comes from the assignment itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FulfillmentDecidedEvent {
    /// The operator may pay the withdrawal.
    Approved {
        /// The deposit whose withdrawal the decision is about.
        deposit_idx: DepositIdx,
        /// The operator that was assigned the withdrawal.
        assignee: OperatorIdx,
    },
    /// The operator must not pay the withdrawal now.
    Declined {
        /// The deposit whose withdrawal the decision is about.
        deposit_idx: DepositIdx,
        /// The operator that was assigned the withdrawal.
        assignee: OperatorIdx,
    },
}

impl FulfillmentDecidedEvent {
    /// The deposit whose withdrawal the decision is about.
    pub const fn deposit_idx(&self) -> DepositIdx {
        match self {
            Self::Approved { deposit_idx, .. } | Self::Declined { deposit_idx, .. } => *deposit_idx,
        }
    }

    /// The operator that was assigned the withdrawal.
    pub const fn assignee(&self) -> OperatorIdx {
        match self {
            Self::Approved { assignee, .. } | Self::Declined { assignee, .. } => *assignee,
        }
    }
}

/// The external events that affect the Deposit State Machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepositEvent {
    /// Event signifying that the output of the deposit request was spent by the user instead of the
    /// bridge covenant.
    UserTakeBack(UserTakeBackEvent),
    /// Message received from the Graph State Machine.
    GraphMessage(GraphToDeposit),
    /// Nonce received from an operator for the deposit transaction signing
    NonceReceived(NonceReceivedEvent),
    /// Partial signature received from an operator for the deposit transaction signing
    PartialReceived(PartialReceivedEvent),
    /// This event notifies that the deposit has been confirmed on-chain.
    DepositConfirmed(DepositConfirmedEvent),
    /// This event notifies that the withdrawal request has been assigned to some operator for
    /// fulfillment.
    WithdrawalAssigned(WithdrawalAssignedEvent),
    /// This event notifies that the fulfillment transaction has been confirmed on-chain.
    FulfillmentConfirmed(FulfillmentConfirmedEvent),
    /// This event notifies that the output descriptor of the operator for the cooperative payout
    /// has been received.
    PayoutDescriptorReceived(PayoutDescriptorReceivedEvent),
    /// This event notifies that a pubnonce from some operator for the cooperative payout
    /// transaction has been received.
    PayoutNonceReceived(PayoutNonceReceivedEvent),
    /// This event notifies that a partial signature from some operator for the cooperative payout
    /// transaction has been received.
    PayoutPartialReceived(PayoutPartialReceivedEvent),
    /// This event notifies that a payout has been confirmed.
    PayoutConfirmed(PayoutConfirmedEvent),
    /// This event requests that this deposit be aborted: safe harbour activated while the
    /// deposit is still in the safe abort window.
    SafeHarbourAbort(SafeHarbourAbortEvent),
    /// This event requests that this deposit be swept to the frozen safe-harbour descriptor.
    SweepRequested(SweepRequestedEvent),
    /// This event notifies that a pubnonce from some operator for the sweep transaction has been
    /// received.
    SweepNonceReceived(SweepNonceReceivedEvent),
    /// This event notifies that a partial signature from some operator for the sweep transaction
    /// has been received.
    SweepPartialReceived(SweepPartialReceivedEvent),
    /// Event signalling that a new block has been observed on chain.
    ///
    /// This is required to deal with timelocks in various states and to track the last observed
    /// block.
    NewBlock(NewBlockEvent),
    /// Event signalling that retriable duties should be emitted again for the current state.
    RetryTick(RetryTickEvent),
    /// Event signalling that nag duties should be emitted for missing operator data.
    NagTick(NagTickEvent),
    /// Event received when another operator nags us for missing data.
    NagReceived(NagReceivedEvent),
    /// This node's participation decision on a deposit in `Registered`.
    ParticipationDecided(ParticipationDecidedEvent),
    /// The decision on paying the withdrawal assigned to this node.
    FulfillmentDecided(FulfillmentDecidedEvent),
}

impl std::fmt::Display for DepositEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DepositEvent::UserTakeBack(event) => write!(f, "{}", event),
            DepositEvent::GraphMessage(graph_msg) => write!(f, "{}", graph_msg),
            DepositEvent::NonceReceived(event) => write!(f, "{}", event),
            DepositEvent::PartialReceived(event) => write!(f, "{}", event),
            DepositEvent::DepositConfirmed(event) => write!(f, "{}", event),
            DepositEvent::WithdrawalAssigned(event) => write!(f, "{}", event),
            DepositEvent::FulfillmentConfirmed(event) => write!(f, "{}", event),
            DepositEvent::PayoutDescriptorReceived(event) => write!(f, "{}", event),
            DepositEvent::PayoutNonceReceived(event) => write!(f, "{}", event),
            DepositEvent::PayoutPartialReceived(event) => write!(f, "{}", event),
            DepositEvent::PayoutConfirmed(event) => write!(f, "{}", event),
            DepositEvent::SafeHarbourAbort(event) => write!(f, "{}", event),
            DepositEvent::SweepRequested(event) => write!(f, "{}", event),
            DepositEvent::SweepNonceReceived(event) => write!(f, "{}", event),
            DepositEvent::SweepPartialReceived(event) => write!(f, "{}", event),
            DepositEvent::NewBlock(event) => write!(f, "{}", event),
            DepositEvent::RetryTick(event) => write!(f, "{}", event),
            DepositEvent::NagTick(event) => write!(f, "{}", event),
            DepositEvent::NagReceived(event) => write!(f, "{}", event),
            DepositEvent::ParticipationDecided(event) => write!(f, "{}", event),
            DepositEvent::FulfillmentDecided(event) => write!(f, "{}", event),
        }
    }
}

impl std::fmt::Display for UserTakeBackEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UserTakeBack via {}", self.tx.compute_txid())
    }
}

impl std::fmt::Display for NonceReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NonceReceived from operator_idx: {}", self.operator_idx)
    }
}

impl std::fmt::Display for PartialReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PartialReceived from operator_idx: {}",
            self.operator_idx
        )
    }
}

impl std::fmt::Display for DepositConfirmedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DepositConfirmed")
    }
}

impl std::fmt::Display for WithdrawalAssignedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Assignment")
    }
}

impl std::fmt::Display for FulfillmentConfirmedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FulfillmentConfirmed")
    }
}

impl std::fmt::Display for PayoutDescriptorReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PayoutDescriptorReceived")
    }
}

impl std::fmt::Display for PayoutNonceReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PayoutNonceReceived")
    }
}

impl std::fmt::Display for PayoutPartialReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PayoutPartialReceived")
    }
}

impl std::fmt::Display for PayoutConfirmedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PayoutConfirmed via {}", self.tx.compute_txid())
    }
}

impl std::fmt::Display for SafeHarbourAbortEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SafeHarbourAbort")
    }
}

impl std::fmt::Display for SweepRequestedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SweepRequested")
    }
}

impl std::fmt::Display for SweepNonceReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SweepNonceReceived from operator_idx: {}",
            self.operator_idx
        )
    }
}

impl std::fmt::Display for SweepPartialReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SweepPartialReceived from operator_idx: {}",
            self.operator_idx
        )
    }
}

impl std::fmt::Display for NewBlockEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NewBlock at height {}", self.block_height)
    }
}

impl std::fmt::Display for RetryTickEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RetryTick")
    }
}

impl std::fmt::Display for ParticipationDecidedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.participate {
            write!(f, "ParticipationDecided: participate")
        } else {
            write!(f, "ParticipationDecided: decline")
        }
    }
}

impl std::fmt::Display for FulfillmentDecidedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let decision = match self {
            Self::Approved { .. } => "approved",
            Self::Declined { .. } => "declined",
        };
        write!(
            f,
            "FulfillmentDecided: {decision} for deposit: {}, assignee: {}",
            self.deposit_idx(),
            self.assignee()
        )
    }
}

impl std::fmt::Display for NagTickEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NagTick")
    }
}

impl std::fmt::Display for NagReceivedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "NagReceived(payload: {:?}, sender: {})",
            self.payload, self.sender_operator_idx
        )
    }
}

/// Implements `From<T> for DepositEvent` for leaf event types.
///
/// This allows all deposit-related event structs to be ergonomically
/// converted into `DepositEvent` via `.into()` and used uniformly
/// by the Deposit State Machine.
macro_rules! impl_into_deposit_event {
    ($t:ty, $variant:ident) => {
        impl From<$t> for DepositEvent {
            fn from(e: $t) -> Self {
                DepositEvent::$variant(e)
            }
        }
    };
}

impl_into_deposit_event!(UserTakeBackEvent, UserTakeBack);
impl_into_deposit_event!(GraphToDeposit, GraphMessage);
impl_into_deposit_event!(NonceReceivedEvent, NonceReceived);
impl_into_deposit_event!(PartialReceivedEvent, PartialReceived);
impl_into_deposit_event!(DepositConfirmedEvent, DepositConfirmed);
impl_into_deposit_event!(WithdrawalAssignedEvent, WithdrawalAssigned);
impl_into_deposit_event!(FulfillmentConfirmedEvent, FulfillmentConfirmed);
impl_into_deposit_event!(PayoutDescriptorReceivedEvent, PayoutDescriptorReceived);
impl_into_deposit_event!(PayoutNonceReceivedEvent, PayoutNonceReceived);
impl_into_deposit_event!(PayoutPartialReceivedEvent, PayoutPartialReceived);
impl_into_deposit_event!(PayoutConfirmedEvent, PayoutConfirmed);
impl_into_deposit_event!(SafeHarbourAbortEvent, SafeHarbourAbort);
impl_into_deposit_event!(SweepRequestedEvent, SweepRequested);
impl_into_deposit_event!(SweepNonceReceivedEvent, SweepNonceReceived);
impl_into_deposit_event!(SweepPartialReceivedEvent, SweepPartialReceived);
impl_into_deposit_event!(NewBlockEvent, NewBlock);
impl_into_deposit_event!(RetryTickEvent, RetryTick);
impl_into_deposit_event!(NagTickEvent, NagTick);
impl_into_deposit_event!(NagReceivedEvent, NagReceived);
impl_into_deposit_event!(ParticipationDecidedEvent, ParticipationDecided);
impl_into_deposit_event!(FulfillmentDecidedEvent, FulfillmentDecided);
