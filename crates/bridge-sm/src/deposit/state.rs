//! The States for the Deposit State Machine.
//!
//! This module defines the various states that a deposit can be in during its lifecycle
//! with respect to the multisig. Each state represents a specific point in the process
//! of handling a deposit, from the initial request to the final spend.

use std::{collections::BTreeMap, fmt::Display};

use bitcoin::{Transaction, Txid};
use bitcoin_bosd::Descriptor;
use musig2::{AggNonce, PartialSignature, PubNonce};
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::types::{BitcoinBlockHeight, OperatorIdx};
use strata_bridge_tx_graph::transactions::{
    deposit::DepositTx,
    prelude::{CooperativePayoutTx, SweepTx},
};

/// Why this node skipped a deposit request.
///
/// Postcard encodes variants by declaration index: inserting or reordering variants changes the
/// stored format and needs a schema version bump.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkipReason {
    /// The deposit cap was reached when the request was registered.
    CapReached,
    /// Transaction screening failed.
    ScreeningFailed,
}

/// Describes the reason in plain words, for logs and the monitoring RPC.
impl Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SkipReason::CapReached => "Deposit cap reached",
            SkipReason::ScreeningFailed => "Transaction screening failed",
        })
    }
}

/// The state of a Deposit.
///
/// Postcard encodes variants by declaration index: inserting or reordering variants changes the
/// stored format and needs a schema version bump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepositState {
    /// The first state of a deposit request whose participation is not decided yet: a valid
    /// deposit request in a buried block, with its deposit index allocated and nothing signed.
    ///
    /// The deposit waits here for this node's participation decision, and its graphs wait in
    /// [`GraphState::Created`](crate::graph::state::GraphState::Created). Taking part moves it to
    /// [`DepositState::Accepted`] and releases the graphs; declining moves it to
    /// [`DepositState::Skipped`]`(`[`SkipReason::ScreeningFailed`]`)`. A takeback or safe harbour
    /// moves it to [`DepositState::Aborted`].
    ///
    /// While it waits, the deposit follows the chain but does not act on peer messages,
    /// assignments or sweeps: each handler rejects them, and peers' messages are recovered through
    /// nags once this node takes part.
    Registered {
        /// Unsigned deposit transaction fixed at registration.
        deposit_transaction: DepositTx,
        /// Latest observed Bitcoin height; observation continues while no decision is available.
        last_block_height: BitcoinBlockHeight,
    },
    /// This node takes part in the deposit and generates and links graphs: the deposit starts here
    /// when this node takes part in every deposit, or comes from [`DepositState::Registered`].
    ///
    /// This lasts until all operators have generated and linked their graphs for this deposit.
    Accepted {
        /// The unsigned deposit transaction derived from the deposit request.
        deposit_transaction: DepositTx,

        /// Latest Bitcoin block height observed by the state machine.
        last_block_height: BitcoinBlockHeight,

        /// Claim txids by operator for this deposit.
        ///
        /// Dual purpose:
        /// - In `Accepted`, its cardinality tracks graph-link progress (one entry per operator).
        /// - Across pre-deposit states, it provides the claim txids used by deposit-signing duties
        ///   to abort if any claim is already on chain.
        claim_txids: BTreeMap<OperatorIdx, Txid>,
    },
    /// This state represents the phase where all operator graphs have been generated.
    ///
    /// This happens from the point where all operator graphs are generated until all public nonces
    /// required to sign the deposit transaction are collected.
    GraphGenerated {
        /// The unsigned deposit transaction to be signed.
        deposit_transaction: DepositTx,

        /// Latest Bitcoin block height observed by the state machine.
        last_block_height: BitcoinBlockHeight,

        /// Claim txids by operator for this deposit, carried over from `Accepted`.
        claim_txids: BTreeMap<OperatorIdx, Txid>,

        /// Public nonces provided by each operator for signing.
        pubnonces: BTreeMap<OperatorIdx, PubNonce>,
    },
    /// This state represents the phase where all deposit public nonces have been collected.
    ///
    /// This happens from the collection of all deposit public nonces until all partial signatures
    /// have been received or, possibly, when the deposit transaction appears on chain.
    DepositNoncesCollected {
        /// The deposit transaction being signed.
        deposit_transaction: DepositTx,

        /// Latest Bitcoin block height observed by the state machine.
        last_block_height: BitcoinBlockHeight,

        /// Claim txids by operator for this deposit, carried over from `Accepted`.
        claim_txids: BTreeMap<OperatorIdx, Txid>,

        /// Aggregated nonce used to validate partial signatures.
        agg_nonce: AggNonce,

        /// Public nonces provided by each operator for signing.
        pubnonces: BTreeMap<OperatorIdx, PubNonce>,

        /// Partial signatures from operators for the deposit transaction.
        partial_signatures: BTreeMap<OperatorIdx, PartialSignature>,
    },
    /// This state represents the phase where all partial signatures have been collected.
    ///
    /// This happens from the collection of all partial signatures until the deposit transaction
    /// is broadcast and confirmed.
    DepositPartialsCollected {
        /// Latest Bitcoin block height observed by the state machine.
        last_block_height: BitcoinBlockHeight,

        /// The fully signed deposit transaction.
        deposit_transaction: Transaction,
    },
    /// This state indicates that the deposit transaction has been confirmed on-chain.
    Deposited {
        /// The last block height observed by this state machine.
        last_block_height: u64,
    },
    /// This state indicates that this deposit has been assigned for withdrawal.
    Assigned {
        /// The last block height observed by this state machine.
        last_block_height: u64,
        /// The index of the operator assigned to fulfill the withdrawal request.
        assignee: OperatorIdx,
        /// The block height by which the operator must fulfill the withdrawal request.
        deadline: BitcoinBlockHeight,
        /// The user's descriptor where funds are to be sent by the operator.
        recipient_desc: Descriptor,
    },
    /// This state indicates that the operator has fronted the user.
    Fulfilled {
        /// The last block height observed by this state machine.
        last_block_height: u64,
        /// The index of the operator assigned to fulfill the withdrawal request.
        assignee: OperatorIdx,
        /// The txid of the fulfillment transaction.
        fulfillment_txid: Txid,
        /// The block height where the fulfillment transaction was confirmed.
        fulfillment_height: BitcoinBlockHeight,
        /// Deadline computed with this deposit's stored timeout. Block processing applies the
        /// node's live timeout without changing this value.
        cooperative_payout_deadline: BitcoinBlockHeight,
    },
    /// This state indicates that the descriptor of the operator for the cooperative payout has been
    /// received.
    PayoutDescriptorReceived {
        /// The last block height observed by this state machine.
        last_block_height: u64,
        /// The index of the operator assigned to fulfill the withdrawal request.
        assignee: OperatorIdx,
        /// The txid of the fulfillment transaction.
        // NOTE: (@Rajil1213) this field is required purely for monitoring/introspection purposes.
        fulfillment_txid: Txid,
        /// Deadline computed with this deposit's stored timeout. Block processing applies the
        /// node's live timeout without changing this value.
        cooperative_payment_deadline: BitcoinBlockHeight,
        /// The cooperative payout transaction.
        cooperative_payout_tx: CooperativePayoutTx,
        /// The pubnonces, indexed by operator, required to sign the cooperative payout
        /// transaction.
        payout_nonces: BTreeMap<OperatorIdx, PubNonce>,
    },
    /// This state indicates that all pubnonces required for the cooperative payout have been
    /// collected.
    PayoutNoncesCollected {
        /// The last block height observed by this state machine.
        last_block_height: u64,
        /// The index of the operator assigned to fulfill the withdrawal request.
        assignee: OperatorIdx,
        /// The txid of the fulfillment transaction.
        // NOTE: (@Rajil1213) this field is required purely for monitoring/introspection purposes.
        fulfillment_txid: Txid,
        /// The cooperative payout transaction.
        cooperative_payout_tx: CooperativePayoutTx,
        /// Deadline computed with this deposit's stored timeout. Block processing applies the
        /// node's live timeout without changing this value.
        cooperative_payment_deadline: BitcoinBlockHeight,
        /// The pubnonces, indexed by operator, required to sign the cooperative payout
        /// transaction.
        payout_nonces: BTreeMap<OperatorIdx, PubNonce>,
        /// The aggregated nonce for signing the cooperative payout transaction.
        payout_aggregated_nonce: AggNonce,
        /// The partial signatures, indexed by operator, for signing the cooperative payout
        /// transaction.
        payout_partial_signatures: BTreeMap<OperatorIdx, PartialSignature>,
    },
    /// This state represents the scenario where the cooperative payout path has failed.
    ///
    /// This happens if the assignee was not able to collect the requisite nonces/partials for
    /// the cooperative payout transaction.
    CooperativePathFailed {
        /// The index of the operator assigned to fulfill the withdrawal request.
        // NOTE: (@Rajil1213) this field is required purely for monitoring/introspection purposes.
        assignee: OperatorIdx,

        /// The txid of the fulfillment transaction.
        // NOTE: (@Rajil1213) this field is required purely for monitoring/introspection purposes.
        fulfillment_txid: Txid,

        /// The height of the latest block that this state machine is aware of.
        last_block_height: u64,
    },
    /// This represents the terminal state where the deposit has been spent.
    Spent {
        /// The txid of the fulfillment transaction, if known.
        // NOTE: (@Rajil1213) this field is required purely for monitoring/introspection purposes.
        fulfillment_txid: Option<Txid>,

        /// The operator assigned to fulfill the withdrawal, if known.
        // NOTE: (@Rajil1213) this field is required purely for monitoring/introspection purposes.
        assignee: Option<OperatorIdx>,
    },
    /// This represents the terminal state where the deposit request has been spent elsewhere.
    Aborted,
    /// This state represents the phase where the safe-harbour sweep has been initiated and the
    /// sweep pubnonces are being collected.
    SweepNoncesPending {
        /// The last block height observed by this state machine.
        last_block_height: BitcoinBlockHeight,
        /// The sweep transaction paying the frozen safe-harbour descriptor.
        sweep_tx: SweepTx,
        /// The pubnonces, indexed by operator, required to sign the sweep transaction.
        sweep_nonces: BTreeMap<OperatorIdx, PubNonce>,
    },
    /// This state indicates that all pubnonces required for the sweep have been collected and
    /// partial signatures are being collected from *every* operator.
    SweepNoncesCollected {
        /// The last block height observed by this state machine.
        last_block_height: BitcoinBlockHeight,
        /// The sweep transaction paying the frozen safe-harbour descriptor.
        sweep_tx: SweepTx,
        /// The aggregated nonce for signing the sweep transaction.
        sweep_agg_nonce: AggNonce,
        /// The pubnonces, indexed by operator, required to sign the sweep transaction.
        sweep_nonces: BTreeMap<OperatorIdx, PubNonce>,
        /// The partial signatures, indexed by operator, for signing the sweep transaction.
        sweep_partials: BTreeMap<OperatorIdx, PartialSignature>,
    },
    /// Terminal state for a deposit request this node does not take part in: the deposit cap
    /// was reached at registration, or screening failed. The request is registered so its index
    /// stays aligned across operators. No graph is generated and nothing is signed; the
    /// depositor can take it back after the recovery delay.
    Skipped(SkipReason),
}

impl Display for DepositState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let display_str = match self {
            DepositState::Registered { .. } => "Registered".to_string(),
            DepositState::Accepted { .. } => "Accepted".to_string(),
            DepositState::GraphGenerated { .. } => "GraphGenerated".to_string(),
            DepositState::DepositNoncesCollected { .. } => "DepositNoncesCollected".to_string(),
            DepositState::DepositPartialsCollected { .. } => "DepositPartialsCollected".to_string(),
            DepositState::Deposited { .. } => "Deposited".to_string(),
            DepositState::Assigned { .. } => "Assigned".to_string(),
            DepositState::Fulfilled { .. } => "Fulfilled".to_string(),
            DepositState::PayoutDescriptorReceived { .. } => "PayoutDescriptorReceived".to_string(),
            DepositState::PayoutNoncesCollected { .. } => "PayoutNoncesCollected".to_string(),
            DepositState::CooperativePathFailed { .. } => "CooperativePathFailed".to_string(),
            DepositState::SweepNoncesPending { .. } => "SweepNoncesPending".to_string(),
            DepositState::SweepNoncesCollected { .. } => "SweepNoncesCollected".to_string(),
            DepositState::Spent { .. } => "Spent".to_string(),
            DepositState::Aborted => "Aborted".to_string(),
            DepositState::Skipped(reason) => format!("Skipped({reason})"),
        };
        write!(f, "{}", display_str)
    }
}

impl DepositState {
    /// Constructs a new [`DepositState`] in the [`DepositState::Accepted`] variant.
    ///
    /// Initializes the required connectors and builds the deposit transaction from the provided
    /// deposit parameters, recording the current `block_height`.
    pub const fn new(deposit_transaction: DepositTx, block_height: BitcoinBlockHeight) -> Self {
        DepositState::Accepted {
            deposit_transaction,
            last_block_height: block_height,
            claim_txids: BTreeMap::new(),
        }
    }

    /// Constructs a new [`DepositState`] in the [`DepositState::Registered`] variant, recording
    /// the deposit transaction and the current `block_height`.
    pub const fn new_registered(
        deposit_transaction: DepositTx,
        block_height: BitcoinBlockHeight,
    ) -> Self {
        DepositState::Registered {
            deposit_transaction,
            last_block_height: block_height,
        }
    }

    /// Returns the height of the last processed Bitcoin block for this deposit state.
    pub const fn last_processed_block_height(&self) -> Option<&BitcoinBlockHeight> {
        match self {
            DepositState::Registered {
                last_block_height: block_height,
                ..
            }
            | DepositState::Accepted {
                last_block_height: block_height,
                ..
            }
            | DepositState::GraphGenerated {
                last_block_height: block_height,
                ..
            }
            | DepositState::DepositNoncesCollected {
                last_block_height: block_height,
                ..
            }
            | DepositState::DepositPartialsCollected {
                last_block_height: block_height,
                ..
            }
            | DepositState::Deposited {
                last_block_height: block_height,
                ..
            }
            | DepositState::Assigned {
                last_block_height: block_height,
                ..
            }
            | DepositState::Fulfilled {
                last_block_height: block_height,
                ..
            }
            | DepositState::PayoutDescriptorReceived {
                last_block_height: block_height,
                ..
            }
            | DepositState::PayoutNoncesCollected {
                last_block_height: block_height,
                ..
            }
            | DepositState::CooperativePathFailed {
                last_block_height: block_height,
                ..
            }
            | DepositState::SweepNoncesPending {
                last_block_height: block_height,
                ..
            }
            | DepositState::SweepNoncesCollected {
                last_block_height: block_height,
                ..
            } => Some(block_height),
            DepositState::Spent { .. } | DepositState::Aborted | DepositState::Skipped(_) => {
                // Terminal states do not track block height
                None
            }
        }
    }

    /// Whether the deposit outpoint is confirmed on chain and still unspent from this state
    /// machine's perspective, i.e. the states in which a transaction spending it may be observed.
    ///
    /// Withdrawal progress never touches the deposit outpoint (the assignee fronts the user from
    /// its own wallet), so every post-`Deposited` non-terminal state holds a live deposit UTXO.
    pub const fn has_live_deposit_utxo(&self) -> bool {
        matches!(
            self,
            DepositState::Deposited { .. }
                | DepositState::Assigned { .. }
                | DepositState::Fulfilled { .. }
                | DepositState::PayoutDescriptorReceived { .. }
                | DepositState::PayoutNoncesCollected { .. }
                | DepositState::CooperativePathFailed { .. }
                | DepositState::SweepNoncesPending { .. }
                | DepositState::SweepNoncesCollected { .. }
        )
    }
}
