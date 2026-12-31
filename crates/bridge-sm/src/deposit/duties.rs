//! The duties that need to be performed in the Deposit State Machine in response to the state
//! transitions.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use bitcoin::{Amount, OutPoint, Transaction, Txid, secp256k1::XOnlyPublicKey};
use bitcoin_bosd::Descriptor;
use musig2::{AggNonce, PartialSignature, secp256k1::Message};
use strata_bridge_connectors::SigningInfo;
use strata_bridge_primitives::{
    covenant::CovenantId,
    scripts::taproot::TaprootTweak,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx, P2POperatorPubKey},
};
use strata_bridge_tx_graph::transactions::prelude::{CooperativePayoutTx, SweepTx};

use crate::deposit::config::DepositSMCfg;

/// The nag duties that can be emitted to remind operators of missing data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NagDuty {
    /// Nag an operator for their missing deposit nonce.
    NagDepositNonce {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the operator to nag.
        operator_idx: OperatorIdx,
        /// The P2P public key of the operator to nag.
        operator_pubkey: P2POperatorPubKey,
    },
    /// Nag an operator for their missing deposit partial signature.
    NagDepositPartial {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the operator to nag.
        operator_idx: OperatorIdx,
        /// The P2P public key of the operator to nag.
        operator_pubkey: P2POperatorPubKey,
    },
    /// Nag an operator for their missing payout nonce.
    NagPayoutNonce {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the operator to nag.
        operator_idx: OperatorIdx,
        /// The P2P public key of the operator to nag.
        operator_pubkey: P2POperatorPubKey,
    },
    /// Nag an operator for their missing payout partial signature.
    NagPayoutPartial {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the operator to nag.
        operator_idx: OperatorIdx,
        /// The P2P public key of the operator to nag.
        operator_pubkey: P2POperatorPubKey,
    },
    /// Nag an operator for their missing sweep nonce.
    NagSweepNonce {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the operator to nag.
        operator_idx: OperatorIdx,
        /// The P2P public key of the operator to nag.
        operator_pubkey: P2POperatorPubKey,
    },
    /// Nag an operator for their missing sweep partial signature.
    NagSweepPartial {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the operator to nag.
        operator_idx: OperatorIdx,
        /// The P2P public key of the operator to nag.
        operator_pubkey: P2POperatorPubKey,
    },
}

impl NagDuty {
    /// Whether to suppress this nag at dispatch while the safe harbour is active: true for the
    /// nags soliciting progress on the cooperative payout signing session.
    ///
    /// See [`DepositDuty::should_suppress_under_safe_harbour`].
    pub const fn should_suppress_under_safe_harbour(&self) -> bool {
        match self {
            NagDuty::NagPayoutNonce { .. } | NagDuty::NagPayoutPartial { .. } => true,
            NagDuty::NagDepositNonce { .. }
            | NagDuty::NagDepositPartial { .. }
            | NagDuty::NagSweepNonce { .. }
            | NagDuty::NagSweepPartial { .. } => false,
        }
    }
}

impl std::fmt::Display for NagDuty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NagDuty::NagDepositNonce {
                deposit_idx,
                operator_idx,
                ..
            } => write!(
                f,
                "NagDepositNonce (deposit_idx: {}, operator_idx: {})",
                deposit_idx, operator_idx
            ),
            NagDuty::NagDepositPartial {
                deposit_idx,
                operator_idx,
                ..
            } => write!(
                f,
                "NagDepositPartial (deposit_idx: {}, operator_idx: {})",
                deposit_idx, operator_idx
            ),
            NagDuty::NagPayoutNonce {
                deposit_idx,
                operator_idx,
                ..
            } => write!(
                f,
                "NagPayoutNonce (deposit_idx: {}, operator_idx: {})",
                deposit_idx, operator_idx
            ),
            NagDuty::NagPayoutPartial {
                deposit_idx,
                operator_idx,
                ..
            } => write!(
                f,
                "NagPayoutPartial (deposit_idx: {}, operator_idx: {})",
                deposit_idx, operator_idx
            ),
            NagDuty::NagSweepNonce {
                deposit_idx,
                operator_idx,
                ..
            } => write!(
                f,
                "NagSweepNonce (deposit_idx: {}, operator_idx: {})",
                deposit_idx, operator_idx
            ),
            NagDuty::NagSweepPartial {
                deposit_idx,
                operator_idx,
                ..
            } => write!(
                f,
                "NagSweepPartial (deposit_idx: {}, operator_idx: {})",
                deposit_idx, operator_idx
            ),
        }
    }
}

/// The duties that need to be performed to drive the Deposit State Machine forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepositDuty {
    /// Decide whether this node takes part in the deposit.
    ///
    /// The decision arrives as a
    /// [`ParticipationDecided`](crate::deposit::events::DepositEvent::ParticipationDecided) event.
    /// The duty can be emitted again before that, so it must be safe to run more than once.
    RequestParticipation {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The covenant the deposit was registered under.
        covenant: CovenantId,
        /// The deposit request output.
        deposit_request_outpoint: OutPoint,
        /// The amount the deposit locks in the bridge.
        amount: Amount,
    },
    /// Publish this operator's nonce for spending the DRT
    PublishDepositNonce {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// DRT outpoint to ID the signing session
        drt_outpoint: OutPoint,
        /// Claim txids for this deposit. If any exists on chain, signing must be aborted.
        claim_txids: Vec<Txid>,
        /// Ordered public keys of all operators for MuSig2 signing
        ordered_pubkeys: Vec<XOnlyPublicKey>,
        /// The taproot tweak for the DRT output (merkle root of take-back script)
        drt_tweak: TaprootTweak,
        /// Sighash for the DRT input. Used to bind the MuSig2 nonce to the message.
        sighash: Message,
    },
    /// Publish this operator's partial signature for spending the DRT
    PublishDepositPartial {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// DRT outpoint to resume the earlier signing session
        drt_outpoint: OutPoint,
        /// Claim txids for this deposit. If any exists on chain, signing must be aborted.
        claim_txids: Vec<Txid>,
        /// Signing info containing sighash and tweak for the DRT input
        signing_info: SigningInfo,
        /// aggregated nonce from all operators for this signing session
        deposit_agg_nonce: AggNonce,
        /// Ordered public keys of all operators for MuSig2 signing
        ordered_pubkeys: Vec<XOnlyPublicKey>,
    },
    /// Publish the deposit transaction to the Bitcoin network
    PublishDeposit {
        /// The fully signed deposit transaction ready to be broadcast.
        signed_deposit_transaction: Transaction,
    },
    /// Ask whether this node pays a withdrawal assigned to it. The answer arrives as a
    /// [`FulfillmentDecided`](crate::deposit::events::DepositEvent::FulfillmentDecided) event.
    RequestFulfillmentDecision {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The operator assigned to fulfill the withdrawal.
        assignee: OperatorIdx,
        /// Block height deadline for fulfillment.
        deadline: BitcoinBlockHeight,
        /// The user's descriptor where funds are to be sent by the operator.
        recipient_desc: Descriptor,
        /// The configuration of the deposit that emitted this duty.
        cfg: Arc<DepositSMCfg>,
    },
    /// Front the user by sending funds to the provided descriptor within the given deadline.
    ///
    /// Emitted only once the withdrawal is approved.
    FulfillWithdrawalRequest {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The covenant that holds the deposit.
        covenant: CovenantId,
        /// The operator assigned to fulfill the withdrawal.
        assignee: OperatorIdx,
        /// The operators that can contest the assignee's claim for this deposit.
        watchtowers: BTreeSet<OperatorIdx>,
        /// Block height deadline for fulfillment.
        deadline: BitcoinBlockHeight,
        /// The user's descriptor where funds are to be sent by the operator.
        recipient_desc: Descriptor,
        /// The configuration of the deposit that emitted this duty.
        cfg: Arc<DepositSMCfg>,
    },
    /// Request pubnonces from all operators for cooperative payout.
    RequestPayoutNonces {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// The index of the point-of-view operator.
        pov_operator_idx: OperatorIdx,
        /// The operator payout descriptor, if it has already been created.
        payout_descriptor: Option<Descriptor>,
    },
    /// Publish the nonce for spending the deposit UTXO cooperatively.
    PublishPayoutNonce {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// Outpoint referencing the deposit UTXO.
        deposit_outpoint: OutPoint,
        /// Ordered public keys of all operators for MuSig2 signing.
        ordered_pubkeys: Vec<XOnlyPublicKey>,
        /// The taproot tweak for the deposit output.
        tweak: TaprootTweak,
        /// Sighash for the cooperative payout input. Used to bind the MuSig2 nonce to the
        /// message.
        payout_sighash: Message,
    },
    /// Publish the partial signature for spending the deposit UTXO cooperatively.
    PublishPayoutPartial {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// Outpoint referencing the deposit UTXO.
        deposit_outpoint: OutPoint,
        /// Sighash to be signed for the payout transaction.
        payout_sighash: Message,
        /// Aggregated nonce for the payout transaction signing.
        agg_nonce: AggNonce,
        /// Ordered public keys of all operators for MuSig2 signing.
        ordered_pubkeys: Vec<XOnlyPublicKey>,
    },
    /// Publish the cooperative payout transaction to the Bitcoin network.
    /// This duty is also responsible for generating the partial signature by the assignee on the
    /// cooperative payout tx.
    PublishPayout {
        /// Outpoint referencing the deposit UTXO.
        deposit_outpoint: OutPoint,
        /// Aggregated nonce for signature generation.
        agg_nonce: AggNonce,
        /// Partial signatures collected from other operators (not including assignee).
        collected_partials: BTreeMap<OperatorIdx, PartialSignature>,
        /// The cooperative payout transaction for finalization.
        payout_coop_tx: Box<CooperativePayoutTx>,
        /// Ordered public keys of all operators for MuSig2 signing.
        ordered_pubkeys: Vec<XOnlyPublicKey>,
        /// The index of the point-of-view operator (the assignee).
        pov_operator_idx: OperatorIdx,
    },
    /// Publish the nonce for sweeping the deposit UTXO to the safe-harbour descriptor.
    PublishSweepNonce {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// Outpoint referencing the deposit UTXO.
        deposit_outpoint: OutPoint,
        /// Ordered public keys of all operators for MuSig2 signing.
        ordered_pubkeys: Vec<XOnlyPublicKey>,
        /// The taproot tweak for the deposit output.
        tweak: TaprootTweak,
        /// Sighash for the sweep input. Used to bind the MuSig2 nonce to the message.
        sweep_sighash: Message,
    },
    /// Publish the partial signature for the sweep transaction.
    ///
    /// Unlike the cooperative payout, *every* operator publishes its sweep partial: there is
    /// no assignee to protect from a payout-hostage attack.
    PublishSweepPartial {
        /// The index of the deposit.
        deposit_idx: DepositIdx,
        /// Outpoint referencing the deposit UTXO.
        deposit_outpoint: OutPoint,
        /// Sighash to be signed for the sweep transaction.
        sweep_sighash: Message,
        /// Aggregated nonce for the sweep transaction signing.
        agg_nonce: AggNonce,
        /// Ordered public keys of all operators for MuSig2 signing.
        ordered_pubkeys: Vec<XOnlyPublicKey>,
    },
    /// Finalize and broadcast the sweep transaction to the Bitcoin network.
    ///
    /// Every operator receives this duty: all partials are collected via gossip, so each
    /// operator aggregates and broadcasts the identical deterministic transaction.
    PublishSweep {
        /// Outpoint referencing the deposit UTXO.
        deposit_outpoint: OutPoint,
        /// Aggregated nonce for signature aggregation.
        agg_nonce: AggNonce,
        /// Partial signatures collected from all operators.
        collected_partials: BTreeMap<OperatorIdx, PartialSignature>,
        /// The sweep transaction for finalization.
        sweep_tx: Box<SweepTx>,
        /// Ordered public keys of all operators for MuSig2 signing.
        ordered_pubkeys: Vec<XOnlyPublicKey>,
    },
    /// Nag other operators for missing information.
    Nag {
        /// The specific nag duty to perform.
        duty: NagDuty,
    },
}

impl DepositDuty {
    /// Whether to suppress this duty at dispatch while the safe harbour is active: true for the
    /// duties that front a user, ask whether to, or advance the cooperative payout towards spending
    /// the deposit UTXO, so no withdrawal advances while deposits are being swept, and for the
    /// participation request, since a deposit still waiting for that decision is aborted.
    ///
    /// Everything else — deposit setup (in-flight deposits must finish before they can be swept)
    /// and the sweep duties themselves — is never suppressed.
    pub const fn should_suppress_under_safe_harbour(&self) -> bool {
        match self {
            DepositDuty::RequestParticipation { .. }
            | DepositDuty::RequestFulfillmentDecision { .. }
            | DepositDuty::FulfillWithdrawalRequest { .. }
            | DepositDuty::RequestPayoutNonces { .. }
            | DepositDuty::PublishPayoutNonce { .. }
            | DepositDuty::PublishPayoutPartial { .. }
            | DepositDuty::PublishPayout { .. } => true,
            DepositDuty::Nag { duty } => duty.should_suppress_under_safe_harbour(),
            DepositDuty::PublishDepositNonce { .. }
            | DepositDuty::PublishDepositPartial { .. }
            | DepositDuty::PublishDeposit { .. }
            | DepositDuty::PublishSweepNonce { .. }
            | DepositDuty::PublishSweepPartial { .. }
            | DepositDuty::PublishSweep { .. } => false,
        }
    }
}

impl std::fmt::Display for DepositDuty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let display_str = match self {
            DepositDuty::RequestParticipation {
                deposit_idx,
                deposit_request_outpoint,
                ..
            } => {
                format!(
                    "RequestParticipation (deposit_idx: {}, outpoint: {})",
                    deposit_idx, deposit_request_outpoint
                )
            }
            DepositDuty::PublishDepositNonce {
                deposit_idx,
                drt_outpoint,
                ..
            } => {
                format!(
                    "PublishDepositNonce (deposit_idx: {}, outpoint: {})",
                    deposit_idx, drt_outpoint
                )
            }
            DepositDuty::PublishDepositPartial { drt_outpoint, .. } => {
                format!("PublishDepositPartial (outpoint: {})", drt_outpoint)
            }
            DepositDuty::PublishDeposit {
                signed_deposit_transaction,
            } => {
                format!(
                    "PublishDeposit (txn: {})",
                    signed_deposit_transaction.compute_txid()
                )
            }
            DepositDuty::RequestFulfillmentDecision {
                deposit_idx,
                deadline,
                ..
            } => {
                format!(
                    "RequestFulfillmentDecision (deposit_idx: {}, deadline: {})",
                    deposit_idx, deadline
                )
            }
            DepositDuty::FulfillWithdrawalRequest { .. } => "FulfillWithdrawalRequest".to_string(),
            DepositDuty::RequestPayoutNonces { .. } => "RequestPayoutNonces".to_string(),
            DepositDuty::PublishPayoutNonce { .. } => "PublishPayoutNonce".to_string(),
            DepositDuty::PublishPayoutPartial { .. } => "PublishPayoutPartial".to_string(),
            DepositDuty::PublishPayout { .. } => "PublishPayout".to_string(),
            DepositDuty::PublishSweepNonce { .. } => "PublishSweepNonce".to_string(),
            DepositDuty::PublishSweepPartial { .. } => "PublishSweepPartial".to_string(),
            DepositDuty::PublishSweep { .. } => "PublishSweep".to_string(),
            DepositDuty::Nag { duty } => format!("Nag({})", duty),
        };
        write!(f, "{}", display_str)
    }
}
