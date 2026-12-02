//! [`DepositState`] as stored at schema v1.

use std::collections::BTreeMap;

use bitcoin::{Transaction, Txid};
use bitcoin_bosd::Descriptor;
use musig2::{AggNonce, PartialSignature, PubNonce};
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::types::{BitcoinBlockHeight, OperatorIdx};
use strata_bridge_sm::deposit::state::DepositState as Current;
use strata_bridge_tx_graph::transactions::{
    deposit::DepositTx,
    prelude::{CooperativePayoutTx, SweepTx},
};

/// The deposit state machine's state at schema v1. Variants and fields are in stored order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DepositState {
    Created {
        deposit_transaction: DepositTx,
        last_block_height: BitcoinBlockHeight,
        claim_txids: BTreeMap<OperatorIdx, Txid>,
    },

    GraphGenerated {
        deposit_transaction: DepositTx,
        last_block_height: BitcoinBlockHeight,
        claim_txids: BTreeMap<OperatorIdx, Txid>,
        pubnonces: BTreeMap<OperatorIdx, PubNonce>,
    },

    DepositNoncesCollected {
        deposit_transaction: DepositTx,
        last_block_height: BitcoinBlockHeight,
        claim_txids: BTreeMap<OperatorIdx, Txid>,
        agg_nonce: AggNonce,
        pubnonces: BTreeMap<OperatorIdx, PubNonce>,
        partial_signatures: BTreeMap<OperatorIdx, PartialSignature>,
    },

    DepositPartialsCollected {
        last_block_height: BitcoinBlockHeight,
        deposit_transaction: Transaction,
    },

    Deposited {
        last_block_height: u64,
    },

    Assigned {
        last_block_height: u64,
        assignee: OperatorIdx,
        deadline: BitcoinBlockHeight,
        recipient_desc: Descriptor,
    },

    Fulfilled {
        last_block_height: u64,
        assignee: OperatorIdx,
        fulfillment_txid: Txid,
        fulfillment_height: BitcoinBlockHeight,
        cooperative_payout_deadline: BitcoinBlockHeight,
    },

    PayoutDescriptorReceived {
        last_block_height: u64,
        assignee: OperatorIdx,
        fulfillment_txid: Txid,
        cooperative_payment_deadline: BitcoinBlockHeight,
        cooperative_payout_tx: CooperativePayoutTx,
        payout_nonces: BTreeMap<OperatorIdx, PubNonce>,
    },

    PayoutNoncesCollected {
        last_block_height: u64,
        assignee: OperatorIdx,
        fulfillment_txid: Txid,
        cooperative_payout_tx: CooperativePayoutTx,
        cooperative_payment_deadline: BitcoinBlockHeight,
        payout_nonces: BTreeMap<OperatorIdx, PubNonce>,
        payout_aggregated_nonce: AggNonce,
        payout_partial_signatures: BTreeMap<OperatorIdx, PartialSignature>,
    },

    CooperativePathFailed {
        assignee: OperatorIdx,
        fulfillment_txid: Txid,
        last_block_height: u64,
    },

    Spent {
        fulfillment_txid: Option<Txid>,
        assignee: Option<OperatorIdx>,
    },

    Aborted,

    SweepNoncesPending {
        last_block_height: BitcoinBlockHeight,
        sweep_tx: SweepTx,
        sweep_nonces: BTreeMap<OperatorIdx, PubNonce>,
    },

    SweepNoncesCollected {
        last_block_height: BitcoinBlockHeight,
        sweep_tx: SweepTx,
        sweep_agg_nonce: AggNonce,
        sweep_nonces: BTreeMap<OperatorIdx, PubNonce>,
        sweep_partials: BTreeMap<OperatorIdx, PartialSignature>,
    },

    Skipped,
}

impl From<DepositState> for Current {
    fn from(state: DepositState) -> Self {
        match state {
            DepositState::Created {
                deposit_transaction,
                last_block_height,
                claim_txids,
            } => Self::Created {
                deposit_transaction,
                last_block_height,
                claim_txids,
            },
            DepositState::GraphGenerated {
                deposit_transaction,
                last_block_height,
                claim_txids,
                pubnonces,
            } => Self::GraphGenerated {
                deposit_transaction,
                last_block_height,
                claim_txids,
                pubnonces,
            },
            DepositState::DepositNoncesCollected {
                deposit_transaction,
                last_block_height,
                claim_txids,
                agg_nonce,
                pubnonces,
                partial_signatures,
            } => Self::DepositNoncesCollected {
                deposit_transaction,
                last_block_height,
                claim_txids,
                agg_nonce,
                pubnonces,
                partial_signatures,
            },
            DepositState::DepositPartialsCollected {
                last_block_height,
                deposit_transaction,
            } => Self::DepositPartialsCollected {
                last_block_height,
                deposit_transaction,
            },
            DepositState::Deposited { last_block_height } => Self::Deposited { last_block_height },
            DepositState::Assigned {
                last_block_height,
                assignee,
                deadline,
                recipient_desc,
            } => Self::Assigned {
                last_block_height,
                assignee,
                deadline,
                recipient_desc,
            },
            DepositState::Fulfilled {
                last_block_height,
                assignee,
                fulfillment_txid,
                fulfillment_height,
                cooperative_payout_deadline,
            } => Self::Fulfilled {
                last_block_height,
                assignee,
                fulfillment_txid,
                fulfillment_height,
                cooperative_payout_deadline,
            },
            DepositState::PayoutDescriptorReceived {
                last_block_height,
                assignee,
                fulfillment_txid,
                cooperative_payment_deadline,
                cooperative_payout_tx,
                payout_nonces,
            } => Self::PayoutDescriptorReceived {
                last_block_height,
                assignee,
                fulfillment_txid,
                cooperative_payment_deadline,
                cooperative_payout_tx,
                payout_nonces,
            },
            DepositState::PayoutNoncesCollected {
                last_block_height,
                assignee,
                fulfillment_txid,
                cooperative_payout_tx,
                cooperative_payment_deadline,
                payout_nonces,
                payout_aggregated_nonce,
                payout_partial_signatures,
            } => Self::PayoutNoncesCollected {
                last_block_height,
                assignee,
                fulfillment_txid,
                cooperative_payout_tx,
                cooperative_payment_deadline,
                payout_nonces,
                payout_aggregated_nonce,
                payout_partial_signatures,
            },
            DepositState::CooperativePathFailed {
                assignee,
                fulfillment_txid,
                last_block_height,
            } => Self::CooperativePathFailed {
                assignee,
                fulfillment_txid,
                last_block_height,
                expected_cooperative_payout_txid: None,
            },
            DepositState::Spent {
                fulfillment_txid,
                assignee,
            } => Self::Spent {
                fulfillment_txid,
                assignee,
                cooperative_payout_txid: None,
            },
            DepositState::Aborted => Self::Aborted,
            DepositState::SweepNoncesPending {
                last_block_height,
                sweep_tx,
                sweep_nonces,
            } => Self::SweepNoncesPending {
                last_block_height,
                sweep_tx,
                sweep_nonces,
                cooperative_payout_data: None,
            },
            DepositState::SweepNoncesCollected {
                last_block_height,
                sweep_tx,
                sweep_agg_nonce,
                sweep_nonces,
                sweep_partials,
            } => Self::SweepNoncesCollected {
                last_block_height,
                sweep_tx,
                sweep_agg_nonce,
                sweep_nonces,
                sweep_partials,
                cooperative_payout_data: None,
            },
            DepositState::Skipped => Self::Skipped,
        }
    }
}
