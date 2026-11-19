//! Defines a trait for all state machines to accept transaction IDs and classify them into
//! acceptable events if relevant.

use bitcoin::{Amount, OutPoint, Transaction, Txid};
use bitcoin_bosd::Descriptor;
use strata_asm_common::TxInputRef;
use strata_asm_proto_bridge_txs::withdrawal_fulfillment::parse_withdrawal_fulfillment_tx;
use strata_bridge_primitives::{
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx},
};
use strata_bridge_tx_graph::{
    game_graph::GameGraphSummary,
    transactions::{
        claim::ClaimTx,
        prelude::{ContestTx, CounterproofTx},
    },
};
use strata_l1_txfmt::{MagicBytes, ParseConfig};

use crate::{
    graph::{state::PayoutBlocker, watchtower::watchtower_slot_to_operator_idx},
    state_machine::StateMachine,
};

/// Classifies raw Bitcoin transactions into typed State Machine Events.
///
/// Implementers use their own internal state (known txids, graph summaries,
/// current state, etc.) to decide relevance and produce the correct event variant
/// in a single pass.
pub trait TxClassifier: StateMachine {
    /// Classifies a transaction ID into an event if relevant to this state machine.
    ///
    /// Returns `None` if the transaction is not relevant to this state machine, or `Some(event)` if
    /// it is.
    fn classify_tx(
        &self,
        config: &Self::Config,
        tx: &Transaction,
        height: BitcoinBlockHeight,
    ) -> Option<Self::Event>;
}

// ------- Predicates for classifying transactions into events -------

/// Checks if the transaction is a fulfillment for the given deposit index.
pub fn is_fulfillment(
    magic_bytes: MagicBytes,
    deposit_idx: DepositIdx,
    deposit_amount: Amount,
    operator_fee: Amount,
    recipient: &Descriptor,
    tx: &Transaction,
) -> bool {
    let parser = ParseConfig::new(magic_bytes);
    parser.try_parse_tx(tx).is_ok_and(|tag_data| {
        let tx_input_ref = TxInputRef::new(tx, tag_data);

        parse_withdrawal_fulfillment_tx(&tx_input_ref).is_ok_and(|fulfillment_info| {
            Amount::from(fulfillment_info.withdrawal_amount()) == deposit_amount - operator_fee
                && *fulfillment_info.withdrawal_destination() == recipient.to_script()
                && fulfillment_info.header_aux().deposit_idx() == deposit_idx
        })
    })
}

/// Checks if the transaction spends the deposit outpoint.
pub fn is_deposit_spend(deposit_outpoint: OutPoint, tx: &Transaction) -> bool {
    tx.input
        .iter()
        .any(|input| input.previous_output == deposit_outpoint)
}

/// Checks if the transaction spends the contest proof connector (the output at a known vout of the
/// contest transaction).
///
/// This is spent by either the `Bridge Proof` or `Bridge Proof Timeout` transaction.
pub fn spends_contest_proof_connector(contest_txid: Txid, tx: &Transaction) -> bool {
    let contest_proof_outpoint = OutPoint {
        txid: contest_txid,
        vout: ContestTx::PROOF_VOUT,
    };
    tx.input
        .iter()
        .any(|input| input.previous_output == contest_proof_outpoint)
}

/// Checks if the transaction spends the ACK/NACK output of the given counterproof transaction.
pub fn spends_counterproof_ack_nack(counterproof_txid: Txid, tx: &Transaction) -> bool {
    let ack_nack_outpoint = OutPoint {
        txid: counterproof_txid,
        vout: CounterproofTx::ACK_NACK_VOUT,
    };
    tx.input
        .iter()
        .any(|input| input.previous_output == ack_nack_outpoint)
}

/// Checks if the transaction ID is that of a counterproof transaction.
pub fn is_counterproof_txid(summary: &GameGraphSummary, txid: &Txid) -> bool {
    summary
        .counterproofs
        .iter()
        .any(|summary| summary.counterproof == *txid)
}

/// Returns the operator index whose counterproof tx matches the given txid.
pub fn counterproof_operator_idx(
    summary: &GameGraphSummary,
    txid: &Txid,
    operator_table: &OperatorTable,
    graph_owner_idx: OperatorIdx,
) -> Option<OperatorIdx> {
    summary
        .counterproofs
        .iter()
        .position(|summary| summary.counterproof == *txid)
        .and_then(|watchtower_slot| {
            watchtower_slot_to_operator_idx(operator_table, graph_owner_idx, watchtower_slot)
        })
}

/// Checks if the transaction ID is that of a counterpoof ACK transaction.
pub fn is_counterproof_ack_txid(summary: &GameGraphSummary, txid: &Txid) -> bool {
    summary
        .counterproofs
        .iter()
        .any(|summary| summary.counterproof_ack == *txid)
}

/// Returns the operator index whose counterproof ACK tx matches the given txid.
pub fn counterproof_ack_operator_idx(
    summary: &GameGraphSummary,
    txid: &Txid,
    operator_table: &OperatorTable,
    graph_owner_idx: OperatorIdx,
) -> Option<OperatorIdx> {
    summary
        .counterproofs
        .iter()
        .position(|summary| summary.counterproof_ack == *txid)
        .and_then(|watchtower_slot| {
            watchtower_slot_to_operator_idx(operator_table, graph_owner_idx, watchtower_slot)
        })
}

/// Check if the transaction is a counterproof NACK transaction and return the counterprover's
/// operator index.
///
/// A NACK transaction is not presigned but it spends the ACK/NACK output of the counterproof it
/// rejects.
pub fn nack_counterprover_idx(
    summary: &GameGraphSummary,
    operator_table: &OperatorTable,
    graph_owner_idx: OperatorIdx,
    tx: &Transaction,
) -> Option<OperatorIdx> {
    summary
        .counterproofs
        .iter()
        .position(|summary| spends_counterproof_ack_nack(summary.counterproof, tx))
        .and_then(|watchtower_slot| {
            watchtower_slot_to_operator_idx(operator_table, graph_owner_idx, watchtower_slot)
        })
}

/// Check if the payout connector has been spent (via admin or unstaking burn txs or payout txs).
pub fn is_payout_connector_spent(claim_txid: &Txid, tx: &Transaction) -> bool {
    let admin_payout_connector_outpoint = OutPoint {
        txid: *claim_txid,
        vout: ClaimTx::ADMIN_PAYOUT_VOUT,
    };
    let unstaking_payout_connector_outpoint = OutPoint {
        txid: *claim_txid,
        vout: ClaimTx::UNSTAKING_PAYOUT_VOUT,
    };

    tx.input.iter().any(|input| {
        input.previous_output == admin_payout_connector_outpoint
            || input.previous_output == unstaking_payout_connector_outpoint
    })
}

/// Classifies script-path spends of the claim's admin and unstaking payout connectors.
///
/// This is for transactions from validated Bitcoin blocks. Each connector has exactly one
/// script leaf (its blocking path); payouts use the key path. Bitcoin validates the script
/// commitment and witness. Missing witnesses and key-path spends remain unclassified.
pub fn classify_payout_blocker(claim_txid: Txid, tx: &Transaction) -> Option<PayoutBlocker> {
    let spends_blocking_path = |vout| {
        tx.input.iter().any(|input| {
            input.previous_output == OutPoint::new(claim_txid, vout)
                && input.witness.taproot_leaf_script().is_some()
        })
    };
    match (
        spends_blocking_path(ClaimTx::ADMIN_PAYOUT_VOUT),
        spends_blocking_path(ClaimTx::UNSTAKING_PAYOUT_VOUT),
    ) {
        (true, false) => Some(PayoutBlocker::Admin),
        (false, true) => Some(PayoutBlocker::Unstaking),
        (true, true) => Some(PayoutBlocker::AdminAndUnstaking),
        (false, false) => None,
    }
}

/// Check if `tx` consumes the operator's stake outpoint.
pub fn spends_stake_outpoint(stake_outpoint: &OutPoint, tx: &Transaction) -> bool {
    tx.input
        .iter()
        .any(|input| input.previous_output == *stake_outpoint)
}
