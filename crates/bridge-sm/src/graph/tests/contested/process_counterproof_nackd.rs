//! Unit tests for processing of counterproof NACK confirmation.
//!
//! Tests use a two-slot graph summary ([`test_graph_summary`]) so that the
//! `AllNackd` transition requires two NACKs — one per watchtower slot.

use std::collections::BTreeMap;

use bitcoin::{OutPoint, Txid, hashes::Hash, relative};
use strata_bridge_test_utils::bitcoin::{generate_spending_tx, generate_tx};
use strata_bridge_tx_graph::{
    game_graph::GameGraphSummary,
    transactions::{contest::ContestTx, counterproof::CounterproofTx},
};

use crate::{
    graph::{
        errors::GSMError,
        events::{CounterProofNackConfirmedEvent, GraphEvent},
        machine::GraphSM,
        state::{AbortReason, CounterproofData, GraphState, PayoutBlocker},
        tests::{
            GraphInvalidTransition, GraphTransition, LATER_BLOCK_HEIGHT, NACK_TIMELOCK,
            TEST_NONPOV_IDX, TEST_POV_IDX, build_test_graph_summary, create_nonpov_sm, get_state,
            mock_states::{
                TEST_FULFILLMENT_TXID, all_nackd_state, all_state_variants,
                counter_proof_posted_state,
            },
            test_completed_signatures, test_deposit_params, test_graph_invalid_transition,
            test_graph_sm_ctx, test_graph_transition,
        },
        watchtower::watchtower_slot_for_operator,
    },
    testing::test_transition,
};

/// A second non-POV operator index for multi-slot tests.
const SECOND_NONPOV_IDX: u32 = 2;
const COUNTERPROOF_BLOCK_HEIGHT: u64 = LATER_BLOCK_HEIGHT + 1;
fn nack_block_height() -> u64 {
    COUNTERPROOF_BLOCK_HEIGHT + u64::from(NACK_TIMELOCK.value())
}

/// Graph summary with distinct counterproof and ACK transactions for each watchtower.
fn test_graph_summary() -> GameGraphSummary {
    let mut summary = build_test_graph_summary(2);
    for (slot, counterproof) in summary.counterproofs.iter_mut().enumerate() {
        counterproof.counterproof = generate_spending_tx(
            OutPoint::new(summary.contest, ContestTx::counterproof_vout(slot as u32)),
            &[],
        )
        .compute_txid();
        let mut ack = generate_spending_tx(
            OutPoint::new(counterproof.counterproof, CounterproofTx::ACK_NACK_VOUT),
            &[],
        );
        ack.input[0].sequence = relative::LockTime::Blocks(NACK_TIMELOCK).into();
        counterproof.counterproof_ack = ack.compute_txid();
    }
    summary
}

/// Creates a NACK tx that spends the ACK/NACK output of the counterproof at the given
/// watchtower slot in the two-slot test summary.
fn nack_tx_for_slot(slot: usize) -> bitcoin::Transaction {
    let summary = test_graph_summary();
    generate_spending_tx(
        OutPoint {
            txid: summary.counterproofs[slot].counterproof,
            vout: CounterproofTx::ACK_NACK_VOUT,
        },
        &[],
    )
}

/// Creates a nack event for the given counterprover.
fn nack_event(counterprover_idx: u32) -> CounterProofNackConfirmedEvent {
    let slot = watchtower_slot_for_operator(
        test_graph_sm_ctx().operator_table(),
        TEST_POV_IDX,
        counterprover_idx,
    )
    .expect("nack_event called with graph owner index");
    let tx = nack_tx_for_slot(slot);
    CounterProofNackConfirmedEvent {
        tx,
        counterprover_idx,
    }
}

/// Builds a `CounterProofPosted` state with two watchtower slots, counterproofs posted by
/// both non-POV operators, and `nacked_idxs` already nacked.
fn counter_proof_posted_state_with_nacks(nacked_idxs: &[u32]) -> GraphState {
    let summary = test_graph_summary();
    let first_counterproof_txid = summary.counterproofs[0].counterproof;
    let second_counterproof_txid = summary.counterproofs[1].counterproof;

    GraphState::CounterProofPosted {
        last_block_height: nack_block_height(),
        graph_data: test_deposit_params(),
        graph_summary: summary,
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: BTreeMap::from([
            (
                TEST_NONPOV_IDX,
                CounterproofData {
                    txid: first_counterproof_txid,
                    conf_height: COUNTERPROOF_BLOCK_HEIGHT,
                    completed_signatures: Some(test_completed_signatures()),
                },
            ),
            (
                SECOND_NONPOV_IDX,
                CounterproofData {
                    txid: second_counterproof_txid,
                    conf_height: COUNTERPROOF_BLOCK_HEIGHT,
                    completed_signatures: Some(test_completed_signatures()),
                },
            ),
        ]),
        counterproof_nacks: nacked_idxs
            .iter()
            .map(|&idx| (idx, nack_event(idx).tx.compute_txid()))
            .collect(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

#[test]
fn first_nack_stays_in_counter_proof_posted() {
    let summary = test_graph_summary();
    let first_counterproof_txid = summary.counterproofs[0].counterproof;
    let second_counterproof_txid = summary.counterproofs[1].counterproof;
    let from_state = counter_proof_posted_state_with_nacks(&[]);
    let event = nack_event(TEST_NONPOV_IDX);

    test_graph_transition(GraphTransition {
        from_state,
        event: GraphEvent::CounterProofNackConfirmed(event.clone()),
        expected_state: GraphState::CounterProofPosted {
            last_block_height: nack_block_height(),
            graph_data: test_deposit_params(),
            graph_summary: summary,
            signatures: Default::default(),
            fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
            contest_block_height: LATER_BLOCK_HEIGHT,
            last_bridge_proof_attempt_height: None,
            refuted_bridge_proof_txid: None,
            counterproofs_and_confs: BTreeMap::from([
                (
                    TEST_NONPOV_IDX,
                    CounterproofData {
                        txid: first_counterproof_txid,
                        conf_height: COUNTERPROOF_BLOCK_HEIGHT,
                        completed_signatures: Some(test_completed_signatures()),
                    },
                ),
                (
                    SECOND_NONPOV_IDX,
                    CounterproofData {
                        txid: second_counterproof_txid,
                        conf_height: COUNTERPROOF_BLOCK_HEIGHT,
                        completed_signatures: Some(test_completed_signatures()),
                    },
                ),
            ]),
            counterproof_nacks: BTreeMap::from([(TEST_NONPOV_IDX, event.tx.compute_txid())]),
            stake_spent: None,
            payout_connector_spent: None,
            payout_blocker: None,
        },
        expected_duties: vec![],
        expected_signals: vec![],
    });
}

#[test]
fn second_nack_transitions_to_all_nackd() {
    let summary = test_graph_summary();
    let event = nack_event(SECOND_NONPOV_IDX);

    test_graph_transition(GraphTransition {
        from_state: counter_proof_posted_state_with_nacks(&[TEST_NONPOV_IDX]),
        event: GraphEvent::CounterProofNackConfirmed(event),
        expected_state: GraphState::AllNackd {
            last_block_height: nack_block_height(),
            graph_data: test_deposit_params(),
            signatures: Default::default(),
            claim_txid: summary.claim,
            contest_txid: summary.contest,
            final_nack_txid: nack_event(SECOND_NONPOV_IDX).tx.compute_txid(),
            fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
            contest_block_height: LATER_BLOCK_HEIGHT,
            expected_payout_txid: summary.contested_payout,
            possible_slash_txid: summary.slash,
        },
        expected_duties: vec![],
        expected_signals: vec![],
    });
}

#[test]
fn second_nack_transitions_to_all_nackd_nonpov() {
    let summary = test_graph_summary();
    let event = nack_event(SECOND_NONPOV_IDX);

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        create_nonpov_sm,
        get_state,
        (),
        GraphTransition {
            from_state: counter_proof_posted_state_with_nacks(&[TEST_NONPOV_IDX]),
            event: GraphEvent::CounterProofNackConfirmed(event),
            expected_state: GraphState::AllNackd {
                last_block_height: nack_block_height(),
                graph_data: test_deposit_params(),
                signatures: Default::default(),
                claim_txid: summary.claim,
                contest_txid: summary.contest,
                final_nack_txid: nack_event(SECOND_NONPOV_IDX).tx.compute_txid(),
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                expected_payout_txid: summary.contested_payout,
                possible_slash_txid: summary.slash,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        },
    );
}

/// Pre-recording a payout connector spend on `CounterProofPosted` causes
/// the final NACK to abort instead of entering `AllNackd` — the only
/// remaining path from that state is the contested payout, which consumes
/// the connector and is therefore impossible once the connector is gone.
#[test]
fn final_nack_aborts_when_payout_connector_spent() {
    let connector_spending_txid = Txid::from_byte_array([0xcd; 32]);
    let mut from_state = counter_proof_posted_state_with_nacks(&[TEST_NONPOV_IDX]);
    let claim_txid = from_state
        .claim_txid()
        .expect("counterproof posted state must have claim txid");
    assert!(
        from_state.set_payout_connector_spent(connector_spending_txid, Some(PayoutBlocker::Admin))
    );

    test_graph_transition(GraphTransition {
        from_state,
        event: GraphEvent::CounterProofNackConfirmed(nack_event(SECOND_NONPOV_IDX)),
        expected_state: GraphState::Aborted {
            claim_txid: Some(claim_txid),
            reason: AbortReason::PayoutConnectorSpent {
                spending_txid: connector_spending_txid,
            },
            payout_blocker: Some(PayoutBlocker::Admin),
        },
        expected_duties: vec![],
        expected_signals: vec![],
    });
}

/// A pre-recorded `stake_spent` on `CounterProofPosted` does *not* trigger
/// proactive abort on the final NACK — the contested payout (the only
/// remaining path) does not depend on the stake outpoint.
#[test]
fn final_nack_does_not_abort_when_only_stake_spent() {
    let summary = test_graph_summary();
    let stake_spending_txid = Txid::from_byte_array([0xab; 32]);
    let mut from_state = counter_proof_posted_state_with_nacks(&[TEST_NONPOV_IDX]);
    assert!(from_state.set_stake_spent(stake_spending_txid));

    test_graph_transition(GraphTransition {
        from_state,
        event: GraphEvent::CounterProofNackConfirmed(nack_event(SECOND_NONPOV_IDX)),
        expected_state: GraphState::AllNackd {
            last_block_height: nack_block_height(),
            graph_data: test_deposit_params(),
            signatures: Default::default(),
            claim_txid: summary.claim,
            contest_txid: summary.contest,
            final_nack_txid: nack_event(SECOND_NONPOV_IDX).tx.compute_txid(),
            fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
            contest_block_height: LATER_BLOCK_HEIGHT,
            expected_payout_txid: summary.contested_payout,
            possible_slash_txid: summary.slash,
        },
        expected_duties: vec![],
        expected_signals: vec![],
    });
}

#[test]
fn event_duplicate() {
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: counter_proof_posted_state_with_nacks(&[TEST_NONPOV_IDX]),
        event: GraphEvent::CounterProofNackConfirmed(nack_event(TEST_NONPOV_IDX)),
        expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
    });
}

#[test]
fn event_duplicate_from_all_nackd() {
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: all_nackd_state(),
        event: GraphEvent::CounterProofNackConfirmed(nack_event(TEST_NONPOV_IDX)),
        expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
    });
}

#[test]
fn event_rejected_no_counterproof_posted() {
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: counter_proof_posted_state(),
        event: GraphEvent::CounterProofNackConfirmed(nack_event(TEST_NONPOV_IDX)),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_rejected_invalid_operator_idx() {
    let event = CounterProofNackConfirmedEvent {
        tx: generate_tx(0, 0),
        counterprover_idx: u32::MAX,
    };
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: counter_proof_posted_state_with_nacks(&[]),
        event: GraphEvent::CounterProofNackConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Rejected { reason, .. } if reason.contains("not in operator table")),
    });
}

#[test]
fn event_rejected_wrong_outpoint() {
    let event = CounterProofNackConfirmedEvent {
        tx: generate_tx(0, 0),
        counterprover_idx: TEST_NONPOV_IDX,
    };
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: counter_proof_posted_state_with_nacks(&[]),
        event: GraphEvent::CounterProofNackConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_rejected_when_tx_is_counterproof_ack() {
    let mut summary = test_graph_summary();
    let slot = watchtower_slot_for_operator(
        test_graph_sm_ctx().operator_table(),
        TEST_POV_IDX,
        TEST_NONPOV_IDX,
    )
    .expect("non-pov idx must have a watchtower slot");
    let ack_looking_as_nack = nack_tx_for_slot(slot);
    summary.counterproofs[slot].counterproof_ack = ack_looking_as_nack.compute_txid();

    let first_counterproof_txid = summary.counterproofs[0].counterproof;
    let second_counterproof_txid = summary.counterproofs[1].counterproof;
    let from_state = GraphState::CounterProofPosted {
        last_block_height: nack_block_height(),
        graph_data: test_deposit_params(),
        graph_summary: summary,
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: BTreeMap::from([
            (
                TEST_NONPOV_IDX,
                CounterproofData {
                    txid: first_counterproof_txid,
                    conf_height: COUNTERPROOF_BLOCK_HEIGHT,
                    completed_signatures: Some(test_completed_signatures()),
                },
            ),
            (
                SECOND_NONPOV_IDX,
                CounterproofData {
                    txid: second_counterproof_txid,
                    conf_height: COUNTERPROOF_BLOCK_HEIGHT,
                    completed_signatures: Some(test_completed_signatures()),
                },
            ),
        ]),
        counterproof_nacks: BTreeMap::new(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    let event = CounterProofNackConfirmedEvent {
        tx: ack_looking_as_nack,
        counterprover_idx: TEST_NONPOV_IDX,
    };
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state,
        event: GraphEvent::CounterProofNackConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_invalid() {
    for from_state in all_state_variants()
        .into_iter()
        .filter(|state| !state_is_valid(state))
    {
        test_graph_invalid_transition(GraphInvalidTransition {
            from_state,
            event: GraphEvent::CounterProofNackConfirmed(nack_event(TEST_NONPOV_IDX)),
            expected_error: |e| matches!(e, GSMError::InvalidEvent { .. }),
        });
    }
}

fn state_is_valid(state: &GraphState) -> bool {
    matches!(
        state,
        GraphState::CounterProofPosted { .. } | GraphState::AllNackd { .. }
    )
}
