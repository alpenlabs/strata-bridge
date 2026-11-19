//! Unit tests for processing of the counterproof confirmation.

use std::collections::BTreeMap;

use bitcoin::Witness;
use strata_bridge_test_utils::bitcoin::generate_tx;
use strata_bridge_tx_graph::{
    game_graph::GameConnectors,
    transactions::prelude::{CounterproofNackData, CounterproofNackTx},
};

use crate::{
    graph::{
        duties::GraphDuty,
        errors::GSMError,
        events::{CounterProofConfirmedEvent, GraphEvent, NewBlockEvent},
        machine::{GraphSM, generate_game_graph},
        state::{CounterproofData, GraphState},
        tests::{
            GraphInvalidTransition, GraphTransition, LATER_BLOCK_HEIGHT, TEST_NONPOV_IDX,
            TEST_POV_IDX, create_nonpov_sm, create_sm, expected_bridge_proof_duty_at, get_state,
            mock_game_signatures,
            mock_states::{
                TEST_BRIDGE_PROOF_TX, TEST_FULFILLMENT_TXID, TEST_GRAPH_SUMMARY,
                all_state_variants, bridge_proof_posted_state, bridge_proof_posted_state_with,
                contested_state, contested_state_with_heights, with_last_bridge_proof_attempt,
            },
            test_completed_signatures, test_counterproof_tx, test_deposit_params,
            test_graph_invalid_transition, test_graph_sm_cfg, test_graph_sm_cfg_with_delay,
            test_graph_sm_ctx, test_graph_transition, with_cfg,
        },
        watchtower::watchtower_slot_for_operator,
    },
    state_machine::StateMachine,
    testing::test_transition,
};

/// Block height at which the counterproof transaction was confirmed.
const COUNTERPROOF_BLOCK_HEIGHT: u64 = LATER_BLOCK_HEIGHT + 50;

/// Creates a counterproof event for the given operator index using the test graph summary.
fn counterproof_event(counterprover_idx: u32) -> CounterProofConfirmedEvent {
    watchtower_slot_for_operator(
        test_graph_sm_ctx().operator_table(),
        TEST_POV_IDX,
        counterprover_idx,
    )
    .expect("counterprover should have a watchtower slot");

    CounterProofConfirmedEvent {
        counterproof_block_height: COUNTERPROOF_BLOCK_HEIGHT,
        tx: test_counterproof_tx(),
        counterprover_idx,
    }
}

/// Builds the expected `PublishCounterProofNack` duty that the POV operator should emit.
fn expected_nack_duty(counterprover_idx: u32) -> GraphDuty {
    let cfg = test_graph_sm_cfg();
    let ctx = test_graph_sm_ctx();
    let deposit_params = test_deposit_params();
    let setup_params = ctx.generate_setup_params(&cfg, &deposit_params);
    let connectors = GameConnectors::new(
        deposit_params.game_index,
        &cfg.game_graph_params,
        &setup_params,
    )
    .expect("game connectors are valid");

    let watchtower_slot = watchtower_slot_for_operator(
        test_graph_sm_ctx().operator_table(),
        TEST_POV_IDX,
        counterprover_idx,
    )
    .expect("counterprover should have a watchtower slot");

    let counterproof_connector = connectors.counterproof[watchtower_slot];

    let nack_data = CounterproofNackData {
        counterproof_txid: TEST_GRAPH_SUMMARY.counterproofs[watchtower_slot].counterproof,
    };
    let counterproof_nack_tx = CounterproofNackTx::new(nack_data, counterproof_connector);

    GraphDuty::PublishCounterProofNack {
        deposit_idx: ctx.deposit_idx(),
        counterprover_idx,
        completed_signatures: test_completed_signatures(),
        counterproof_nack_tx,
    }
}

// ===== From Contested =====

#[test]
fn event_accepted_from_contested_pov() {
    let event = counterproof_event(TEST_NONPOV_IDX);
    // A recent attempt means none is due at the counterproof's block; it carries over unchanged.
    let last_attempt = Some(COUNTERPROOF_BLOCK_HEIGHT - 1);

    let mut expected_counterproofs = BTreeMap::new();
    expected_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: event.counterproof_block_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    test_graph_transition(GraphTransition {
        from_state: with_last_bridge_proof_attempt(contested_state(), last_attempt),
        event: GraphEvent::CounterProofConfirmed(event.clone()),
        expected_state: GraphState::CounterProofPosted {
            last_block_height: COUNTERPROOF_BLOCK_HEIGHT,
            graph_data: test_deposit_params(),
            graph_summary: TEST_GRAPH_SUMMARY.clone(),
            signatures: vec![],
            fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
            contest_block_height: LATER_BLOCK_HEIGHT,
            last_bridge_proof_attempt_height: last_attempt,
            refuted_bridge_proof_txid: None,
            counterproofs_and_confs: expected_counterproofs,
            counterproof_nacks: BTreeMap::new(),
            stake_spent: None,
            payout_connector_spent: None,
            payout_blocker: None,
        },
        expected_duties: vec![expected_nack_duty(TEST_NONPOV_IDX)],
        expected_signals: vec![],
    });
}

#[test]
fn event_from_contested_pov_at_delay_end_emits_bridge_proof() {
    let contest_height = LATER_BLOCK_HEIGHT;
    counterproof_ends_delay(3, contest_height + 2, contest_height, contest_height + 3);
}

#[test]
fn event_in_contest_block_without_delay_emits_bridge_proof() {
    let contest_height = LATER_BLOCK_HEIGHT;
    counterproof_ends_delay(0, contest_height - 1, contest_height, contest_height);
}

/// The counterproof's block is the one that ends the delay. This transition absorbs that block, so
/// it must attempt the bridge proof alongside the NACK and record the attempt.
fn counterproof_ends_delay(
    delay: u16,
    last_block_height: u64,
    contest_height: u64,
    counterproof_height: u64,
) {
    let cfg = test_graph_sm_cfg_with_delay(delay);
    let event = CounterProofConfirmedEvent {
        counterproof_block_height: counterproof_height,
        ..counterproof_event(TEST_NONPOV_IDX)
    };

    let mut expected_counterproofs = BTreeMap::new();
    expected_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: counterproof_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        with_cfg(create_sm, cfg.clone()),
        get_state,
        (),
        GraphTransition {
            from_state: contested_state_with_heights(last_block_height, contest_height, vec![]),
            event: GraphEvent::CounterProofConfirmed(event),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: counterproof_height,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: contest_height,
                last_bridge_proof_attempt_height: Some(counterproof_height),
                refuted_bridge_proof_txid: None,
                counterproofs_and_confs: expected_counterproofs,
                counterproof_nacks: BTreeMap::new(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![
                expected_nack_duty(TEST_NONPOV_IDX),
                expected_bridge_proof_duty_at(&cfg, contest_height + u64::from(delay)),
            ],
            expected_signals: vec![],
        },
    );
}

#[test]
fn event_accepted_from_contested_nonpov() {
    let event = counterproof_event(TEST_NONPOV_IDX);

    let mut expected_counterproofs = BTreeMap::new();
    expected_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: event.counterproof_block_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        create_nonpov_sm,
        get_state,
        (),
        GraphTransition {
            from_state: contested_state(),
            event: GraphEvent::CounterProofConfirmed(event.clone()),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: COUNTERPROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: None,
                counterproofs_and_confs: expected_counterproofs,
                counterproof_nacks: BTreeMap::new(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        },
    );
}

// ===== From BridgeProofPosted =====

#[test]
fn event_accepted_from_bridge_proof_posted_pov() {
    let event = counterproof_event(TEST_NONPOV_IDX);

    let mut expected_counterproofs = BTreeMap::new();
    expected_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: event.counterproof_block_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    test_graph_transition(GraphTransition {
        from_state: bridge_proof_posted_state(),
        event: GraphEvent::CounterProofConfirmed(event.clone()),
        expected_state: GraphState::CounterProofPosted {
            last_block_height: LATER_BLOCK_HEIGHT,
            graph_data: test_deposit_params(),
            graph_summary: TEST_GRAPH_SUMMARY.clone(),
            signatures: vec![],
            fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
            contest_block_height: LATER_BLOCK_HEIGHT,
            last_bridge_proof_attempt_height: None,
            refuted_bridge_proof_txid: Some(TEST_BRIDGE_PROOF_TX.compute_txid()),
            counterproofs_and_confs: expected_counterproofs,
            counterproof_nacks: BTreeMap::new(),
            stake_spent: None,
            payout_connector_spent: None,
            payout_blocker: None,
        },
        expected_duties: vec![expected_nack_duty(TEST_NONPOV_IDX)],
        expected_signals: vec![],
    });
}

#[test]
fn event_accepted_from_bridge_proof_posted_nonpov() {
    let event = counterproof_event(TEST_NONPOV_IDX);

    let mut expected_counterproofs = BTreeMap::new();
    expected_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: event.counterproof_block_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        create_nonpov_sm,
        get_state,
        (),
        GraphTransition {
            from_state: bridge_proof_posted_state(),
            event: GraphEvent::CounterProofConfirmed(event.clone()),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: LATER_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: Some(TEST_BRIDGE_PROOF_TX.compute_txid()),
                counterproofs_and_confs: expected_counterproofs,
                counterproof_nacks: BTreeMap::new(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        },
    );
}

// ===== From CounterProofPosted (accumulation) =====

#[test]
fn event_accepted_from_counter_proof_posted_pov() {
    counterproof_accumulates(Some(COUNTERPROOF_BLOCK_HEIGHT - 1), false);
}

#[test]
fn event_from_counter_proof_posted_pov_due_emits_bridge_proof() {
    counterproof_accumulates(None, true);
}

/// A later counterproof is NACK'd, and also absorbs its block, so a due bridge proof attempt fires
/// with it.
fn counterproof_accumulates(last_attempt: Option<u64>, attempt_due: bool) {
    let cfg = test_graph_sm_cfg();
    let event = counterproof_event(TEST_NONPOV_IDX);

    let mut expected_counterproofs = BTreeMap::new();
    expected_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: event.counterproof_block_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    let counter_proof_posted =
        |last_block_height, last_bridge_proof_attempt_height, counterproofs_and_confs| {
            GraphState::CounterProofPosted {
                last_block_height,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height,
                refuted_bridge_proof_txid: None,
                counterproofs_and_confs,
                counterproof_nacks: BTreeMap::new(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            }
        };

    let mut expected_duties = vec![expected_nack_duty(TEST_NONPOV_IDX)];
    let mut expected_attempt = last_attempt;
    if attempt_due {
        expected_duties.push(expected_bridge_proof_duty_at(&cfg, LATER_BLOCK_HEIGHT));
        expected_attempt = Some(COUNTERPROOF_BLOCK_HEIGHT);
    }

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        with_cfg(create_sm, cfg),
        get_state,
        (),
        GraphTransition {
            from_state: counter_proof_posted(LATER_BLOCK_HEIGHT, last_attempt, BTreeMap::new()),
            event: GraphEvent::CounterProofConfirmed(event),
            expected_state: counter_proof_posted(
                COUNTERPROOF_BLOCK_HEIGHT,
                expected_attempt,
                expected_counterproofs,
            ),
            expected_duties,
            expected_signals: vec![],
        },
    );
}

// ===== Error Cases =====

#[test]
fn event_duplicate() {
    let event = counterproof_event(TEST_NONPOV_IDX);

    let mut existing_counterproofs = BTreeMap::new();
    existing_counterproofs.insert(
        event.counterprover_idx,
        CounterproofData {
            txid: event.tx.compute_txid(),
            conf_height: event.counterproof_block_height,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    let from_state = GraphState::CounterProofPosted {
        last_block_height: COUNTERPROOF_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures: vec![],
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: existing_counterproofs,
        counterproof_nacks: BTreeMap::new(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    test_graph_invalid_transition(GraphInvalidTransition {
        from_state,
        event: GraphEvent::CounterProofConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
    });
}

#[test]
fn event_rejected_invalid_txid() {
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: contested_state(),
        event: GraphEvent::CounterProofConfirmed(CounterProofConfirmedEvent {
            counterproof_block_height: COUNTERPROOF_BLOCK_HEIGHT,
            tx: generate_tx(0, 0),
            counterprover_idx: TEST_NONPOV_IDX,
        }),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_rejected_invalid_operator_idx() {
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: contested_state(),
        event: GraphEvent::CounterProofConfirmed(CounterProofConfirmedEvent {
            counterproof_block_height: COUNTERPROOF_BLOCK_HEIGHT,
            tx: test_counterproof_tx(),
            counterprover_idx: u32::MAX,
        }),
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
            event: GraphEvent::CounterProofConfirmed(counterproof_event(TEST_NONPOV_IDX)),
            expected_error: |e| matches!(e, GSMError::InvalidEvent { .. }),
        });
    }
}

// ===== Witnesses Without NACK Material =====

/// Witness that keeps the counterproof txid but does not decode into default-sighash signatures:
/// one per-byte signature carries an explicit `SIGHASH_ALL` byte, which only the holder of the
/// operator key can produce.
fn explicit_sighash_witness() -> Witness {
    let mut witness = test_counterproof_tx().input[0].witness.to_vec();
    witness[0].push(0x01);
    Witness::from_slice(&witness)
}

/// Both the graph owner and a watchtower record a confirmed counterproof whose witness yields no
/// NACK material, and the graph owner emits no NACK for it.
#[test]
fn event_accepted_without_decodable_signatures() {
    let create_sms: [fn(GraphState) -> GraphSM; 2] = [create_sm, create_nonpov_sm];

    for witness in [explicit_sighash_witness(), Witness::new()] {
        let mut event = counterproof_event(TEST_NONPOV_IDX);
        event.tx.input[0].witness = witness;
        assert_eq!(
            event.tx.compute_txid(),
            test_counterproof_tx().compute_txid()
        );

        let expected_counterproofs = BTreeMap::from([(
            event.counterprover_idx,
            CounterproofData {
                txid: event.tx.compute_txid(),
                conf_height: event.counterproof_block_height,
                completed_signatures: None,
            },
        )]);

        for create_sm in create_sms {
            test_transition::<GraphSM, _, _, _, _, _, _, _>(
                create_sm,
                get_state,
                (),
                GraphTransition {
                    from_state: bridge_proof_posted_state(),
                    event: GraphEvent::CounterProofConfirmed(event.clone()),
                    expected_state: GraphState::CounterProofPosted {
                        last_block_height: LATER_BLOCK_HEIGHT,
                        graph_data: test_deposit_params(),
                        graph_summary: TEST_GRAPH_SUMMARY.clone(),
                        signatures: vec![],
                        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                        contest_block_height: LATER_BLOCK_HEIGHT,
                        last_bridge_proof_attempt_height: None,
                        refuted_bridge_proof_txid: Some(TEST_BRIDGE_PROOF_TX.compute_txid()),
                        counterproofs_and_confs: expected_counterproofs.clone(),
                        counterproof_nacks: BTreeMap::new(),
                        stake_spent: None,
                        payout_connector_spent: None,
                        payout_blocker: None,
                    },
                    expected_duties: vec![],
                    expected_signals: vec![],
                },
            );
        }
    }
}

/// The watchtower ACKs its confirmed counterproof once the NACK window has passed, even when the
/// witness yields no NACK material.
#[test]
fn watchtower_acks_counterproof_without_decodable_signatures() {
    let cfg = test_graph_sm_cfg();
    let game = generate_game_graph(&cfg, &test_graph_sm_ctx(), &test_deposit_params())
        .expect("game graph is valid");
    let mut sm = create_nonpov_sm(bridge_proof_posted_state_with(
        LATER_BLOCK_HEIGHT,
        mock_game_signatures(&game),
    ));

    let mut event = counterproof_event(TEST_NONPOV_IDX);
    event.tx.input[0].witness = explicit_sighash_witness();
    event.counterproof_block_height = LATER_BLOCK_HEIGHT + 1;
    let recorded = sm
        .process_event((), event.clone().into())
        .expect("a confirmed counterproof is accepted");
    assert!(recorded.duties.is_empty());

    let block_height = event.counterproof_block_height
        + u64::from(cfg.game_graph_params.nack_timelock.value())
        + 1;
    let matured = sm
        .process_event((), NewBlockEvent { block_height }.into())
        .expect("a new block is accepted");
    assert!(matches!(
        matured.duties.as_slice(),
        [GraphDuty::PublishCounterProofAck { .. }]
    ));
}

/// The stored encoding round-trips a counterproof with and without NACK material.
#[test]
fn counterproof_data_roundtrips_with_and_without_signatures() {
    for completed_signatures in [None, Some(test_completed_signatures())] {
        let data = CounterproofData {
            txid: test_counterproof_tx().compute_txid(),
            conf_height: COUNTERPROOF_BLOCK_HEIGHT,
            completed_signatures,
        };
        let bytes = postcard::to_allocvec(&data).unwrap();
        assert_eq!(
            postcard::from_bytes::<CounterproofData>(&bytes).unwrap(),
            data
        );
    }
}

/// Returns `true` if the state is valid for [`GraphEvent::CounterProofConfirmed`].
fn state_is_valid(state: &GraphState) -> bool {
    matches!(
        state,
        GraphState::Contested { .. }
            | GraphState::BridgeProofPosted { .. }
            | GraphState::CounterProofPosted { .. }
    )
}
