//! Unit tests for processing of the bridge proof confirmation.

use std::{collections::BTreeMap, sync::Arc};

use bitcoin::{ScriptBuf, Transaction, Txid, hashes::Hash, script::PushBytesBuf};
use strata_bridge_test_utils::bitcoin::generate_tx;
use strata_predicate::PredicateKey;

use crate::{
    graph::{
        duties::GraphDuty,
        errors::GSMError,
        events::{BridgeProofConfirmedEvent, GraphEvent},
        machine::{GraphSM, generate_game_graph},
        state::{CounterproofData, GraphState},
        tests::{
            GraphInvalidTransition, GraphTransition, LATER_BLOCK_HEIGHT, TEST_NONPOV_IDX,
            create_nonpov_sm, create_sm, expected_potential_counterproof_duty, get_state,
            mock_game_signatures,
            mock_states::{
                TEST_FULFILLMENT_TXID, TEST_GRAPH_SUMMARY, all_state_variants,
                bridge_proof_posted_state, contested_state, contested_state_with,
                counter_proof_posted_state, counter_proof_posted_without_refuted_proof_state,
                counter_proof_posted_without_refuted_proof_state_with_signatures,
            },
            test_bridge_proof_tx, test_completed_signatures, test_deposit_params,
            test_graph_invalid_transition, test_graph_sm_cfg, test_graph_transition,
        },
    },
    state_machine::StateMachine,
    testing::test_transition,
    tx_classifier::TxClassifier,
};

/// Block height at which the bridge proof transaction was confirmed.
const BRIDGE_PROOF_BLOCK_HEIGHT: u64 = u64::MAX;

fn bridge_proof_event() -> BridgeProofConfirmedEvent {
    BridgeProofConfirmedEvent {
        bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
        tx: test_bridge_proof_tx(),
    }
}

/// Creates a config with a never-accept predicate so proof verification always rejects.
fn cfg_with_reject_predicate() -> Arc<crate::graph::config::GraphSMCfg> {
    let mut cfg = (*test_graph_sm_cfg()).clone();
    cfg.bridge_proof_predicate = PredicateKey::never_accept();
    Arc::new(cfg)
}

#[test]
fn event_accepted_pov_no_duties() {
    let event = bridge_proof_event();

    test_graph_transition(GraphTransition {
        from_state: contested_state(),
        event: GraphEvent::BridgeProofConfirmed(event.clone()),
        expected_state: GraphState::BridgeProofPosted {
            last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
            graph_data: test_deposit_params(),
            graph_summary: TEST_GRAPH_SUMMARY.clone(),
            signatures: vec![],
            fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
            contest_block_height: LATER_BLOCK_HEIGHT,
            bridge_proof_txid: event.tx.compute_txid(),
            bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
            stake_spent: None,
            payout_connector_spent: None,
            payout_blocker: None,
        },
        expected_duties: vec![],
        expected_signals: vec![],
    });
}

#[test]
fn watchtower_emits_potential_counterproof_when_proof_valid() {
    let cfg = test_graph_sm_cfg();
    let event = bridge_proof_event();
    let sm = create_nonpov_sm(contested_state());
    let game_graph = generate_game_graph(&cfg, sm.context(), &test_deposit_params())
        .expect("game graph is valid");
    let signatures = mock_game_signatures(&game_graph);
    let expected_duty = expected_potential_counterproof_duty(
        &cfg,
        &sm,
        &signatures,
        BRIDGE_PROOF_BLOCK_HEIGHT,
        event.tx.compute_txid(),
    );

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        create_nonpov_sm,
        get_state,
        (),
        GraphTransition {
            from_state: contested_state_with(LATER_BLOCK_HEIGHT, signatures.clone()),
            event: GraphEvent::BridgeProofConfirmed(event.clone()),
            expected_state: GraphState::BridgeProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures,
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                bridge_proof_txid: event.tx.compute_txid(),
                bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![expected_duty],
            expected_signals: vec![],
        },
    );
}

#[test]
fn watchtower_emits_potential_counterproof_even_when_proof_invalid() {
    let cfg = cfg_with_reject_predicate();
    let event = bridge_proof_event();
    let sm = create_nonpov_sm(contested_state());
    let game_graph = generate_game_graph(&cfg, sm.context(), &test_deposit_params())
        .expect("game graph is valid");
    let signatures = mock_game_signatures(&game_graph);
    let expected_duty = expected_potential_counterproof_duty(
        &cfg,
        &sm,
        &signatures,
        BRIDGE_PROOF_BLOCK_HEIGHT,
        event.tx.compute_txid(),
    );

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_nonpov_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state: contested_state_with(LATER_BLOCK_HEIGHT, signatures.clone()),
            event: GraphEvent::BridgeProofConfirmed(event.clone()),
            expected_state: GraphState::BridgeProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures,
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                bridge_proof_txid: event.tx.compute_txid(),
                bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![expected_duty],
            expected_signals: vec![],
        },
    );
}

#[test]
fn accepts_bridge_proof_posted_after_counterproof() {
    let cfg = test_graph_sm_cfg();
    let event = bridge_proof_event();
    let event_tx = event.tx.clone();
    let sm = create_nonpov_sm(counter_proof_posted_without_refuted_proof_state());
    let game_graph = generate_game_graph(&cfg, sm.context(), &test_deposit_params())
        .expect("game graph is valid");
    let signatures = mock_game_signatures(&game_graph);
    let expected_duty = expected_potential_counterproof_duty(
        &cfg,
        &sm,
        &signatures,
        BRIDGE_PROOF_BLOCK_HEIGHT,
        event_tx.compute_txid(),
    );

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        create_nonpov_sm,
        get_state,
        (),
        GraphTransition {
            from_state: counter_proof_posted_without_refuted_proof_state_with_signatures(
                signatures.clone(),
            ),
            event: GraphEvent::BridgeProofConfirmed(event),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures,
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: Some(event_tx.compute_txid()),
                counterproofs_and_confs: Default::default(),
                counterproof_nacks: Default::default(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![expected_duty],
            expected_signals: vec![],
        },
    );
}

#[test]
fn watchtower_emits_potential_counterproof_on_late_proof_even_when_invalid() {
    let cfg = cfg_with_reject_predicate();
    let event = bridge_proof_event();
    let sm = create_nonpov_sm(counter_proof_posted_without_refuted_proof_state());
    let game_graph = generate_game_graph(&cfg, sm.context(), &test_deposit_params())
        .expect("game graph is valid");
    let signatures = mock_game_signatures(&game_graph);
    let expected_duty = expected_potential_counterproof_duty(
        &cfg,
        &sm,
        &signatures,
        BRIDGE_PROOF_BLOCK_HEIGHT,
        event.tx.compute_txid(),
    );

    let from_state = GraphState::CounterProofPosted {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures: signatures.clone(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: Default::default(),
        counterproof_nacks: Default::default(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_nonpov_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state,
            event: GraphEvent::BridgeProofConfirmed(event.clone()),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures,
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: Some(event.tx.compute_txid()),
                counterproofs_and_confs: Default::default(),
                counterproof_nacks: Default::default(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![expected_duty],
            expected_signals: vec![],
        },
    );
}

#[test]
fn pov_watchtower_skips_counterproof_even_when_proof_invalid() {
    let cfg = cfg_with_reject_predicate();
    let event = bridge_proof_event();

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state: contested_state(),
            event: GraphEvent::BridgeProofConfirmed(event.clone()),
            expected_state: GraphState::BridgeProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                bridge_proof_txid: event.tx.compute_txid(),
                bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        },
    );
}

#[test]
fn watchtower_skips_counterproof_when_already_posted_on_late_invalid_proof() {
    let cfg = cfg_with_reject_predicate();
    let event = bridge_proof_event();

    let existing_counterproof_txid = Txid::from_byte_array([0xCD; 32]);
    let mut counterproofs_and_confs = BTreeMap::new();
    counterproofs_and_confs.insert(
        TEST_NONPOV_IDX,
        CounterproofData {
            txid: existing_counterproof_txid,
            conf_height: LATER_BLOCK_HEIGHT,
            completed_signatures: Some(test_completed_signatures()),
        },
    );

    let from_state = GraphState::CounterProofPosted {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: counterproofs_and_confs.clone(),
        counterproof_nacks: BTreeMap::new(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    let event_tx = event.tx.clone();
    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_nonpov_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state,
            event: GraphEvent::BridgeProofConfirmed(event),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: Some(event_tx.compute_txid()),
                counterproofs_and_confs,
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

#[test]
fn pov_skips_counterproof_on_late_invalid_proof() {
    let cfg = cfg_with_reject_predicate();
    let event = bridge_proof_event();
    let event_tx = event.tx.clone();

    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state: counter_proof_posted_without_refuted_proof_state(),
            event: GraphEvent::BridgeProofConfirmed(event),
            expected_state: GraphState::CounterProofPosted {
                last_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
                graph_data: test_deposit_params(),
                graph_summary: TEST_GRAPH_SUMMARY.clone(),
                signatures: vec![],
                fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
                contest_block_height: LATER_BLOCK_HEIGHT,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: Some(event_tx.compute_txid()),
                counterproofs_and_confs: Default::default(),
                counterproof_nacks: Default::default(),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        },
    );
}

#[test]
fn event_duplicate() {
    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: bridge_proof_posted_state(),
        event: GraphEvent::BridgeProofConfirmed(bridge_proof_event()),
        expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
    });

    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: counter_proof_posted_state(),
        event: GraphEvent::BridgeProofConfirmed(bridge_proof_event()),
        expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
    });
}

#[test]
fn event_rejected_wrong_outpoint_from_contested() {
    let event = BridgeProofConfirmedEvent {
        bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
        tx: generate_tx(0, 0),
    };

    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: contested_state(),
        event: GraphEvent::BridgeProofConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_rejected_wrong_outpoint_from_counterproof_posted() {
    let event = BridgeProofConfirmedEvent {
        bridge_proof_block_height: BRIDGE_PROOF_BLOCK_HEIGHT,
        tx: generate_tx(0, 0),
    };

    test_graph_invalid_transition(GraphInvalidTransition {
        from_state: counter_proof_posted_without_refuted_proof_state(),
        event: GraphEvent::BridgeProofConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_rejected_bridge_proof_timeout_txid_from_contested() {
    // Set bridge_proof_timeout to the bridge proof tx's txid so the validation
    // rejects it even though it spends the correct contest proof connector.
    let event = bridge_proof_event();
    let from_state = contested_state_with_timeout_txid(event.tx.compute_txid());

    test_graph_invalid_transition(GraphInvalidTransition {
        from_state,
        event: GraphEvent::BridgeProofConfirmed(event),
        expected_error: |e| matches!(e, GSMError::Rejected { .. }),
    });
}

#[test]
fn event_rejected_bridge_proof_timeout_txid_from_counterproof_posted() {
    let event = bridge_proof_event();
    let from_state =
        counter_proof_posted_without_refuted_proof_state_with_timeout_txid(event.tx.compute_txid());

    test_graph_invalid_transition(GraphInvalidTransition {
        from_state,
        event: GraphEvent::BridgeProofConfirmed(event),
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
            event: GraphEvent::BridgeProofConfirmed(bridge_proof_event()),
            expected_error: |e| matches!(e, GSMError::InvalidEvent { .. }),
        });
    }
}

/// Builds a `Contested` state with `bridge_proof_timeout` set to the given txid.
fn contested_state_with_timeout_txid(timeout_txid: bitcoin::Txid) -> GraphState {
    let mut summary = TEST_GRAPH_SUMMARY.clone();
    summary.bridge_proof_timeout = timeout_txid;
    GraphState::Contested {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: summary,
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        fulfillment_block_height: Some(LATER_BLOCK_HEIGHT),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Builds a `CounterProofPosted` state (no refuted proof) with `bridge_proof_timeout` set to the
/// given txid.
fn counter_proof_posted_without_refuted_proof_state_with_timeout_txid(
    timeout_txid: bitcoin::Txid,
) -> GraphState {
    let mut summary = TEST_GRAPH_SUMMARY.clone();
    summary.bridge_proof_timeout = timeout_txid;
    GraphState::CounterProofPosted {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: summary,
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: Default::default(),
        counterproof_nacks: Default::default(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Returns `true` if the state is valid for [`GraphEvent::BridgeProofConfirmed`].
fn state_is_valid(state: &GraphState) -> bool {
    matches!(state, GraphState::Contested { .. })
        || matches!(state, GraphState::CounterProofPosted { refuted_bridge_proof_txid, .. } if refuted_bridge_proof_txid.is_none())
        // Yield Duplicate error, but still valid to receive the event:
        || matches!(state, GraphState::BridgeProofPosted { .. })
        || matches!(state, GraphState::CounterProofPosted { refuted_bridge_proof_txid, .. } if refuted_bridge_proof_txid.is_some())
}

/// A small proof payload, and one that alone nearly fills FoundationDB's 100,000-byte value limit.
const SMALL_PAYLOAD_LEN: usize = 10;
const LARGE_PAYLOAD_LEN: usize = 99_000;

fn bridge_proof_tx_with_payload(payload_len: usize) -> Transaction {
    let mut tx = test_bridge_proof_tx();
    let payload = PushBytesBuf::try_from(vec![0xab; payload_len]).expect("payload fits a push");
    tx.output
        .last_mut()
        .expect("has a proof output")
        .script_pubkey = ScriptBuf::new_op_return(payload);
    tx
}

#[test]
fn persisted_size_is_independent_of_bridge_proof_tx_size() {
    let cfg = test_graph_sm_cfg();
    let sm = create_nonpov_sm(contested_state());
    let game_graph = generate_game_graph(&cfg, sm.context(), &test_deposit_params())
        .expect("game graph is valid");
    let signatures = mock_game_signatures(&game_graph);
    let large_tx = bridge_proof_tx_with_payload(LARGE_PAYLOAD_LEN);

    for from_state in [
        contested_state_with(LATER_BLOCK_HEIGHT, signatures.clone()),
        counter_proof_posted_without_refuted_proof_state_with_signatures(signatures),
    ] {
        let [small, large] =
            [&bridge_proof_tx_with_payload(SMALL_PAYLOAD_LEN), &large_tx].map(|tx| {
                let mut sm = create_nonpov_sm(from_state.clone());
                let event = sm
                    .classify_tx(&(), tx, BRIDGE_PROOF_BLOCK_HEIGHT)
                    .expect("contest proof connector spend is a bridge proof");
                sm.process_event((), event)
                    .expect("bridge proof is accepted");
                postcard::to_allocvec(&sm).expect("state machine must serialize")
            });
        assert_eq!(small.len(), large.len());

        let restored: GraphSM = postcard::from_bytes(&large).expect("state machine must decode");
        let duties = restored
            .process_retry_tick(cfg.clone())
            .expect("retry tick is handled")
            .duties;
        assert!(
            matches!(
                duties.as_slice(),
                [GraphDuty::PotentialCounterProof { bridge_proof_txid, .. }]
                    if *bridge_proof_txid == large_tx.compute_txid()
            ),
            "expected one PotentialCounterProof for the bridge proof but got {duties:?}"
        );
    }
}
