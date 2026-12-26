//! Unit Tests for process_graph_data
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bitcoin::secp256k1::{PublicKey, SECP256K1, SecretKey};
    use strata_bridge_primitives::{
        operator_table::OperatorTable,
        types::{GraphIdx, OperatorIdx},
    };
    use strata_bridge_test_utils::bridge_fixtures::test_operator_table;

    use crate::{
        graph::{
            duties::GraphDuty,
            errors::GSMError,
            events::{GraphDataGeneratedEvent, GraphEvent},
            machine::GraphSM,
            state::{GraphState, PayoutKind},
            tests::{
                GraphInvalidTransition, INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_NONPOV_IDX,
                TEST_POV_IDX, create_nonpov_sm, create_sm, get_state, test_deposit_params,
                test_graph_invalid_transition, test_graph_invalid_transition_with,
                test_graph_sm_cfg, test_graph_sm_ctx, test_graph_summary,
            },
        },
        testing::EventSequence,
    };

    /// Creates a test [`GraphDataGeneratedEvent`] with deterministic values.
    fn test_graph_data_event() -> GraphDataGeneratedEvent {
        let params = test_deposit_params();
        GraphDataGeneratedEvent {
            graph_idx: GraphIdx {
                deposit: 0,
                operator: 0,
            },
            claim_funds: Default::default(),
            adaptor_pubkeys: params.adaptor_pubkeys,
            fault_pubkeys: params.fault_pubkeys,
        }
    }

    #[test]
    fn test_process_graph_data_pov_operator() {
        let initial_state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: false,
        };

        // POV operator processing its own graph — no VerifyAdaptors duties expected.
        let sm = create_sm(initial_state);
        let mut seq = EventSequence::new(sm, get_state);

        seq.process((), GraphEvent::GraphDataProduced(test_graph_data_event()));

        seq.assert_no_errors();
        assert!(matches!(seq.state(), GraphState::AdaptorsVerified { .. }));
        assert!(
            matches!(
                seq.all_duties().as_slice(),
                [GraphDuty::PublishGraphNonces { .. }]
            ),
            "Expected exactly 1 PublishGraphNonces duty to be emitted"
        );
    }

    #[test]
    fn test_process_graph_data_nonpov_operator() {
        let initial_state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: false,
        };

        // Non-POV operator's graph — VerifyAdaptors duties should be emitted.
        let sm = create_nonpov_sm(initial_state);
        let mut seq = EventSequence::new(sm, get_state);

        seq.process((), GraphEvent::GraphDataProduced(test_graph_data_event()));

        seq.assert_no_errors();
        assert!(matches!(seq.state(), GraphState::GraphGenerated { .. }));

        // Check that a VerifyAdaptors duty was emitted with the correct watchtower index
        assert!(
            matches!(
                seq.all_duties().as_slice(),
                [GraphDuty::VerifyAdaptors { watchtower_idx, .. }] if *watchtower_idx == TEST_NONPOV_IDX
            ),
            "Expected exactly 1 VerifyAdaptors duty with watchtower_idx == TEST_NONPOV_IDX"
        );
    }

    #[test]
    fn test_duplicate_process_pov_graph_data() {
        let initial_state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: false,
        };

        let sm = create_sm(initial_state);
        let mut seq = EventSequence::new(sm, get_state);

        // First event should succeed: Created → AdaptorsVerified
        seq.process((), GraphEvent::GraphDataProduced(test_graph_data_event()));
        seq.assert_no_errors();
        assert!(matches!(seq.state(), GraphState::AdaptorsVerified { .. }));

        // Duplicate graph data is classified as a duplicate once the graph is initialized.
        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: seq.state().clone(),
            event: GraphEvent::GraphDataProduced(test_graph_data_event()),
            expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
        });
    }

    #[test]
    fn test_duplicate_process_nonpov_graph_data() {
        let initial_state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: false,
        };

        let sm = create_nonpov_sm(initial_state);
        let mut seq = EventSequence::new(sm, get_state);

        // First event should succeed: Created → GraphGenerated
        seq.process((), GraphEvent::GraphDataProduced(test_graph_data_event()));
        seq.assert_no_errors();
        assert!(matches!(seq.state(), GraphState::GraphGenerated { .. }));

        // Duplicate graph data is classified as a duplicate once the graph is initialized.
        test_graph_invalid_transition_with(
            create_nonpov_sm,
            GraphInvalidTransition {
                from_state: seq.state().clone(),
                event: GraphEvent::GraphDataProduced(test_graph_data_event()),
                expected_error: |e| matches!(e, GSMError::Duplicate { .. }),
            },
        );
    }

    #[test]
    fn test_process_graph_data_rejected_while_awaiting_participation() {
        let state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: true,
        };

        for create in [create_sm, create_nonpov_sm] {
            test_graph_invalid_transition_with(
                create,
                GraphInvalidTransition {
                    from_state: state.clone(),
                    event: GraphEvent::GraphDataProduced(test_graph_data_event()),
                    expected_error: |e| {
                        matches!(
                            e,
                            GSMError::Rejected { reason, .. } if reason.contains("has not decided yet")
                        )
                    },
                },
            );
        }
    }

    #[test]
    fn test_invalid_process_graph_data_from_withdrawn() {
        // Peer-provided graph data should be rejected once the graph is terminal.
        let state = GraphState::Withdrawn {
            claim_txid: test_graph_summary().claim,
            payout_txid: test_graph_summary().uncontested_payout,
            payout_kind: PayoutKind::Uncontested,
        };

        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: state,
            event: GraphEvent::GraphDataProduced(test_graph_data_event()),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    #[test]
    fn test_process_graph_data_rejects_short_adaptor_pubkeys() {
        let initial_state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: false,
        };

        let params = test_deposit_params();
        let mut adaptor_pubkeys = params.adaptor_pubkeys.clone();
        adaptor_pubkeys.pop();
        let event = GraphDataGeneratedEvent {
            graph_idx: GraphIdx {
                deposit: 0,
                operator: 0,
            },
            claim_funds: Default::default(),
            adaptor_pubkeys,
            fault_pubkeys: params.fault_pubkeys,
        };

        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: initial_state,
            event: GraphEvent::GraphDataProduced(event),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    #[test]
    fn test_process_graph_data_rejects_short_fault_pubkeys() {
        let initial_state = GraphState::Created {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            awaiting_participation: false,
        };

        let params = test_deposit_params();
        let mut fault_pubkeys = params.fault_pubkeys.clone();
        fault_pubkeys.pop();
        let event = GraphDataGeneratedEvent {
            graph_idx: GraphIdx {
                deposit: 0,
                operator: 0,
            },
            claim_funds: Default::default(),
            adaptor_pubkeys: params.adaptor_pubkeys,
            fault_pubkeys,
        };

        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: initial_state,
            event: GraphEvent::GraphDataProduced(event),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    #[test]
    fn test_duplicate_process_graph_data_from_nonces_collected() {
        let state = GraphState::NoncesCollected {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            graph_data: test_deposit_params(),
            graph_summary: test_graph_summary(),
            pubnonces: BTreeMap::new(),
            agg_nonces: vec![],
            partial_signatures: BTreeMap::new(),
            stake_spent: None,
        };

        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: state,
            event: GraphEvent::GraphDataProduced(test_graph_data_event()),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    /// Deposit index whose game index tweak sends the covenant key `-6G` to infinity.
    const TWEAK_CANCELLING_DEPOSIT_IDX: u32 = 5;

    /// Creates a [`GraphSM`] in [`GraphState::Created`] whose owner has the covenant key `-6G`.
    fn create_sm_owned_by_tweak_cancelling_key(pov_idx: OperatorIdx) -> GraphSM {
        let secret: SecretKey = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413b"
            .parse()
            .expect("valid secret key");
        let owner_key = PublicKey::from_secret_key(SECP256K1, &secret);
        let honest = test_operator_table(N_TEST_OPERATORS, pov_idx);
        let entries = honest
            .operator_idxs()
            .into_iter()
            .map(|idx| {
                let p2p_key = honest.idx_to_p2p_key(&idx).unwrap().clone();
                let btc_key = if idx == TEST_POV_IDX {
                    owner_key
                } else {
                    honest.idx_to_btc_key(&idx).unwrap()
                };
                (idx, p2p_key, btc_key)
            })
            .collect();
        let operator_table = OperatorTable::new(entries, OperatorTable::select_idx(pov_idx))
            .expect("valid operator table");

        let mut context = test_graph_sm_ctx();
        context.graph_idx.deposit = TWEAK_CANCELLING_DEPOSIT_IDX;
        context.operator_table = operator_table;

        GraphSM {
            context,
            cfg: test_graph_sm_cfg(),
            state: GraphState::Created {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                awaiting_participation: false,
            },
        }
    }

    fn assert_graph_data_rejected_for_tweak_cancelling_key(pov_idx: OperatorIdx) {
        let mut sm = create_sm_owned_by_tweak_cancelling_key(pov_idx);
        let initial_state = sm.state().clone();
        let mut event = test_graph_data_event();
        event.graph_idx = sm.context().graph_idx();

        let err = sm
            .process_graph_data(test_graph_sm_cfg(), event)
            .expect_err("graph data must be rejected");

        assert!(
            matches!(&err, GSMError::Rejected { reason, .. } if reason.contains("valid game graph")),
            "unexpected error: {err}"
        );
        assert_eq!(sm.state(), &initial_state);
    }

    #[test]
    fn test_process_graph_data_rejects_tweak_cancelling_owner_key_pov_operator() {
        assert_graph_data_rejected_for_tweak_cancelling_key(TEST_POV_IDX);
    }

    #[test]
    fn test_process_graph_data_rejects_tweak_cancelling_owner_key_nonpov_operator() {
        assert_graph_data_rejected_for_tweak_cancelling_key(TEST_NONPOV_IDX);
    }
}
