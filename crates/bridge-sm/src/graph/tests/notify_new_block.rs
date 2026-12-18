//! Unit Tests for notify_new_block in Claimed state
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use musig2::secp256k1::schnorr::Signature;
    use strata_bridge_connectors::{Connector, ParentTx};
    use strata_bridge_test_utils::bitcoin::generate_txid;
    use strata_bridge_tx_graph::musig_functor::GameFunctor;

    use crate::{
        graph::{
            duties::GraphDuty,
            errors::GSMError,
            events::{GraphEvent, NewBlockEvent},
            machine::{GraphSM, generate_game_graph},
            state::{CounterproofData, GraphState},
            tests::{
                CLAIM_BLOCK_HEIGHT, CONTEST_TIMELOCK_BLOCKS, GraphInvalidTransition,
                GraphTransition, INITIAL_BLOCK_HEIGHT, LATER_BLOCK_HEIGHT, PROOF_RETRY_BLOCKS,
                TEST_NONPOV_IDX, TEST_POV_IDX, create_nonpov_sm, create_sm,
                expected_bridge_proof_duty_at, get_state, mock_game_signatures,
                mock_states::{
                    TEST_FULFILLMENT_TXID, acked_state, all_nackd_state, all_nackd_state_with,
                    assigned_state, bridge_proof_posted_state_with,
                    bridge_proof_timedout_state_with, claimed_state, contested_state_with,
                    contested_state_with_heights, counter_proof_posted_state,
                    counter_proof_posted_without_refuted_proof_state,
                    with_counter_proof_posted_heights, with_last_bridge_proof_attempt,
                },
                test_completed_signatures, test_deposit_params, test_graph_invalid_transition,
                test_graph_sm_cfg, test_graph_sm_cfg_with_delay, test_graph_sm_ctx,
                test_graph_summary, test_graph_transition, test_recipient_desc, with_cfg,
            },
            watchtower::{multi_anchor_spend_for_pov, watchtower_slot_for_operator},
        },
        state_machine::StateMachine,
        testing::test_transition,
    };

    fn counter_proof_posted_state_with(
        last_block_height: u64,
        contest_block_height: u64,
        signatures: Vec<Signature>,
        counterproofs_and_confs: BTreeMap<u32, CounterproofData>,
    ) -> GraphState {
        counter_proof_posted_state_with_values(
            counter_proof_posted_state(),
            last_block_height,
            contest_block_height,
            Some(*TEST_FULFILLMENT_TXID),
            signatures,
            counterproofs_and_confs,
        )
    }

    fn counter_proof_posted_state_with_values(
        mut state: GraphState,
        last_block_height: u64,
        contest_block_height: u64,
        fulfillment_txid: Option<bitcoin::Txid>,
        signatures: Vec<Signature>,
        counterproofs_and_confs: BTreeMap<u32, CounterproofData>,
    ) -> GraphState {
        if let GraphState::CounterProofPosted {
            last_block_height: state_last_block_height,
            signatures: state_signatures,
            fulfillment_txid: state_fulfillment_txid,
            contest_block_height: state_contest_block_height,
            counterproofs_and_confs: state_counterproofs_and_confs,
            ..
        } = &mut state
        {
            *state_last_block_height = last_block_height;
            *state_signatures = signatures;
            *state_fulfillment_txid = fulfillment_txid;
            *state_contest_block_height = contest_block_height;
            *state_counterproofs_and_confs = counterproofs_and_confs;
        } else {
            panic!("expected CounterProofPosted state");
        }
        state
    }

    fn counter_proof_posted_without_refuted_proof_state_with(
        last_block_height: u64,
        contest_block_height: u64,
        fulfillment_txid: Option<bitcoin::Txid>,
        signatures: Vec<Signature>,
        counterproofs_and_confs: BTreeMap<u32, CounterproofData>,
    ) -> GraphState {
        counter_proof_posted_state_with_values(
            counter_proof_posted_without_refuted_proof_state(),
            last_block_height,
            contest_block_height,
            fulfillment_txid,
            signatures,
            counterproofs_and_confs,
        )
    }

    fn acked_state_with(
        last_block_height: u64,
        contest_block_height: u64,
        signatures: Vec<Signature>,
    ) -> GraphState {
        let mut state = acked_state();
        if let GraphState::Acked {
            last_block_height: state_last_block_height,
            signatures: state_signatures,
            contest_block_height: state_contest_block_height,
            ..
        } = &mut state
        {
            *state_last_block_height = last_block_height;
            *state_signatures = signatures;
            *state_contest_block_height = contest_block_height;
        } else {
            panic!("expected Acked state");
        }
        state
    }

    /// Sets the fulfillment that a contested-phase `state` records; `None` marks a faulty claim.
    fn with_fulfillment(mut state: GraphState, fulfillment: Option<bitcoin::Txid>) -> GraphState {
        match &mut state {
            GraphState::Contested {
                fulfillment_txid,
                fulfillment_block_height,
                ..
            } => {
                *fulfillment_txid = fulfillment;
                *fulfillment_block_height = fulfillment.and(*fulfillment_block_height);
            }
            GraphState::BridgeProofPosted {
                fulfillment_txid, ..
            }
            | GraphState::BridgeProofTimedout {
                fulfillment_txid, ..
            }
            | GraphState::CounterProofPosted {
                fulfillment_txid, ..
            } => *fulfillment_txid = fulfillment,
            other => panic!("expected a contested-phase state, got {other}"),
        }
        state
    }

    // TODO: <https://alpenlabs.atlassian.net/browse/STR-2678>
    // Add a proptest asserting that `NewBlock` events with
    // `block_height <= last_processed_block_height` are rejected and otherwise update
    // `last_block_height`.

    #[test]
    fn test_new_block_claimed_no_timeout() {
        let fulfillment_txid = generate_txid();
        // Exactly at timeout boundary (not exceeded: 160 > 160 is false)
        let new_height = CLAIM_BLOCK_HEIGHT + CONTEST_TIMELOCK_BLOCKS;

        test_graph_transition(GraphTransition {
            from_state: claimed_state(INITIAL_BLOCK_HEIGHT, fulfillment_txid, Default::default()),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: new_height,
            }),
            expected_state: claimed_state(new_height, fulfillment_txid, Default::default()),
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    #[test]
    fn test_new_block_claimed_timeout_triggers_payout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let fulfillment_txid = generate_txid();

        // Block height exceeding contest timeout (161 > 160)
        let new_height = CLAIM_BLOCK_HEIGHT + CONTEST_TIMELOCK_BLOCKS + 1;

        // Compute expected finalized uncontested payout transaction
        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let uncontested_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .uncontested_payout;
        let signed_uncontested_payout_tx = game_graph.uncontested_payout.finalize(uncontested_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: claimed_state(
                    INITIAL_BLOCK_HEIGHT,
                    fulfillment_txid,
                    signatures.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: claimed_state(new_height, fulfillment_txid, signatures),
                expected_duties: vec![GraphDuty::PublishUncontestedPayout {
                    signed_uncontested_payout_tx,
                }],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn test_new_block_claimed_timeout_nonpov_no_payout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let fulfillment_txid = generate_txid();
        let new_height = CLAIM_BLOCK_HEIGHT + CONTEST_TIMELOCK_BLOCKS + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: claimed_state(
                    INITIAL_BLOCK_HEIGHT,
                    fulfillment_txid,
                    signatures.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: claimed_state(new_height, fulfillment_txid, signatures),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn test_new_block_claimed_already_processed() {
        let fulfillment_txid = generate_txid();

        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: claimed_state(INITIAL_BLOCK_HEIGHT, fulfillment_txid, Default::default()),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: INITIAL_BLOCK_HEIGHT,
            }),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    #[test]
    fn test_new_block_claimed_earlier_block_rejected() {
        let fulfillment_txid = generate_txid();

        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: claimed_state(INITIAL_BLOCK_HEIGHT, fulfillment_txid, Default::default()),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: INITIAL_BLOCK_HEIGHT - 1,
            }),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    #[test]
    fn test_new_block_created_accepted() {
        test_graph_transition(GraphTransition {
            from_state: GraphState::Created {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                awaiting_participation: false,
            },
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: INITIAL_BLOCK_HEIGHT + 1,
            }),
            expected_state: GraphState::Created {
                last_block_height: INITIAL_BLOCK_HEIGHT + 1,
                awaiting_participation: false,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    #[test]
    fn contested_simple_update() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock;

        let attempted = |state| with_last_bridge_proof_attempt(state, Some(new_height - 1));

        test_graph_transition(GraphTransition {
            from_state: attempted(contested_state_with(contest_height, vec![])),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: new_height,
            }),
            expected_state: attempted(contested_state_with(new_height, vec![])),
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    #[test]
    fn contested_nonpov_proof_timeout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let bridge_proof_timeout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .bridge_proof_timeout;
        let cpfp_anchor = multi_anchor_spend_for_pov(
            &game_graph.bridge_proof_timeout,
            ctx.operator_table(),
            ctx.operator_idx(),
            TEST_NONPOV_IDX,
        )
        .expect("a watchtower holds a leaf on the timeout's anchor");
        let signed_timeout_tx = game_graph
            .bridge_proof_timeout
            .finalize(bridge_proof_timeout_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: contested_state_with(contest_height, signatures.clone()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: contested_state_with(new_height, signatures),
                expected_duties: vec![GraphDuty::PublishBridgeProofTimeout {
                    signed_timeout_tx,
                    cpfp_anchor,
                }],
                expected_signals: vec![],
            },
        );
    }

    /// The owner's own proof spends the same connector as the timeout and still wins if it
    /// confirms first, so the owner never publishes the timeout of its own graph.
    #[test]
    fn contested_pov_no_proof_timeout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        // Mid-retry, so the owner's proof attempt does not fire on this block.
        let attempted = |state| with_last_bridge_proof_attempt(state, Some(new_height - 1));

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: attempted(contested_state_with(contest_height, signatures.clone())),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: attempted(contested_state_with(new_height, signatures)),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn contested_nonpov_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let slash_sigs = GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
            .expect("Failed to unpack signatures")
            .slash;
        let signed_slash_tx = game_graph.slash.finalize(slash_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: with_fulfillment(
                    contested_state_with(contest_height, signatures.clone()),
                    None,
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: with_fulfillment(
                    contested_state_with(new_height, signatures),
                    None,
                ),
                expected_duties: vec![GraphDuty::PublishSlash { signed_slash_tx }],
                expected_signals: vec![],
            },
        );
    }

    /// A watchtower never slashes an operator whose claim has a valid fulfillment, however long
    /// the payout timelock has expired.
    #[test]
    fn nonpov_no_slash_for_valid_claim_after_payout_timelock() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;
        let signatures = mock_game_signatures(
            &generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid"),
        );

        let valid_claim_states = [
            contested_state_with(contest_height, signatures.clone()),
            bridge_proof_posted_state_with(contest_height, signatures.clone()),
            bridge_proof_timedout_state_with(contest_height, signatures.clone()),
            counter_proof_posted_state_with(
                contest_height,
                contest_height,
                signatures,
                BTreeMap::new(),
            ),
        ];

        for state in valid_claim_states {
            let state_name = state.to_string();
            let mut sm = create_nonpov_sm(state);
            let output = sm
                .process_event(
                    (),
                    GraphEvent::NewBlock(NewBlockEvent {
                        block_height: new_height,
                    }),
                )
                .expect("a new block applies in a contested-phase state");

            assert!(
                !output
                    .duties
                    .iter()
                    .any(|duty| matches!(duty, GraphDuty::PublishSlash { .. })),
                "a valid claim must not be slashed in {state_name}, got {:?}",
                output.duties
            );
        }
    }

    fn contested_at(last_height: u64, contest_height: u64) -> GraphState {
        contested_state_with_heights(last_height, contest_height, vec![])
    }

    /// A `CounterProofPosted` graph whose owner has not posted a bridge proof yet.
    fn counter_proof_posted_at(last_height: u64, contest_height: u64) -> GraphState {
        with_counter_proof_posted_heights(
            counter_proof_posted_without_refuted_proof_state(),
            last_height,
            contest_height,
        )
    }

    /// Runs a `NewBlock` on a PoV-owned graph built by `state_at`, whose last bridge proof attempt
    /// was at `last_attempt`, and asserts whether an attempt anchored at `contest_height + delay`
    /// is emitted and recorded at `new_height`.
    fn owner_attempt_transition(
        state_at: fn(u64, u64) -> GraphState,
        delay: u16,
        (last_height, contest_height): (u64, u64),
        last_attempt: Option<u64>,
        new_height: u64,
        attempts: bool,
    ) {
        let cfg = test_graph_sm_cfg_with_delay(delay);
        let (expected_duties, expected_attempt) = if attempts {
            (
                vec![expected_bridge_proof_duty_at(
                    &cfg,
                    contest_height + u64::from(delay),
                )],
                Some(new_height),
            )
        } else {
            (vec![], last_attempt)
        };

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            with_cfg(create_sm, cfg),
            get_state,
            (),
            GraphTransition {
                from_state: with_last_bridge_proof_attempt(
                    state_at(last_height, contest_height),
                    last_attempt,
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: with_last_bridge_proof_attempt(
                    state_at(new_height, contest_height),
                    expected_attempt,
                ),
                expected_duties,
                expected_signals: vec![],
            },
        );
    }

    const C: u64 = LATER_BLOCK_HEIGHT;
    // Retry cases attempt first at `C + 1` so the retry lands before the test `proof_timelock`.
    const RETRY: u64 = PROOF_RETRY_BLOCKS as u64;

    #[test]
    fn contested_delay_not_elapsed_no_duty() {
        owner_attempt_transition(contested_at, 3, (C, C), None, C + 2, false);
    }

    #[test]
    fn contested_first_attempt_when_delay_ends() {
        owner_attempt_transition(contested_at, 3, (C + 2, C), None, C + 3, true);
    }

    #[test]
    fn contested_first_attempt_from_pre_contest_height() {
        owner_attempt_transition(contested_at, 3, (C - 1, C), None, C + 3, true);
    }

    #[test]
    fn contested_first_attempt_after_delay_already_elapsed() {
        // No attempt recorded past the delay, e.g. the delay was lowered across a restart.
        owner_attempt_transition(contested_at, 3, (C + 3, C), None, C + 4, true);
    }

    #[test]
    fn contested_delay_zero_emits_on_contest_block() {
        // The contest event carries over a pre-contest height, so the contest block's own
        // `NewBlock` ends a zero delay.
        owner_attempt_transition(contested_at, 0, (C - 1, C), None, C, true);
    }

    #[test]
    fn contested_retry_not_due_no_duty() {
        let attempt = C + 1;
        owner_attempt_transition(
            contested_at,
            1,
            (attempt + RETRY - 2, C),
            Some(attempt),
            attempt + RETRY - 1,
            false,
        );
    }

    #[test]
    fn contested_retry_due_reattempts() {
        let attempt = C + 1;
        owner_attempt_transition(
            contested_at,
            1,
            (attempt + RETRY - 1, C),
            Some(attempt),
            attempt + RETRY,
            true,
        );
    }

    #[test]
    fn contested_delay_nonpov_no_duty() {
        let contest_height = LATER_BLOCK_HEIGHT;
        let new_height = contest_height + 3;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            with_cfg(create_nonpov_sm, test_graph_sm_cfg_with_delay(3)),
            get_state,
            (),
            GraphTransition {
                from_state: contested_at(contest_height + 2, contest_height),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: contested_at(new_height, contest_height),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn counter_proof_posted_first_attempt_when_delay_ends() {
        owner_attempt_transition(counter_proof_posted_at, 3, (C + 2, C), None, C + 3, true);
    }

    #[test]
    fn counter_proof_posted_delay_not_elapsed_no_duty() {
        owner_attempt_transition(counter_proof_posted_at, 3, (C + 1, C), None, C + 2, false);
    }

    #[test]
    fn counter_proof_posted_retry_not_due_no_duty() {
        let attempt = C + 1;
        owner_attempt_transition(
            counter_proof_posted_at,
            1,
            (attempt + RETRY - 2, C),
            Some(attempt),
            attempt + RETRY - 1,
            false,
        );
    }

    #[test]
    fn counter_proof_posted_retry_due_reattempts() {
        let attempt = C + 1;
        owner_attempt_transition(
            counter_proof_posted_at,
            1,
            (attempt + RETRY - 1, C),
            Some(attempt),
            attempt + RETRY,
            true,
        );
    }

    #[test]
    fn contested_pov_no_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        // Mid-retry, so the owner's proof attempt does not fire on this block.
        let attempted = |state| with_last_bridge_proof_attempt(state, Some(new_height - 1));

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: attempted(contested_state_with(contest_height, signatures.clone())),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: attempted(contested_state_with(new_height, signatures)),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn bridge_proof_timedout_simple_update() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock;

        test_graph_transition(GraphTransition {
            from_state: bridge_proof_timedout_state_with(contest_height, vec![]),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: new_height,
            }),
            expected_state: bridge_proof_timedout_state_with(new_height, vec![]),
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    #[test]
    fn bridge_proof_timedout_nonpov_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let slash_sigs = GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
            .expect("Failed to unpack signatures")
            .slash;
        let signed_slash_tx = game_graph.slash.finalize(slash_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: with_fulfillment(
                    bridge_proof_timedout_state_with(contest_height, signatures.clone()),
                    None,
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: with_fulfillment(
                    bridge_proof_timedout_state_with(new_height, signatures),
                    None,
                ),
                expected_duties: vec![GraphDuty::PublishSlash { signed_slash_tx }],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn bridge_proof_timedout_pov_no_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: bridge_proof_timedout_state_with(contest_height, signatures.clone()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: bridge_proof_timedout_state_with(new_height, signatures),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    // ===== BridgeProofPosted Tests =====

    #[test]
    fn bridge_proof_posted_simple_update() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        // Exactly at ack timeout boundary (not exceeded)
        let new_height = contest_height + ack_timelock;

        test_graph_transition(GraphTransition {
            from_state: bridge_proof_posted_state_with(contest_height, vec![]),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: new_height,
            }),
            expected_state: bridge_proof_posted_state_with(new_height, vec![]),
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    // ===== Assigned State Deadline Tests =====

    /// Tests that Assigned state reverts to GraphSigned when fulfillment deadline expires
    #[test]
    fn test_new_block_reverts_assigned_to_graph_signed_when_deadline_exceeded() {
        let deadline = INITIAL_BLOCK_HEIGHT + 10;
        let block_height_after_deadline = deadline + 1;

        test_graph_transition(GraphTransition {
            from_state: assigned_state(TEST_POV_IDX, deadline, test_recipient_desc(1)),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: block_height_after_deadline,
            }),
            expected_state: GraphState::GraphSigned {
                last_block_height: block_height_after_deadline,
                graph_data: test_deposit_params(),
                graph_summary: test_graph_summary(),
                agg_nonces: None,
                signatures: Default::default(),
                stake_spent: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    #[test]
    fn bridge_proof_posted_already_processed() {
        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: bridge_proof_posted_state_with(LATER_BLOCK_HEIGHT, Default::default()),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: LATER_BLOCK_HEIGHT,
            }),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    #[test]
    fn bridge_proof_posted_pov_contested_payout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let new_height = contest_height + ack_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let contested_payout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .contested_payout;
        let signed_contested_payout_tx =
            game_graph.contested_payout.finalize(contested_payout_sigs);

        // POV owns this graph, so contested payout should be emitted
        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: bridge_proof_posted_state_with(contest_height, signatures.clone()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: bridge_proof_posted_state_with(new_height, signatures),
                expected_duties: vec![GraphDuty::PublishContestedPayout {
                    signed_contested_payout_tx,
                }],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn bridge_proof_posted_nonpov_no_contested_payout() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        // Exceeds ack timelock, but non-POV should not emit contested payout
        let new_height = contest_height + ack_timelock + 1;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: bridge_proof_posted_state_with(contest_height, Default::default()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: bridge_proof_posted_state_with(new_height, Default::default()),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn bridge_proof_posted_nonpov_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let slash_sigs = GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
            .expect("Failed to unpack signatures")
            .slash;
        let signed_slash_tx = game_graph.slash.finalize(slash_sigs);

        // Non-POV should slash (not own graph)
        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: with_fulfillment(
                    bridge_proof_posted_state_with(contest_height, signatures.clone()),
                    None,
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: with_fulfillment(
                    bridge_proof_posted_state_with(new_height, signatures),
                    None,
                ),
                expected_duties: vec![GraphDuty::PublishSlash { signed_slash_tx }],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn bridge_proof_posted_pov_no_slash_when_both_timelocks_exceeded() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        // Exceeds both timelocks; POV should emit contested payout, not slash
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let contested_payout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .contested_payout;
        let signed_contested_payout_tx =
            game_graph.contested_payout.finalize(contested_payout_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: bridge_proof_posted_state_with(contest_height, signatures.clone()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: bridge_proof_posted_state_with(new_height, signatures),
                expected_duties: vec![GraphDuty::PublishContestedPayout {
                    signed_contested_payout_tx,
                }],
                expected_signals: vec![],
            },
        );
    }

    // ===== CounterProofPosted Tests =====

    /// Graph owner publishes contested payout after ack timelock expires.
    #[test]
    fn counterproof_posted_pov_contested_payout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let new_height = contest_height + ack_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let contested_payout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .contested_payout;
        let signed_contested_payout_tx =
            game_graph.contested_payout.finalize(contested_payout_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_state_with(
                    contest_height,
                    contest_height,
                    signatures.clone(),
                    BTreeMap::new(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_state_with(
                    new_height,
                    contest_height,
                    signatures,
                    BTreeMap::new(),
                ),
                expected_duties: vec![GraphDuty::PublishContestedPayout {
                    signed_contested_payout_tx,
                }],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner does not publish contested payout even after ack timelock.
    #[test]
    fn counterproof_posted_nonpov_no_contested_payout() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let new_height = contest_height + ack_timelock + 1;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_state_with(
                    contest_height,
                    contest_height,
                    Default::default(),
                    BTreeMap::new(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_state_with(
                    new_height,
                    contest_height,
                    Default::default(),
                    BTreeMap::new(),
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner publishes slash after payout timelock expires.
    #[test]
    fn counterproof_posted_nonpov_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let slash_sigs = GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
            .expect("Failed to unpack signatures")
            .slash;
        let signed_slash_tx = game_graph.slash.finalize(slash_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: with_fulfillment(
                    counter_proof_posted_state_with(
                        contest_height,
                        contest_height,
                        signatures.clone(),
                        BTreeMap::new(),
                    ),
                    None,
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: with_fulfillment(
                    counter_proof_posted_state_with(
                        new_height,
                        contest_height,
                        signatures,
                        BTreeMap::new(),
                    ),
                    None,
                ),
                expected_duties: vec![GraphDuty::PublishSlash { signed_slash_tx }],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner publishes bridge proof timeout when no proof was posted _and_ fulfillment_txid is
    /// missing.
    #[test]
    fn counterproof_posted_nonpov_proof_timeout_when_proof_missing() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let bridge_proof_timeout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .bridge_proof_timeout;
        // This case drives a non-POV state machine: the POV operator is a *watchtower* of this
        // graph, not its owner, so it does hold a leaf on the timeout's `MultiAnchor`.
        let cpfp_anchor = multi_anchor_spend_for_pov(
            &game_graph.bridge_proof_timeout,
            ctx.operator_table(),
            ctx.operator_idx(),
            TEST_NONPOV_IDX,
        )
        .expect("a watchtower holds a leaf on the timeout's anchor");
        let signed_timeout_tx = game_graph
            .bridge_proof_timeout
            .finalize(bridge_proof_timeout_sigs);

        let fulfillment_txid = None;
        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_without_refuted_proof_state_with(
                    contest_height,
                    contest_height,
                    fulfillment_txid,
                    signatures.clone(),
                    BTreeMap::new(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_without_refuted_proof_state_with(
                    new_height,
                    contest_height,
                    None,
                    signatures,
                    BTreeMap::new(),
                ),
                expected_duties: vec![GraphDuty::PublishBridgeProofTimeout {
                    signed_timeout_tx,
                    cpfp_anchor,
                }],
                expected_signals: vec![],
            },
        );
    }

    /// Graph owner does not slash itself even when proof is missing.
    #[test]
    fn counterproof_posted_pov_no_proof_timeout_when_proof_missing() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock + 1;
        // The owner's last attempt is recent, so only the timeout path is in play.
        let attempted = |state| with_last_bridge_proof_attempt(state, Some(new_height - 1));

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: attempted(counter_proof_posted_without_refuted_proof_state_with(
                    contest_height,
                    contest_height,
                    None,
                    Default::default(),
                    BTreeMap::new(),
                )),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: attempted(counter_proof_posted_without_refuted_proof_state_with(
                    new_height,
                    contest_height,
                    None,
                    Default::default(),
                    BTreeMap::new(),
                )),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner does not publish bridge proof timeout when fulfillment_txid is present
    /// (claim is valid - honest assignee crashed after fulfilling).
    #[test]
    fn counterproof_posted_nonpov_no_proof_timeout_when_claim_valid() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock + 1;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_without_refuted_proof_state_with(
                    contest_height,
                    contest_height,
                    Some(*TEST_FULFILLMENT_TXID),
                    Default::default(),
                    BTreeMap::new(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_without_refuted_proof_state_with(
                    new_height,
                    contest_height,
                    Some(*TEST_FULFILLMENT_TXID),
                    Default::default(),
                    BTreeMap::new(),
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner does not publish bridge proof timeout at the proof timelock boundary
    /// (block_height == contest + proof_timelock, must be strictly greater).
    #[test]
    fn counterproof_posted_nonpov_no_proof_timeout_at_timelock_boundary() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
        let new_height = contest_height + proof_timelock;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_without_refuted_proof_state_with(
                    contest_height,
                    contest_height,
                    None,
                    Default::default(),
                    BTreeMap::new(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_without_refuted_proof_state_with(
                    new_height,
                    contest_height,
                    None,
                    Default::default(),
                    BTreeMap::new(),
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Counterprover publishes ACK after nack timelock expires.
    #[test]
    fn counterproof_posted_nonpov_ack_viable_after_nack_timeout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let graph_summary = test_graph_summary();
        let contest_height = LATER_BLOCK_HEIGHT;
        let nack_timelock = u64::from(cfg.game_graph_params.nack_timelock.value());
        let counterproof_conf_height = contest_height + 1;
        let new_height = counterproof_conf_height + nack_timelock + 1;

        let watchtower_slot = watchtower_slot_for_operator(
            test_graph_sm_ctx().operator_table(),
            TEST_POV_IDX,
            TEST_NONPOV_IDX,
        )
        .expect("non-POV operator should map to watchtower slot");
        let counterproofs_and_confs = BTreeMap::from([(
            TEST_NONPOV_IDX,
            CounterproofData {
                txid: graph_summary.counterproofs[watchtower_slot].counterproof,
                conf_height: counterproof_conf_height,
                completed_signatures: Some(test_completed_signatures()),
            },
        )]);

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let sigs = GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
            .expect("Failed to unpack signatures");
        let anchor_key = game_graph.counterproofs[watchtower_slot]
            .counterproof_ack
            .cpfp_connector()
            .internal_key();
        let signed_counter_proof_ack_tx = game_graph.counterproofs[watchtower_slot]
            .counterproof_ack
            .clone()
            .finalize(sigs.watchtowers[watchtower_slot].counterproof_ack);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_state_with(
                    contest_height,
                    contest_height,
                    signatures.clone(),
                    counterproofs_and_confs.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_state_with(
                    new_height,
                    contest_height,
                    signatures,
                    counterproofs_and_confs,
                ),
                expected_duties: vec![GraphDuty::PublishCounterProofAck {
                    signed_counter_proof_ack_tx,
                    anchor_key,
                }],
                expected_signals: vec![],
            },
        );
    }

    /// ACK not allowed exactly at nack timelock boundary.
    #[test]
    fn counterproof_posted_nonpov_ack_not_viable_at_nack_timeout_boundary() {
        let cfg = test_graph_sm_cfg();
        let graph_summary = test_graph_summary();
        let contest_height = LATER_BLOCK_HEIGHT;
        let nack_timelock = u64::from(cfg.game_graph_params.nack_timelock.value());
        let counterproof_conf_height = contest_height + 1;
        let new_height = counterproof_conf_height + nack_timelock;
        let watchtower_slot = watchtower_slot_for_operator(
            test_graph_sm_ctx().operator_table(),
            TEST_POV_IDX,
            TEST_NONPOV_IDX,
        )
        .expect("non-POV operator should map to watchtower slot");

        let counterproofs_and_confs = BTreeMap::from([(
            TEST_NONPOV_IDX,
            CounterproofData {
                txid: graph_summary.counterproofs[watchtower_slot].counterproof,
                conf_height: counterproof_conf_height,
                completed_signatures: Some(test_completed_signatures()),
            },
        )]);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_state_with(
                    contest_height,
                    contest_height,
                    Default::default(),
                    counterproofs_and_confs.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_state_with(
                    new_height,
                    contest_height,
                    Default::default(),
                    counterproofs_and_confs,
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// ACK not allowed before nack timelock expires.
    #[test]
    fn counterproof_posted_nonpov_ack_not_viable_before_nack_timeout() {
        let cfg = test_graph_sm_cfg();
        let graph_summary = test_graph_summary();
        let contest_height = LATER_BLOCK_HEIGHT;
        let nack_timelock = u64::from(cfg.game_graph_params.nack_timelock.value());
        let counterproof_conf_height = contest_height + 1;
        let new_height = counterproof_conf_height + nack_timelock - 1;
        let watchtower_slot = watchtower_slot_for_operator(
            test_graph_sm_ctx().operator_table(),
            TEST_POV_IDX,
            TEST_NONPOV_IDX,
        )
        .expect("non-POV operator should map to watchtower slot");

        let counterproofs_and_confs = BTreeMap::from([(
            TEST_NONPOV_IDX,
            CounterproofData {
                txid: graph_summary.counterproofs[watchtower_slot].counterproof,
                conf_height: counterproof_conf_height,
                completed_signatures: Some(test_completed_signatures()),
            },
        )]);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_state_with(
                    contest_height,
                    contest_height,
                    Default::default(),
                    counterproofs_and_confs.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_state_with(
                    new_height,
                    contest_height,
                    Default::default(),
                    counterproofs_and_confs,
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Graph owner does not publish ACK even after nack timelock expires.
    #[test]
    fn counterproof_posted_owner_no_ack_before_ack_timeout_even_after_nack_timeout() {
        let cfg = test_graph_sm_cfg();
        let graph_summary = test_graph_summary();
        let contest_height = LATER_BLOCK_HEIGHT;
        let nack_timelock = u64::from(cfg.game_graph_params.nack_timelock.value());
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let counterproof_conf_height = contest_height + 1;
        let new_height = counterproof_conf_height + nack_timelock + 1;
        assert!(new_height <= contest_height + ack_timelock);

        let watchtower_slot = watchtower_slot_for_operator(
            test_graph_sm_ctx().operator_table(),
            TEST_POV_IDX,
            TEST_NONPOV_IDX,
        )
        .expect("non-POV operator should map to watchtower slot");
        let counterproofs_and_confs = BTreeMap::from([(
            TEST_NONPOV_IDX,
            CounterproofData {
                txid: graph_summary.counterproofs[watchtower_slot].counterproof,
                conf_height: counterproof_conf_height,
                completed_signatures: Some(test_completed_signatures()),
            },
        )]);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: counter_proof_posted_state_with(
                    contest_height,
                    contest_height,
                    Default::default(),
                    counterproofs_and_confs.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: counter_proof_posted_state_with(
                    new_height,
                    contest_height,
                    Default::default(),
                    counterproofs_and_confs,
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Rejects blocks at or below previously processed height.
    #[test]
    fn counterproof_posted_already_processed() {
        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: counter_proof_posted_state(),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: LATER_BLOCK_HEIGHT,
            }),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    // ===== Acked Tests =====

    /// Updates block height without triggering slash before payout timelock.
    #[test]
    fn acked_simple_update() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock;

        test_graph_transition(GraphTransition {
            from_state: acked_state_with(contest_height, contest_height, Default::default()),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: new_height,
            }),
            expected_state: acked_state_with(new_height, contest_height, Default::default()),
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    /// Non-owner publishes slash after payout timelock expires in Acked state.
    #[test]
    fn acked_nonpov_payout_timeout_triggers_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let slash_sigs = GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
            .expect("Failed to unpack signatures")
            .slash;
        let signed_slash_tx = game_graph.slash.finalize(slash_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: acked_state_with(contest_height, contest_height, signatures.clone()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: acked_state_with(new_height, contest_height, signatures),
                expected_duties: vec![GraphDuty::PublishSlash { signed_slash_tx }],
                expected_signals: vec![],
            },
        );
    }

    /// Graph owner does not slash themselves even after payout timelock.
    #[test]
    fn acked_pov_payout_timeout_no_slash() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: acked_state_with(contest_height, contest_height, Default::default()),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: acked_state_with(new_height, contest_height, Default::default()),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Rejects blocks at or below previously processed height.
    #[test]
    fn acked_already_processed() {
        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: acked_state(),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: LATER_BLOCK_HEIGHT,
            }),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }

    /// Tests that Assigned state reverts to GraphSigned when fulfillment deadline is reached
    #[test]
    fn test_new_block_reverts_assigned_to_graph_signed_when_deadline_reached() {
        let deadline = INITIAL_BLOCK_HEIGHT + 10;

        test_graph_transition(GraphTransition {
            from_state: assigned_state(TEST_POV_IDX, deadline, test_recipient_desc(1)),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: deadline,
            }),
            expected_state: GraphState::GraphSigned {
                last_block_height: deadline,
                graph_data: test_deposit_params(),
                graph_summary: test_graph_summary(),
                agg_nonces: None,
                signatures: Default::default(),
                stake_spent: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    /// Tests that Assigned state stays in Assigned when deadline has not expired
    #[test]
    fn test_new_block_keeps_assigned_when_deadline_not_exceeded() {
        let deadline = LATER_BLOCK_HEIGHT;
        let block_height_before_deadline = deadline - 1;

        test_graph_transition(GraphTransition {
            from_state: assigned_state(TEST_POV_IDX, deadline, test_recipient_desc(1)),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: block_height_before_deadline,
            }),
            expected_state: GraphState::Assigned {
                last_block_height: block_height_before_deadline,
                graph_data: test_deposit_params(),
                graph_summary: test_graph_summary(),
                signatures: Default::default(),
                assignee: TEST_POV_IDX,
                deadline,
                recipient_desc: test_recipient_desc(1),
                stake_spent: None,
            },
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    // ===== AllNackd Tests =====

    /// Updates block height without triggering any duty before ack timelock.
    #[test]
    fn all_nackd_simple_update() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let new_height = contest_height + ack_timelock;

        test_graph_transition(GraphTransition {
            from_state: all_nackd_state_with(contest_height, contest_height, Default::default()),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: new_height,
            }),
            expected_state: all_nackd_state_with(new_height, contest_height, Default::default()),
            expected_duties: vec![],
            expected_signals: vec![],
        });
    }

    /// Graph owner publishes contested payout after ack timelock expires in AllNackd state.
    #[test]
    fn all_nackd_pov_contested_payout() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let new_height = contest_height + ack_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let contested_payout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .contested_payout;
        let signed_contested_payout_tx =
            game_graph.contested_payout.finalize(contested_payout_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: all_nackd_state_with(
                    contest_height,
                    contest_height,
                    signatures.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: all_nackd_state_with(new_height, contest_height, signatures),
                expected_duties: vec![GraphDuty::PublishContestedPayout {
                    signed_contested_payout_tx,
                }],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner does not publish contested payout even after ack timelock in AllNackd state.
    #[test]
    fn all_nackd_nonpov_no_contested_payout() {
        let cfg = test_graph_sm_cfg();
        let contest_height = LATER_BLOCK_HEIGHT;
        let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
        let new_height = contest_height + ack_timelock + 1;

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: all_nackd_state_with(
                    contest_height,
                    contest_height,
                    Default::default(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: all_nackd_state_with(
                    new_height,
                    contest_height,
                    Default::default(),
                ),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Non-owner does not publish slash even after payout timelock expires in AllNackd state.
    #[test]
    fn all_nackd_nonpov_no_slash() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_nonpov_sm,
            get_state,
            (),
            GraphTransition {
                from_state: all_nackd_state_with(
                    contest_height,
                    contest_height,
                    signatures.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: all_nackd_state_with(new_height, contest_height, signatures),
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    /// Graph owner publishes contested payout (not slash) when both timelocks exceeded
    /// in AllNackd state.
    #[test]
    fn all_nackd_pov_no_slash_when_both_timelocks_exceeded() {
        let cfg = test_graph_sm_cfg();
        let ctx = test_graph_sm_ctx();
        let contest_height = LATER_BLOCK_HEIGHT;
        let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
        let new_height = contest_height + payout_timelock + 1;

        let game_graph =
            generate_game_graph(&cfg, &ctx, &test_deposit_params()).expect("game graph is valid");
        let signatures = mock_game_signatures(&game_graph);
        let contested_payout_sigs =
            GameFunctor::unpack(signatures.clone(), ctx.watchtower_pubkeys().len())
                .expect("Failed to unpack signatures")
                .contested_payout;
        let signed_contested_payout_tx =
            game_graph.contested_payout.finalize(contested_payout_sigs);

        test_transition::<GraphSM, _, _, _, _, _, _, _>(
            create_sm,
            get_state,
            (),
            GraphTransition {
                from_state: all_nackd_state_with(
                    contest_height,
                    contest_height,
                    signatures.clone(),
                ),
                event: GraphEvent::NewBlock(NewBlockEvent {
                    block_height: new_height,
                }),
                expected_state: all_nackd_state_with(new_height, contest_height, signatures),
                expected_duties: vec![GraphDuty::PublishContestedPayout {
                    signed_contested_payout_tx,
                }],
                expected_signals: vec![],
            },
        );
    }

    /// Rejects blocks at or below previously processed height in AllNackd state.
    #[test]
    fn all_nackd_already_processed() {
        test_graph_invalid_transition(GraphInvalidTransition {
            from_state: all_nackd_state(),
            event: GraphEvent::NewBlock(NewBlockEvent {
                block_height: LATER_BLOCK_HEIGHT,
            }),
            expected_error: |e| matches!(e, GSMError::Rejected { .. }),
        });
    }
}
