//! Unit tests for process_retry_tick.
#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use musig2::AggNonce;

    use crate::{
        deposit::{
            duties::DepositDuty,
            events::{DepositEvent, RetryTickEvent},
            state::{DepositState, SkipReason},
            tests::*,
        },
        state_machine::StateMachine,
    };

    #[test]
    fn test_retry_tick_emits_publish_deposit_in_deposit_partials_collected() {
        let signed_deposit_transaction = test_deposit_txn().as_ref().clone();

        test_handler_output(DepositHandlerOutput {
            state: DepositState::DepositPartialsCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                deposit_transaction: signed_deposit_transaction.clone(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![DepositDuty::PublishDeposit {
                signed_deposit_transaction,
            }],
        });
    }

    #[test]
    fn test_retry_tick_emits_fulfill_withdrawal_request_in_assigned_when_pov_is_assignee() {
        let recipient_desc = random_p2tr_desc();

        test_handler_output(DepositHandlerOutput {
            state: DepositState::Assigned {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                deadline: LATER_BLOCK_HEIGHT,
                recipient_desc: recipient_desc.clone(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![DepositDuty::FulfillWithdrawalRequest {
                deposit_idx: TEST_DEPOSIT_IDX,
                covenant: test_sm_ctx().covenant(),
                assignee: TEST_POV_IDX,
                watchtowers: BTreeSet::from([1, 2]),
                deadline: LATER_BLOCK_HEIGHT,
                recipient_desc,
                cfg: test_deposit_sm_cfg(),
            }],
        });
    }

    #[test]
    fn test_retry_tick_emits_request_payout_nonces_in_fulfilled_when_pov_is_assignee() {
        let fulfillment_txid = generate_txid();

        test_handler_output(DepositHandlerOutput {
            state: DepositState::Fulfilled {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid,
                fulfillment_height: INITIAL_BLOCK_HEIGHT,
                cooperative_payout_deadline: LATER_BLOCK_HEIGHT,
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![DepositDuty::RequestPayoutNonces {
                deposit_idx: TEST_DEPOSIT_IDX,
                pov_operator_idx: TEST_POV_IDX,
                payout_descriptor: None,
            }],
        });
    }

    #[test]
    fn test_retry_tick_replays_payout_descriptor_when_missing_nonces() {
        let operator_desc = random_p2tr_desc();
        let cooperative_payout_tx = test_cooperative_payout_txn(operator_desc.clone());
        let mut payout_nonces = BTreeMap::new();
        payout_nonces.insert(TEST_POV_IDX, generate_pubnonce());

        test_handler_output(DepositHandlerOutput {
            state: DepositState::PayoutDescriptorReceived {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx,
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces,
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![DepositDuty::RequestPayoutNonces {
                deposit_idx: TEST_DEPOSIT_IDX,
                pov_operator_idx: TEST_POV_IDX,
                payout_descriptor: Some(operator_desc),
            }],
        });
    }

    #[test]
    fn test_retry_tick_noop_in_payout_nonces_collected_when_pov_is_not_assignee() {
        let operator_desc = random_p2tr_desc();
        let cooperative_payout_tx = test_cooperative_payout_txn(operator_desc);
        let payout_aggregated_nonce =
            AggNonce::sum((0..N_TEST_OPERATORS).map(|_| generate_pubnonce()));

        test_handler_output(DepositHandlerOutput {
            state: DepositState::PayoutNoncesCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_NONPOV_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx,
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces: BTreeMap::new(),
                payout_aggregated_nonce: payout_aggregated_nonce.clone(),
                payout_partial_signatures: BTreeMap::new(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![],
        });
    }

    // ===== Negative POV tests (when POV condition doesn't match → no-op) =====

    #[test]
    fn test_retry_tick_noop_in_assigned_when_pov_is_not_assignee() {
        test_handler_output(DepositHandlerOutput {
            state: DepositState::Assigned {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_NONPOV_IDX, // POV is not the assignee
                deadline: LATER_BLOCK_HEIGHT,
                recipient_desc: random_p2tr_desc(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![], // No duties when POV is not assignee
        });
    }

    #[test]
    fn test_retry_tick_noop_in_fulfilled_when_pov_is_not_assignee() {
        test_handler_output(DepositHandlerOutput {
            state: DepositState::Fulfilled {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_NONPOV_IDX, // POV is not the assignee
                fulfillment_txid: generate_txid(),
                fulfillment_height: INITIAL_BLOCK_HEIGHT,
                cooperative_payout_deadline: LATER_BLOCK_HEIGHT,
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![], // No duties when POV is not assignee
        });
    }

    #[test]
    fn test_retry_tick_noop_in_fulfilled_when_timeout_is_zero() {
        let state = DepositState::Fulfilled {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            fulfillment_txid: generate_txid(),
            fulfillment_height: INITIAL_BLOCK_HEIGHT,
            cooperative_payout_deadline: LATER_BLOCK_HEIGHT,
        };

        test_deposit_transition_with_cfg(
            test_deposit_sm_cfg_with_timeout(0),
            DepositTransition {
                from_state: state.clone(),
                event: DepositEvent::RetryTick(RetryTickEvent),
                expected_state: state,
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn test_retry_tick_uses_live_timeout_when_stored_timeout_differs() {
        for (stored_timeout, live_timeout, request_nonces) in [(0, 10, true), (10, 0, false)] {
            let state = DepositState::Fulfilled {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid: generate_txid(),
                fulfillment_height: INITIAL_BLOCK_HEIGHT,
                cooperative_payout_deadline: INITIAL_BLOCK_HEIGHT + stored_timeout,
            };
            let mut sm = create_sm(state.clone());
            sm.cfg = test_deposit_sm_cfg_with_timeout(stored_timeout);

            let output = sm
                .process_event(live_timeout, DepositEvent::RetryTick(RetryTickEvent))
                .expect("retry tick must be accepted");

            assert_eq!(sm.state(), &state);
            assert_eq!(sm.cfg().cooperative_payout_timeout_blocks(), stored_timeout);
            assert_eq!(
                matches!(
                    output.duties.as_slice(),
                    [DepositDuty::RequestPayoutNonces { .. }]
                ),
                request_nonces
            );
        }
    }

    #[test]
    fn test_live_zero_timeout_suppresses_payout_descriptor_retry() {
        let state = DepositState::PayoutDescriptorReceived {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            fulfillment_txid: generate_txid(),
            cooperative_payout_tx: test_cooperative_payout_txn(random_p2tr_desc()),
            cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
            payout_nonces: BTreeMap::new(),
        };
        let mut sm = create_sm(state.clone());

        let output = sm
            .process_event(0, DepositEvent::RetryTick(RetryTickEvent))
            .expect("retry tick must be accepted");

        assert_eq!(sm.state(), &state);
        assert!(output.duties.is_empty());
    }

    #[test]
    fn test_retry_tick_noop_in_payout_descriptor_received_when_pov_is_not_assignee() {
        let operator_desc = random_p2tr_desc();
        let cooperative_payout_tx = test_cooperative_payout_txn(operator_desc);

        test_handler_output(DepositHandlerOutput {
            state: DepositState::PayoutDescriptorReceived {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_NONPOV_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx,
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces: BTreeMap::new(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![],
        });
    }

    #[test]
    fn test_retry_tick_noop_in_payout_descriptor_received_when_all_nonces_collected() {
        let operator_desc = random_p2tr_desc();
        let cooperative_payout_tx = test_cooperative_payout_txn(operator_desc);
        let payout_nonces: BTreeMap<_, _> = (0..N_TEST_OPERATORS as u32)
            .map(|idx| (idx, generate_pubnonce()))
            .collect();

        test_handler_output(DepositHandlerOutput {
            state: DepositState::PayoutDescriptorReceived {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx,
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces,
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![],
        });
    }

    #[test]
    fn test_retry_tick_emits_publish_payout_in_payout_nonces_collected_when_condn_met() {
        let operator_desc = random_p2tr_desc();
        let cooperative_payout_tx = test_cooperative_payout_txn(operator_desc);
        let payout_aggregated_nonce =
            AggNonce::sum((0..N_TEST_OPERATORS).map(|_| generate_pubnonce()));
        let ordered_pubkeys = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX)
            .btc_keys()
            .into_iter()
            .map(|pk| pk.x_only_public_key().0)
            .collect();
        let mut expected_operators =
            test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX).operator_idxs();
        expected_operators.remove(&TEST_POV_IDX);
        let payout_partial_signatures: BTreeMap<_, _> = expected_operators
            .iter()
            .map(|&idx| (idx, generate_partial_signature()))
            .collect();

        test_handler_output(DepositHandlerOutput {
            state: DepositState::PayoutNoncesCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx: cooperative_payout_tx.clone(),
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces: BTreeMap::new(),
                payout_aggregated_nonce: payout_aggregated_nonce.clone(),
                payout_partial_signatures: payout_partial_signatures.clone(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![DepositDuty::PublishPayout {
                deposit_outpoint: test_deposit_outpoint(),
                agg_nonce: payout_aggregated_nonce,
                collected_partials: payout_partial_signatures,
                payout_coop_tx: Box::new(cooperative_payout_tx),
                ordered_pubkeys,
                pov_operator_idx: TEST_POV_IDX,
            }],
        });
    }

    #[test]
    fn test_retry_tick_noop_in_payout_nonces_collected_when_pov_is_assignee_and_missing_partials() {
        let operator_desc = random_p2tr_desc();
        let cooperative_payout_tx = test_cooperative_payout_txn(operator_desc);
        let payout_aggregated_nonce =
            AggNonce::sum((0..N_TEST_OPERATORS).map(|_| generate_pubnonce()));

        test_handler_output(DepositHandlerOutput {
            state: DepositState::PayoutNoncesCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx,
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces: BTreeMap::new(),
                payout_aggregated_nonce,
                payout_partial_signatures: BTreeMap::new(),
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![],
        });
    }

    // ===== Non-retriable states (no duties emitted) =====

    #[test]
    fn test_retry_tick_noop_for_non_retriable_states() {
        let non_retriable_states = [
            DepositState::Accepted {
                deposit_transaction: test_deposit_txn(),
                last_block_height: INITIAL_BLOCK_HEIGHT,
                claim_txids: BTreeMap::new(),
            },
            DepositState::GraphGenerated {
                deposit_transaction: test_deposit_txn(),
                last_block_height: INITIAL_BLOCK_HEIGHT,
                claim_txids: BTreeMap::new(),
                pubnonces: BTreeMap::new(),
            },
            DepositState::DepositNoncesCollected {
                deposit_transaction: test_deposit_txn(),
                last_block_height: INITIAL_BLOCK_HEIGHT,
                pubnonces: BTreeMap::new(),
                claim_txids: BTreeMap::new(),
                agg_nonce: AggNonce::sum((0..N_TEST_OPERATORS).map(|_| generate_pubnonce())),
                partial_signatures: BTreeMap::new(),
            },
            DepositState::Deposited {
                last_block_height: INITIAL_BLOCK_HEIGHT,
            },
            DepositState::CooperativePathFailed {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_ASSIGNEE,
                fulfillment_txid: generate_txid(),
            },
            DepositState::Spent {
                fulfillment_txid: Some(generate_txid()),
                assignee: Some(TEST_ASSIGNEE),
            },
            DepositState::Aborted,
            DepositState::Skipped(SkipReason::CapReached),
        ];

        for state in non_retriable_states {
            test_handler_output(DepositHandlerOutput {
                state,
                event: DepositEvent::RetryTick(RetryTickEvent),
                expected_duties: vec![],
            });
        }
    }

    // ===== Sweep state tests (PublishSweep re-emission) =====

    /// Every operator re-emits PublishSweep until the spend is observed on chain.
    #[test]
    fn test_retry_tick_emits_publish_sweep_when_all_partials_collected() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let sweep_tx = test_sweep_txn(random_p2tr_desc());
        let sweep_agg_nonce = generate_agg_nonce();
        let sweep_partials: BTreeMap<_, _> = operator_table
            .operator_idxs()
            .iter()
            .map(|&idx| (idx, generate_partial_signature()))
            .collect();
        let ordered_pubkeys: Vec<_> = operator_table
            .btc_keys()
            .into_iter()
            .map(|pk| pk.x_only_public_key().0)
            .collect();

        let expected_duty = DepositDuty::PublishSweep {
            deposit_outpoint: test_deposit_outpoint(),
            agg_nonce: sweep_agg_nonce.clone(),
            collected_partials: sweep_partials.clone(),
            sweep_tx: Box::new(sweep_tx.clone()),
            ordered_pubkeys,
        };

        test_handler_output(DepositHandlerOutput {
            state: DepositState::SweepNoncesCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                sweep_tx,
                sweep_agg_nonce,
                sweep_nonces: BTreeMap::new(),
                sweep_partials,
            },
            event: DepositEvent::RetryTick(RetryTickEvent),
            expected_duties: vec![expected_duty],
        });
    }

    #[test]
    fn test_retry_tick_noop_in_sweep_states_when_partials_incomplete() {
        let sweep_states = [
            DepositState::SweepNoncesPending {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                sweep_tx: test_sweep_txn(random_p2tr_desc()),
                sweep_nonces: BTreeMap::new(),
            },
            DepositState::SweepNoncesCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                sweep_tx: test_sweep_txn(random_p2tr_desc()),
                sweep_agg_nonce: generate_agg_nonce(),
                sweep_nonces: BTreeMap::new(),
                sweep_partials: BTreeMap::new(),
            },
        ];

        for state in sweep_states {
            test_handler_output(DepositHandlerOutput {
                state,
                event: DepositEvent::RetryTick(RetryTickEvent),
                expected_duties: vec![],
            });
        }
    }
}
