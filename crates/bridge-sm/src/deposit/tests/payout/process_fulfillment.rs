//! Unit Tests for process_fulfillment
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bitcoin::{OutPoint, Txid, hashes::Hash};
    use strata_bridge_test_utils::prelude::generate_spending_tx;

    use crate::{
        deposit::{
            duties::DepositDuty,
            errors::DSMError,
            events::{DepositEvent, FulfillmentConfirmedEvent},
            state::DepositState,
            tests::{
                DepositTransition, test_deposit_sm_cfg_with_timeout,
                test_deposit_transition_with_cfg, *,
            },
        },
        state_machine::StateMachine,
    };

    /// tests correct transition from Assigned to Fulfilled state when FulfillmentConfirmed event
    /// is received and POV operator is the assignee (should emit RequestPayoutNonces duty)
    #[test]
    fn test_fulfillment_confirmed_from_assigned_pov_is_assignee() {
        let fulfillment_tx = generate_spending_tx(OutPoint::default(), &[]);
        let desc = random_p2tr_desc();

        let state = DepositState::Assigned {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            deadline: LATER_BLOCK_HEIGHT,
            recipient_desc: desc,
        };

        test_deposit_transition(DepositTransition {
            from_state: state,
            event: DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
                fulfillment_transaction: fulfillment_tx.clone(),
                fulfillment_height: LATER_BLOCK_HEIGHT,
            }),
            expected_state: DepositState::Fulfilled {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_POV_IDX,
                fulfillment_txid: fulfillment_tx.compute_txid(),
                fulfillment_height: LATER_BLOCK_HEIGHT,
                cooperative_payout_deadline: LATER_BLOCK_HEIGHT
                    + test_deposit_sm_cfg().cooperative_payout_timeout_blocks(),
            },
            expected_duties: vec![DepositDuty::RequestPayoutNonces {
                deposit_idx: TEST_DEPOSIT_IDX,
                pov_operator_idx: TEST_POV_IDX,
                payout_descriptor: None,
            }],
            expected_signals: vec![],
        });
    }

    /// tests correct transition from Assigned to Fulfilled state when FulfillmentConfirmed event
    /// is received and POV operator is NOT the assignee (should NOT emit any duty).
    #[test]
    fn test_fulfillment_confirmed_from_assigned_pov_is_not_assignee() {
        let fulfillment_tx = generate_spending_tx(OutPoint::default(), &[]);
        let desc = random_p2tr_desc();

        let state = DepositState::Assigned {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_NONPOV_IDX,
            deadline: LATER_BLOCK_HEIGHT,
            recipient_desc: desc,
        };

        test_deposit_transition(DepositTransition {
            from_state: state,
            event: DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
                fulfillment_transaction: fulfillment_tx.clone(),
                fulfillment_height: LATER_BLOCK_HEIGHT,
            }),
            expected_state: DepositState::Fulfilled {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_NONPOV_IDX,
                fulfillment_txid: fulfillment_tx.compute_txid(),
                fulfillment_height: LATER_BLOCK_HEIGHT,
                cooperative_payout_deadline: LATER_BLOCK_HEIGHT
                    + test_deposit_sm_cfg().cooperative_payout_timeout_blocks(),
            },
            expected_duties: vec![], // No duty since POV is not the assignee
            expected_signals: vec![],
        });
    }

    /// Tests that fulfillment is rejected when fulfillment block height exceeds deadline.
    #[test]
    fn test_fulfillment_rejected_when_deadline_exceeded() {
        let fulfillment_tx = generate_spending_tx(OutPoint::default(), &[]);
        let desc = random_p2tr_desc();

        let fulfillment_height = LATER_BLOCK_HEIGHT;
        let deadline = fulfillment_height / 2;
        assert!(
            fulfillment_height > deadline,
            "fulfillment_height ({}) must be greater than deadline ({}) for this test",
            fulfillment_height,
            deadline
        );

        let state = DepositState::Assigned {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            deadline,
            recipient_desc: desc,
        };

        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: state,
            event: DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
                fulfillment_transaction: fulfillment_tx,
                fulfillment_height,
            }),
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }

    /// tests that all states apart from Assigned should NOT accept the FulfillmentConfirmed event.
    #[test]
    fn test_fulfillment_confirmed_invalid_from_other_states() {
        let tx = generate_spending_tx(OutPoint::default(), &[]);
        let desc = random_p2tr_desc();

        let invalid_states = [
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
                last_block_height: INITIAL_BLOCK_HEIGHT,
                deposit_transaction: test_deposit_txn(),
                pubnonces: BTreeMap::new(),
                claim_txids: BTreeMap::new(),
                agg_nonce: generate_agg_nonce(),
                partial_signatures: BTreeMap::new(),
            },
            DepositState::DepositPartialsCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                deposit_transaction: test_deposit_txn().as_ref().clone(),
            },
            DepositState::Deposited {
                last_block_height: INITIAL_BLOCK_HEIGHT,
            },
            DepositState::Fulfilled {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_ASSIGNEE,
                fulfillment_txid: Txid::all_zeros(),
                fulfillment_height: INITIAL_BLOCK_HEIGHT,
                cooperative_payout_deadline: LATER_BLOCK_HEIGHT,
            },
            DepositState::PayoutDescriptorReceived {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_ASSIGNEE,
                fulfillment_txid: generate_txid(),
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                cooperative_payout_tx: test_cooperative_payout_txn(desc.clone()),
                payout_nonces: BTreeMap::new(),
            },
            DepositState::PayoutNoncesCollected {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                assignee: TEST_ASSIGNEE,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx: test_cooperative_payout_txn(desc.clone()),
                cooperative_payment_deadline: LATER_BLOCK_HEIGHT,
                payout_nonces: BTreeMap::new(),
                payout_aggregated_nonce: generate_agg_nonce(),
                payout_partial_signatures: BTreeMap::new(),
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
        ];

        for state in invalid_states {
            test_deposit_invalid_transition(DepositInvalidTransition {
                from_state: state,
                event: DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
                    fulfillment_transaction: tx.clone(),
                    fulfillment_height: LATER_BLOCK_HEIGHT,
                }),
                expected_error: |e| matches!(e, DSMError::InvalidEvent { .. }),
            });
        }
    }

    /// Tests that no RequestPayoutNonces duty is emitted when cooperative_payout_timeout = 0,
    /// even when the POV operator is the assignee. This ensures the cooperative path is
    /// skipped entirely when the timeout is set to zero.
    #[test]
    fn test_fulfillment_confirmed_no_duty_when_timeout_is_zero() {
        let fulfillment_tx = generate_spending_tx(OutPoint::default(), &[]);
        let desc = random_p2tr_desc();

        let state = DepositState::Assigned {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            deadline: LATER_BLOCK_HEIGHT,
            recipient_desc: desc,
        };

        // Use a config with cooperative_payout_timeout_blocks = 0
        let cfg = test_deposit_sm_cfg_with_timeout(0);

        test_deposit_transition_with_cfg(
            cfg,
            DepositTransition {
                from_state: state,
                event: DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
                    fulfillment_transaction: fulfillment_tx.clone(),
                    fulfillment_height: LATER_BLOCK_HEIGHT,
                }),
                expected_state: DepositState::Fulfilled {
                    last_block_height: INITIAL_BLOCK_HEIGHT,
                    assignee: TEST_POV_IDX,
                    fulfillment_txid: fulfillment_tx.compute_txid(),
                    fulfillment_height: LATER_BLOCK_HEIGHT,
                    // With timeout = 0, deadline equals fulfillment_height
                    cooperative_payout_deadline: LATER_BLOCK_HEIGHT,
                },
                // No duty should be emitted when timeout is 0
                expected_duties: vec![],
                expected_signals: vec![],
            },
        );
    }

    #[test]
    fn test_live_zero_timeout_skips_duty_with_a_nonzero_stored_timeout() {
        let fulfillment_tx = generate_spending_tx(OutPoint::default(), &[]);
        let mut sm = create_sm(DepositState::Assigned {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            deadline: LATER_BLOCK_HEIGHT,
            recipient_desc: random_p2tr_desc(),
        });

        let output = sm
            .process_event(
                0,
                DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
                    fulfillment_transaction: fulfillment_tx,
                    fulfillment_height: LATER_BLOCK_HEIGHT,
                }),
            )
            .expect("fulfillment must be accepted");

        assert!(output.duties.is_empty());
        assert!(matches!(
            sm.state(),
            DepositState::Fulfilled { cooperative_payout_deadline, .. }
                if *cooperative_payout_deadline
                    == LATER_BLOCK_HEIGHT + TEST_COOPERATIVE_PAYOUT_TIMEOUT
        ));
    }
}
