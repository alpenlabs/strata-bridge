//! Unit Tests for process_graph_available
#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, str::FromStr};

    use bitcoin::OutPoint;
    use strata_bridge_test_utils::prelude::generate_spending_tx;

    use crate::{
        deposit::{
            duties::DepositDuty,
            errors::DSMError,
            events::{DepositConfirmedEvent, DepositEvent},
            state::{DepositState, SkipReason},
            tests::*,
        },
        testing::transition::*,
    };

    /// Tests whether the DepositState transitions to GraphGenerated and produces the expected
    /// PublishDepositNonce duty when processing `GraphAvaileble` messages from all operators in
    /// sequence.
    #[test]
    fn test_process_graph_available_sequence() {
        let deposit_tx = test_deposit_txn();

        let initial_state = DepositState::Accepted {
            deposit_transaction: deposit_tx.clone(),
            last_block_height: INITIAL_BLOCK_HEIGHT,
            claim_txids: BTreeMap::new(),
        };

        let sm = create_sm(initial_state);
        let mut seq = EventSequence::new(sm, get_state);
        let mut expected_claim_txids_by_operator = BTreeMap::new();

        for operator_idx in 0..N_TEST_OPERATORS as u32 {
            let claim_txid = generate_txid();
            expected_claim_txids_by_operator.insert(operator_idx, claim_txid);
            seq.process(
                TEST_COOPERATIVE_PAYOUT_TIMEOUT,
                DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
                    claim_txid,
                    operator_idx,
                    deposit_idx: TEST_DEPOSIT_IDX,
                }),
            );
        }

        seq.assert_no_errors();
        let expected_claim_txids: Vec<_> =
            expected_claim_txids_by_operator.values().copied().collect();

        match seq.state() {
            DepositState::GraphGenerated { claim_txids, .. } => {
                assert_eq!(claim_txids, &expected_claim_txids_by_operator);
            }
            _ => panic!("Expected GraphGenerated state"),
        }

        let duties = seq.all_duties();
        assert_eq!(duties.len(), 1, "Expected exactly one duty");
        match duties[0] {
            DepositDuty::PublishDepositNonce { claim_txids, .. } => {
                assert_eq!(claim_txids, &expected_claim_txids);
            }
            _ => panic!("Expected PublishDepositNonce duty"),
        }
    }

    /// Tests whether the DepositState transitions emits a `DSMError::Duplicate` error when
    /// processing duplicate `GraphAvaileble` messages from operators.
    #[test]
    fn test_duplicate_process_graph_available_sequence() {
        let deposit_tx = test_deposit_txn();

        let initial_state = DepositState::Accepted {
            deposit_transaction: deposit_tx.clone(),
            last_block_height: INITIAL_BLOCK_HEIGHT,
            claim_txids: BTreeMap::new(),
        };

        let sm = create_sm(initial_state.clone());
        let mut seq = EventSequence::new(sm, get_state);

        // Process GraphAvailable messages, all operators except the last one
        for operator_idx in 0..(N_TEST_OPERATORS - 1) as OperatorIdx {
            let event = DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
                claim_txid: generate_txid(),
                operator_idx,
                deposit_idx: TEST_DEPOSIT_IDX,
            });
            seq.process(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event.clone());

            // Process the same event again to simulate duplicate
            test_deposit_invalid_transition(DepositInvalidTransition {
                from_state: seq.state().clone(),
                event,
                expected_error: |e| matches!(e, DSMError::Duplicate { .. }),
            });
        }
    }

    /// Tests that a GraphAvailable replayed after the graph set completed is a non-fatal
    /// duplicate, whatever state the deposit has advanced to.
    #[test]
    fn test_late_graph_available_is_duplicate_after_accepted() {
        let states = vec![
            DepositState::GraphGenerated {
                deposit_transaction: test_deposit_txn(),
                last_block_height: INITIAL_BLOCK_HEIGHT,
                claim_txids: BTreeMap::new(),
                pubnonces: BTreeMap::new(),
            },
            DepositState::Deposited {
                last_block_height: INITIAL_BLOCK_HEIGHT,
            },
            DepositState::Spent {
                fulfillment_txid: None,
                assignee: None,
            },
        ];

        for state in states {
            test_deposit_invalid_transition(DepositInvalidTransition {
                from_state: state,
                event: DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
                    claim_txid: generate_txid(),
                    operator_idx: 0,
                    deposit_idx: TEST_DEPOSIT_IDX,
                }),
                expected_error: |e| matches!(e, DSMError::Duplicate { .. }),
            });
        }
    }

    /// Tests that a GraphAvailable landing after an abort is dropped rather than fatal: an abort
    /// can preempt graph generation, so the late link is a normal message.
    #[test]
    fn test_late_graph_available_after_abort_is_rejected() {
        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: DepositState::Aborted,
            event: DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
                claim_txid: generate_txid(),
                operator_idx: 0,
                deposit_idx: TEST_DEPOSIT_IDX,
            }),
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }

    /// Tests that a GraphAvailable reaching a skipped deposit is dropped rather than fatal: no
    /// graph is generated for it, so the link can only be stray.
    #[test]
    fn test_late_graph_available_after_skip_is_rejected() {
        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: DepositState::Skipped(SkipReason::CapReached),
            event: DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
                claim_txid: generate_txid(),
                operator_idx: 0,
                deposit_idx: TEST_DEPOSIT_IDX,
            }),
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }

    /// tests that a DepositConfirmed event with a deposit tx that doesn't spend the DRT outpoint
    /// is rejected from the DepositPartialsCollected state.
    #[test]
    fn test_deposit_confirmed_wrong_tx_rejection_from_deposit_partials_collected() {
        let deposit_request_outpoint = OutPoint::default();
        let expected_deposit_tx = generate_spending_tx(deposit_request_outpoint, &[]);

        // Create a different transaction (different outpoint)
        let wrong_outpoint = OutPoint::from_str(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff:0",
        )
        .unwrap();

        // assert that the deposit request outpoint and the wrong outpoint are not same.
        assert_ne!(
            deposit_request_outpoint, wrong_outpoint,
            "wrong outpoint for test must be different from actual outpoint"
        );

        let wrong_tx = generate_spending_tx(wrong_outpoint, &[]);

        // assert that the deposit tx and the wrong tx for testing are not same.
        assert_ne!(
            expected_deposit_tx, wrong_tx,
            "wrong deposit tx for test must be different from actual deposit tx"
        );

        let state = DepositState::DepositPartialsCollected {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            deposit_transaction: expected_deposit_tx,
        };

        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: state,
            event: DepositEvent::DepositConfirmed(DepositConfirmedEvent {
                deposit_transaction: wrong_tx,
            }),
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }

    #[test]
    fn test_invalid_operator_idx_in_process_graph_available() {
        let deposit_tx = test_deposit_txn();

        let initial_state = DepositState::Accepted {
            deposit_transaction: deposit_tx.clone(),
            last_block_height: INITIAL_BLOCK_HEIGHT,
            claim_txids: BTreeMap::new(),
        };

        let sm = create_sm(initial_state.clone());
        let mut seq = EventSequence::new(sm, get_state);

        // Process GraphAvailable messages with invalid operator idx
        let event = DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
            claim_txid: generate_txid(),
            operator_idx: u32::MAX,
            deposit_idx: TEST_DEPOSIT_IDX,
        });
        seq.process(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event.clone());

        // Process the same event again to simulate duplicate
        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: seq.state().clone(),
            event,
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }

    /// tests that a GraphAvailable event with an invalid deposit_idx is rejected from the Accepted
    /// state.
    #[test]
    fn test_invalid_deposit_idx_in_process_graph_available() {
        let deposit_tx = test_deposit_txn();
        let initial_state = DepositState::Accepted {
            deposit_transaction: deposit_tx,
            last_block_height: INITIAL_BLOCK_HEIGHT,
            claim_txids: BTreeMap::new(),
        };

        let invalid_deposit_idx = TEST_DEPOSIT_IDX + 1;
        let event = DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
            claim_txid: generate_txid(),
            operator_idx: TEST_ASSIGNEE,
            deposit_idx: invalid_deposit_idx,
        });

        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: initial_state,
            event,
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }

    /// tests that a DepositConfirmed event with a deposit tx that doesn't spend the DRT outpoint
    /// is rejected from the DepositNoncesCollected state.
    #[test]
    fn test_deposit_confirmed_wrong_tx_rejection_from_deposit_nonces_collected() {
        let deposit_request_outpoint = OutPoint::default();
        let expected_deposit_tx = generate_spending_tx(deposit_request_outpoint, &[]);

        // Create a different transaction (different outpoint)
        let wrong_outpoint = OutPoint::from_str(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff:0",
        )
        .unwrap();

        // assert that the deposit request outpoint and the wrong outpoint are not same.
        assert_ne!(
            deposit_request_outpoint, wrong_outpoint,
            "wrong outpoint for test must be different from actual outpoint"
        );

        let wrong_tx = generate_spending_tx(wrong_outpoint, &[]);

        // assert that the deposit tx and the wrong tx for testing are not same.
        assert_ne!(
            expected_deposit_tx, wrong_tx,
            "wrong deposit tx for test must be different from actual deposit tx"
        );

        let state = DepositState::DepositNoncesCollected {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            deposit_transaction: test_deposit_txn(),
            claim_txids: BTreeMap::new(),
            agg_nonce: generate_agg_nonce(),
            pubnonces: BTreeMap::new(),
            partial_signatures: BTreeMap::new(),
        };

        test_deposit_invalid_transition(DepositInvalidTransition {
            from_state: state,
            event: DepositEvent::DepositConfirmed(DepositConfirmedEvent {
                deposit_transaction: wrong_tx,
            }),
            expected_error: |e| matches!(e, DSMError::Rejected { .. }),
        });
    }
}
