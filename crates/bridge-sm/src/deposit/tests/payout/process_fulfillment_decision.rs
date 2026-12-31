//! Unit tests for process_fulfillment_decision
#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use bitcoin_bosd::Descriptor;

    use crate::{
        deposit::{
            duties::DepositDuty,
            errors::DSMError,
            events::{DepositEvent, FulfillmentDecidedEvent, WithdrawalAssignedEvent},
            state::DepositState,
            tests::*,
        },
        state_machine::StateMachine,
    };

    fn assigned(assignee: u32, deadline: u64, recipient_desc: &Descriptor) -> DepositState {
        DepositState::Assigned {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee,
            deadline,
            recipient_desc: recipient_desc.clone(),
        }
    }

    fn approved(assignee: u32) -> DepositEvent {
        DepositEvent::FulfillmentDecided(FulfillmentDecidedEvent::Approved {
            deposit_idx: TEST_DEPOSIT_IDX,
            assignee,
        })
    }

    fn declined(assignee: u32) -> DepositEvent {
        DepositEvent::FulfillmentDecided(FulfillmentDecidedEvent::Declined {
            deposit_idx: TEST_DEPOSIT_IDX,
            assignee,
        })
    }

    fn fulfill_duty(deadline: u64, recipient_desc: &Descriptor) -> DepositDuty {
        DepositDuty::FulfillWithdrawalRequest {
            deposit_idx: TEST_DEPOSIT_IDX,
            covenant: test_sm_ctx().covenant(),
            assignee: TEST_POV_IDX,
            watchtowers: BTreeSet::from([1, 2]),
            deadline,
            recipient_desc: recipient_desc.clone(),
            cfg: test_deposit_sm_cfg(),
        }
    }

    /// Asserts that `event` leaves `state` unchanged and that `is_expected` accepts its error.
    fn assert_not_applied(
        state: DepositState,
        event: DepositEvent,
        is_expected: impl Fn(&DSMError) -> bool,
    ) {
        let mut sm = create_sm(state.clone());
        let error = sm
            .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event)
            .expect_err("the decision must not apply");
        assert!(is_expected(&error), "unexpected error: {error}");
        assert_eq!(*sm.state(), state);
    }

    /// The state machine decides from the event alone: an approval pays, a decline does not. The
    /// decision is not recorded, so an approval after a decline still pays.
    #[test]
    fn an_approval_emits_the_payment_duty_and_a_decline_emits_nothing() {
        let desc = random_p2tr_desc();
        let state = assigned(TEST_POV_IDX, LATER_BLOCK_HEIGHT, &desc);
        let mut sm = create_sm(state.clone());

        let pay = vec![fulfill_duty(LATER_BLOCK_HEIGHT, &desc)];
        for (event, expected_duties) in [
            (declined(TEST_POV_IDX), vec![]),
            (approved(TEST_POV_IDX), pay.clone()),
            (approved(TEST_POV_IDX), pay),
            (declined(TEST_POV_IDX), vec![]),
        ] {
            let output = sm
                .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event)
                .expect("a decision on the current assignment applies");
            assert_eq!(output.duties, expected_duties);
            assert!(output.signals.is_empty());
            assert_eq!(*sm.state(), state);
        }
    }

    #[test]
    fn a_decision_for_another_operator_or_deposit_is_rejected() {
        let desc = random_p2tr_desc();
        let rejected = |err: &DSMError| matches!(err, DSMError::Rejected { .. });

        // The withdrawal is assigned to this node, and the decision names another operator.
        let ours = assigned(TEST_POV_IDX, LATER_BLOCK_HEIGHT, &desc);
        assert_not_applied(ours.clone(), approved(TEST_NONPOV_IDX), rejected);
        assert_not_applied(ours.clone(), declined(TEST_NONPOV_IDX), rejected);

        let other_deposit = FulfillmentDecidedEvent::Approved {
            deposit_idx: TEST_DEPOSIT_IDX + 1,
            assignee: TEST_POV_IDX,
        };
        assert_not_applied(ours, other_deposit.into(), rejected);

        // Only the assignee pays, so this node does not pay the assignment of another one, whoever
        // the decision names.
        let theirs = assigned(TEST_NONPOV_IDX, LATER_BLOCK_HEIGHT, &desc);
        assert_not_applied(theirs.clone(), approved(TEST_NONPOV_IDX), rejected);
        assert_not_applied(theirs, approved(TEST_POV_IDX), rejected);
    }

    /// The deadline comes from the assignment, so the payment duty carries the current one.
    #[test]
    fn an_approval_pays_under_the_current_deadline() {
        let desc = random_p2tr_desc();
        let mut sm = create_sm(assigned(TEST_POV_IDX, LATER_BLOCK_HEIGHT, &desc));
        sm.process_event(
            TEST_COOPERATIVE_PAYOUT_TIMEOUT,
            DepositEvent::WithdrawalAssigned(WithdrawalAssignedEvent {
                assignee: TEST_POV_IDX,
                deadline: REASSIGNMENT_DEADLINE,
                recipient_desc: desc.clone(),
            }),
        )
        .expect("a reassignment applies");

        let output = sm
            .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, approved(TEST_POV_IDX))
            .expect("the approval applies");
        assert_eq!(
            output.duties,
            vec![fulfill_duty(REASSIGNMENT_DEADLINE, &desc)]
        );
    }

    #[test]
    fn a_decision_outside_assigned_changes_nothing() {
        let paid = DepositState::Fulfilled {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            fulfillment_txid: generate_txid(),
            fulfillment_height: INITIAL_BLOCK_HEIGHT,
            cooperative_payout_deadline: LATER_BLOCK_HEIGHT,
        };
        for event in [approved(TEST_POV_IDX), declined(TEST_POV_IDX)] {
            assert_not_applied(paid.clone(), event, |err| {
                matches!(err, DSMError::Duplicate { .. })
            });
        }

        for state in [
            DepositState::Deposited {
                last_block_height: INITIAL_BLOCK_HEIGHT,
            },
            DepositState::SweepNoncesPending {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                sweep_tx: test_sweep_txn(random_p2tr_desc()),
                sweep_nonces: Default::default(),
            },
            DepositState::Aborted,
        ] {
            assert_not_applied(state, approved(TEST_POV_IDX), |err| {
                matches!(err, DSMError::Rejected { .. })
            });
        }
    }
}
