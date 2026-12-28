//! A deposit in `Registered` waits for a participation decision: it keeps observing Bitcoin,
//! survives a restart, releases its graphs only when this node takes part, and cannot be revived
//! once it reaches a terminal state.

use std::collections::BTreeMap;

use bitcoin::{Amount, OutPoint};
use strata_bridge_primitives::covenant::CovenantId;
use strata_bridge_test_utils::bitcoin::generate_txid;
use strata_bridge_tx_graph::transactions::prelude::DepositData;

use super::{
    INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_COOPERATIVE_PAYOUT_TIMEOUT, TEST_DEPOSIT_IDX,
    create_sm, test_deposit_sm_cfg, test_deposit_txn,
};
use crate::{
    deposit::{
        duties::DepositDuty,
        errors::DSMError,
        events::{
            DepositConfirmedEvent, DepositEvent, NagTickEvent, NewBlockEvent,
            ParticipationDecidedEvent, RetryTickEvent, SafeHarbourAbortEvent, UserTakeBackEvent,
        },
        machine::DepositSM,
        state::{DepositState, SkipReason},
    },
    signals::{DepositSignal, DepositToGraph, GraphToDeposit},
    state_machine::StateMachine,
    testing::fixtures::{TEST_POV_IDX, test_operator_table, test_takeback_tx},
};

/// Applies this node's participation decision through the state machine.
fn decide(sm: &mut DepositSM, participate: bool) -> Result<(), DSMError> {
    sm.process_event(
        TEST_COOPERATIVE_PAYOUT_TIMEOUT,
        DepositEvent::ParticipationDecided(ParticipationDecidedEvent { participate }),
    )
    .map(|_| ())
}

/// Applies a decision that comes too late, and checks that it changes nothing and is reported as a
/// duplicate, which is not worth a warning.
fn decide_late(sm: &mut DepositSM, participate: bool) {
    let before = sm.state().clone();
    let err = decide(sm, participate).unwrap_err();
    assert!(matches!(err, DSMError::Duplicate { .. }), "{err:?}");
    assert_eq!(sm.state(), &before);
}

fn registered() -> DepositSM {
    create_sm(DepositState::Registered {
        deposit_transaction: test_deposit_txn(),
        last_block_height: INITIAL_BLOCK_HEIGHT,
    })
}

/// Processes a new block and returns the duties it emits.
fn duties_at_block(sm: &mut DepositSM, block_height: u64) -> Vec<DepositDuty> {
    let output = sm
        .process_event(
            TEST_COOPERATIVE_PAYOUT_TIMEOUT,
            DepositEvent::NewBlock(NewBlockEvent { block_height }),
        )
        .unwrap();
    assert!(output.signals.is_empty());
    output.duties
}

#[test]
fn registered_is_durable_and_tracks_blocks() {
    let mut sm = registered();
    let output = sm
        .process_event(
            TEST_COOPERATIVE_PAYOUT_TIMEOUT,
            DepositEvent::NagTick(NagTickEvent),
        )
        .unwrap();
    assert!(output.duties.is_empty());
    assert!(output.signals.is_empty());
    assert_eq!(
        duties_at_block(&mut sm, INITIAL_BLOCK_HEIGHT + 1),
        vec![sm.participation_request()],
        "each block asks again"
    );
    let encoded = postcard::to_allocvec(&sm).unwrap();
    let mut recovered: DepositSM = postcard::from_bytes(&encoded).unwrap();
    assert_eq!(sm, recovered);
    let context = recovered.context().clone();
    let output = recovered
        .process_event(
            TEST_COOPERATIVE_PAYOUT_TIMEOUT,
            DepositEvent::ParticipationDecided(ParticipationDecidedEvent { participate: true }),
        )
        .unwrap();
    assert!(output.duties.is_empty());
    assert_eq!(
        output.signals,
        vec![DepositSignal::ToGraph(
            DepositToGraph::ParticipationAccepted {
                deposit_idx: TEST_DEPOSIT_IDX
            }
        )],
        "taking part releases the deposit's graphs"
    );
    assert_eq!(recovered.context(), &context);
    assert!(
        matches!(recovered.state(), DepositState::Accepted { last_block_height, .. } if *last_block_height == INITIAL_BLOCK_HEIGHT + 1)
    );
    decide_late(&mut recovered, true);
}

/// Every new block asks again, until the deposit is decided. Blocks are the only retry: the retry
/// tick asks nothing.
#[test]
fn only_a_new_block_asks_again_and_only_while_registered() {
    let mut sm = registered();
    for block_height in [INITIAL_BLOCK_HEIGHT + 1, INITIAL_BLOCK_HEIGHT + 2] {
        assert_eq!(
            duties_at_block(&mut sm, block_height),
            vec![DepositDuty::RequestParticipation {
                deposit_idx: TEST_DEPOSIT_IDX,
                covenant: sm.context().covenant(),
                deposit_request_outpoint: sm.context().deposit_request_outpoint(),
                amount: sm.cfg().deposit_amount(),
            }]
        );
        let state = sm.state().clone();
        let tick = sm
            .process_event(
                TEST_COOPERATIVE_PAYOUT_TIMEOUT,
                DepositEvent::RetryTick(RetryTickEvent),
            )
            .unwrap();
        assert!(tick.duties.is_empty());
        assert!(tick.signals.is_empty());
        assert_eq!(sm.state(), &state);
    }

    let mut declined = sm.clone();
    decide(&mut sm, true).unwrap();
    assert!(duties_at_block(&mut sm, INITIAL_BLOCK_HEIGHT + 3).is_empty());

    decide(&mut declined, false).unwrap();
    let err = declined
        .process_event(
            TEST_COOPERATIVE_PAYOUT_TIMEOUT,
            DepositEvent::NewBlock(NewBlockEvent {
                block_height: INITIAL_BLOCK_HEIGHT + 3,
            }),
        )
        .unwrap_err();
    assert!(matches!(err, DSMError::Rejected { .. }), "{err:?}");
}

#[test]
fn events_that_advance_the_deposit_are_rejected_while_registered() {
    for event in [
        DepositEvent::GraphMessage(GraphToDeposit::GraphAvailable {
            claim_txid: generate_txid(),
            operator_idx: 0,
            deposit_idx: TEST_DEPOSIT_IDX,
        }),
        DepositEvent::DepositConfirmed(DepositConfirmedEvent {
            deposit_transaction: test_deposit_txn().as_ref().clone(),
        }),
    ] {
        let mut sm = registered();
        let before = sm.state().clone();
        let err = sm
            .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event)
            .unwrap_err();
        assert!(matches!(err, DSMError::Rejected { .. }), "{err:?}");
        assert_eq!(sm.state(), &before);
    }
}

#[test]
fn takeback_and_safe_harbour_abort_cannot_be_revived_by_a_late_decision() {
    for event in [
        DepositEvent::UserTakeBack(UserTakeBackEvent {
            tx: test_takeback_tx(OutPoint::default()),
        }),
        DepositEvent::SafeHarbourAbort(SafeHarbourAbortEvent),
    ] {
        let mut sm = registered();
        let output = sm
            .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event)
            .unwrap();
        assert!(output.duties.is_empty());
        assert!(
            matches!(
                output.signals.as_slice(),
                [DepositSignal::ToGraph(
                    DepositToGraph::DepositRequestTakenBack { .. }
                )]
            ),
            "the waiting graphs are aborted too: {:?}",
            output.signals
        );
        assert_eq!(sm.state(), &DepositState::Aborted);
        decide_late(&mut sm, true);
        decide_late(&mut sm, false);
    }
}

#[test]
fn declining_skips_for_failed_screening_and_cannot_be_reopened() {
    let mut sm = registered();
    let context = sm.context().clone();
    let output = sm
        .process_event(
            TEST_COOPERATIVE_PAYOUT_TIMEOUT,
            DepositEvent::ParticipationDecided(ParticipationDecidedEvent { participate: false }),
        )
        .unwrap();
    assert!(output.duties.is_empty());
    assert!(output.signals.is_empty(), "the graphs keep waiting");
    assert_eq!(sm.context(), &context);
    assert_eq!(
        sm.state(),
        &DepositState::Skipped(SkipReason::ScreeningFailed)
    );
    decide_late(&mut sm, true);
    decide_late(&mut sm, false);
}

#[test]
fn a_decision_changes_no_state_but_registered() {
    let accepted = DepositState::Accepted {
        deposit_transaction: test_deposit_txn(),
        claim_txids: BTreeMap::new(),
        last_block_height: INITIAL_BLOCK_HEIGHT,
    };
    for state in [
        accepted,
        DepositState::Aborted,
        DepositState::Skipped(SkipReason::CapReached),
        DepositState::Skipped(SkipReason::ScreeningFailed),
    ] {
        let mut sm = create_sm(state);
        decide_late(&mut sm, true);
        decide_late(&mut sm, false);
    }
}

#[test]
fn a_new_deposit_starts_registered_and_is_accepted_with_the_same_transaction() {
    let cfg = test_deposit_sm_cfg();
    let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
    let covenant = CovenantId::from_operator_table(&operator_table, INITIAL_BLOCK_HEIGHT).unwrap();
    let depositor_pubkey = operator_table.pov_btc_key().x_only_public_key().0;
    let deposit_data = DepositData {
        deposit_idx: TEST_DEPOSIT_IDX,
        deposit_request_outpoint: OutPoint::default(),
        magic_bytes: cfg.magic_bytes(),
    };
    let drt_output_amount = cfg.deposit_amount() + Amount::from_sat(10_000);
    let registered = DepositSM::new(
        cfg,
        covenant,
        operator_table,
        deposit_data,
        depositor_pubkey,
        drt_output_amount,
        INITIAL_BLOCK_HEIGHT,
    );
    let DepositState::Registered {
        deposit_transaction,
        last_block_height: INITIAL_BLOCK_HEIGHT,
    } = registered.state().clone()
    else {
        panic!("expected a registered deposit, got {}", registered.state());
    };

    let (accepted, duty) = registered.clone().into_admitted(false);
    assert_eq!(duty, None);
    assert_eq!(accepted.context(), registered.context());
    assert_eq!(
        accepted.state(),
        &DepositState::Accepted {
            deposit_transaction,
            last_block_height: INITIAL_BLOCK_HEIGHT,
            claim_txids: BTreeMap::new(),
        }
    );

    let (waiting, duty) = registered.clone().into_admitted(true);
    assert_eq!(
        waiting, registered,
        "a deposit that awaits a decision stays registered"
    );
    assert_eq!(
        duty,
        Some(DepositDuty::RequestParticipation {
            deposit_idx: TEST_DEPOSIT_IDX,
            covenant,
            deposit_request_outpoint: OutPoint::default(),
            amount: waiting.cfg().deposit_amount(),
        }),
        "and asks for it at once"
    );
}

/// Admitting moves only a registered deposit: a decided one cannot be reopened.
#[test]
fn admitting_changes_no_state_but_registered() {
    for state in [
        DepositState::Aborted,
        DepositState::Skipped(SkipReason::CapReached),
        DepositState::Skipped(SkipReason::ScreeningFailed),
    ] {
        for awaiting_participation in [true, false] {
            let (sm, duty) = create_sm(state.clone()).into_admitted(awaiting_participation);
            assert_eq!(sm.state(), &state);
            assert_eq!(duty, None);
        }
    }
}

#[test]
fn skip_reasons_display_in_plain_words() {
    assert_eq!(SkipReason::CapReached.to_string(), "Deposit cap reached");
    assert_eq!(
        SkipReason::ScreeningFailed.to_string(),
        "Transaction screening failed"
    );
    assert_eq!(
        DepositState::Skipped(SkipReason::ScreeningFailed).to_string(),
        "Skipped(Transaction screening failed)"
    );
}

/// Each handler rejects these itself while the deposit is registered: peers' signing messages,
/// fulfillment and payout events, sweep messages, and nags. None changes the state.
#[test]
fn signing_payout_sweep_and_nag_events_are_rejected_while_registered() {
    use strata_bridge_p2p_types::NagRequestPayload;
    use strata_bridge_test_utils::musig2::{generate_partial_signature, generate_pubnonce};

    use crate::{
        deposit::{
            events::{
                FulfillmentConfirmedEvent, NagReceivedEvent, NonceReceivedEvent,
                PartialReceivedEvent, PayoutConfirmedEvent, PayoutDescriptorReceivedEvent,
                PayoutNonceReceivedEvent, PayoutPartialReceivedEvent, SweepNonceReceivedEvent,
                SweepPartialReceivedEvent,
            },
            tests::random_p2tr_desc,
        },
        testing::fixtures::{test_fulfillment_tx, test_payout_tx},
    };

    for event in [
        DepositEvent::NonceReceived(NonceReceivedEvent {
            nonce: generate_pubnonce(),
            operator_idx: 1,
        }),
        DepositEvent::PartialReceived(PartialReceivedEvent {
            partial_sig: generate_partial_signature(),
            operator_idx: 1,
        }),
        DepositEvent::FulfillmentConfirmed(FulfillmentConfirmedEvent {
            fulfillment_transaction: test_fulfillment_tx(),
            fulfillment_height: INITIAL_BLOCK_HEIGHT + 1,
        }),
        DepositEvent::PayoutDescriptorReceived(PayoutDescriptorReceivedEvent {
            operator_idx: 1,
            operator_desc: random_p2tr_desc(),
        }),
        DepositEvent::PayoutNonceReceived(PayoutNonceReceivedEvent {
            payout_nonce: generate_pubnonce(),
            operator_idx: 1,
        }),
        DepositEvent::PayoutPartialReceived(PayoutPartialReceivedEvent {
            partial_signature: generate_partial_signature(),
            operator_idx: 1,
        }),
        DepositEvent::PayoutConfirmed(PayoutConfirmedEvent {
            tx: test_payout_tx(OutPoint::default()),
        }),
        DepositEvent::SweepNonceReceived(SweepNonceReceivedEvent {
            sweep_nonce: generate_pubnonce(),
            operator_idx: 1,
        }),
        DepositEvent::SweepPartialReceived(SweepPartialReceivedEvent {
            partial_signature: generate_partial_signature(),
            operator_idx: 1,
        }),
        DepositEvent::NagReceived(NagReceivedEvent {
            payload: NagRequestPayload::DepositNonce {
                deposit_idx: TEST_DEPOSIT_IDX,
            },
            sender_operator_idx: 1,
        }),
    ] {
        let mut sm = registered();
        let before = sm.state().clone();
        let err = sm
            .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event.clone())
            .unwrap_err();
        assert!(matches!(err, DSMError::Rejected { .. }), "{event}: {err:?}");
        assert_eq!(sm.state(), &before, "{event}");
    }
}

/// Every event that would move a registered deposit forward is rejected without a state change;
/// the chain events (new block, takeback, safe-harbour abort) and the ticks are covered above.
#[test]
fn peer_and_withdrawal_events_are_rejected_while_registered() {
    use crate::deposit::{
        events::{SweepRequestedEvent, WithdrawalAssignedEvent},
        tests::random_p2tr_desc,
    };

    for event in [
        DepositEvent::WithdrawalAssigned(WithdrawalAssignedEvent {
            assignee: 0,
            deadline: INITIAL_BLOCK_HEIGHT + 100,
            recipient_desc: random_p2tr_desc(),
        }),
        DepositEvent::SweepRequested(SweepRequestedEvent {
            safe_harbour_desc: random_p2tr_desc(),
        }),
    ] {
        let mut sm = registered();
        let before = sm.state().clone();
        let err = sm
            .process_event(TEST_COOPERATIVE_PAYOUT_TIMEOUT, event)
            .unwrap_err();
        assert!(matches!(err, DSMError::Rejected { .. }), "{err:?}");
        assert_eq!(sm.state(), &before);
    }
}
