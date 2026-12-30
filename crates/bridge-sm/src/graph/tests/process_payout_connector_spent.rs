//! Unit tests for processing of payout-connector spends.
//!
//! Coverage strategy: a single table-driven test iterates every
//! [`GraphState`] variant returned by [`all_state_variants`] and asserts the
//! outcome of `process_payout_connector_spent` against the per-variant
//! [`expected_outcomes`] mapping. That function uses an exhaustive `match`
//! over [`GraphState`] — adding a new variant is a compile error until the
//! new arm is filled in.
//!
//! Each variant is exercised against four scenarios:
//! - `fresh`: a brand-new spending tx arrives.
//! - `with_stake_pre_set`: `stake_spent` is pre-recorded on the state, then a fresh connector spend
//!   arrives. Skipped for variants that do not carry the field.
//! - `replay_same_txid`: the spending tx is the one whose txid is already recorded on the state
//!   (either via the `payout_connector_spent` field or via [`AbortReason`]). Skipped where no such
//!   record is possible.
//! - `replay_other_txid`: a *different* connector-spending tx arrives at a state that already has
//!   one recorded.

use bitcoin::{
    OutPoint, Transaction, Txid, Witness,
    hashes::{Hash, sha256},
    relative,
};
use strata_bridge_connectors::prelude::AdminSignature;
use strata_bridge_test_utils::{bitcoin::generate_spending_tx, prelude::generate_signature};
use strata_bridge_tx_graph::{
    game_graph::GameConnectors,
    transactions::prelude::{
        AdminBlockPayoutData, AdminBlockPayoutTx, ClaimTx, ContestTx, CounterproofTx,
        UnstakingBlockPayoutData, UnstakingBlockPayoutTx,
    },
};

use crate::{
    graph::{
        errors::{GSMError, GSMResult},
        events::{
            BridgeProofConfirmedEvent, BridgeProofTimeoutConfirmedEvent, ContestConfirmedEvent,
            CounterProofAckConfirmedEvent, CounterProofConfirmedEvent,
            CounterProofNackConfirmedEvent, GraphEvent, NewBlockEvent, PayoutConnectorSpentEvent,
        },
        machine::{GSMOutput, GraphSM},
        state::{AbortReason, GraphState, PayoutBlocker},
        tests::{
            LATER_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_NONPOV_IDX, build_test_graph_summary,
            create_sm,
            mock_states::{
                TEST_FULFILLMENT_TXID, TEST_GRAPH_SUMMARY, all_nackd_state, all_state_variants,
                bridge_proof_posted_state, claimed_state, contested_state,
                counter_proof_posted_state, with_payout_connector_spent,
            },
            test_bridge_proof_tx, test_counterproof_tx, test_deposit_outpoint, test_deposit_params,
            test_graph_sm_cfg, test_graph_sm_ctx,
        },
    },
    state_machine::StateMachine,
    tx_classifier::{TxClassifier, classify_payout_blocker},
};

/// Builds blocking transactions with connector witnesses and mock admin signatures.
fn block_payout_txs() -> [Transaction; 2] {
    let cfg = test_graph_sm_cfg();
    let data = test_deposit_params();
    let mut context = test_graph_sm_ctx();
    context.unstaking_image = sha256::Hash::hash(&[1; 32]);
    let setup = context.generate_setup_params(&cfg, &data);
    let connectors = GameConnectors::new(data.game_index, &cfg.game_graph_params, &setup)
        .expect("game connectors are valid");
    let admin = AdminBlockPayoutTx::new(
        AdminBlockPayoutData {
            claim_txid: TEST_GRAPH_SUMMARY.claim,
        },
        connectors.claim_admin_payout,
    )
    .finalize_partial(
        (0..cfg.admin.threshold)
            .map(|pubkey_index| AdminSignature {
                pubkey_index,
                signature: generate_signature(),
            })
            .collect(),
    );
    let unstaking = UnstakingBlockPayoutTx::new(
        UnstakingBlockPayoutData {
            claim_txid: TEST_GRAPH_SUMMARY.claim,
        },
        connectors.claim_unstaking_payout,
    )
    .finalize_partial([1; 32]);
    [admin, unstaking]
}

fn create_block_sm(state: GraphState) -> GraphSM {
    let mut sm = create_sm(state);
    sm.context.unstaking_image = sha256::Hash::hash(&[1; 32]);
    sm
}

fn run(initial: GraphState, tx: Transaction) -> GSMResult<(GraphState, GSMOutput)> {
    let mut sm = create_sm(initial);
    let out = sm.process_payout_connector_spent(PayoutConnectorSpentEvent { tx })?;
    Ok((sm.state, out))
}

/// The canonical empty-witness tx that consumes the test graph's payout-connector outpoint. Its
/// txid matches the one baked into the `Aborted::PayoutConnectorSpent` mock in `terminal_states`.
fn canonical_connector_spending_tx() -> Transaction {
    generate_spending_tx(
        OutPoint {
            txid: TEST_GRAPH_SUMMARY.claim,
            vout: ClaimTx::ADMIN_PAYOUT_VOUT,
        },
        &[],
    )
}

/// A tx that consumes the connector outpoint and carries a junk extra input with `nonce` as its
/// vout. Distinct nonces produce distinct txids, since txids commit to all non-witness inputs.
fn unique_connector_spending_tx(nonce: u32) -> Transaction {
    let mut tx = canonical_connector_spending_tx();
    tx.input.push(bitcoin::TxIn {
        previous_output: OutPoint {
            txid: Txid::all_zeros(),
            vout: nonce,
        },
        ..Default::default()
    });
    tx
}

// ===== Dispatch-table classification =====

#[derive(Debug, Eq, PartialEq, Clone)]
enum Outcome {
    /// Terminal `Aborted` with `reason = PayoutConnectorSpent { spending_txid }`.
    AbortedPayoutConnectorSpent,
    /// Terminal `Aborted` with `reason = Both { ... }` — only reachable when a
    /// post-`Claimed` state already has `stake_spent` set.
    AbortedBoth,
    /// State carries `payout_connector_spent` and we just record the txid.
    RecordsPayoutConnectorSpent,
    /// `GSMError::Rejected`.
    Rejected,
    /// `GSMError::Duplicate`.
    Duplicate,
    /// `GSMError::InvalidEvent`.
    InvalidEvent,
}

#[derive(Debug, Clone)]
struct StateClassification {
    /// Outcome on a fresh spend.
    fresh: Outcome,
    /// Outcome when `stake_spent` is pre-set, then a fresh connector spend
    /// arrives. `None` for states without the field.
    with_stake_pre_set: Option<Outcome>,
    /// Outcome when the spending tx replays one already recorded on the
    /// state (same-txid replay). `None` where no such record is possible.
    replay_same_txid: Option<Outcome>,
    /// Outcome when a connector spend with a *different* txid arrives at a
    /// state that already has one recorded. `None` for variants that
    /// cannot pre-record a connector spend, or where the result is
    /// indistinguishable from `fresh`.
    replay_other_txid: Option<Outcome>,
}

/// Exhaustive over [`GraphState`] — adding a new variant is a compile error.
fn expected_outcomes(state: &GraphState) -> StateClassification {
    match state {
        // Pre-`Claimed`: the connector outpoint does not exist yet, so the
        // classifier should never emit this event from these states. If it
        // does, treat as a protocol breach.
        GraphState::Created { .. }
        | GraphState::GraphGenerated { .. }
        | GraphState::AdaptorsVerified { .. }
        | GraphState::NoncesCollected { .. }
        | GraphState::GraphSigned { .. }
        | GraphState::Assigned { .. }
        | GraphState::Fulfilled { .. } => StateClassification {
            fresh: Outcome::InvalidEvent,
            with_stake_pre_set: None,
            replay_same_txid: None,
            replay_other_txid: None,
        },

        // Two-fact post-`Claimed` states: record the connector spend and
        // stay; abort with `Both` if `stake_spent` is already recorded;
        // matching re-delivery is a duplicate; a different txid arriving
        // after one is recorded is rejected.
        GraphState::Claimed { .. }
        | GraphState::Contested { .. }
        | GraphState::BridgeProofPosted { .. }
        | GraphState::CounterProofPosted { .. } => StateClassification {
            fresh: Outcome::RecordsPayoutConnectorSpent,
            with_stake_pre_set: Some(Outcome::AbortedBoth),
            replay_same_txid: Some(Outcome::Duplicate),
            replay_other_txid: Some(Outcome::Rejected),
        },

        // `AllNackd` direct-aborts: the only remaining payout path uses
        // the connector, so a connector spend makes payout impossible.
        GraphState::AllNackd { .. } => StateClassification {
            fresh: Outcome::AbortedPayoutConnectorSpent,
            with_stake_pre_set: None,
            replay_same_txid: None,
            replay_other_txid: None,
        },

        // `BridgeProofTimedout` / `Acked`: the only remaining path is
        // slash (independent of the connector), so a connector spend is
        // irrelevant and the STF rejects. A spend recorded before entering
        // the state is still recognized on replay.
        GraphState::BridgeProofTimedout { .. } | GraphState::Acked { .. } => StateClassification {
            fresh: Outcome::Rejected,
            with_stake_pre_set: None,
            replay_same_txid: Some(Outcome::Duplicate),
            replay_other_txid: Some(Outcome::Rejected),
        },

        // Terminal states: reject all events. `Aborted` with a connector
        // spend recorded in its reason still rejects on replay.
        GraphState::Withdrawn { .. } | GraphState::Slashed { .. } => StateClassification {
            fresh: Outcome::Rejected,
            with_stake_pre_set: None,
            replay_same_txid: None,
            replay_other_txid: None,
        },
        GraphState::Aborted { .. } => StateClassification {
            fresh: Outcome::Rejected,
            with_stake_pre_set: None,
            replay_same_txid: Some(Outcome::Rejected),
            replay_other_txid: None,
        },
    }
}

/// Maps a `process_payout_connector_spent` result to the [`Outcome`] enum
/// used by the dispatch table.
fn outcome_of(initial: &GraphState, result: GSMResult<(GraphState, GSMOutput)>) -> Outcome {
    match result {
        Ok((state, _)) => match state {
            GraphState::Aborted {
                reason: AbortReason::PayoutConnectorSpent { .. },
                ..
            } => Outcome::AbortedPayoutConnectorSpent,
            GraphState::Aborted {
                reason: AbortReason::Both { .. },
                ..
            } => Outcome::AbortedBoth,
            GraphState::Aborted {
                reason: AbortReason::StakeSpent { .. },
                ..
            } => panic!(
                "unexpected post-state: Aborted::StakeSpent (process_payout_connector_spent \
                 should never construct this variant)"
            ),
            other => {
                let mut expected = initial.clone();
                if !expected.set_payout_connector_spent(
                    other.payout_connector_spent_txid().expect(
                        "post-state must record payout_connector_spent for the \
                         RecordsPayoutConnectorSpent branch",
                    ),
                    None,
                ) {
                    panic!("initial state does not carry payout_connector_spent");
                }
                assert_eq!(
                    other, expected,
                    "expected only payout_connector_spent to change, got: {other}"
                );
                Outcome::RecordsPayoutConnectorSpent
            }
        },
        Err(GSMError::Duplicate { .. }) => Outcome::Duplicate,
        Err(GSMError::Rejected { .. }) => Outcome::Rejected,
        Err(GSMError::InvalidEvent { .. }) => Outcome::InvalidEvent,
    }
}

/// Prepares a state for the `replay` scenario by ensuring it carries a
/// recorded connector spending txid, then returns the state and a tx
/// whose computed txid matches that record.
///
/// For `Aborted::PayoutConnectorSpent` / `Aborted::Both`, the variant's
/// recorded txid is the txid of the canonical empty-witness
/// connector-spending tx (see `terminal_states` mock fixture). For
/// states that carry `payout_connector_spent`, we build a tx with a fixed
/// witness and record its txid before returning.
fn prepare_replay(variant: GraphState) -> (GraphState, Transaction) {
    if let GraphState::Aborted { reason, .. } = &variant {
        match reason {
            AbortReason::PayoutConnectorSpent { spending_txid } => {
                let tx = canonical_connector_spending_tx();
                assert_eq!(tx.compute_txid(), *spending_txid);
                return (variant.clone(), tx);
            }
            AbortReason::Both {
                payout_connector_spending_txid,
                ..
            } => {
                let tx = canonical_connector_spending_tx();
                assert_eq!(tx.compute_txid(), *payout_connector_spending_txid);
                return (variant.clone(), tx);
            }
            AbortReason::StakeSpent { .. } => {
                panic!("classifier should not request replay for Aborted::StakeSpent")
            }
            AbortReason::DepositRequestTakenBack { .. } => {
                panic!("classifier should not request replay for Aborted::DepositRequestTakenBack")
            }
        }
    }

    // Build a deterministic tx, record its txid, return both.
    let tx = unique_connector_spending_tx(0xefef);
    let state = with_payout_connector_spent(variant, tx.compute_txid(), None);
    (state, tx)
}

// ===== The dispatch table test =====

#[test]
fn process_payout_connector_spent_dispatch_table_is_exhaustive() {
    // Distinct nonce vouts per scenario produce distinct txids so the
    // fresh, with-stake, and replay-other cases do not collide with the
    // recorded txid set up in `prepare_replay`.
    let fresh_tx = unique_connector_spending_tx(0x01);
    let fresh_with_stake_tx = unique_connector_spending_tx(0x02);
    let replay_other_tx = unique_connector_spending_tx(0x03);

    for variant in all_state_variants() {
        let expected = expected_outcomes(&variant);

        // Scenario 1: fresh spend.
        let observed_fresh = outcome_of(&variant, run(variant.clone(), fresh_tx.clone()));
        assert_eq!(
            observed_fresh, expected.fresh,
            "fresh-spend outcome mismatch in state {variant}"
        );

        // Scenario 2: stake_spent pre-set, fresh connector spend arrives.
        if let Some(expected) = expected.with_stake_pre_set.clone() {
            let stake_spending_txid = Txid::from_byte_array([0xab; 32]);
            let mut state = variant.clone();
            assert!(
                state.set_stake_spent(stake_spending_txid),
                "with_stake_pre_set is `Some` but state does not carry stake_spent: {variant}"
            );
            let observed = outcome_of(&state, run(state.clone(), fresh_with_stake_tx.clone()));
            assert_eq!(
                observed, expected,
                "with-stake-pre-set outcome mismatch in state {variant}"
            );
        }

        // Scenario 3a: same-txid replay (matches the recorded connector spend).
        if let Some(expected_same) = expected.replay_same_txid.clone() {
            let (state, replay_tx) = prepare_replay(variant.clone());
            let observed = outcome_of(&state, run(state.clone(), replay_tx));
            assert_eq!(
                observed, expected_same,
                "replay (same txid) outcome mismatch in state {variant}"
            );
        }

        // Scenario 3b: a different txid arrives at a state that already
        // has a connector spend recorded.
        if let Some(expected_other) = expected.replay_other_txid.clone() {
            let (state, _) = prepare_replay(variant.clone());
            let observed = outcome_of(&state, run(state.clone(), replay_other_tx.clone()));
            assert_eq!(
                observed, expected_other,
                "replay (different txid) outcome mismatch in state {variant}"
            );
        }
    }
}

/// A misrouted legitimate payout transaction (uncontested or contested)
/// would otherwise satisfy the connector-outpoint check, since the payout
/// is what consumes the connector under normal flow. The STF rejects it
/// in every state where `is_payout_tx` recognises a payout, so a benign
/// payout can never regress into connector-spend abort logic.
#[test]
fn rejects_legitimate_payout_tx_misrouted_as_connector_spend() {
    // A connector-spending tx whose txid we will splice into each state's
    // legitimate-payout slot in turn.
    let payout_tx = canonical_connector_spending_tx();
    let payout_txid = payout_tx.compute_txid();

    // One case per branch of `is_payout_tx` in transitions/payout.rs.
    let cases: Vec<(&str, GraphState)> = vec![
        ("Claimed.uncontested_payout", {
            let mut state = claimed_state(100, Txid::all_zeros(), vec![]);
            if let GraphState::Claimed { graph_summary, .. } = &mut state {
                graph_summary.uncontested_payout = payout_txid;
            }
            state
        }),
        ("Claimed.contested_payout", {
            let mut state = claimed_state(100, Txid::all_zeros(), vec![]);
            if let GraphState::Claimed { graph_summary, .. } = &mut state {
                graph_summary.contested_payout = payout_txid;
            }
            state
        }),
        ("Contested.contested_payout", {
            let mut state = contested_state();
            if let GraphState::Contested { graph_summary, .. } = &mut state {
                graph_summary.contested_payout = payout_txid;
            }
            state
        }),
        ("BridgeProofPosted.contested_payout", {
            let mut state = bridge_proof_posted_state();
            if let GraphState::BridgeProofPosted { graph_summary, .. } = &mut state {
                graph_summary.contested_payout = payout_txid;
            }
            state
        }),
        ("CounterProofPosted.contested_payout", {
            let mut state = counter_proof_posted_state();
            if let GraphState::CounterProofPosted { graph_summary, .. } = &mut state {
                graph_summary.contested_payout = payout_txid;
            }
            state
        }),
        ("AllNackd.expected_payout_txid", {
            let mut state = all_nackd_state();
            if let GraphState::AllNackd {
                expected_payout_txid,
                ..
            } = &mut state
            {
                *expected_payout_txid = payout_txid;
            }
            state
        }),
    ];

    for (case_name, state) in cases {
        let observed = outcome_of(&state, run(state.clone(), payout_tx.clone()));
        assert_eq!(
            observed,
            Outcome::Rejected,
            "expected Rejected for misrouted payout tx in case {case_name}"
        );
    }
}

/// A misrouted/injected event whose tx does not actually consume the
/// payout-connector outpoint must be rejected — it cannot record
/// `payout_connector_spent`, abort the graph, or alter terminal states.
/// Pre-`Claimed` states, where no connector exists, fall through to the
/// regular `InvalidEvent` path because the defensive guard does not apply
/// to them.
#[test]
fn rejects_event_whose_tx_does_not_spend_connector_outpoint() {
    let unrelated_tx = generate_spending_tx(test_deposit_outpoint(), &[]);

    for variant in all_state_variants() {
        let observed = outcome_of(&variant, run(variant.clone(), unrelated_tx.clone()));
        let claim_txid_known = matches!(
            variant,
            GraphState::Claimed { .. }
                | GraphState::Contested { .. }
                | GraphState::BridgeProofPosted { .. }
                | GraphState::CounterProofPosted { .. }
                | GraphState::BridgeProofTimedout { .. }
                | GraphState::Acked { .. }
                | GraphState::AllNackd { .. }
        );
        let expected = if claim_txid_known {
            // Defensive guard fires: tx doesn't spend the connector for this
            // state's claim → Rejected.
            Outcome::Rejected
        } else if matches!(
            variant,
            GraphState::Withdrawn { .. } | GraphState::Slashed { .. } | GraphState::Aborted { .. }
        ) {
            // Terminal states reject all events regardless of tx shape.
            Outcome::Rejected
        } else {
            // Pre-`Claimed`: no connector outpoint exists, so the guard does
            // not apply and the regular protocol-breach path returns
            // `InvalidEvent`.
            Outcome::InvalidEvent
        };
        assert_eq!(
            observed, expected,
            "non-connector-spending tx outcome mismatch in state {variant}"
        );
    }
}

#[test]
fn classifies_blocking_paths_without_confusing_payouts_or_other_claims() {
    // Start with each blocking path, then vary its witness or outpoint to check
    // which observations can establish an Admin or Unstaking payout blocker.
    let [admin, unstaking] = block_payout_txs();
    for (tx, expected) in [
        (admin, PayoutBlocker::Admin),
        (unstaking, PayoutBlocker::Unstaking),
    ] {
        let txid = tx.compute_txid();
        assert_eq!(
            classify_payout_blocker(TEST_GRAPH_SUMMARY.claim, &tx),
            Some(expected),
            "a blocking-path spend must classify as {expected:?}"
        );

        // A Taproot annex must not change the script-path classification.
        let mut with_annex = tx.clone();
        with_annex.input[0].witness.push([0x50, 0x01]);
        assert_eq!(
            classify_payout_blocker(TEST_GRAPH_SUMMARY.claim, &with_annex),
            Some(expected),
            "a Taproot annex must not change the classification"
        );

        // Reusing the witness for another claim or another output must not classify a payout
        // blocker.
        let mut other_claim = tx.clone();
        other_claim.input[0].previous_output.txid = TEST_GRAPH_SUMMARY.contest;
        assert_eq!(
            classify_payout_blocker(TEST_GRAPH_SUMMARY.claim, &other_claim),
            None,
            "a spend of another claim's output must not classify as a payout blocker"
        );

        let mut other_output = tx.clone();
        other_output.input[0].previous_output.vout = ClaimTx::CONTEST_VOUT;
        assert_eq!(
            classify_payout_blocker(TEST_GRAPH_SUMMARY.claim, &other_output),
            None,
            "a spend of another claim output must not classify as a payout blocker"
        );

        // Without a script-path witness, record the connector spend but no payout blocker.
        // Changing only the witness preserves the TXID used by the assertions below.
        for witness in [
            Witness::new(),
            Witness::from_slice(&[generate_signature().serialize().to_vec()]),
            Witness::from_slice(&[generate_signature().serialize().to_vec(), vec![0x50, 0x01]]),
        ] {
            let mut payout = tx.clone();
            payout.input[0].witness = witness;
            assert_eq!(
                classify_payout_blocker(TEST_GRAPH_SUMMARY.claim, &payout),
                None,
                "a spend without a script-path witness must not classify as a payout blocker"
            );
            let (state, _) = run(contested_state(), payout).unwrap();
            assert_eq!(
                state.payout_blocker(),
                None,
                "an unclassified spend must not record a payout blocker"
            );
            assert_eq!(
                state.payout_connector_spent_txid(),
                Some(txid),
                "an unclassified spend must still record the connector spend"
            );
        }
    }
}

#[test]
fn handles_classified_connector_spends_in_each_graph_state() {
    // Submit each blocking path through the classifier and event handler for every state.
    for (tx, expected) in block_payout_txs()
        .into_iter()
        .zip([PayoutBlocker::Admin, PayoutBlocker::Unstaking])
    {
        let txid = tx.compute_txid();
        for state in all_state_variants() {
            let mut sm = create_block_sm(state.clone());
            let event = sm.classify_tx(&(), &tx, LATER_BLOCK_HEIGHT);
            let accepts = matches!(
                state,
                GraphState::Claimed { .. }
                    | GraphState::Contested { .. }
                    | GraphState::BridgeProofPosted { .. }
                    | GraphState::CounterProofPosted { .. }
                    | GraphState::AllNackd { .. }
            );
            assert_eq!(
                event.is_some(),
                accepts,
                "unexpected classification for {state}"
            );
            if let Some(event) = event {
                assert_eq!(
                    event,
                    GraphEvent::PayoutConnectorSpent(PayoutConnectorSpentEvent { tx: tx.clone() })
                );
                let output = sm.process_event((), event).unwrap();
                assert_eq!(output, GSMOutput::new());

                // `AllNackd` aborts because its remaining payout path is blocked.
                // Other accepting states retain the evidence and stay in the same phase.
                if matches!(state, GraphState::AllNackd { .. }) {
                    assert_eq!(
                        sm.state,
                        GraphState::Aborted {
                            claim_txid: state.claim_txid(),
                            reason: AbortReason::PayoutConnectorSpent {
                                spending_txid: txid
                            },
                            payout_blocker: Some(expected),
                        },
                        "{state} must abort with the spend and its payout blocker"
                    );
                } else {
                    let mut expected_state = state.clone();
                    assert!(
                        expected_state.set_payout_connector_spent(txid, Some(expected)),
                        "{state} must carry payout_connector_spent"
                    );
                    assert_eq!(
                        sm.state, expected_state,
                        "{state} must record the spend and its payout blocker"
                    );
                }
            } else {
                // When classification produces no event, bypassing the classifier
                // must still reject the spend without changing state.
                assert!(
                    sm.process_payout_connector_spent(PayoutConnectorSpentEvent { tx: tx.clone() })
                        .is_err()
                );
                assert_eq!(sm.state, state);
            }
        }
    }
}

#[test]
fn records_first_blocking_path_and_rejects_later_spends() {
    let [admin, unstaking] = block_payout_txs();

    // Observe one blocking path, then the other, and repeat from a fresh state in reverse order.
    // Only the first spend is recorded; the second is rejected without changing state.
    for (first, second, expected) in [
        (&admin, &unstaking, PayoutBlocker::Admin),
        (&unstaking, &admin, PayoutBlocker::Unstaking),
    ] {
        let mut sm = create_block_sm(contested_state());
        let event = sm.classify_tx(&(), first, LATER_BLOCK_HEIGHT).unwrap();
        assert_eq!(
            sm.process_event((), event).unwrap(),
            GSMOutput::new(),
            "recording the first payout blocker must emit no output"
        );
        assert!(
            matches!(sm.state, GraphState::Contested { .. }),
            "recording a payout blocker must not change the phase"
        );
        assert_eq!(
            sm.state.payout_connector_spent_txid(),
            Some(first.compute_txid()),
            "the first spend must be recorded"
        );
        assert_eq!(
            sm.state.payout_blocker(),
            Some(expected),
            "the first spend's blocking path must be recorded"
        );

        let before = sm.state.clone();
        assert!(
            matches!(
                sm.process_payout_connector_spent(PayoutConnectorSpentEvent { tx: first.clone() }),
                Err(GSMError::Duplicate { .. })
            ),
            "replaying the first spend must be a duplicate"
        );
        assert!(
            matches!(
                sm.process_payout_connector_spent(PayoutConnectorSpentEvent { tx: second.clone() }),
                Err(GSMError::Rejected { .. })
            ),
            "a later spend of the other connector must be rejected"
        );
        assert_eq!(sm.state, before, "rejected spends must not change state");
    }

    // Spend both connectors in one transaction, placing Unstaking first.
    let mut both = admin;
    both.input.push(unstaking.input[0].clone());
    both.input.reverse();
    let (state, _) = run(contested_state(), both.clone()).unwrap();
    assert_eq!(
        state.payout_connector_spent_txid(),
        Some(both.compute_txid()),
        "a spend of both connectors must be recorded"
    );
    assert_eq!(
        state.payout_blocker(),
        Some(PayoutBlocker::AdminAndUnstaking),
        "a single spend of both blocking paths must record both"
    );
}

#[test]
fn payout_blocker_survives_active_challenge_transitions() {
    // Begin with an Admin payout blocker and follow separate proof, ACK, NACK, and timeout
    // paths. Each transition must preserve the payout blocker recorded before it.
    let cfg = test_graph_sm_cfg();
    let [admin, _] = block_payout_txs();
    let contest_height = LATER_BLOCK_HEIGHT + 1;
    let proof_height = contest_height + 1;
    let counterproof_height = proof_height + 1;
    let mut state = claimed_state(contest_height, *TEST_FULFILLMENT_TXID, vec![]);
    let GraphState::Claimed { graph_summary, .. } = &mut state else {
        unreachable!();
    };

    // Use multiple watchtowers so the first NACK leaves the game in progress.
    // Slot zero uses the shared event fixtures; other slots need distinct TXIDs.
    *graph_summary = build_test_graph_summary(N_TEST_OPERATORS - 1);
    for (slot, counterproof) in graph_summary.counterproofs.iter_mut().enumerate().skip(1) {
        counterproof.counterproof = generate_spending_tx(
            OutPoint::new(
                graph_summary.contest,
                ContestTx::counterproof_vout(slot as u32),
            ),
            &[],
        )
        .compute_txid();
        let mut ack = generate_spending_tx(
            OutPoint::new(counterproof.counterproof, CounterproofTx::ACK_NACK_VOUT),
            &[],
        );
        ack.input[0].sequence =
            relative::LockTime::Blocks(cfg.game_graph_params.nack_timelock).into();
        counterproof.counterproof_ack = ack.compute_txid();
    }

    // Record the Admin payout blocker while `Claimed`, then check that contest retains it.
    let mut sm = create_block_sm(state);
    sm.process_payout_connector_spent(PayoutConnectorSpentEvent { tx: admin.clone() })
        .unwrap();
    let expected = Some(PayoutBlocker::Admin);
    sm.process_contest(
        cfg.clone(),
        ContestConfirmedEvent {
            contest_txid: TEST_GRAPH_SUMMARY.contest,
            contest_block_height: contest_height,
        },
    )
    .unwrap();
    assert_eq!(
        sm.state.payout_blocker(),
        expected,
        "the payout blocker must survive the transition"
    );

    // Save the `Contested` state for the cases without a proof below.
    // Continue this branch through bridge proof and counterproof, checking retention.
    let contested = sm.clone();
    sm.process_bridge_proof(
        cfg.clone(),
        BridgeProofConfirmedEvent {
            bridge_proof_block_height: proof_height,
            tx: test_bridge_proof_tx(),
        },
    )
    .unwrap();
    assert_eq!(
        sm.state.payout_blocker(),
        expected,
        "the payout blocker must survive the transition"
    );
    let counterproof = CounterProofConfirmedEvent {
        counterproof_block_height: counterproof_height,
        tx: test_counterproof_tx(),
        counterprover_idx: TEST_NONPOV_IDX,
    };
    sm.notify_new_block(
        cfg.clone(),
        NewBlockEvent {
            block_height: counterproof_height,
        },
    )
    .unwrap();
    sm.process_counterproof(cfg.clone(), counterproof.clone())
        .unwrap();
    assert_eq!(
        sm.state.payout_blocker(),
        expected,
        "the payout blocker must survive the transition"
    );

    // Save an unresolved counterproof for the ACK case. NACK it on this branch
    // and check that the Admin payout blocker remains while other watchtowers are unresolved.
    let mut acked = sm.clone();
    sm.process_counterproof_nackd(CounterProofNackConfirmedEvent {
        tx: generate_spending_tx(
            OutPoint::new(
                TEST_GRAPH_SUMMARY.counterproofs[0].counterproof,
                CounterproofTx::ACK_NACK_VOUT,
            ),
            &[],
        ),
        counterprover_idx: TEST_NONPOV_IDX,
    })
    .unwrap();
    assert!(matches!(sm.state, GraphState::CounterProofPosted { .. }));
    assert_eq!(
        sm.state.payout_blocker(),
        expected,
        "the payout blocker must survive the transition"
    );

    // Return to the unresolved counterproof and ACK it.
    acked
        .process_counterproof_ack(CounterProofAckConfirmedEvent {
            counterproof_ack_txid: TEST_GRAPH_SUMMARY.counterproofs[0].counterproof_ack,
            counterproof_ack_block_height: counterproof_height
                + u64::from(cfg.game_graph_params.nack_timelock.value())
                + 1,
            counterprover_idx: TEST_NONPOV_IDX,
        })
        .unwrap();
    assert!(
        matches!(acked.state, GraphState::Acked { contest_txid, .. } if contest_txid == TEST_GRAPH_SUMMARY.contest),
        "the ACK must move to Acked with the contest txid"
    );
    assert_eq!(
        acked.state.payout_blocker(),
        expected,
        "Acked must retain the payout blocker"
    );

    // Return to `Contested` and post a counterproof before any bridge proof.
    // The Admin payout blocker must survive this alternative order of observations.
    let mut without_proof = contested.clone();
    without_proof
        .process_counterproof(cfg.clone(), counterproof)
        .unwrap();
    assert_eq!(
        without_proof.state.payout_blocker(),
        expected,
        "the payout blocker must survive the transition"
    );

    // A later bridge proof must also preserve the payout blocker. Use a clone so the
    // original state still has no proof for the timeout case below.
    let mut late_proof = without_proof.clone();
    late_proof
        .process_bridge_proof(
            cfg.clone(),
            BridgeProofConfirmedEvent {
                bridge_proof_block_height: counterproof_height + 1,
                tx: test_bridge_proof_tx(),
            },
        )
        .unwrap();
    assert_eq!(
        late_proof.state.payout_blocker(),
        expected,
        "the payout blocker must survive the transition"
    );

    // Finally, time out both states that never received a proof: `Contested` and
    // `CounterProofPosted`. Both must retain the Admin payout blocker in `BridgeProofTimedout`.
    for mut sm in [contested, without_proof] {
        sm.process_bridge_proof_timeout(BridgeProofTimeoutConfirmedEvent {
            bridge_proof_timeout_txid: TEST_GRAPH_SUMMARY.bridge_proof_timeout,
            bridge_proof_timeout_block_height: contest_height
                + u64::from(cfg.game_graph_params.proof_timelock.value())
                + 1,
        })
        .unwrap();
        assert!(matches!(sm.state, GraphState::BridgeProofTimedout { .. }));
        assert_eq!(
            sm.state.payout_blocker(),
            expected,
            "the payout blocker must survive the transition"
        );
    }
}

#[test]
fn abort_after_stake_spend_records_the_payout_blocker() {
    let stake_spending_txid = Txid::from_byte_array([0xab; 32]);
    for (tx, expected) in block_payout_txs()
        .into_iter()
        .zip([PayoutBlocker::Admin, PayoutBlocker::Unstaking])
    {
        let mut state = contested_state();
        assert!(
            state.set_stake_spent(stake_spending_txid),
            "Contested must carry stake_spent"
        );
        let payout_connector_spending_txid = tx.compute_txid();
        let (state, _) = run(state, tx).expect("the connector spend is accepted");
        assert_eq!(
            state,
            GraphState::Aborted {
                claim_txid: Some(TEST_GRAPH_SUMMARY.claim),
                reason: AbortReason::Both {
                    payout_connector_spending_txid,
                    stake_spending_txid,
                },
                payout_blocker: Some(expected),
            },
            "the abort must record both spends and the payout blocker"
        );
    }
}
