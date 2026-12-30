//! Reusable mock [`GraphState`] constructors for graph SM tests.

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock},
};

use bitcoin::{OutPoint, Txid};
use musig2::secp256k1::schnorr::Signature;
use secp256k1::schnorr;
use strata_bridge_primitives::types::OperatorIdx;
use strata_bridge_test_utils::{
    bitcoin::generate_spending_tx,
    prelude::{generate_tx, generate_txid},
};
use strata_bridge_tx_graph::{
    game_graph::{DepositParams, GameGraphSummary},
    transactions::prelude::ClaimTx,
};

use super::{
    CLAIM_BLOCK_HEIGHT, FULFILLMENT_BLOCK_HEIGHT, INITIAL_BLOCK_HEIGHT, LATER_BLOCK_HEIGHT,
    N_TEST_OPERATORS, NACK_TIMELOCK, TEST_ASSIGNEE, TEST_NONPOV_IDX, TEST_POV_IDX,
    build_test_graph_summary, create_nonpov_sm, test_completed_signatures, test_deposit_params,
    test_graph_data, test_graph_sm_cfg, test_graph_sm_ctx, test_graph_summary, test_recipient_desc,
    utils::{NonceContext, build_nonce_context},
};
use crate::graph::{
    config::GraphSMCfg,
    machine::generate_game_graph,
    state::{AbortReason, CounterproofData, GraphState, PayoutBlocker, PayoutKind},
    watchtower::watchtower_slot_for_operator,
};

pub(super) static TEST_GRAPH_SUMMARY: LazyLock<GameGraphSummary> =
    LazyLock::new(test_graph_summary);

pub(super) static TEST_FULFILLMENT_TXID: LazyLock<bitcoin::Txid> = LazyLock::new(generate_txid);

pub(super) static TEST_FINAL_NACK_TXID: LazyLock<bitcoin::Txid> = LazyLock::new(generate_txid);

pub(super) static TEST_BRIDGE_PROOF_TX: LazyLock<bitcoin::Transaction> =
    LazyLock::new(|| generate_tx(1, 1));

/// Generates a test [`NonceContext`] for use with state builders.
pub(super) fn test_nonce_context() -> (DepositParams, GameGraphSummary, NonceContext) {
    test_nonce_context_with(&test_graph_sm_cfg())
}

/// Generates a test [`NonceContext`] under `cfg`, whose keys the sighashes depend on.
pub(super) fn test_nonce_context_with(
    cfg: &Arc<GraphSMCfg>,
) -> (DepositParams, GameGraphSummary, NonceContext) {
    let (deposit_params, graph) = test_graph_data(cfg);
    let nonce_ctx = build_nonce_context(graph.musig_signing_info().pack());
    (deposit_params, graph.summarize(), nonce_ctx)
}

/// Builds a mock `GraphSigned` state with the given nonce context.
pub(super) fn graph_signed_state(nonce_ctx: &NonceContext) -> GraphState {
    GraphState::GraphSigned {
        last_block_height: INITIAL_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: test_graph_summary(),
        agg_nonces: Some(nonce_ctx.agg_nonces.clone()),
        signatures: Default::default(),
        stake_spent: None,
    }
}

/// Builds a mock `Assigned` state with the given assignment fields.
pub(super) fn assigned_state(
    assignee: u32,
    deadline: u64,
    recipient_desc: bitcoin_bosd::Descriptor,
) -> GraphState {
    GraphState::Assigned {
        last_block_height: INITIAL_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures: Default::default(),
        assignee,
        deadline,
        recipient_desc,
        stake_spent: None,
    }
}

/// Builds a mock `Fulfilled` state with default test values.
pub(super) fn fulfilled_state(assignee: u32, fulfillment_txid: bitcoin::Txid) -> GraphState {
    GraphState::Fulfilled {
        last_block_height: INITIAL_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: test_graph_summary(),
        coop_payout_failed: false,
        assignee,
        signatures: Default::default(),
        fulfillment_txid,
        fulfillment_block_height: FULFILLMENT_BLOCK_HEIGHT,
        stake_spent: None,
    }
}

/// Builds a mock `AdaptorsVerified` state with the given deposit params and graph summary.
pub(super) fn adaptors_verified_state(
    deposit_params: DepositParams,
    graph_summary: GameGraphSummary,
) -> GraphState {
    GraphState::AdaptorsVerified {
        last_block_height: INITIAL_BLOCK_HEIGHT,
        graph_data: deposit_params,
        graph_summary,
        pubnonces: BTreeMap::new(),
    }
}

/// Builds a mock `NoncesCollected` state with the given nonce context, deposit params, and graph
/// summary.
pub(super) fn nonces_collected_state(
    nonce_ctx: &NonceContext,
    deposit_params: DepositParams,
    graph_summary: GameGraphSummary,
) -> GraphState {
    GraphState::NoncesCollected {
        last_block_height: INITIAL_BLOCK_HEIGHT,
        graph_data: deposit_params,
        graph_summary,
        pubnonces: nonce_ctx.pubnonces.clone(),
        agg_nonces: nonce_ctx.agg_nonces.clone(),
        partial_signatures: BTreeMap::new(),
        stake_spent: None,
    }
}

/// Builds a mock `Claimed` state with the given parameters.
pub(super) fn claimed_state(
    last_block_height: u64,
    fulfillment_txid: bitcoin::Txid,
    signatures: Vec<Signature>,
) -> GraphState {
    GraphState::Claimed {
        last_block_height,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures,
        fulfillment_txid: Some(fulfillment_txid),
        fulfillment_block_height: Some(140),
        claim_block_height: CLAIM_BLOCK_HEIGHT,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Creates a [`GraphState::Claimed`] for a faulty claim, i.e. one with no observed fulfillment.
pub(super) fn faulty_claimed_state(
    last_block_height: u64,
    signatures: Vec<Signature>,
) -> GraphState {
    GraphState::Claimed {
        last_block_height,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures,
        fulfillment_txid: None,
        fulfillment_block_height: None,
        claim_block_height: CLAIM_BLOCK_HEIGHT,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Builds a mock `Contested` state with default test values.
pub(super) fn contested_state() -> GraphState {
    contested_state_with(LATER_BLOCK_HEIGHT, vec![])
}

/// Builds a mock `Contested` state with the given parameters.
pub(super) fn contested_state_with(
    last_block_height: u64,
    signatures: Vec<schnorr::Signature>,
) -> GraphState {
    contested_state_with_heights(last_block_height, LATER_BLOCK_HEIGHT, signatures)
}

/// Builds a mock `Contested` state with explicit last and contest block heights.
pub(super) fn contested_state_with_heights(
    last_block_height: u64,
    contest_block_height: u64,
    signatures: Vec<schnorr::Signature>,
) -> GraphState {
    GraphState::Contested {
        last_block_height,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures,
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        fulfillment_block_height: Some(LATER_BLOCK_HEIGHT),
        contest_block_height,
        last_bridge_proof_attempt_height: None,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Builds a mock `BridgeProofPosted` state with default test values.
pub(super) fn bridge_proof_posted_state() -> GraphState {
    bridge_proof_posted_state_with(LATER_BLOCK_HEIGHT, Default::default())
}

/// Builds a mock `BridgeProofPosted` state with the given parameters.
pub(super) fn bridge_proof_posted_state_with(
    last_block_height: u64,
    signatures: Vec<schnorr::Signature>,
) -> GraphState {
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    GraphState::BridgeProofPosted {
        last_block_height,
        graph_data: test_deposit_params(),
        graph_summary: graph_summary.clone(),
        signatures,
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        bridge_proof_txid: TEST_BRIDGE_PROOF_TX.compute_txid(),
        bridge_proof_block_height: LATER_BLOCK_HEIGHT,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Builds a mock `BridgeProofTimedout` state with default test values.
pub(super) fn bridge_proof_timedout_state() -> GraphState {
    bridge_proof_timedout_state_with(LATER_BLOCK_HEIGHT, vec![])
}

/// Builds a mock `BridgeProofTimedout` state with the given parameters.
pub(super) fn bridge_proof_timedout_state_with(
    last_block_height: u64,
    signatures: Vec<schnorr::Signature>,
) -> GraphState {
    GraphState::BridgeProofTimedout {
        last_block_height,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures,
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        expected_slash_txid: TEST_GRAPH_SUMMARY.slash,
        claim_txid: TEST_GRAPH_SUMMARY.claim,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Builds a mock `CounterProofPosted` state with default test values.
pub(super) fn counter_proof_posted_state() -> GraphState {
    GraphState::CounterProofPosted {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: Some(TEST_BRIDGE_PROOF_TX.compute_txid()),
        counterproofs_and_confs: BTreeMap::new(),
        counterproof_nacks: BTreeMap::new(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Builds a mock `CounterProofPosted` state for the late-bridge-proof edge case.
pub(super) fn counter_proof_posted_without_refuted_proof_state() -> GraphState {
    GraphState::CounterProofPosted {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: TEST_GRAPH_SUMMARY.clone(),
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid: None,
        counterproofs_and_confs: BTreeMap::new(),
        counterproof_nacks: BTreeMap::new(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Overrides `signatures` on a mock `CounterProofPosted` state.
fn override_signatures(mut state: GraphState, signatures: Vec<Signature>) -> GraphState {
    let GraphState::CounterProofPosted {
        signatures: slot, ..
    } = &mut state
    else {
        panic!("expected CounterProofPosted state");
    };
    *slot = signatures;
    state
}

/// Overrides `last_block_height` and `contest_block_height` on a mock `CounterProofPosted` state.
pub(super) fn with_counter_proof_posted_heights(
    mut state: GraphState,
    last_block_height: u64,
    contest_block_height: u64,
) -> GraphState {
    let GraphState::CounterProofPosted {
        last_block_height: last_slot,
        contest_block_height: contest_slot,
        ..
    } = &mut state
    else {
        panic!("expected CounterProofPosted state");
    };
    *last_slot = last_block_height;
    *contest_slot = contest_block_height;
    state
}

/// Overrides `last_bridge_proof_attempt_height` on a mock `Contested` or `CounterProofPosted`
/// state.
pub(super) fn with_last_bridge_proof_attempt(
    mut state: GraphState,
    attempt_height: Option<u64>,
) -> GraphState {
    let (GraphState::Contested {
        last_bridge_proof_attempt_height: slot,
        ..
    }
    | GraphState::CounterProofPosted {
        last_bridge_proof_attempt_height: slot,
        ..
    }) = &mut state
    else {
        panic!("expected Contested or CounterProofPosted state");
    };
    *slot = attempt_height;
    state
}

/// Variant of [`counter_proof_posted_without_refuted_proof_state`] that also overrides
/// `signatures`.
///
/// Use this when the test exercises a code path that unpacks the signatures (e.g. a watchtower
/// building a counterproof duty), which would otherwise panic on the default empty signatures.
pub(super) fn counter_proof_posted_without_refuted_proof_state_with_signatures(
    signatures: Vec<Signature>,
) -> GraphState {
    override_signatures(
        counter_proof_posted_without_refuted_proof_state(),
        signatures,
    )
}

/// Builds a mock `CounterProofPosted` state with explicit values for
/// `refuted_bridge_proof_txid`, confirmed counterproofs, and counterproof NACKs.
///
/// Each entry of `counterprover_idxs` is mapped to its real counterproof txid
/// from the test graph summary so the resulting state mirrors what the SM
/// would observe on chain.
pub(super) fn counter_proof_posted_state_with(
    refuted_bridge_proof_txid: Option<Txid>,
    counterprover_idxs: &[OperatorIdx],
    nacked_idxs: &[OperatorIdx],
) -> GraphState {
    let summary = build_test_graph_summary(N_TEST_OPERATORS - 1);
    let counterproofs_and_confs = counterprover_idxs
        .iter()
        .map(|counterprover_idx| {
            let watchtower_slot = watchtower_slot_for_operator(
                test_graph_sm_ctx().operator_table(),
                TEST_POV_IDX,
                *counterprover_idx,
            )
            .expect("counterprover should have a watchtower slot");
            (
                *counterprover_idx,
                CounterproofData {
                    txid: summary.counterproofs[watchtower_slot].counterproof,
                    conf_height: LATER_BLOCK_HEIGHT,
                    completed_signatures: Some(test_completed_signatures()),
                },
            )
        })
        .collect();

    GraphState::CounterProofPosted {
        last_block_height: LATER_BLOCK_HEIGHT,
        graph_data: test_deposit_params(),
        graph_summary: summary,
        signatures: Default::default(),
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        last_bridge_proof_attempt_height: None,
        refuted_bridge_proof_txid,
        counterproofs_and_confs,
        counterproof_nacks: nacked_idxs
            .iter()
            .map(|counterprover_idx| (*counterprover_idx, generate_txid()))
            .collect(),
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// Variant of [`counter_proof_posted_state_with`] that also overrides `signatures`.
///
/// Use this when the test exercises a code path that unpacks the signatures (e.g. a watchtower
/// building a counterproof duty), which would otherwise panic on the default empty signatures.
pub(super) fn counter_proof_posted_state_with_signatures(
    refuted_bridge_proof_txid: Option<Txid>,
    counterprover_idxs: &[OperatorIdx],
    nacked_idxs: &[OperatorIdx],
    signatures: Vec<Signature>,
) -> GraphState {
    override_signatures(
        counter_proof_posted_state_with(refuted_bridge_proof_txid, counterprover_idxs, nacked_idxs),
        signatures,
    )
}

/// Builds a mock `AllNackd` state with default test values.
pub(super) fn all_nackd_state() -> GraphState {
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    GraphState::AllNackd {
        last_block_height: LATER_BLOCK_HEIGHT + 1 + u64::from(NACK_TIMELOCK.value()),
        graph_data: test_deposit_params(),
        signatures: Default::default(),
        claim_txid: graph_summary.claim,
        contest_txid: graph_summary.contest,
        final_nack_txid: *TEST_FINAL_NACK_TXID,
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height: LATER_BLOCK_HEIGHT,
        expected_payout_txid: graph_summary.contested_payout,
        possible_slash_txid: graph_summary.slash,
    }
}

/// Builds a mock `AllNackd` state with custom block heights and signatures.
pub(super) fn all_nackd_state_with(
    last_block_height: u64,
    contest_block_height: u64,
    signatures: Vec<Signature>,
) -> GraphState {
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    GraphState::AllNackd {
        last_block_height,
        graph_data: test_deposit_params(),
        signatures,
        claim_txid: graph_summary.claim,
        contest_txid: graph_summary.contest,
        final_nack_txid: *TEST_FINAL_NACK_TXID,
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        contest_block_height,
        expected_payout_txid: graph_summary.contested_payout,
        possible_slash_txid: graph_summary.slash,
    }
}

/// Builds a mock `Acked` state with default test values.
pub(super) fn acked_state() -> GraphState {
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    GraphState::Acked {
        last_block_height: LATER_BLOCK_HEIGHT + 1 + u64::from(NACK_TIMELOCK.value()),
        graph_data: test_deposit_params(),
        signatures: Default::default(),
        contest_block_height: LATER_BLOCK_HEIGHT,
        expected_slash_txid: graph_summary.slash,
        claim_txid: graph_summary.claim,
        contest_txid: graph_summary.contest,
        counterproof_ack_txid: graph_summary.counterproofs[0].counterproof_ack,
        fulfillment_txid: Some(*TEST_FULFILLMENT_TXID),
        payout_connector_spent: None,
        payout_blocker: None,
    }
}

/// States that can detect a malicious claim (pre-signing states with a graph_summary).
pub(super) fn pre_signing_states() -> Vec<GraphState> {
    let summary = TEST_GRAPH_SUMMARY.clone();
    let params = test_deposit_params();

    vec![
        GraphState::GraphGenerated {
            last_block_height: LATER_BLOCK_HEIGHT,
            graph_data: params.clone(),
            graph_summary: summary.clone(),
        },
        GraphState::AdaptorsVerified {
            last_block_height: LATER_BLOCK_HEIGHT,
            graph_data: params.clone(),
            graph_summary: summary.clone(),
            pubnonces: Default::default(),
        },
        GraphState::NoncesCollected {
            last_block_height: LATER_BLOCK_HEIGHT,
            graph_data: params.clone(),
            graph_summary: summary.clone(),
            pubnonces: Default::default(),
            agg_nonces: Default::default(),
            partial_signatures: Default::default(),
            stake_spent: None,
        },
        GraphState::GraphSigned {
            last_block_height: LATER_BLOCK_HEIGHT,
            graph_data: params.clone(),
            graph_summary: summary,
            agg_nonces: Some(Default::default()),
            signatures: Default::default(),
            stake_spent: None,
        },
    ]
}

/// Terminal states (Withdrawn, Slashed, Aborted).
pub(super) fn terminal_states() -> Vec<GraphState> {
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    vec![
        GraphState::Withdrawn {
            claim_txid: graph_summary.claim,
            payout_txid: graph_summary.uncontested_payout,
            payout_kind: PayoutKind::Uncontested,
        },
        GraphState::Slashed {
            claim_txid: graph_summary.claim,
            contest_txid: graph_summary.contest,
            slash_txid: graph_summary.slash,
        },
        GraphState::Aborted {
            claim_txid: Some(graph_summary.claim),
            reason: AbortReason::PayoutConnectorSpent {
                spending_txid: generate_spending_tx(
                    OutPoint {
                        txid: graph_summary.claim,
                        vout: ClaimTx::ADMIN_PAYOUT_VOUT,
                    },
                    &[],
                )
                .compute_txid(),
            },
            payout_blocker: None,
        },
    ]
}

/// Records a payout connector spend on `state` as if it was observed before `state` was entered.
///
/// Unlike [`GraphState::set_payout_connector_spent`], covers the states that only inherit the
/// record. Panics if `state` does not carry it.
pub(super) fn with_payout_connector_spent(
    mut state: GraphState,
    txid: Txid,
    blocker: Option<PayoutBlocker>,
) -> GraphState {
    if let GraphState::BridgeProofTimedout {
        payout_connector_spent,
        payout_blocker,
        ..
    }
    | GraphState::Acked {
        payout_connector_spent,
        payout_blocker,
        ..
    } = &mut state
    {
        *payout_connector_spent = Some(txid);
        *payout_blocker = blocker;
    } else {
        assert!(
            state.set_payout_connector_spent(txid, blocker),
            "{state} must carry payout_connector_spent"
        );
    }
    state
}

/// States that may observe a claim tx.
pub(super) fn claim_detecting_states() -> Vec<GraphState> {
    let mut states = pre_signing_states();
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    states.push(assigned_state(
        TEST_ASSIGNEE,
        LATER_BLOCK_HEIGHT + 15,
        test_recipient_desc(1),
    ));
    states.push(fulfilled_state(TEST_ASSIGNEE, graph_summary.claim));
    states
}

/// States that expect uncontested payout via deposit spend.
pub(super) fn uncontested_payout_detecting_states() -> Vec<GraphState> {
    vec![claimed_state(
        LATER_BLOCK_HEIGHT,
        TEST_GRAPH_SUMMARY.claim,
        Default::default(),
    )]
}

/// States that expect contested payout via deposit spend.
pub(super) fn contested_payout_detecting_states() -> Vec<GraphState> {
    vec![
        contested_state(),
        bridge_proof_posted_state(),
        counter_proof_posted_state(),
        all_nackd_state(),
    ]
}

/// States that detect counterproof txids.
pub(super) fn counterproof_detecting_states() -> Vec<GraphState> {
    vec![
        contested_state(),
        bridge_proof_posted_state(),
        counter_proof_posted_state(),
    ]
}

/// States that detect a payout connector spend (via admin or unstaking burn txs).
///
/// These are the states whose tx classifier emits
/// [`crate::graph::events::PayoutConnectorSpentEvent`] — that is, states
/// where a connector spend is actionable for the STF (two-fact post-`Claimed`
/// states plus `AllNackd`). `BridgeProofTimedout` and `Acked` are excluded
/// because the only remaining path from those states is slash and the
/// connector spend is irrelevant.
pub(super) fn payout_connector_spent_states() -> Vec<GraphState> {
    vec![
        claimed_state(
            LATER_BLOCK_HEIGHT,
            TEST_GRAPH_SUMMARY.claim,
            Default::default(),
        ),
        contested_state(),
        bridge_proof_posted_state(),
        counter_proof_posted_state(),
        all_nackd_state(),
    ]
}

/// States that detect a slash transaction.
///
/// These states use either `graph_summary.slash`, `expected_slash_txid`, or
/// `possible_slash_txid` to identify the slash transaction.
pub(super) fn slash_detecting_states() -> Vec<GraphState> {
    vec![
        contested_state(),
        bridge_proof_posted_state(),
        counter_proof_posted_state(),
        all_nackd_state(),
        acked_state(),
    ]
}

/// One representative of every state variant.
pub(super) fn all_state_variants() -> Vec<GraphState> {
    let graph_summary = TEST_GRAPH_SUMMARY.clone();
    let mut states = vec![GraphState::Created {
        last_block_height: LATER_BLOCK_HEIGHT,
        awaiting_participation: false,
    }];
    states.extend(pre_signing_states());
    states.push(assigned_state(
        TEST_ASSIGNEE,
        LATER_BLOCK_HEIGHT + 15,
        test_recipient_desc(1),
    ));
    states.push(fulfilled_state(TEST_ASSIGNEE, graph_summary.claim));
    states.push(claimed_state(
        LATER_BLOCK_HEIGHT,
        graph_summary.claim,
        Default::default(),
    ));
    states.push(contested_state());
    states.push(bridge_proof_posted_state());
    states.push(bridge_proof_timedout_state());
    states.push(counter_proof_posted_state());
    states.push(counter_proof_posted_without_refuted_proof_state());
    states.push(counter_proof_posted_state_with(
        None,
        &[TEST_NONPOV_IDX],
        &[],
    ));
    states.push(all_nackd_state());
    states.push(acked_state());
    states.extend(terminal_states());
    states
}

/// Constructs a valid `GraphGenerated` state directly by generating the graph.
pub(super) fn test_graph_generated_state() -> GraphState {
    let cfg = test_graph_sm_cfg();
    let sm = create_nonpov_sm(GraphState::new(INITIAL_BLOCK_HEIGHT, false));

    let deposit_params = DepositParams {
        deposit_outpoint: sm.context.deposit_outpoint(),
        ..test_deposit_params()
    };
    let graph =
        generate_game_graph(&cfg, sm.context(), &deposit_params).expect("game graph is valid");

    GraphState::GraphGenerated {
        last_block_height: INITIAL_BLOCK_HEIGHT,
        graph_data: deposit_params,
        graph_summary: graph.summarize(),
    }
}
