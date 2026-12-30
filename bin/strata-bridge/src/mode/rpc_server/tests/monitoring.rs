//! Tests for monitoring response conversion helpers.

use std::{collections::BTreeMap, num::NonZero, sync::Arc};

use bitcoin::{
    Amount, Network, OutPoint, PublicKey, Txid,
    hashes::{Hash, sha256},
    relative,
};
use musig2::AggNonce;
use secp256k1::schnorr::Signature;
use strata_bridge_connectors::prelude::NOfNConnector;
use strata_bridge_orchestrator::sm_registry::{SMConfig, SMRegistry};
use strata_bridge_primitives::{
    covenant::CovenantId,
    operator_table::OperatorTable,
    types::{DepositIdx, GraphIdx, OperatorIdx},
};
use strata_bridge_rpc::types::{
    RpcBridgeDutyStatus, RpcClaimPhase, RpcCounterproof, RpcPayoutBlocker, RpcPayoutBlockerKind,
    RpcPayoutKind, RpcReimbursementStatus, RpcWithdrawalStatus,
};
use strata_bridge_sm::{
    deposit::{
        config::DepositSMCfg, context::DepositSMCtx, machine::DepositSM, state::DepositState,
    },
    graph::{
        config::GraphSMCfg,
        context::GraphSMCtx,
        state::{AbortReason, CounterproofData, GraphState, PayoutBlocker, PayoutKind},
    },
    stake::config::StakeSMCfg,
};
use strata_bridge_test_utils::{
    bitcoin::{generate_spending_tx, generate_tx, generate_xonly_pubkey},
    bridge_fixtures::{
        TEST_DEPOSIT_AMOUNT, TEST_MAGIC_BYTES, TEST_OPERATOR_FEE, TEST_POV_IDX,
        TEST_RECOVERY_DELAY, TEST_SWEEP_FEE_RATE, random_p2tr_desc, test_operator_table,
    },
    musig2::{generate_agg_nonce, generate_partial_signature, generate_pubnonce},
    prelude::generate_txid,
};
use strata_bridge_tx_graph::{
    game_graph::{
        AdminMultisig, DepositParams, GameData, GameGraph, GameGraphSummary, ProtocolParams,
    },
    stake_graph::ProtocolParams as StakeProtocolParams,
    transactions::{
        contest::ContestTx,
        cooperative_payout::{CooperativePayoutData, CooperativePayoutTx},
        deposit::{DepositData, DepositTx, build_test_deposit_tx},
        sweep::{SweepData, SweepTx},
    },
};
use strata_predicate::PredicateKey;

use super::super::monitoring::{
    active_claim_from_state, aggregate_signatures_response, bridge_duties_for_deposit,
    bridge_duties_for_operator_pk, duty_applies_to_operator, get_pending_assigned_operator,
    get_reimbursement_operator, graph_data_response, reimbursement_status, withdrawal_status,
};

const DEPOSIT_IDX: DepositIdx = 3;
const OPERATOR_IDX: OperatorIdx = 1;

fn test_graph_idx() -> GraphIdx {
    GraphIdx {
        deposit: DEPOSIT_IDX,
        operator: OPERATOR_IDX,
    }
}

fn test_graph_data() -> DepositParams {
    DepositParams {
        game_index: NonZero::new(DEPOSIT_IDX + 1).expect("non-zero"),
        claim_funds: OutPoint::new(bitcoin::Txid::all_zeros(), 1),
        deposit_outpoint: OutPoint::new(bitcoin::Txid::all_zeros(), 1),
        adaptor_pubkeys: (0..2).map(|_| generate_xonly_pubkey()).collect(),
        fault_pubkeys: (0..2).map(|_| generate_xonly_pubkey()).collect(),
    }
}

fn test_graph_ctx() -> GraphSMCtx {
    let operator_table = test_operator_table(3, TEST_POV_IDX);
    GraphSMCtx {
        covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
        graph_idx: test_graph_idx(),
        deposit_outpoint: OutPoint::new(bitcoin::Txid::all_zeros(), 7),
        stake_outpoint: OutPoint::new(bitcoin::Txid::all_zeros(), 8),
        unstaking_image: sha256::Hash::hash(b"test"),
        operator_table,
    }
}

fn test_graph_cfg() -> GraphSMCfg {
    GraphSMCfg {
        game_graph_params: ProtocolParams {
            network: Network::Regtest,
            magic_bytes: TEST_MAGIC_BYTES.into(),
            contest_timelock: relative::Height::from_height(10),
            proof_timelock: relative::Height::from_height(5),
            ack_timelock: relative::Height::from_height(5),
            nack_timelock: relative::Height::from_height(5),
            contested_payout_timelock: relative::Height::from_height(10),
            counterproof_n_data: NonZero::new(128).expect("non-zero"),
            deposit_amount: TEST_DEPOSIT_AMOUNT,
            stake_amount: Amount::from_sat(20_000),
        },
        operator_fee: TEST_OPERATOR_FEE,
        admin: AdminMultisig {
            pubkeys: vec![generate_xonly_pubkey()],
            threshold: 1,
        },
        payout_descs: (0..3).map(|idx| (idx, random_p2tr_desc())).collect(),
        bridge_proof_predicate: PredicateKey::always_accept(),
        counterproof_predicate: PredicateKey::always_accept(),
        proof_delay_blocks: 0,
        proof_retry_blocks: NonZero::new(6).expect("non-zero"),
        counterproof_delay_blocks: 0,
    }
}

fn test_deposit_tx() -> DepositTx {
    build_test_deposit_tx(
        &test_operator_table(3, TEST_POV_IDX),
        DepositData {
            deposit_idx: DEPOSIT_IDX,
            deposit_request_outpoint: OutPoint::new(Txid::all_zeros(), 0),
            magic_bytes: TEST_MAGIC_BYTES.into(),
        },
        TEST_DEPOSIT_AMOUNT,
    )
}

fn test_cooperative_payout_tx() -> CooperativePayoutTx {
    let deposit_connector = NOfNConnector::new(
        Network::Regtest,
        generate_xonly_pubkey(),
        TEST_DEPOSIT_AMOUNT,
    );

    CooperativePayoutTx::new(
        CooperativePayoutData {
            deposit_outpoint: OutPoint::new(Txid::all_zeros(), 1),
        },
        deposit_connector,
        random_p2tr_desc(),
    )
}

fn test_sweep_tx() -> SweepTx {
    let deposit_connector = NOfNConnector::new(
        Network::Regtest,
        generate_xonly_pubkey(),
        TEST_DEPOSIT_AMOUNT,
    );

    SweepTx::new(
        SweepData {
            deposit_outpoint: OutPoint::new(Txid::all_zeros(), 1),
        },
        deposit_connector,
        random_p2tr_desc(),
        vec![generate_xonly_pubkey()],
        TEST_SWEEP_FEE_RATE,
    )
}

fn test_sm_config() -> SMConfig {
    SMConfig {
        deposit: Arc::new(DepositSMCfg {
            network: Network::Regtest,
            cooperative_payout_timeout_blocks: 144,
            deposit_amount: TEST_DEPOSIT_AMOUNT,
            operator_fee: TEST_OPERATOR_FEE,
            magic_bytes: TEST_MAGIC_BYTES.into(),
            recovery_delay: TEST_RECOVERY_DELAY,
            sweep_fee_rate: TEST_SWEEP_FEE_RATE,
        }),
        graph: Arc::new(test_graph_cfg()),
        stake: Arc::new(StakeSMCfg {
            protocol_params: StakeProtocolParams {
                network: Network::Regtest,
                magic_bytes: TEST_MAGIC_BYTES.into(),
                unstaking_timelock: relative::Height::from_height(144),
                stake_amount: Amount::from_sat(20_000),
            },
        }),
        max_active_deposits: None,
        deposit_index_offset: 0,
        sidecar_hook_enabled: false,
    }
}

fn test_deposit_sm(deposit_idx: DepositIdx, operator_table: OperatorTable) -> DepositSM {
    DepositSM {
        context: DepositSMCtx {
            covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
            deposit_idx,
            deposit_request_outpoint: OutPoint::new(Txid::all_zeros(), 1),
            deposit_outpoint: OutPoint::new(Txid::all_zeros(), 2),
            operator_table,
        },
        cfg: test_sm_config().deposit,
        state: DepositState::Deposited {
            last_block_height: 100,
        },
    }
}

fn test_graph_summary() -> GameGraphSummary {
    GameGraphSummary {
        claim: generate_txid(),
        contest: generate_txid(),
        bridge_proof_timeout: generate_txid(),
        counterproofs: vec![],
        slash: generate_txid(),
        uncontested_payout: generate_txid(),
        contested_payout: generate_txid(),
    }
}

#[test]
fn graph_data_response_returns_graph_data_for_matching_claim() {
    let graph_ctx = test_graph_ctx();
    let graph_cfg = test_graph_cfg();
    let graph_data = test_graph_data();
    let graph_summary = test_graph_summary();
    let state = GraphState::GraphGenerated {
        last_block_height: 100,
        graph_data: graph_data.clone(),
        graph_summary: graph_summary.clone(),
    };

    let response =
        graph_data_response(&graph_ctx, &state, &graph_cfg).expect("graph data should be returned");

    assert_eq!(response.context, graph_ctx);
    assert_eq!(
        response.setup,
        graph_ctx.generate_setup_params(&graph_cfg, &graph_data)
    );
    assert_eq!(response.deposit, graph_data);
}

#[test]
fn graph_data_response_returns_none_before_graph_is_generated() {
    let state = GraphState::Created {
        last_block_height: 100,
        awaiting_participation: false,
    };

    let response = graph_data_response(&test_graph_ctx(), &state, &test_graph_cfg());

    assert!(response.is_none());
}

#[test]
fn aggregate_signatures_response_returns_hex_signatures_for_matching_claim() {
    let graph_idx = test_graph_idx();
    let graph_summary = test_graph_summary();
    let signatures = vec![
        Signature::from_slice(&[0x0a; 64]).expect("valid signature"),
        Signature::from_slice(&[0x0b; 64]).expect("valid signature"),
    ];
    let expected_signatures = signatures.clone();
    let state = GraphState::GraphSigned {
        last_block_height: 100,
        graph_data: test_graph_data(),
        graph_summary: graph_summary.clone(),
        agg_nonces: Some(vec![]),
        signatures,
        stake_spent: None,
    };

    let response =
        aggregate_signatures_response(graph_idx, &state).expect("signatures should be returned");

    assert_eq!(response.graph_idx, graph_idx);
    assert_eq!(response.signatures, expected_signatures);
}

#[test]
fn aggregate_signatures_response_returns_none_before_graph_is_signed() {
    let state = GraphState::NoncesCollected {
        last_block_height: 100,
        graph_data: test_graph_data(),
        graph_summary: test_graph_summary(),
        pubnonces: BTreeMap::new(),
        agg_nonces: vec![],
        partial_signatures: BTreeMap::new(),
        stake_spent: None,
    };

    let response = aggregate_signatures_response(test_graph_idx(), &state);

    assert!(response.is_none());
}

#[test]
fn active_claim_from_state_returns_fulfilled_claim_in_claimed_state() {
    let graph_summary = test_graph_summary();
    let state = GraphState::Claimed {
        last_block_height: 100,
        graph_data: test_graph_data(),
        graph_summary: graph_summary.clone(),
        signatures: vec![],
        fulfillment_txid: Some(generate_txid()),
        fulfillment_block_height: Some(90),
        claim_block_height: 100,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    let claim = active_claim_from_state(OPERATOR_IDX, &state).expect("claim should be returned");

    assert_eq!(claim.operator, OPERATOR_IDX);
    assert_eq!(claim.claim_txid, graph_summary.claim);
    assert!(claim.fulfilled);
    assert_eq!(claim.phase, RpcClaimPhase::Claimed);
}

#[test]
fn active_claim_from_state_returns_unfulfilled_claim_in_claimed_state() {
    let graph_summary = test_graph_summary();
    let state = GraphState::Claimed {
        last_block_height: 100,
        graph_data: test_graph_data(),
        graph_summary: graph_summary.clone(),
        signatures: vec![],
        fulfillment_txid: None,
        fulfillment_block_height: None,
        claim_block_height: 100,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    let claim = active_claim_from_state(OPERATOR_IDX, &state).expect("claim should be returned");

    assert!(!claim.fulfilled);
    assert_eq!(claim.phase, RpcClaimPhase::Claimed);
}

#[test]
fn active_claim_from_state_returns_none_before_claim() {
    let state = GraphState::Fulfilled {
        last_block_height: 100,
        graph_data: test_graph_data(),
        graph_summary: test_graph_summary(),
        coop_payout_failed: false,
        assignee: OPERATOR_IDX,
        signatures: vec![],
        fulfillment_txid: generate_txid(),
        fulfillment_block_height: 90,
        stake_spent: None,
    };

    let claim = active_claim_from_state(OPERATOR_IDX, &state);

    assert!(claim.is_none());
}

#[test]
fn active_claim_from_state_returns_contested_phase() {
    let graph_summary = test_graph_summary();
    let state = GraphState::Contested {
        last_block_height: 100,
        graph_data: test_graph_data(),
        graph_summary: graph_summary.clone(),
        signatures: vec![],
        fulfillment_txid: Some(generate_txid()),
        fulfillment_block_height: Some(90),
        contest_block_height: 100,
        last_bridge_proof_attempt_height: None,
        stake_spent: None,
        payout_connector_spent: None,
        payout_blocker: None,
    };

    let claim = active_claim_from_state(OPERATOR_IDX, &state).expect("claim should be returned");

    assert!(claim.fulfilled);
    assert_eq!(
        claim.phase,
        RpcClaimPhase::Contested {
            contest_txid: graph_summary.contest
        }
    );
}

#[test]
fn bridge_duties_for_deposit_reports_each_deposit_state() {
    let deposit_request_txid = generate_txid();
    let claim_txids = BTreeMap::from([(OPERATOR_IDX, generate_txid())]);
    let pubnonces = BTreeMap::from([(OPERATOR_IDX, generate_pubnonce())]);
    let partial_signatures = BTreeMap::from([(OPERATOR_IDX, generate_partial_signature())]);
    let deposit_duty = vec![RpcBridgeDutyStatus::Deposit {
        deposit_idx: DEPOSIT_IDX,
        deposit_request_txid,
    }];
    let withdrawal_duty = vec![RpcBridgeDutyStatus::Withdrawal {
        deposit_idx: DEPOSIT_IDX,
        assigned_operator_idx: OPERATOR_IDX,
    }];
    let no_duties = Vec::<RpcBridgeDutyStatus>::new();

    let cases = vec![
        (
            "Registered",
            DepositState::Registered {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
            },
            no_duties.clone(),
        ),
        (
            "Accepted",
            DepositState::Accepted {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
                claim_txids: claim_txids.clone(),
            },
            deposit_duty.clone(),
        ),
        (
            "GraphGenerated",
            DepositState::GraphGenerated {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
                claim_txids: claim_txids.clone(),
                pubnonces: pubnonces.clone(),
            },
            deposit_duty.clone(),
        ),
        (
            "DepositNoncesCollected",
            DepositState::DepositNoncesCollected {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
                claim_txids,
                agg_nonce: generate_agg_nonce(),
                pubnonces: pubnonces.clone(),
                partial_signatures: partial_signatures.clone(),
            },
            deposit_duty.clone(),
        ),
        (
            "DepositPartialsCollected",
            DepositState::DepositPartialsCollected {
                last_block_height: 100,
                deposit_transaction: generate_tx(1, 1),
            },
            deposit_duty,
        ),
        (
            "Deposited",
            DepositState::Deposited {
                last_block_height: 100,
            },
            no_duties.clone(),
        ),
        (
            "Assigned",
            DepositState::Assigned {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                deadline: 120,
                recipient_desc: random_p2tr_desc(),
            },
            withdrawal_duty,
        ),
        (
            "Fulfilled",
            DepositState::Fulfilled {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                fulfillment_txid: generate_txid(),
                fulfillment_height: 95,
                cooperative_payout_deadline: 120,
            },
            no_duties.clone(),
        ),
        (
            "PayoutDescriptorReceived",
            DepositState::PayoutDescriptorReceived {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payment_deadline: 120,
                cooperative_payout_tx: test_cooperative_payout_tx(),
                payout_nonces: pubnonces.clone(),
            },
            no_duties.clone(),
        ),
        (
            "PayoutNoncesCollected",
            DepositState::PayoutNoncesCollected {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx: test_cooperative_payout_tx(),
                cooperative_payment_deadline: 120,
                payout_nonces: pubnonces,
                payout_aggregated_nonce: generate_agg_nonce(),
                payout_partial_signatures: partial_signatures,
            },
            no_duties.clone(),
        ),
        (
            "CooperativePathFailed",
            DepositState::CooperativePathFailed {
                assignee: OPERATOR_IDX,
                fulfillment_txid: generate_txid(),
                last_block_height: 100,
            },
            no_duties.clone(),
        ),
        (
            "Spent",
            DepositState::Spent {
                fulfillment_txid: Some(generate_txid()),
                assignee: Some(OPERATOR_IDX),
            },
            no_duties.clone(),
        ),
        ("Aborted", DepositState::Aborted, no_duties.clone()),
        (
            "SweepNoncesPending",
            DepositState::SweepNoncesPending {
                last_block_height: 100,
                sweep_tx: test_sweep_tx(),
                sweep_nonces: BTreeMap::new(),
            },
            no_duties.clone(),
        ),
        (
            "SweepNoncesCollected",
            DepositState::SweepNoncesCollected {
                last_block_height: 100,
                sweep_tx: test_sweep_tx(),
                sweep_agg_nonce: generate_agg_nonce(),
                sweep_nonces: BTreeMap::new(),
                sweep_partials: BTreeMap::new(),
            },
            no_duties,
        ),
    ];

    for (state_name, state, expected_duties) in cases {
        assert_eq!(
            bridge_duties_for_deposit(DEPOSIT_IDX, &state, deposit_request_txid),
            expected_duties,
            "unexpected duties for {state_name}",
        );
    }
}

#[test]
fn bridge_duties_for_operator_pk_filters_deposit_duties_by_each_operator_table() {
    let mut registry = SMRegistry::new(test_sm_config());
    let table_without_operator = test_operator_table(1, TEST_POV_IDX);
    let table_with_operator = test_operator_table(3, TEST_POV_IDX);
    let operator_pk = PublicKey::from(
        table_with_operator
            .idx_to_btc_key(&OPERATOR_IDX)
            .expect("operator should be in test operator table"),
    );

    let mut inactive_deposit = test_deposit_sm(0, table_without_operator);
    inactive_deposit.state = DepositState::Accepted {
        deposit_transaction: test_deposit_tx(),
        last_block_height: 100,
        claim_txids: BTreeMap::new(),
    };
    let mut active_deposit = test_deposit_sm(1, table_with_operator);
    active_deposit.state = DepositState::Accepted {
        deposit_transaction: test_deposit_tx(),
        last_block_height: 100,
        claim_txids: BTreeMap::new(),
    };

    registry
        .insert_deposit(0, inactive_deposit)
        .expect("inactive test deposit should be inserted");
    registry
        .insert_deposit(1, active_deposit)
        .expect("active test deposit should be inserted");

    let duties = bridge_duties_for_operator_pk(&registry, &operator_pk)
        .expect("operator key should be found in at least one deposit");

    assert_eq!(
        duties,
        vec![RpcBridgeDutyStatus::Deposit {
            deposit_idx: 1,
            deposit_request_txid: Txid::all_zeros(),
        }]
    );
}

#[test]
fn bridge_duties_for_operator_pk_does_not_overproduce_deposit_duties() {
    let mut registry = SMRegistry::new(test_sm_config());
    let table_without_operator = test_operator_table(1, TEST_POV_IDX);
    let table_with_operator = test_operator_table(3, TEST_POV_IDX);
    let operator_pk = PublicKey::from(
        table_with_operator
            .idx_to_btc_key(&OPERATOR_IDX)
            .expect("operator should be in test operator table"),
    );

    let mut inactive_deposit_with_duty = test_deposit_sm(0, table_without_operator);
    inactive_deposit_with_duty.state = DepositState::Accepted {
        deposit_transaction: test_deposit_tx(),
        last_block_height: 100,
        claim_txids: BTreeMap::new(),
    };
    let active_deposit_without_duty = test_deposit_sm(1, table_with_operator);

    registry
        .insert_deposit(0, inactive_deposit_with_duty)
        .expect("inactive test deposit should be inserted");
    registry
        .insert_deposit(1, active_deposit_without_duty)
        .expect("active test deposit should be inserted");

    let duties = bridge_duties_for_operator_pk(&registry, &operator_pk)
        .expect("operator key should be found in at least one deposit");

    assert_eq!(duties, vec![]);
}

#[test]
fn duty_applies_to_operator_matches_withdrawal_assignee() {
    let deposit_duty = RpcBridgeDutyStatus::Deposit {
        deposit_idx: DEPOSIT_IDX,
        deposit_request_txid: generate_txid(),
    };
    let withdrawal_duty = RpcBridgeDutyStatus::Withdrawal {
        deposit_idx: DEPOSIT_IDX,
        assigned_operator_idx: OPERATOR_IDX,
    };

    assert!(duty_applies_to_operator(&deposit_duty, OPERATOR_IDX));
    assert!(duty_applies_to_operator(&withdrawal_duty, OPERATOR_IDX));
    assert!(!duty_applies_to_operator(
        &withdrawal_duty,
        OPERATOR_IDX + 1
    ));
}

#[test]
fn reimbursement_operator_uses_terminal_spent_assignee_without_marking_it_pending() {
    let state = DepositState::Spent {
        fulfillment_txid: Some(generate_txid()),
        assignee: Some(OPERATOR_IDX),
    };

    assert_eq!(get_reimbursement_operator(&state), Some(OPERATOR_IDX));
    assert_eq!(get_pending_assigned_operator(&state), None);

    // A deposit swept out of `Assigned` terminates with an assignee but no fulfillment; the
    // assignee still backs the reimbursement view without being marked pending.
    let swept_from_assigned = DepositState::Spent {
        fulfillment_txid: None,
        assignee: Some(OPERATOR_IDX),
    };

    assert_eq!(
        get_reimbursement_operator(&swept_from_assigned),
        Some(OPERATOR_IDX)
    );
    assert_eq!(get_pending_assigned_operator(&swept_from_assigned), None);
}

#[test]
fn withdrawal_status_reports_each_deposit_state() {
    let claim_txids = BTreeMap::from([(OPERATOR_IDX, generate_txid())]);
    let pubnonces = BTreeMap::from([(OPERATOR_IDX, generate_pubnonce())]);
    let partial_signatures = BTreeMap::from([(OPERATOR_IDX, generate_partial_signature())]);
    let fulfillment_txid = generate_txid();

    let cases = vec![
        (
            "Registered",
            DepositState::Registered {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
            },
        ),
        (
            "Accepted",
            DepositState::Accepted {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
                claim_txids: claim_txids.clone(),
            },
        ),
        (
            "GraphGenerated",
            DepositState::GraphGenerated {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
                claim_txids: claim_txids.clone(),
                pubnonces: pubnonces.clone(),
            },
        ),
        (
            "DepositNoncesCollected",
            DepositState::DepositNoncesCollected {
                deposit_transaction: test_deposit_tx(),
                last_block_height: 100,
                claim_txids,
                agg_nonce: generate_agg_nonce(),
                pubnonces: pubnonces.clone(),
                partial_signatures: partial_signatures.clone(),
            },
        ),
        (
            "DepositPartialsCollected",
            DepositState::DepositPartialsCollected {
                last_block_height: 100,
                deposit_transaction: generate_tx(1, 1),
            },
        ),
        (
            "Deposited",
            DepositState::Deposited {
                last_block_height: 100,
            },
        ),
        (
            "Assigned",
            DepositState::Assigned {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                deadline: 120,
                recipient_desc: random_p2tr_desc(),
            },
        ),
        (
            "Fulfilled",
            DepositState::Fulfilled {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                fulfillment_txid,
                fulfillment_height: 95,
                cooperative_payout_deadline: 120,
            },
        ),
        (
            "PayoutDescriptorReceived",
            DepositState::PayoutDescriptorReceived {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payment_deadline: 120,
                cooperative_payout_tx: test_cooperative_payout_tx(),
                payout_nonces: pubnonces.clone(),
            },
        ),
        (
            "PayoutNoncesCollected",
            DepositState::PayoutNoncesCollected {
                last_block_height: 100,
                assignee: OPERATOR_IDX,
                fulfillment_txid: generate_txid(),
                cooperative_payout_tx: test_cooperative_payout_tx(),
                cooperative_payment_deadline: 120,
                payout_nonces: pubnonces,
                payout_aggregated_nonce: generate_agg_nonce(),
                payout_partial_signatures: partial_signatures,
            },
        ),
        (
            "CooperativePathFailed",
            DepositState::CooperativePathFailed {
                assignee: OPERATOR_IDX,
                last_block_height: 100,
                fulfillment_txid: generate_txid(),
            },
        ),
        (
            "Spent",
            DepositState::Spent {
                fulfillment_txid: Some(fulfillment_txid),
                assignee: Some(OPERATOR_IDX),
            },
        ),
        (
            "SpentWithoutFulfillmentTxid",
            DepositState::Spent {
                fulfillment_txid: None,
                assignee: None,
            },
        ),
        (
            "SpentSweptFromAssigned",
            DepositState::Spent {
                fulfillment_txid: None,
                assignee: Some(OPERATOR_IDX),
            },
        ),
        ("Aborted", DepositState::Aborted),
        (
            "SweepNoncesPending",
            DepositState::SweepNoncesPending {
                last_block_height: 100,
                sweep_tx: test_sweep_tx(),
                sweep_nonces: BTreeMap::new(),
            },
        ),
        (
            "SweepNoncesCollected",
            DepositState::SweepNoncesCollected {
                last_block_height: 100,
                sweep_tx: test_sweep_tx(),
                sweep_agg_nonce: generate_agg_nonce(),
                sweep_nonces: BTreeMap::new(),
                sweep_partials: BTreeMap::new(),
            },
        ),
    ];

    for (state_name, state) in cases {
        let expected_status = match &state {
            DepositState::Assigned { .. } => Some(RpcWithdrawalStatus::InProgress),
            DepositState::Fulfilled {
                fulfillment_txid, ..
            }
            | DepositState::PayoutDescriptorReceived {
                fulfillment_txid, ..
            }
            | DepositState::PayoutNoncesCollected {
                fulfillment_txid, ..
            }
            | DepositState::CooperativePathFailed {
                fulfillment_txid, ..
            }
            | DepositState::Spent {
                fulfillment_txid: Some(fulfillment_txid),
                ..
            } => Some(RpcWithdrawalStatus::Complete {
                fulfillment_txid: *fulfillment_txid,
            }),
            _ => None,
        };

        assert_eq!(
            withdrawal_status(&state),
            expected_status,
            "unexpected withdrawal status for {state_name}",
        );
    }
}

#[test]
fn reimbursement_status_reports_each_graph_state() {
    // Derive transaction IDs and signing-vector lengths from the same graph.
    let graph_cfg = test_graph_cfg();
    let graph_ctx = test_graph_ctx();
    let mut graph_data = test_graph_data();
    graph_data.deposit_outpoint = graph_ctx.deposit_outpoint;
    let (graph, _) = GameGraph::new(GameData {
        protocol: graph_cfg.game_graph_params,
        setup: graph_ctx.generate_setup_params(&graph_cfg, &graph_data),
        deposit: graph_data.clone(),
    })
    .expect("test game graph is valid");
    let graph_summary = graph.summarize();
    let contest_height = 100;
    let proof_height = contest_height + 1;
    let timeout_height =
        contest_height + u64::from(graph_cfg.game_graph_params.proof_timelock.value());
    let counterproof_height = contest_height + 1;
    let ack_height =
        counterproof_height + u64::from(graph_cfg.game_graph_params.nack_timelock.value());
    let claim_txid = graph_summary.claim;
    let fulfillment_txid = generate_txid();
    let bridge_proof_txid = generate_spending_tx(
        OutPoint::new(graph_summary.contest, ContestTx::PROOF_VOUT),
        &[],
    )
    .compute_txid();
    let nack_txid = generate_txid();
    let signing_count = graph.musig_signing_info().pack().len();
    let signatures =
        vec![Signature::from_slice(&[0x0c; 64]).expect("valid signature"); signing_count];
    let pubnonces: BTreeMap<_, Vec<_>> = graph_ctx
        .operator_table
        .operator_idxs()
        .into_iter()
        .map(|idx| {
            (
                idx,
                (0..signing_count).map(|_| generate_pubnonce()).collect(),
            )
        })
        .collect();
    // Each aggregate combines one transaction's nonce from every operator.
    let agg_nonces: Vec<_> = (0..signing_count)
        .map(|i| AggNonce::sum(pubnonces.values().map(|nonces| nonces[i].clone())))
        .collect();
    let partial_signatures = BTreeMap::from([(
        OPERATOR_IDX,
        (0..signing_count)
            .map(|_| generate_partial_signature())
            .collect(),
    )]);
    let not_started = RpcReimbursementStatus::NotStarted;

    // Each case is an independent snapshot, not a sequence of transitions.
    let cases = vec![
        (
            "Created",
            GraphState::Created {
                last_block_height: 100,
                awaiting_participation: false,
            },
            not_started.clone(),
        ),
        (
            "GraphGenerated",
            GraphState::GraphGenerated {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
            },
            not_started.clone(),
        ),
        (
            "AdaptorsVerified",
            GraphState::AdaptorsVerified {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                pubnonces: BTreeMap::from([(OPERATOR_IDX, pubnonces[&OPERATOR_IDX].clone())]),
            },
            not_started.clone(),
        ),
        (
            "NoncesCollected",
            GraphState::NoncesCollected {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                pubnonces: pubnonces.clone(),
                agg_nonces: agg_nonces.clone(),
                partial_signatures: partial_signatures.clone(),
                stake_spent: None,
            },
            not_started.clone(),
        ),
        (
            "GraphSigned",
            GraphState::GraphSigned {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                agg_nonces: Some(agg_nonces),
                signatures: signatures.clone(),
                stake_spent: None,
            },
            not_started.clone(),
        ),
        (
            "Assigned",
            GraphState::Assigned {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: signatures.clone(),
                assignee: OPERATOR_IDX,
                deadline: 120,
                recipient_desc: random_p2tr_desc(),
                stake_spent: None,
            },
            not_started.clone(),
        ),
        (
            "Fulfilled",
            GraphState::Fulfilled {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                coop_payout_failed: false,
                assignee: OPERATOR_IDX,
                signatures: signatures.clone(),
                fulfillment_txid,
                fulfillment_block_height: 95,
                stake_spent: None,
            },
            not_started,
        ),
        (
            "Claimed",
            GraphState::Claimed {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: signatures.clone(),
                fulfillment_txid: Some(fulfillment_txid),
                fulfillment_block_height: Some(95),
                claim_block_height: 100,
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::Claimed,
                payout_blocker: None,
            },
        ),
        (
            "Contested",
            GraphState::Contested {
                last_block_height: 100,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: signatures.clone(),
                fulfillment_txid: Some(fulfillment_txid),
                fulfillment_block_height: Some(95),
                contest_block_height: contest_height,
                last_bridge_proof_attempt_height: None,
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::Contested {
                    contest_txid: graph_summary.contest,
                },
                payout_blocker: None,
            },
        ),
        (
            "BridgeProofPosted",
            GraphState::BridgeProofPosted {
                last_block_height: proof_height,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: signatures.clone(),
                fulfillment_txid: Some(fulfillment_txid),
                contest_block_height: contest_height,
                bridge_proof_txid,
                bridge_proof_block_height: proof_height,
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::BridgeProofPosted {
                    contest_txid: graph_summary.contest,
                    bridge_proof_txid,
                },
                payout_blocker: None,
            },
        ),
        (
            "BridgeProofTimedout",
            GraphState::BridgeProofTimedout {
                last_block_height: timeout_height,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: signatures.clone(),
                fulfillment_txid: Some(fulfillment_txid),
                contest_block_height: contest_height,
                expected_slash_txid: graph_summary.slash,
                claim_txid,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::BridgeProofTimedout {
                    contest_txid: graph_summary.contest,
                    bridge_proof_timeout_txid: graph_summary.bridge_proof_timeout,
                },
                payout_blocker: None,
            },
        ),
        (
            "CounterProofPosted",
            GraphState::CounterProofPosted {
                last_block_height: counterproof_height,
                graph_data: graph_data.clone(),
                graph_summary: graph_summary.clone(),
                signatures: signatures.clone(),
                fulfillment_txid: Some(fulfillment_txid),
                contest_block_height: contest_height,
                last_bridge_proof_attempt_height: None,
                refuted_bridge_proof_txid: Some(bridge_proof_txid),
                counterproofs_and_confs: [(0, 0), (2, 1)]
                    .map(|(counterprover, slot)| {
                        let counterproof = CounterproofData {
                            txid: graph_summary.counterproofs[slot].counterproof,
                            conf_height: counterproof_height,
                            completed_signatures: Some(std::array::from_fn(|_| {
                                Signature::from_slice(&[0x0c; 64]).expect("valid signature")
                            })),
                        };
                        (counterprover, counterproof)
                    })
                    .into(),
                counterproof_nacks: BTreeMap::from([(2, nack_txid)]),
                stake_spent: None,
                payout_connector_spent: None,
                payout_blocker: None,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::CounterProofPosted {
                    contest_txid: graph_summary.contest,
                    bridge_proof_txid: Some(bridge_proof_txid),
                    counterproofs: vec![
                        RpcCounterproof {
                            counterprover: 0,
                            counterproof_txid: graph_summary.counterproofs[0].counterproof,
                            nack_txid: None,
                        },
                        RpcCounterproof {
                            counterprover: 2,
                            counterproof_txid: graph_summary.counterproofs[1].counterproof,
                            nack_txid: Some(nack_txid),
                        },
                    ],
                },
                payout_blocker: None,
            },
        ),
        (
            "AllNackd",
            GraphState::AllNackd {
                last_block_height: ack_height,
                graph_data: graph_data.clone(),
                signatures: signatures.clone(),
                claim_txid,
                contest_txid: graph_summary.contest,
                final_nack_txid: nack_txid,
                fulfillment_txid: Some(fulfillment_txid),
                contest_block_height: contest_height,
                expected_payout_txid: graph_summary.contested_payout,
                possible_slash_txid: graph_summary.slash,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::AllNackd {
                    contest_txid: graph_summary.contest,
                    final_nack_txid: nack_txid,
                },
                payout_blocker: None,
            },
        ),
        (
            "Acked",
            GraphState::Acked {
                last_block_height: ack_height,
                graph_data,
                signatures,
                contest_block_height: contest_height,
                expected_slash_txid: graph_summary.slash,
                claim_txid,
                contest_txid: graph_summary.contest,
                counterproof_ack_txid: graph_summary.counterproofs[0].counterproof_ack,
                fulfillment_txid: Some(fulfillment_txid),
                payout_connector_spent: None,
                payout_blocker: None,
            },
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase: RpcClaimPhase::Acked {
                    contest_txid: graph_summary.contest,
                    counterproof_ack_txid: graph_summary.counterproofs[0].counterproof_ack,
                },
                payout_blocker: None,
            },
        ),
        (
            "Withdrawn",
            GraphState::Withdrawn {
                claim_txid,
                payout_txid: graph_summary.uncontested_payout,
                payout_kind: PayoutKind::Uncontested,
            },
            RpcReimbursementStatus::Complete {
                claim_txid,
                payout_txid: graph_summary.uncontested_payout,
                payout_kind: RpcPayoutKind::Uncontested,
            },
        ),
        (
            "WithdrawnContested",
            GraphState::Withdrawn {
                claim_txid,
                payout_txid: graph_summary.contested_payout,
                payout_kind: PayoutKind::Contested,
            },
            RpcReimbursementStatus::Complete {
                claim_txid,
                payout_txid: graph_summary.contested_payout,
                payout_kind: RpcPayoutKind::Contested,
            },
        ),
        (
            "Slashed",
            GraphState::Slashed {
                claim_txid,
                contest_txid: graph_summary.contest,
                slash_txid: graph_summary.slash,
            },
            RpcReimbursementStatus::Slashed {
                claim_txid,
                contest_txid: graph_summary.contest,
                slash_txid: graph_summary.slash,
            },
        ),
        (
            "Aborted",
            GraphState::Aborted {
                claim_txid: Some(claim_txid),
                reason: AbortReason::PayoutConnectorSpent {
                    spending_txid: generate_txid(),
                },
                payout_blocker: None,
            },
            RpcReimbursementStatus::Aborted {
                claim_txid,
                payout_blocker: None,
            },
        ),
        (
            "AbortedWithoutClaim",
            GraphState::Aborted {
                claim_txid: None,
                reason: AbortReason::DepositRequestTakenBack {
                    spending_txid: generate_txid(),
                },
                payout_blocker: None,
            },
            RpcReimbursementStatus::NotStarted,
        ),
    ];

    // Both monitoring views must agree on the phase; terminal states have no active claim.
    for (state_name, state, expected_status) in cases {
        let active = active_claim_from_state(OPERATOR_IDX, &state);
        match &expected_status {
            RpcReimbursementStatus::InProgress {
                claim_txid,
                phase,
                payout_blocker,
            } => {
                let active = active.expect("active claim");
                assert_eq!(
                    active.claim_txid, *claim_txid,
                    "unexpected active claim txid for {state_name}"
                );
                assert_eq!(
                    &active.phase, phase,
                    "unexpected active claim phase for {state_name}"
                );
                assert_eq!(
                    active.payout_blocker, *payout_blocker,
                    "unexpected active claim blocker for {state_name}"
                );
            }
            _ => assert!(
                active.is_none(),
                "{state_name} must not report an active claim"
            ),
        }
        assert_eq!(
            reimbursement_status(&state),
            expected_status,
            "unexpected reimbursement status for {state_name}",
        );
        if let GraphState::Withdrawn { payout_kind, .. } = &state {
            let wire = serde_json::to_value(&expected_status).unwrap();
            assert_eq!(
                wire["payout_kind"],
                match payout_kind {
                    PayoutKind::Uncontested => "uncontested",
                    PayoutKind::Contested => "contested",
                },
                "unexpected wire payout kind for {state_name}"
            );
        }
        // A recorded payout blocker leaves the active phase in place. `AllNackd` cannot record one.
        if let RpcReimbursementStatus::InProgress { phase, .. } = &expected_status
            && !matches!(state, GraphState::AllNackd { .. })
        {
            for (blocker, kind) in [
                (PayoutBlocker::Admin, RpcPayoutBlockerKind::Admin),
                (PayoutBlocker::Unstaking, RpcPayoutBlockerKind::Unstaking),
                (
                    PayoutBlocker::AdminAndUnstaking,
                    RpcPayoutBlockerKind::AdminAndUnstaking,
                ),
            ] {
                let blocker_txid = generate_txid();
                let mut blocked = state.clone();
                match &mut blocked {
                    GraphState::Claimed {
                        payout_connector_spent,
                        payout_blocker,
                        ..
                    }
                    | GraphState::Contested {
                        payout_connector_spent,
                        payout_blocker,
                        ..
                    }
                    | GraphState::BridgeProofPosted {
                        payout_connector_spent,
                        payout_blocker,
                        ..
                    }
                    | GraphState::CounterProofPosted {
                        payout_connector_spent,
                        payout_blocker,
                        ..
                    }
                    | GraphState::BridgeProofTimedout {
                        payout_connector_spent,
                        payout_blocker,
                        ..
                    }
                    | GraphState::Acked {
                        payout_connector_spent,
                        payout_blocker,
                        ..
                    } => {
                        *payout_connector_spent = Some(blocker_txid);
                        *payout_blocker = Some(blocker);
                    }
                    _ => unreachable!(),
                }
                let payout_blocker = Some(RpcPayoutBlocker {
                    kind,
                    txid: blocker_txid,
                });
                assert_eq!(
                    reimbursement_status(&blocked),
                    RpcReimbursementStatus::InProgress {
                        claim_txid,
                        phase: phase.clone(),
                        payout_blocker,
                    },
                    "a {blocker:?} payout blocker must be reported beside the {state_name} phase"
                );
                let active = active_claim_from_state(OPERATOR_IDX, &blocked).expect("active claim");
                assert_eq!(
                    (&active.phase, active.payout_blocker),
                    (phase, payout_blocker),
                    "a {blocker:?} payout blocker must be reported beside the {state_name} active \
                     claim phase"
                );
            }
        }
    }
}

#[test]
fn aborted_status_reports_what_blocked_the_payout() {
    let [claim_txid, blocker_txid, stake_spending_txid] = std::array::from_fn(|_| generate_txid());
    for reason in [
        AbortReason::PayoutConnectorSpent {
            spending_txid: blocker_txid,
        },
        AbortReason::Both {
            payout_connector_spending_txid: blocker_txid,
            stake_spending_txid,
        },
    ] {
        let status = reimbursement_status(&GraphState::Aborted {
            claim_txid: Some(claim_txid),
            reason: reason.clone(),
            payout_blocker: Some(PayoutBlocker::Unstaking),
        });
        assert_eq!(
            status,
            RpcReimbursementStatus::Aborted {
                claim_txid,
                payout_blocker: Some(RpcPayoutBlocker {
                    kind: RpcPayoutBlockerKind::Unstaking,
                    txid: blocker_txid,
                }),
            },
            "an abort with {reason:?} must report the connector spend as the blocking one"
        );
        assert_eq!(
            serde_json::to_value(&status).unwrap(),
            serde_json::json!({
                "status": "aborted",
                "claim_txid": claim_txid,
                "payout_blocker": {"kind": "unstaking", "txid": blocker_txid},
            }),
            "unexpected wire form"
        );
    }
}

#[test]
fn claim_phase_requires_the_txids_of_its_steps() {
    let contest_txid = generate_txid();
    let step_txid = generate_txid();
    for wire in [
        serde_json::json!({"phase": "contested", "contest_txid": contest_txid}),
        serde_json::json!({
            "phase": "bridge_proof_posted",
            "contest_txid": contest_txid,
            "bridge_proof_txid": step_txid,
        }),
        serde_json::json!({
            "phase": "bridge_proof_timedout",
            "contest_txid": contest_txid,
            "bridge_proof_timeout_txid": step_txid,
        }),
        serde_json::json!({
            "phase": "all_nackd",
            "contest_txid": contest_txid,
            "final_nack_txid": step_txid,
        }),
        serde_json::json!({
            "phase": "acked",
            "contest_txid": contest_txid,
            "counterproof_ack_txid": step_txid,
        }),
    ] {
        let decoded: RpcClaimPhase = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            wire,
            "the phase must keep its wire form"
        );
        let fields = wire.as_object().unwrap();
        for field in fields.keys().filter(|field| *field != "phase") {
            let mut without_field = fields.clone();
            without_field.remove(field);
            assert!(
                serde_json::from_value::<RpcClaimPhase>(without_field.into()).is_err(),
                "{wire} must not decode without {field}"
            );
        }
    }
    assert_eq!(
        serde_json::to_value(RpcClaimPhase::Claimed).unwrap(),
        serde_json::json!({"phase": "claimed"}),
        "the claimed phase carries no txid of its own"
    );
}

#[test]
fn counter_proof_posted_phase_lists_each_counterproof() {
    let [contest_txid, bridge_proof_txid, first, second, nack_txid] =
        std::array::from_fn(|_| generate_txid());
    let phase = RpcClaimPhase::CounterProofPosted {
        contest_txid,
        bridge_proof_txid: Some(bridge_proof_txid),
        counterproofs: vec![
            RpcCounterproof {
                counterprover: 0,
                counterproof_txid: first,
                nack_txid: None,
            },
            RpcCounterproof {
                counterprover: 2,
                counterproof_txid: second,
                nack_txid: Some(nack_txid),
            },
        ],
    };
    let wire = serde_json::json!({
        "phase": "counter_proof_posted",
        "contest_txid": contest_txid,
        "bridge_proof_txid": bridge_proof_txid,
        "counterproofs": [
            {"counterprover": 0, "counterproof_txid": first, "nack_txid": null},
            {"counterprover": 2, "counterproof_txid": second, "nack_txid": nack_txid},
        ],
    });
    assert_eq!(
        serde_json::to_value(&phase).unwrap(),
        wire,
        "unexpected wire form"
    );
    assert_eq!(
        serde_json::from_value::<RpcClaimPhase>(wire).unwrap(),
        phase,
        "the wire form must decode to the same phase"
    );
}

#[test]
fn in_progress_status_carries_the_payout_blocker_beside_the_phase() {
    let [claim_txid, contest_txid, blocker_txid] = std::array::from_fn(|_| generate_txid());
    for (kind, label) in [
        (RpcPayoutBlockerKind::Admin, "admin"),
        (RpcPayoutBlockerKind::Unstaking, "unstaking"),
        (
            RpcPayoutBlockerKind::AdminAndUnstaking,
            "admin_and_unstaking",
        ),
    ] {
        let status = RpcReimbursementStatus::InProgress {
            claim_txid,
            phase: RpcClaimPhase::Contested { contest_txid },
            payout_blocker: Some(RpcPayoutBlocker {
                kind,
                txid: blocker_txid,
            }),
        };
        let wire = serde_json::json!({
            "status": "in_progress",
            "claim_txid": claim_txid,
            "phase": {"phase": "contested", "contest_txid": contest_txid},
            "payout_blocker": {"kind": label, "txid": blocker_txid},
        });
        assert_eq!(
            serde_json::to_value(&status).unwrap(),
            wire,
            "unexpected wire form for {kind:?}"
        );
        assert_eq!(
            serde_json::from_value::<RpcReimbursementStatus>(wire).unwrap(),
            status,
            "the wire form must decode to the same status for {kind:?}"
        );
    }
}
