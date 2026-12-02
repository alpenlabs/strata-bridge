//! Testing utilities specific to the Graph State Machine.
mod contested;
mod handlers;
pub(super) mod mock_states;
mod uncontested;
pub(super) mod utils;

mod deposit_signal;
mod duties;
mod invalid_transitions;
mod multi_anchor;
mod notify_new_block;
mod post_processor;
mod process_payout;
mod process_payout_connector_spent;
mod prop_tests;
mod state_encoding;
mod tx_classifier;

use std::{
    num::NonZero,
    sync::{Arc, LazyLock, OnceLock},
};

use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn,
    hashes::{Hash, sha256},
    relative,
};
use musig2::secp256k1::schnorr::Signature;
use secp256k1::SecretKey;
use strata_bridge_primitives::{
    covenant::CovenantId,
    secp::EvenSecretKey,
    types::{BitcoinBlockHeight, GraphIdx, OperatorIdx},
};
use strata_bridge_test_utils::{
    bitcoin::{generate_spending_tx, generate_xonly_pubkey},
    prelude::generate_signature,
};
use strata_bridge_tx_graph::{
    game_graph::{
        AdminMultisig, CounterproofGraphSummary, DepositParams, GameConnectors, GameGraph,
        GameGraphSummary, ProtocolParams,
    },
    musig_functor::GameFunctor,
    transactions::prelude::{ClaimTx, ContestTx, CounterproofTx},
};
use strata_mosaic_client_api::types::CompletedSignatures;
use strata_predicate::PredicateKey;
use zkaleido::{Proof, ProofReceipt, PublicValues};

pub(super) use crate::testing::fixtures::{
    LATER_BLOCK_HEIGHT, TEST_ASSIGNEE, TEST_DEPOSIT_AMOUNT, TEST_DEPOSIT_IDX, TEST_OPERATOR_FEE,
    random_p2tr_desc, test_fulfillment_tx, test_operator_table, test_recipient_desc,
};
use crate::{
    graph::{
        config::GraphSMCfg,
        context::GraphSMCtx,
        duties::GraphDuty,
        errors::GSMError,
        events::GraphEvent,
        machine::{self, GraphSM},
        state::GraphState,
        watchtower::watchtower_slot_for_operator,
    },
    signals::GraphSignal,
    testing::{
        Transition,
        fixtures::TEST_MAGIC_BYTES,
        signer::TestMusigSigner,
        test_transition,
        transition::{InvalidTransition, test_invalid_transition},
    },
};

// ===== Dummy Values =====

pub(super) fn dummy_proof_receipt() -> ProofReceipt {
    ProofReceipt::new(Proof::new(vec![]), PublicValues::new(vec![]))
}

// ===== Test Constants =====
/// Block height used as the initial state in tests.
pub(super) const INITIAL_BLOCK_HEIGHT: u64 = 100;
/// Operator index of the POV (point of view) operator in tests.
/// This is the operator running the state machine.
pub(super) const TEST_POV_IDX: OperatorIdx = 0;
/// Operator index representing a non-POV operator in tests.
pub(super) const TEST_NONPOV_IDX: OperatorIdx = 1;
// Compile-time assertion: TEST_NONPOV_IDX must differ from TEST_POV_IDX
const _: () = assert!(TEST_NONPOV_IDX != TEST_POV_IDX);

/// Number of operators used in test fixtures.
pub(super) const N_TEST_OPERATORS: usize = 5;
/// Block height at which the claim transaction was confirmed in tests.
pub(super) const CLAIM_BLOCK_HEIGHT: u64 = 150;
/// Block height at which the fulfillment transaction was confirmed in tests.
pub(super) const FULFILLMENT_BLOCK_HEIGHT: u64 = 150;
/// A block height used for assignment deadlines in tests.
pub(super) const ASSIGNMENT_DEADLINE: u64 = 200;
/// Contest timelock value in blocks.
pub(super) const CONTEST_TIMELOCK_BLOCKS: u64 = 10;
const CONTEST_TIMELOCK: relative::Height =
    relative::Height::from_height(CONTEST_TIMELOCK_BLOCKS as u16);
const PROOF_TIMELOCK: relative::Height = relative::Height::from_height(5);
const ACK_TIMELOCK: relative::Height = relative::Height::from_height(10);
const NACK_TIMELOCK: relative::Height = relative::Height::from_height(5);
const CONTESTED_PAYOUT_TIMELOCK: relative::Height = relative::Height::from_height(15);
const STAKE_AMOUNT: Amount = Amount::from_sat(100_000_000);
pub(super) const PROOF_RETRY_BLOCKS: u16 = 3;

// ===== Configuration Helpers =====

/// Creates a test GSM configuration.
pub(super) fn test_graph_sm_cfg() -> Arc<GraphSMCfg> {
    static CFG: LazyLock<Arc<GraphSMCfg>> = LazyLock::new(|| {
        let payout_descs = (0..N_TEST_OPERATORS as OperatorIdx)
            .map(|idx| (idx, random_p2tr_desc()))
            .collect();

        Arc::new(GraphSMCfg {
            game_graph_params: ProtocolParams {
                network: Network::Regtest,
                magic_bytes: TEST_MAGIC_BYTES.into(),
                contest_timelock: CONTEST_TIMELOCK,
                proof_timelock: PROOF_TIMELOCK,
                ack_timelock: ACK_TIMELOCK,
                nack_timelock: NACK_TIMELOCK,
                contested_payout_timelock: CONTESTED_PAYOUT_TIMELOCK,
                counterproof_n_data: NonZero::new(128).unwrap(),
                deposit_amount: TEST_DEPOSIT_AMOUNT,
                stake_amount: STAKE_AMOUNT,
            },
            admin: AdminMultisig {
                pubkeys: vec![generate_xonly_pubkey()],
                threshold: 1,
            },
            operator_fee: TEST_OPERATOR_FEE,
            payout_descs,
            bridge_proof_predicate: PredicateKey::always_accept(),
            counterproof_predicate: PredicateKey::always_accept(),
            proof_delay_blocks: 0,
            proof_retry_blocks: NonZero::new(PROOF_RETRY_BLOCKS).unwrap(),
            counterproof_delay_blocks: 0,
        })
    });

    CFG.clone()
}

/// Creates a test GSM configuration with the given bridge proof delay.
pub(super) fn test_graph_sm_cfg_with_delay(proof_delay_blocks: u16) -> Arc<GraphSMCfg> {
    Arc::new(GraphSMCfg {
        proof_delay_blocks,
        ..(*test_graph_sm_cfg()).clone()
    })
}

/// Creates a GraphSM for a POV operator.
pub(super) fn test_graph_sm_ctx() -> GraphSMCtx {
    let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
    GraphSMCtx {
        covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
        graph_idx: GraphIdx {
            deposit: TEST_DEPOSIT_IDX,
            operator: TEST_POV_IDX,
        },
        deposit_outpoint: OutPoint::default(),
        stake_outpoint: test_stake_outpoint(),
        unstaking_image: sha256::Hash::all_zeros(),
        operator_table,
    }
}

/// Outpoint used as the operator's stake input across graph SM tests.
pub(super) fn test_stake_outpoint() -> OutPoint {
    OutPoint {
        txid: bitcoin::Txid::from_byte_array([0xab; 32]),
        vout: 1,
    }
}

// ===== Context =====

pub(super) fn test_deposit_outpoint() -> OutPoint {
    OutPoint {
        vout: 100,
        ..OutPoint::default()
    }
}

// ===== Graph Data =====

static TEST_ADAPTOR_PUBKEYS: OnceLock<Vec<bitcoin::XOnlyPublicKey>> = OnceLock::new();
static TEST_FAULT_PUBKEYS: OnceLock<Vec<bitcoin::XOnlyPublicKey>> = OnceLock::new();

pub(super) fn test_deposit_params() -> DepositParams {
    DepositParams {
        game_index: NonZero::new(1u32).unwrap(),
        claim_funds: OutPoint::default(),
        deposit_outpoint: test_deposit_outpoint(),
        adaptor_pubkeys: TEST_ADAPTOR_PUBKEYS
            .get_or_init(|| {
                (0..N_TEST_OPERATORS - 1)
                    .map(|_| generate_xonly_pubkey())
                    .collect()
            })
            .clone(),
        fault_pubkeys: TEST_FAULT_PUBKEYS
            .get_or_init(|| {
                (0..N_TEST_OPERATORS - 1)
                    .map(|_| generate_xonly_pubkey())
                    .collect()
            })
            .clone(),
    }
}

pub(super) fn test_graph_data(cfg: &Arc<GraphSMCfg>) -> (DepositParams, GameGraph) {
    let ctx = test_graph_sm_ctx();
    let deposit_params = test_deposit_params();

    let graph = machine::generate_game_graph(cfg, &ctx, &deposit_params);

    (deposit_params, graph)
}

pub(super) enum TestGraphTxKind {
    Claim = 0,
    Contest = 1,
    BridgeProofTimeout = 2,
    Counterproof = 3,
    CounterproofAck = 4,
    Slash = 5,
    UncontestedPayout = 6,
    ContestedPayout = 7,
}

impl From<TestGraphTxKind> for Transaction {
    fn from(kind: TestGraphTxKind) -> Self {
        if matches!(kind, TestGraphTxKind::Slash) {
            let mut tx = generate_spending_tx(
                OutPoint {
                    txid: Transaction::from(TestGraphTxKind::Contest).compute_txid(),
                    vout: ContestTx::SLASH_VOUT,
                },
                &[],
            );
            tx.input[0].sequence = relative::LockTime::Blocks(CONTESTED_PAYOUT_TIMELOCK).into();
            tx.input.push(TxIn {
                previous_output: test_stake_outpoint(),
                ..Default::default()
            });
            return tx;
        }
        generate_spending_tx(
            OutPoint {
                vout: kind as u32,
                ..OutPoint::default()
            },
            &[],
        )
    }
}

/// Builds a [`GameGraphSummary`] with `n_counterproofs` watchtower slots.
///
/// Every slot uses the same [`TestGraphTxKind::Counterproof`] /
/// [`TestGraphTxKind::CounterproofAck`] txids — sufficient for mock unit tests that only care about
/// the slot count.
pub(super) fn build_test_graph_summary(n_counterproofs: usize) -> GameGraphSummary {
    let counterproof_summary = CounterproofGraphSummary {
        counterproof: Transaction::from(TestGraphTxKind::Counterproof).compute_txid(),
        counterproof_ack: Transaction::from(TestGraphTxKind::CounterproofAck).compute_txid(),
    };

    GameGraphSummary {
        claim: Transaction::from(TestGraphTxKind::Claim).compute_txid(),
        contest: Transaction::from(TestGraphTxKind::Contest).compute_txid(),
        bridge_proof_timeout: Transaction::from(TestGraphTxKind::BridgeProofTimeout).compute_txid(),
        counterproofs: vec![counterproof_summary; n_counterproofs],
        slash: Transaction::from(TestGraphTxKind::Slash).compute_txid(),
        uncontested_payout: Transaction::from(TestGraphTxKind::UncontestedPayout).compute_txid(),
        contested_payout: Transaction::from(TestGraphTxKind::ContestedPayout).compute_txid(),
    }
}

pub(super) fn test_graph_summary() -> GameGraphSummary {
    build_test_graph_summary(1)
}

// ===== Test Transactions =====

pub(super) fn test_bridge_proof_tx() -> Transaction {
    let mut tx = generate_spending_tx(
        OutPoint {
            txid: test_graph_summary().contest,
            vout: ContestTx::PROOF_VOUT,
        },
        &[],
    );

    let proof_output = ScriptBuf::new_op_return([0x01; 10]);
    tx.output.push(bitcoin::TxOut {
        value: Amount::from_sat(0),
        script_pubkey: proof_output,
    });

    tx
}

pub(super) fn test_bridge_proof_timeout_tx() -> Transaction {
    let mut tx = generate_spending_tx(
        OutPoint {
            txid: test_graph_summary().contest,
            vout: ContestTx::PROOF_VOUT,
        },
        &[],
    );

    tx.input.push(TxIn {
        previous_output: OutPoint {
            txid: test_graph_summary().contest,
            vout: ContestTx::PAYOUT_VOUT,
        },
        ..Default::default()
    });

    tx
}

/// Deterministic completed signatures fixture; used to assert duty payloads.
pub(super) fn test_completed_signatures() -> CompletedSignatures {
    std::array::from_fn(|i| {
        let bytes = [(i as u8).wrapping_add(1); 64];
        Signature::from_slice(&bytes).expect("64-byte slice parses as schnorr signature")
    })
}

pub(super) fn test_counterproof_tx() -> Transaction {
    // Witness layout: `[sig_{N-1}, .., sig_0, n-of-n sig, leaf script, control block]`.
    let sigs = test_completed_signatures();
    let mut witness_elements: Vec<Vec<u8>> =
        sigs.iter().rev().map(|s| s.serialize().to_vec()).collect();
    witness_elements.push(vec![0u8; 64]); // n-of-n sig placeholder
    witness_elements.push(Vec::new()); // leaf script placeholder
    witness_elements.push(Vec::new()); // control block placeholder

    generate_spending_tx(
        OutPoint {
            vout: TestGraphTxKind::Counterproof as u32,
            ..OutPoint::default()
        },
        &witness_elements,
    )
}

pub(super) fn test_counterproof_nack_tx() -> Transaction {
    generate_spending_tx(
        OutPoint {
            txid: test_graph_summary().counterproofs[0].counterproof,
            vout: CounterproofTx::ACK_NACK_VOUT,
        },
        &[],
    )
}

pub(super) fn test_deposit_spend_tx() -> Transaction {
    generate_spending_tx(test_deposit_outpoint(), &[])
}

pub(super) fn test_payout_connector_spent_tx() -> Transaction {
    generate_spending_tx(
        OutPoint {
            txid: test_graph_summary().claim,
            vout: ClaimTx::ADMIN_PAYOUT_VOUT,
        },
        &[],
    )
}

// ===== State Machine Helpers =====

/// Creates a GraphSM from a given state for a POV operator.
pub(super) fn create_sm(state: GraphState) -> GraphSM {
    GraphSM {
        context: test_graph_sm_ctx(),
        cfg: test_graph_sm_cfg(),
        state,
    }
}

/// Creates a GraphSM for a non-POV operator
pub(super) fn create_nonpov_sm(state: GraphState) -> GraphSM {
    GraphSM {
        cfg: test_graph_sm_cfg(),
        context: GraphSMCtx {
            covenant: test_graph_sm_ctx().covenant,
            graph_idx: GraphIdx {
                deposit: TEST_DEPOSIT_IDX,
                operator: TEST_POV_IDX,
            },
            deposit_outpoint: OutPoint::default(),
            stake_outpoint: test_stake_outpoint(),
            unstaking_image: sha256::Hash::all_zeros(),
            operator_table: test_operator_table(N_TEST_OPERATORS, TEST_NONPOV_IDX),
        },
        state,
    }
}

/// Returns a GraphSM constructor that swaps in the given config.
pub(super) fn with_cfg(
    create: fn(GraphState) -> GraphSM,
    cfg: Arc<GraphSMCfg>,
) -> impl Fn(GraphState) -> GraphSM {
    move |state| GraphSM {
        cfg: cfg.clone(),
        ..create(state)
    }
}

/// Gets the state from a GraphSM.
pub(super) const fn get_state(sm: &GraphSM) -> &GraphState {
    sm.state()
}

/// Type alias for GraphSM transitions.
pub(super) type GraphTransition = Transition<GraphState, GraphEvent, GraphDuty, GraphSignal>;

/// Test a valid GraphSM transition with pre-configured test helpers.
pub(super) fn test_graph_transition(transition: GraphTransition) {
    test_transition::<GraphSM, _, _, _, _, _, _, _>(create_sm, get_state, (), transition);
}

/// Type alias for invalid GraphSM transitions.
pub(super) type GraphInvalidTransition = InvalidTransition<GraphState, GraphEvent, GSMError>;

/// Test an invalid GraphSM transition with a caller-provided state machine constructor.
pub(super) fn test_graph_invalid_transition_with<CreateFn>(
    create_sm: CreateFn,
    invalid: GraphInvalidTransition,
) where
    CreateFn: Fn(GraphState) -> GraphSM,
{
    test_invalid_transition::<GraphSM, _, _, _, _, _, _>(create_sm, (), invalid);
}

/// Test an invalid GraphSM transition with pre-configured test helpers.
pub(super) fn test_graph_invalid_transition(invalid: GraphInvalidTransition) {
    test_graph_invalid_transition_with(create_sm, invalid);
}

/// Configuration for testing handlers that don't mutate state.
///
/// Unlike transitions, handlers only emit duties without changing state.
pub(super) struct GraphHandlerOutput {
    /// The state (remains unchanged after handler execution).
    pub state: GraphState,
    /// The event that triggers the handler.
    pub event: GraphEvent,
    /// The expected duties emitted by the handler.
    pub expected_duties: Vec<GraphDuty>,
}

/// Helper for testing handlers for graphs owned by the POV (`create_sm`).
pub(super) fn test_pov_owned_handler_output(cfg: Arc<GraphSMCfg>, output: GraphHandlerOutput) {
    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state: output.state.clone(),
            event: output.event,
            expected_state: output.state,
            expected_duties: output.expected_duties,
            expected_signals: vec![],
        },
    );
}

/// Helper for testing handlers for graphs not owned by the POV (`create_nonpov_sm`).
pub(super) fn test_nonpov_owned_handler_output(cfg: Arc<GraphSMCfg>, output: GraphHandlerOutput) {
    test_transition::<GraphSM, _, _, _, _, _, _, _>(
        |state| GraphSM {
            cfg: cfg.clone(),
            ..create_nonpov_sm(state)
        },
        get_state,
        (),
        GraphTransition {
            from_state: output.state.clone(),
            event: output.event,
            expected_state: output.state,
            expected_duties: output.expected_duties,
            expected_signals: vec![],
        },
    );
}

/// Creates a packed vector of mock signatures whose layout matches
/// the game graph's signing info structure.
pub(super) fn mock_game_signatures(game_graph: &GameGraph) -> Vec<Signature> {
    game_graph
        .musig_signing_info()
        .map(|_| generate_signature())
        .pack()
}

/// The [`GraphDuty::PotentialCounterProof`] a non-PoV watchtower is expected to emit for an
/// observed bridge proof. The GSM emits this for every observed proof regardless of validity —
/// verification happens in the executor.
pub(super) fn expected_potential_counterproof_duty(
    cfg: &Arc<GraphSMCfg>,
    sm: &GraphSM,
    signatures: &[Signature],
    last_block_height: BitcoinBlockHeight,
    proof: &ProofReceipt,
    bridge_proof_tx: &Transaction,
) -> GraphDuty {
    let graph_data = test_deposit_params();
    let game_graph = machine::generate_game_graph(cfg, sm.context(), &graph_data);
    let watchtower_idx = watchtower_slot_for_operator(
        sm.context().operator_table(),
        sm.context().operator_idx(),
        sm.context().operator_table().pov_idx(),
    )
    .expect("non-pov operator must have a watchtower slot");
    let n_of_n_signature =
        GameFunctor::unpack(signatures.to_vec(), sm.context().watchtower_pubkeys().len())
            .expect("signature layout matches watchtower count")
            .watchtowers[watchtower_idx]
            .counterproof[0];

    GraphDuty::PotentialCounterProof {
        graph_idx: sm.context().graph_idx(),
        last_block_height,
        game_index: graph_data.game_index,
        counterproof_tx: game_graph.counterproofs[watchtower_idx]
            .counterproof
            .clone(),
        n_of_n_signature,
        proof: proof.clone(),
        bridge_proof_tx: bridge_proof_tx.clone(),
        operator_table: sm.context().operator_table().clone(),
        cfg: cfg.clone(),
    }
}

/// The [`GraphDuty::GenerateAndPublishBridgeProof`] the PoV graph owner is expected to emit
/// for the test graph, anchored at `anchor_height`.
pub(super) fn expected_bridge_proof_duty_at(
    cfg: &GraphSMCfg,
    anchor_height: BitcoinBlockHeight,
) -> GraphDuty {
    let ctx = test_graph_sm_ctx();
    let deposit_params = test_deposit_params();
    let setup_params = ctx.generate_setup_params(cfg, &deposit_params);
    let connectors = GameConnectors::new(
        deposit_params.game_index,
        &cfg.game_graph_params,
        &setup_params,
    );

    GraphDuty::GenerateAndPublishBridgeProof {
        graph_idx: ctx.graph_idx(),
        anchor_height,
        contest_txid: mock_states::TEST_GRAPH_SUMMARY.contest,
        game_index: deposit_params.game_index,
        contest_proof_connector: connectors.contest_proof,
        operator_pubkey: ctx.owner_btc_x_only_key(),
    }
}

/// Creates test musig signers for the operators.
pub(super) fn test_operator_signers(num_signers: usize) -> Vec<TestMusigSigner> {
    (0..num_signers)
        .map(|i| {
            let sk = EvenSecretKey::from(SecretKey::from_slice(&[(i + 1) as u8; 32]).unwrap());
            TestMusigSigner::new((i) as u32, *sk)
        })
        .collect()
}
