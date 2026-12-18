//! Shared test helpers for the orchestrator crate.
//!
//! Crate-agnostic fixtures (operator tables, descriptors, shared constants) are imported from
//! [`strata_bridge_test_utils::bridge_fixtures`]. This module adds orchestrator-specific SM config
//! construction and registry helpers on top.

use std::{num::NonZero, sync::Arc, time::Duration};

use bitcoin::{
    Amount, Network, OutPoint, Transaction, TxIn, TxOut, Txid, absolute,
    hashes::{Hash, sha256},
    relative,
    secp256k1::XOnlyPublicKey,
    transaction,
};
use bitcoind_async_client::{Auth, Client as BitcoinClient};
use libp2p_identity::Keypair;
use strata_asm_bridge_types::SafeHarborAddress;
use strata_asm_proto_bridge_txs::{
    BRIDGE_SUBPROTOCOL_ID, constants::BridgeTxType,
    deposit_request::create_deposit_request_locking_script,
};
use strata_bridge_db::fdb::cfg::Config as FdbConfig;
use strata_bridge_primitives::{
    covenant::{CovenantId, StakeKey},
    operator_set_schedule::{OperatorSetSchedule, ScheduledOperator},
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, DepositIdx, GraphIdx, OperatorIdx, P2POperatorPubKey},
};
use strata_bridge_sm::{
    deposit::{config::DepositSMCfg, machine::DepositSM, state::DepositState},
    graph::{config::GraphSMCfg, context::GraphSMCtx, machine::GraphSM, state::GraphState},
    operator_set::OperatorSetSM,
    stake::{
        config::StakeSMCfg,
        context::{MinimumStakeData, StakeSMCtx},
        machine::StakeSM,
        state::StakeState,
    },
};
// Re-export shared bridge fixtures so other test modules in this crate can use them.
pub(crate) use strata_bridge_test_utils::bridge_fixtures::{
    TEST_DEPOSIT_AMOUNT, TEST_MAGIC_BYTES, TEST_OPERATOR_FEE, TEST_POV_IDX, random_p2tr_desc,
    test_operator_table,
};
use strata_bridge_test_utils::{
    bitcoin::{generate_spending_tx, generate_xonly_pubkey},
    bridge_fixtures::{TEST_RECOVERY_DELAY, TEST_SWEEP_FEE_RATE},
    prelude::generate_txid,
};
use strata_bridge_tx_graph::{
    game_graph::{AdminMultisig, ProtocolParams as GameProtocolParams},
    stake_graph::{ProtocolParams as StakeProtocolParams, StakeGraphSummary},
    transactions::{deposit::DepositTx, prelude::DepositData},
};
use strata_l1_txfmt::{MagicBytes, ParseConfig, TagData};
use strata_predicate::PredicateKey;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time::timeout,
};

use crate::sm_registry::{SMConfig, SMRegistry};

/// Number of operators used in orchestrator test fixtures.
pub(crate) const N_TEST_OPERATORS: usize = 3;

/// Operator index of a non-POV operator used in orchestrator test fixtures.
pub(crate) const TEST_NONPOV: OperatorIdx = 1;

/// Initial block height used when constructing test SMs.
pub(crate) const INITIAL_BLOCK_HEIGHT: u64 = 100;

// ===== Config helpers =====

/// Creates a test `DepositSMCfg`, mirroring `bridge-sm/deposit/tests::test_deposit_sm_cfg`.
pub(crate) fn test_deposit_sm_cfg() -> Arc<DepositSMCfg> {
    Arc::new(DepositSMCfg {
        network: Network::Regtest,
        cooperative_payout_timeout_blocks: 144,
        deposit_amount: TEST_DEPOSIT_AMOUNT,
        operator_fee: TEST_OPERATOR_FEE,
        magic_bytes: TEST_MAGIC_BYTES.into(),
        recovery_delay: TEST_RECOVERY_DELAY,
        sweep_fee_rate: TEST_SWEEP_FEE_RATE,
    })
}

/// Creates a test `GraphSMCfg`, mirroring `bridge-sm/graph/tests::test_graph_sm_cfg`.
pub(crate) fn test_graph_sm_cfg() -> Arc<GraphSMCfg> {
    let payout_descs = (0..N_TEST_OPERATORS as OperatorIdx)
        .map(|idx| (idx, random_p2tr_desc()))
        .collect();

    Arc::new(GraphSMCfg {
        game_graph_params: GameProtocolParams {
            network: Network::Regtest,
            magic_bytes: TEST_MAGIC_BYTES.into(),
            contest_timelock: relative::Height::from_height(10),
            proof_timelock: relative::Height::from_height(5),
            ack_timelock: relative::Height::from_height(10),
            nack_timelock: relative::Height::from_height(5),
            contested_payout_timelock: relative::Height::from_height(15),
            counterproof_n_data: NonZero::new(128).unwrap(),
            deposit_amount: TEST_DEPOSIT_AMOUNT,
            stake_amount: Amount::from_sat(100_000_000),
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
        proof_retry_blocks: NonZero::new(6).unwrap(),
        counterproof_delay_blocks: 0,
    })
}

/// Creates a test `StakeSMCfg`, mirroring `bridge-sm/stake/tests::TEST_CFG`.
pub(crate) fn test_stake_sm_cfg() -> Arc<StakeSMCfg> {
    Arc::new(StakeSMCfg {
        protocol_params: StakeProtocolParams {
            network: Network::Regtest,
            magic_bytes: TEST_MAGIC_BYTES.into(),
            unstaking_timelock: relative::Height::from_height(144),
            stake_amount: Amount::from_sat(100_000_000),
        },
    })
}

/// Creates a combined `SMConfig` from the test deposit, graph, and stake configs.
pub(crate) fn test_sm_config() -> SMConfig {
    SMConfig {
        deposit: test_deposit_sm_cfg(),
        graph: test_graph_sm_cfg(),
        stake: test_stake_sm_cfg(),
        max_active_deposits: None,
        deposit_index_offset: 0,
    }
}

/// Creates an empty `SMRegistry` with test config.
pub(crate) fn test_empty_registry() -> SMRegistry {
    SMRegistry::new(test_sm_config())
}

/// Creates an empty `SMRegistry` with test config and the given deposit cap.
pub(crate) fn test_registry_with_cap(max_active_deposits: Option<u32>) -> SMRegistry {
    SMRegistry::new(SMConfig {
        max_active_deposits,
        ..test_sm_config()
    })
}

/// Spends `outpoint` on a script path: any spend of a deposit-request output other than the
/// deposit transaction is read by the deposit classifier as the depositor taking it back.
pub(crate) fn takeback_tx(outpoint: OutPoint) -> Transaction {
    generate_spending_tx(outpoint, &[vec![0u8; 64], vec![1u8; 32]])
}

/// Builds a P2TR [`SafeHarborAddress`] from a fixed x-only pubkey payload.
///
/// `new_p2tr` rejects payloads that are not valid on-curve x-coordinates, so the fill must be
/// one known to be valid ([2u8; 32] is; [3u8; 32] is not).
pub(crate) fn test_safe_harbour_address() -> SafeHarborAddress {
    let descriptor =
        bitcoin_bosd::Descriptor::new_p2tr(&[2u8; 32]).expect("valid x-only public key");
    SafeHarborAddress::try_from(descriptor).expect("p2tr descriptor accepted")
}

// ===== Registry population helpers =====

/// Returns `sm`, an accepted deposit with no graph linked yet, back in `Registered`, as if no
/// participation decision had been made.
pub(crate) fn as_registered(sm: &DepositSM) -> DepositSM {
    let DepositState::Accepted {
        deposit_transaction,
        last_block_height,
        claim_txids,
    } = sm.state().clone()
    else {
        panic!("expected an accepted deposit, got {}", sm.state());
    };
    assert!(claim_txids.is_empty(), "a decision precedes any graph link");
    let mut registered = sm.clone();
    registered.state = DepositState::Registered {
        deposit_transaction,
        last_block_height,
    };
    registered
}

/// Returns `graph`, a graph in `Created`, waiting for this node's participation decision.
pub(crate) fn as_waiting(graph: &GraphSM) -> GraphSM {
    let GraphState::Created {
        last_block_height, ..
    } = graph.state().clone()
    else {
        panic!("expected a created graph, got {}", graph.state());
    };
    let mut waiting = graph.clone();
    waiting.state = GraphState::Created {
        last_block_height,
        awaiting_participation: true,
    };
    waiting
}

/// Inserts a deposit SM admitted to the test membership activated at `activation_height`.
///
/// Returns the covenant recorded by the deposit.
pub(crate) fn insert_deposit_activated_at(
    registry: &mut SMRegistry,
    deposit_idx: DepositIdx,
    activation_height: BitcoinBlockHeight,
) -> CovenantId {
    let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
    let covenant = CovenantId::from_operator_table(&operator_table, activation_height).unwrap();
    let cfg = registry.cfg().deposit.clone();
    let depositor_pubkey = operator_table.pov_btc_key().x_only_public_key().0;

    let data = DepositData {
        deposit_idx,
        deposit_request_outpoint: OutPoint::default(),
        magic_bytes: cfg.magic_bytes(),
    };

    // Use the public DepositSM::new constructor
    let deposit_request_amount = cfg.deposit_amount() + Amount::from_sat(10_000); // ensure drt output amount is greater than deposit amount
    let dsm = DepositSM::new(
        cfg,
        covenant,
        operator_table,
        data,
        depositor_pubkey,
        deposit_request_amount,
        INITIAL_BLOCK_HEIGHT,
    );

    registry
        .insert_deposit(deposit_idx, dsm)
        .expect("test helper must not insert duplicate deposit index");
    covenant
}

/// Inserts one deposit SM and `N_TEST_OPERATORS` graph SMs for the given deposit index.
pub(crate) fn insert_deposit_with_graphs(registry: &mut SMRegistry, deposit_idx: DepositIdx) {
    let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
    insert_deposit_activated_at(registry, deposit_idx, INITIAL_BLOCK_HEIGHT);
    let deposit_outpoint = registry
        .get_deposit(&deposit_idx)
        .expect("deposit was just inserted")
        .context()
        .deposit_outpoint();

    // Insert one GraphSM per operator
    for op_idx in 0..N_TEST_OPERATORS as OperatorIdx {
        let graph_idx = GraphIdx {
            deposit: deposit_idx,
            operator: op_idx,
        };
        let gsm_ctx = GraphSMCtx {
            covenant: CovenantId::from_operator_table(&operator_table, 100).unwrap(),
            graph_idx,
            deposit_outpoint,
            stake_outpoint: OutPoint::default(),
            unstaking_image: sha256::Hash::all_zeros(),
            operator_table: operator_table.clone(),
        };
        let (gsm, _duty) = GraphSM::new(
            registry.cfg().graph.clone(),
            gsm_ctx,
            INITIAL_BLOCK_HEIGHT,
            false,
        );
        registry
            .insert_graph(graph_idx, gsm)
            .expect("test helper must not insert duplicate graph index");
    }
}

/// Inserts a [`StakeSM`] in the initial [`StakeState::Created`] state for the given operator into
/// the registry.
pub(crate) fn insert_created_stake(
    registry: &mut SMRegistry,
    operator_idx: OperatorIdx,
    operator_table: OperatorTable,
) {
    let ctx = StakeSMCtx::new(operator_idx, operator_table);
    let (ssm, _duty) = StakeSM::new(test_stake_sm_cfg(), ctx, INITIAL_BLOCK_HEIGHT);
    registry
        .insert_stake(ssm)
        .expect("test helper must not insert duplicate stake state machine");
}

/// Inserts one [`StakeSM`] per operator in the test operator table, each in the initial
/// [`StakeState::Created`] state.
pub(crate) fn insert_stakes_for_all_operators(
    registry: &mut SMRegistry,
    operator_table: &OperatorTable,
) {
    for op_idx in operator_table.operator_idxs() {
        insert_created_stake(registry, op_idx, operator_table.clone());
    }
}

/// Builds a [`StakeSM`] in [`StakeState::Confirmed`] for the given operator, with deterministic
/// dummy values for stake-graph fields that are not relevant to the test being written.
pub(crate) fn make_confirmed_stake_sm(
    operator_idx: OperatorIdx,
    operator_table: OperatorTable,
    stake_txid: Txid,
) -> StakeSM {
    let stake_data = MinimumStakeData {
        stake_funds: OutPoint::default(),
        unstaking_image: sha256::Hash::all_zeros(),
        unstaking_operator_desc: random_p2tr_desc(),
    };
    let summary = StakeGraphSummary {
        stake: stake_txid,
        unstaking_intent: generate_txid(),
        unstaking: generate_txid(),
    };
    StakeSM {
        context: StakeSMCtx::new(operator_idx, operator_table),
        cfg: test_stake_sm_cfg(),
        state: StakeState::Confirmed {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            stake_data,
            summary,
            signatures: Box::new(None),
        },
    }
}

/// Inserts a [`StakeSM`] in [`StakeState::Confirmed`] for `operator_idx` into the registry. The
/// registry must not already contain a stake state machine for that operator — tests building
/// scenarios with confirmed stakes should start from a registry without pre-bootstrapped stakes.
pub(crate) fn insert_confirmed_stake(
    registry: &mut SMRegistry,
    operator_idx: OperatorIdx,
    operator_table: OperatorTable,
    stake_txid: Txid,
) {
    let sm = make_confirmed_stake_sm(operator_idx, operator_table, stake_txid);
    registry
        .insert_stake(sm)
        .expect("test helper must not insert duplicate confirmed stake state machine");
}

/// Creates a pre-populated registry with `n_deposits` deposits, each with `N_TEST_OPERATORS` graph
/// SMs. Stake state machines are intentionally **not** included — tests that exercise stake-gated
/// logic should compose them via [`insert_stakes_for_all_operators`] or
/// [`insert_confirmed_stake`].
pub(crate) fn test_populated_registry(n_deposits: usize) -> SMRegistry {
    let mut registry = test_empty_registry();
    for i in 0..n_deposits {
        insert_deposit_with_graphs(&mut registry, i as DepositIdx);
    }
    registry
}

// ===== DRT fixture =====

/// Configurable builder for synthetic deposit request transactions. Defaults from
/// [`Self::aligned`] produce a structurally valid DRT for the given bridge config and operator
/// set; tests override individual fields to drive each gate in the validator.
pub(crate) struct DrtBuilder {
    pub(crate) magic: MagicBytes,
    pub(crate) subproto_id: u8,
    pub(crate) tx_type: u8,
    /// Recovery pubkey bytes placed in the SPS-50 aux data.
    pub(crate) recovery_pk_in_aux: [u8; 32],
    /// N-of-N internal key used when building the output-1 P2TR script.
    pub(crate) n_of_n_in_script: XOnlyPublicKey,
    /// Recovery pubkey bytes used inside the output-1 takeback tapscript.
    pub(crate) recovery_pk_in_script: [u8; 32],
    /// CSV delay encoded inside the output-1 takeback tapscript.
    pub(crate) recovery_delay_in_script: u16,
    /// Amount placed on output 1.
    pub(crate) output_value: Amount,
    /// Optional destination bytes appended after the 32-byte recovery_pk in aux.
    pub(crate) destination: Vec<u8>,
}

impl DrtBuilder {
    /// Returns a builder whose fields are aligned with a valid DRT for the given operator
    /// table and configuration.
    pub(crate) fn aligned(operator_table: &OperatorTable, cfg: &DepositSMCfg) -> Self {
        let recovery_pk = generate_xonly_pubkey().serialize();
        let n_of_n = operator_table.aggregated_btc_key().x_only_public_key().0;
        Self {
            magic: cfg.magic_bytes,
            subproto_id: BRIDGE_SUBPROTOCOL_ID,
            tx_type: BridgeTxType::DepositRequest as u8,
            recovery_pk_in_aux: recovery_pk,
            n_of_n_in_script: n_of_n,
            recovery_pk_in_script: recovery_pk,
            recovery_delay_in_script: cfg.recovery_delay,
            output_value: DepositTx::drt_required(cfg.deposit_amount),
            destination: Vec::new(),
        }
    }

    /// Build the synthetic transaction.
    pub(crate) fn build(&self) -> Transaction {
        let mut aux = Vec::with_capacity(32 + self.destination.len());
        aux.extend_from_slice(&self.recovery_pk_in_aux);
        aux.extend_from_slice(&self.destination);

        let tag = TagData::new(self.subproto_id, self.tx_type, aux)
            .expect("aux must fit SPS-50 size limits");
        let op_return = ParseConfig::new(self.magic)
            .encode_script_buf(&tag.as_ref())
            .expect("SPS-50 tag must encode");

        let lock = create_deposit_request_locking_script(
            &self.recovery_pk_in_script,
            self.n_of_n_in_script,
            self.recovery_delay_in_script,
        );

        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: op_return,
                },
                TxOut {
                    value: self.output_value,
                    script_pubkey: lock,
                },
            ],
        }
    }
}

/// Stake identity for the standard test membership.
pub(crate) fn test_stake_key(operator: OperatorIdx) -> StakeKey {
    StakeKey::new(
        CovenantId::from_operator_table(
            &test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
            INITIAL_BLOCK_HEIGHT,
        )
        .unwrap(),
        operator,
    )
}

/// Participant table of [`test_operator_table`]'s standard membership plus one more operator, so
/// its covenants have a different signing set.
pub(crate) fn test_extended_operator_table(pov_idx: OperatorIdx) -> OperatorTable {
    test_operator_table(N_TEST_OPERATORS + 1, pov_idx)
}

/// Public membership with two active registrations and no local signing identity.
pub(crate) fn test_operator_set_sm() -> OperatorSetSM {
    let registrations = (0..2)
        .map(|index| {
            let p2p = Keypair::generate_ed25519()
                .public()
                .try_into_ed25519()
                .unwrap();
            ScheduledOperator::new(
                index,
                generate_xonly_pubkey(),
                P2POperatorPubKey::from(p2p.to_bytes().to_vec()),
                random_p2tr_desc(),
                INITIAL_BLOCK_HEIGHT,
                None,
            )
            .unwrap()
        })
        .collect();
    OperatorSetSM::new(
        INITIAL_BLOCK_HEIGHT,
        OperatorSetSchedule::new(registrations).unwrap(),
        vec![],
    )
    .unwrap()
}

/// Creates membership of [`N_TEST_OPERATORS`] registrations active from [`INITIAL_BLOCK_HEIGHT`].
///
/// Signing keys match [`test_operator_table`]; P2P keys are deterministic Ed25519 keys.
pub(crate) fn test_membership() -> OperatorSetSM {
    let registrations = (0..N_TEST_OPERATORS as OperatorIdx)
        .map(|index| test_registration(index, INITIAL_BLOCK_HEIGHT, None))
        .collect();
    OperatorSetSM::new(
        INITIAL_BLOCK_HEIGHT,
        OperatorSetSchedule::new(registrations).expect("valid schedule"),
        vec![],
    )
    .expect("valid membership")
}

/// Registers operator `index` for `[activation_height, deactivation_height)`.
///
/// The signing key matches [`test_operator_table`]; the P2P key is a deterministic Ed25519 key.
pub(crate) fn test_registration(
    index: OperatorIdx,
    activation_height: BitcoinBlockHeight,
    deactivation_height: Option<BitcoinBlockHeight>,
) -> ScheduledOperator {
    let p2p = Keypair::ed25519_from_bytes([index as u8 + 1; 32])
        .expect("valid Ed25519 seed")
        .public()
        .try_into_ed25519()
        .expect("Ed25519 key");
    ScheduledOperator::new(
        index,
        test_operator_table(index as usize + 1, TEST_POV_IDX)
            .idx_to_btc_x_only_key(&index)
            .expect("registered operator"),
        P2POperatorPubKey::from(p2p.to_bytes().to_vec()),
        random_p2tr_desc(),
        activation_height,
        deactivation_height,
    )
    .expect("valid registration")
}

/// Returns the local participant's view of the [`test_membership`] covenant.
pub(crate) fn test_membership_table() -> OperatorTable {
    test_membership()
        .current_operator_table()
        .expect("valid membership")
        .with_pov(TEST_POV_IDX)
        .expect("local operator is a member")
}

/// Installs [`test_membership`] processed through `height` into `registry`.
pub(crate) fn insert_test_membership(registry: &mut SMRegistry, height: BitcoinBlockHeight) {
    let mut membership = test_membership();
    for block_height in INITIAL_BLOCK_HEIGHT + 1..=height {
        membership
            .apply_block(block_height, &[])
            .expect("consecutive empty blocks");
    }
    registry
        .insert_operator_set(membership)
        .expect("registry has no membership");
}

/// Returns test database configuration using `STRATA_TEST_FDB_CLUSTER_FILE`, when set.
pub(crate) fn test_fdb_config() -> FdbConfig {
    let mut config = FdbConfig::default();
    if let Some(path) = std::env::var_os("STRATA_TEST_FDB_CLUSTER_FILE") {
        config.cluster_file_path = path.into();
    }
    config
}

/// Constructs a slash transaction declaring the supplied operator index.
pub(crate) fn test_slash(operator: OperatorIdx) -> Transaction {
    let tag = TagData::new(
        BRIDGE_SUBPROTOCOL_ID,
        BridgeTxType::Slash as u8,
        operator.to_be_bytes().to_vec(),
    )
    .unwrap();
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..2)
            .map(|_| TxIn {
                previous_output: OutPoint::new(generate_txid(), 0),
                ..TxIn::default()
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ParseConfig::new(TEST_MAGIC_BYTES.into())
                .encode_script_buf(&tag.as_ref())
                .unwrap(),
        }],
    }
}

pub(crate) fn unavailable_bitcoin_client() -> BitcoinClient {
    BitcoinClient::new(
        "http://127.0.0.1:1".into(),
        Auth::UserPass("test".into(), "test".into()),
        Some(0),
        Some(1),
        Some(1),
    )
    .unwrap()
}

pub(crate) async fn mock_bitcoin_rpc(
    replies: Vec<String>,
) -> (BitcoinClient, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = BitcoinClient::new(
        format!("http://{}", listener.local_addr().unwrap()),
        Auth::UserPass("test".into(), "test".into()),
        Some(0),
        Some(1),
        Some(5),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for body in replies {
            let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut data = Vec::new();
            loop {
                let mut buffer = [0; 1024];
                let read = stream.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0);
                data.extend_from_slice(&buffer[..read]);
                if let Some(header_end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..header_end]).to_ascii_lowercase();
                    let length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    if data.len() >= header_end + 4 + length {
                        break;
                    }
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            requests.push(String::from_utf8(data).unwrap());
        }
        requests
    });
    (client, server)
}
