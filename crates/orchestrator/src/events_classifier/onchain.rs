//! Classification of on-chain events (buried blocks) into state-machine-specific events.
//!
//!
//! This module handles:
//! - Detecting new deposit requests and spawning SMs
//! - Running [`TxClassifier::classify_tx()`] per SM per transaction
//! - Appending `NewBlock` cursor events for all active SMs
//!
//! [`TxClassifier::classify_tx()`]: strata_bridge_sm::tx_classifier::TxClassifier::classify_tx

use std::{collections::BTreeSet, sync::Arc};

use bitcoin::{OutPoint, Transaction};
use bitcoind_async_client::Client as BitcoinClient;
use btc_tracker::event::BlockEvent;
use strata_asm_proto_bridge_txs::deposit_request::DRT_OUTPUT_INDEX;
use strata_bridge_primitives::{
    covenant::StakeKey,
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, DepositIdx, GraphIdx, OperatorIdx},
};
use strata_bridge_sm::{
    deposit::{
        config::DepositSMCfg,
        events::{DepositEvent, NewBlockEvent as DepositNewBlockEvent},
        machine::DepositSM,
    },
    graph::{
        context::GraphSMCtx,
        events::{GraphEvent, NewBlockEvent as GraphNewBlockEvent},
        machine::GraphSM,
    },
    operator_set::{BlockCovenant, OperatorSetEvent},
    stake::events::{NewBlockEvent as StakeNewBlockEvent, StakeEvent},
    tx_classifier::TxClassifier,
};
use strata_bridge_tx_graph::transactions::{prelude::DepositData, stake::StakeTx};
use tracing::{Level, debug, info, warn};

use super::{drt, exits::resolve_exit_observation};
use crate::{
    applicator::Applicator,
    errors::{DepositIndexCollision, PipelineError, ProcessError},
    sm_registry::{RegistryInsertError, SMRegistry},
    sm_types::{SMEvent, SMId, UnifiedDuty},
    stake_readiness::{CovenantStakes, ReadinessError},
};

/// Applies stake transitions and finalizes the block's operator membership.
///
/// States that have already processed the block are left unchanged.
pub(crate) async fn process_stake_pass(
    applicator: &mut Applicator<'_>,
    block_event: &BlockEvent,
    bitcoin_client: &BitcoinClient,
) -> Result<(), PipelineError> {
    let height = block_event
        .block
        .bip34_block_height()
        .expect("must have a valid block height");

    let eligible: BTreeSet<_> = applicator
        .registry()
        .stakes()
        .filter(|(_, sm)| {
            sm.state()
                .last_processed_block_height()
                .is_some_and(|processed| processed < height)
        })
        .map(|(&key, _)| SMId::Stake(key))
        .collect();

    // Exits are tagged with the magic bytes of the stake or graph they spend.
    let registry = applicator.registry();
    let mut magics = vec![registry.cfg().deposit.magic_bytes];
    for magic in registry
        .stakes()
        .map(|(_, sm)| sm.cfg().protocol_params.magic_bytes)
        .chain(
            registry
                .graphs()
                .map(|(_, sm)| sm.cfg().game_graph_params.magic_bytes),
        )
    {
        if !magics.contains(&magic) {
            magics.push(magic);
        }
    }

    // Authenticate exits only when membership needs to advance. Recovery replays blocks
    // at or below its cursor to catch up lagging stakes; revalidating their public exits
    // would require Bitcoin RPC and signing history that may not exist at that height.
    let observe_exits = applicator
        .registry()
        .get_operator_set()
        .is_none_or(|membership| membership.last_block_height() < height);

    let mut observations = Vec::new();
    for (tx_index, tx) in block_event.block.txdata.iter().enumerate() {
        if observe_exits
            && let Some(observation) =
                resolve_exit_observation(bitcoin_client, &magics, tx, tx_index).await?
        {
            observations.push(observation);
        }

        let events = classify_stake_tx(applicator.registry(), tx, height)
            .into_iter()
            .filter(|(id, _)| eligible.contains(id));

        applicator.apply_batch(events)?;
    }

    let exits = match applicator.registry().get_operator_set() {
        Some(membership) if observe_exits => membership
            .validate_exits(height, &observations)
            .map_err(ProcessError::from)?,
        Some(_) => vec![],
        None if observations.is_empty() => vec![],
        None => return Err(ProcessError::SMNotFound(SMId::OperatorSet).into()),
    };

    let stakes: Vec<_> = applicator
        .registry()
        .stakes()
        .filter(|(_, sm)| {
            sm.state()
                .last_processed_block_height()
                .is_some_and(|processed| processed < height)
        })
        .map(|(&key, _)| key)
        .collect();

    applicator.apply_batch(new_block_events(&[], &[], &stakes, height))?;

    if applicator
        .registry()
        .get_operator_set()
        .is_some_and(|membership| membership.last_block_height() < height)
    {
        applicator.apply_batch([(
            SMId::OperatorSet,
            OperatorSetEvent::NewBlock {
                block_height: height,
                exits,
            }
            .into(),
        )])?;
        applicator.prepare_next_covenant()?;
    }

    Ok(())
}

/// Applies a block's deposit and graph transitions.
///
/// The block's membership and stake state must be finalized before calling this function.
/// Set `block_reaches_gate` to false for blocks older than the retained membership/stake state;
/// those blocks only advance existing deposits and graphs.
pub(crate) fn process_deposit_graph_pass(
    applicator: &mut Applicator<'_>,
    operator_table: &OperatorTable,
    block_reaches_gate: bool,
    block_event: &BlockEvent,
) -> Result<(), PipelineError> {
    let height = block_event
        .block
        .bip34_block_height()
        .expect("valid block height");

    let block_covenant = match applicator.registry().get_operator_set() {
        Some(membership) if block_reaches_gate && membership.last_block_height() == height => {
            Some(membership.covenant_at(height).map_err(ProcessError::from)?)
        }
        _ => None,
    };

    let completed: BTreeSet<_> = applicator
        .registry()
        .deposits()
        .filter(|(_, sm)| {
            sm.state()
                .last_processed_block_height()
                .is_none_or(|h| *h >= height)
        })
        .map(|(&id, _)| SMId::Deposit(id))
        .chain(
            applicator
                .registry()
                .graphs()
                .filter(|(_, sm)| {
                    sm.state()
                        .last_processed_block_height()
                        .is_none_or(|h| *h >= height)
                })
                .map(|(&id, _)| SMId::Graph(id)),
        )
        .collect();

    let deposit_cfg = applicator.registry().cfg().deposit.clone();
    for tx in &block_event.block.txdata {
        let events = classify_deposit_graph_tx(applicator.registry(), tx, height)
            .into_iter()
            .filter(|(id, _)| !completed.contains(id));
        applicator.apply_batch(events)?;

        // Settle this transaction's spends before admission so a take-back rolled into
        // a new request frees its deposit-cap slot first.
        if let Some(block_covenant) = &block_covenant {
            let duties = try_register_deposit(
                &deposit_cfg,
                block_covenant,
                operator_table.pov_idx(),
                applicator,
                tx,
                height,
            )?;
            applicator.add_duties(duties);
        }
    }

    let deposits: Vec<_> = applicator
        .registry()
        .deposits()
        .filter(|(_, sm)| {
            sm.state()
                .last_processed_block_height()
                .is_some_and(|h| *h < height)
        })
        .map(|(&id, _)| id)
        .collect();

    let graphs: Vec<_> = applicator
        .registry()
        .graphs()
        .filter(|(_, sm)| {
            sm.state()
                .last_processed_block_height()
                .is_some_and(|h| *h < height)
        })
        .map(|(&id, _)| id)
        .collect();

    applicator.apply_batch(new_block_events(&deposits, &graphs, &[], height))?;

    Ok(())
}

/// If `tx` is a valid deposit request addressed to `block_covenant`, registers a [`DepositSM`]
/// and per-operator [`GraphSM`]s into the registry.
///
/// `block_covenant` must be the covenant finalized for the block containing `tx`.
///
/// Returns initial duties emitted by [`GraphSM`] constructors (e.g., `GenerateGraphData`).
/// Returns `Ok(Vec::new())` unless `local_operator` belongs to the covenant and every member has
/// an available stake, or if the transaction is already registered or fails DRT validation.
/// Returns `Ok(Vec::new())` if the deposit cap is reached; the deposit is registered as skipped
/// and never acted on.
fn try_register_deposit(
    deposit_cfg: &Arc<DepositSMCfg>,
    block_covenant: &BlockCovenant,
    local_operator: OperatorIdx,
    applicator: &mut Applicator<'_>,
    tx: &Transaction,
    height: BitcoinBlockHeight,
) -> Result<Vec<UnifiedDuty>, ProcessError> {
    // Cheapest filter first: skip the ~99% of block transactions that don't carry our SPS-50
    // envelope. Subsequent gates allocate (snapshot) or parse the full DRT, so we want to
    // avoid them on non-DRT traffic.
    if !drt::is_our_drt_envelope(tx, deposit_cfg) {
        return Ok(Vec::new());
    }

    let drt_txid = tx.compute_txid();
    let deposit_request_outpoint = OutPoint::new(drt_txid, DRT_OUTPUT_INDEX as u32);
    // Independent persistence groups can leave the recovery cursor behind an already committed
    // deposit. Terminal deposits must also retain their registration when this block is replayed.
    if applicator
        .registry()
        .deposits()
        .any(|(_, sm)| sm.context().deposit_request_outpoint() == deposit_request_outpoint)
    {
        return Ok(Vec::new());
    }

    // Safe harbour halts new deposits. Best-effort: a DRT admitted before the latch is caught
    // by the sweep once it reaches `Deposited`.
    if applicator.registry().safe_harbour_active() {
        warn!(txid=%tx.compute_txid(), "safe harbour active; refusing to admit new deposit");
        return Ok(Vec::new());
    }

    let Some(local_table) = block_covenant
        .operator_table
        .clone()
        .with_pov(local_operator)
    else {
        debug!(%drt_txid, covenant=%block_covenant.covenant, "skipping DRT for a covenant without the local operator");
        return Ok(Vec::new());
    };

    let CovenantStakes { covenant, stakes } =
        match applicator.registry().covenant_readiness(block_covenant) {
            Ok(ready) => ready,
            Err(err @ ReadinessError::Unready { .. }) => {
                warn!(%err, "refusing to admit new deposit");
                return Ok(Vec::new());
            }
            Err(err @ ReadinessError::CovenantMismatch(_)) => {
                warn!(%err, "skipping DRT check: could not assess covenant readiness");
                return Ok(Vec::new());
            }
        };

    let valid = match drt::validate_candidate(tx, deposit_cfg, &block_covenant.operator_table) {
        Ok(valid) => valid,
        Err(err) => {
            warn!(%err, txid=%tx.compute_txid(), "rejecting DRT candidate");
            return Ok(Vec::new());
        }
    };

    let previous = applicator.registry().last_covenant_deposit_idx(covenant);
    let deposit_idx = match applicator.registry().next_deposit_idx(
        previous,
        &block_covenant.operator_table,
        local_operator,
    ) {
        Ok(deposit_idx) => deposit_idx,
        // An incorrect starting height can replay requests from before this node joined.
        Err(err @ RegistryInsertError::OffsetOutsideLocalCovenant(_)) => {
            warn!(%err, %drt_txid, "skipping DRT for a covenant without the local operator");
            return Ok(Vec::new());
        }
        Err(err) => return Err(err.into()),
    };
    // Registered requests were deduplicated above, so a held index belongs to another covenant
    // whose range the configured offset overlaps.
    if let Some(holder) = applicator.registry().get_deposit(&deposit_idx) {
        return Err(ProcessError::DepositIndexCollision(Box::new(
            DepositIndexCollision {
                deposit_idx,
                covenant,
                holder: holder.context().covenant(),
            },
        )));
    }
    let deposit_data = DepositData {
        deposit_idx,
        deposit_request_outpoint,
        magic_bytes: deposit_cfg.magic_bytes,
    };

    // With a sidecar hook attached, a deposit under the cap starts in `Registered` and its graphs
    // wait in `Created`: the pipeline asks the hook after this batch commits. The graphs are built
    // here, from this block's bindings, so a late decision cannot rebind the deposit.
    let cap_reached = applicator.registry().deposit_cap_reached();
    let awaiting_participation = !cap_reached && applicator.registry().holds_new_deposits();
    let new_dsm = if awaiting_participation {
        DepositSM::new_registered
    } else {
        DepositSM::new
    };
    let dsm = new_dsm(
        deposit_cfg.clone(),
        covenant,
        local_table.clone(),
        deposit_data,
        valid.depositor_pubkey,
        valid.drt_output_amount,
        height,
    );

    // Apply the deposit cap. A request over the cap still gets its index, so indices stay in
    // step with the other operators, and starts in `Skipped(CapReached)`: this node never acts
    // on it.
    if cap_reached {
        warn!(
            %drt_txid,
            %deposit_idx,
            reason = "cap_reached",
            "deposit cap reached; registering deposit request as skipped"
        );
        applicator.insert_deposit(deposit_idx, dsm.into_skipped())?;
        return Ok(Vec::new());
    }

    let span = tracing::span!(Level::INFO, "registering new deposit", drt_txid=%drt_txid);
    let _entered = span.entered();
    info!(
        operator_count = stakes.len(),
        "passed validation; registering DSM / GSMs for the ready covenant"
    );

    let deposit_outpoint = dsm.context().deposit_outpoint();
    if awaiting_participation {
        info!(%deposit_outpoint, %deposit_idx, "registering new DepositSM; waiting for the sidecar hook");
    } else {
        info!(%deposit_outpoint, %deposit_idx, "registering new DepositSM for detected DRT");
    }
    applicator.insert_deposit(deposit_idx, dsm)?;

    // Register one GraphSM per covenant member, collecting initial duties; a waiting graph has
    // none.
    let graph_cfg = applicator.registry().cfg().graph.clone();
    let mut duties = Vec::new();
    for (&op_idx, binding) in &stakes {
        let graph_idx = GraphIdx {
            deposit: deposit_idx,
            operator: op_idx,
        };

        let gsm_ctx = GraphSMCtx {
            covenant,
            graph_idx,
            deposit_outpoint,
            stake_outpoint: binding.outpoint,
            unstaking_image: binding.unstaking_image,
            operator_table: local_table.clone(),
        };

        // The stake connector spends the bound stake output, so it uses that stake's amount.
        let gsm_cfg = if graph_cfg.game_graph_params.stake_amount == binding.stake_amount {
            graph_cfg.clone()
        } else {
            let mut cfg = (*graph_cfg).clone();
            cfg.game_graph_params.stake_amount = binding.stake_amount;
            Arc::new(cfg)
        };
        let (gsm, duty) = GraphSM::new(gsm_cfg, gsm_ctx, height, awaiting_participation);

        info!(%graph_idx, "registering new GraphSM for detected DRT");
        applicator.insert_graph(gsm.context().graph_idx(), gsm)?;
        if let Some(duty) = duty {
            duties.push(duty.into());
        }
    }

    Ok(duties)
}

/// Returns the deposit and graph events recognized in a transaction.
fn classify_deposit_graph_tx(
    registry: &SMRegistry,
    tx: &Transaction,
    height: BitcoinBlockHeight,
) -> Vec<(SMId, SMEvent)> {
    registry
        .deposits()
        .filter_map(|(&deposit_idx, sm)| {
            sm.classify_tx(
                &registry.cfg().deposit.cooperative_payout_timeout_blocks(),
                tx,
                height,
            )
            .map(|ev| (SMId::Deposit(deposit_idx), ev.into()))
        })
        .chain(registry.graphs().filter_map(|(&graph_idx, sm)| {
            sm.classify_tx(&(), tx, height)
                .map(|ev| (graph_idx.into(), ev.into()))
        }))
        .collect()
}

/// Returns stake lifecycle events whose source identifies a unique tracked stake.
fn classify_stake_tx(
    registry: &SMRegistry,
    tx: &Transaction,
    height: BitcoinBlockHeight,
) -> Vec<(SMId, SMEvent)> {
    registry.stakes().filter_map(|(&stake_key, sm)| {
            sm.classify_tx(&(), tx, height).and_then(|ev| {
                let stake_txid = sm.state().stake_txid()?;
                let source = OutPoint::new(stake_txid, StakeTx::STAKE_VOUT);
                if registry.resolve_stake_outpoint(&source) != Some(stake_key) {
                    warn!(
                        %stake_key,
                        %source,
                        txid = %tx.compute_txid(),
                        event = %ev,
                        "dropping recognized stake transaction: source does not resolve to a unique stake instance"
                    );
                    return None;
                }
                info!(
                    %stake_key,
                    txid = %tx.compute_txid(),
                    event = %ev,
                    "stake SM recognized transaction"
                );
                Some((SMId::Stake(stake_key), ev.into()))
            })
        })
        .collect()
}

/// Appends a `NewBlock` cursor event for provided SMs.
///
/// This lets each SM track the latest block height for timelock-related state transitions.
fn new_block_events(
    deposit_ids: &[DepositIdx],
    graph_ids: &[GraphIdx],
    stake_ids: &[StakeKey],
    height: BitcoinBlockHeight,
) -> Vec<(SMId, SMEvent)> {
    let deposit_event = DepositEvent::NewBlock(DepositNewBlockEvent {
        block_height: height,
    });
    let graph_event = GraphEvent::NewBlock(GraphNewBlockEvent {
        block_height: height,
    });
    let stake_event = StakeEvent::NewBlock(StakeNewBlockEvent {
        block_height: height,
    });

    deposit_ids
        .iter()
        .map(|&idx| (SMId::Deposit(idx), deposit_event.clone().into()))
        .chain(
            graph_ids
                .iter()
                .map(|&idx| (idx.into(), graph_event.clone().into())),
        )
        .chain(
            stake_ids
                .iter()
                .map(|&idx| (SMId::Stake(idx), stake_event.clone().into())),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        iter::once,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bitcoin::{
        absolute,
        hashes::{Hash, sha256},
        transaction,
    };
    use btc_tracker::event::BlockStatus;
    use strata_bridge_db::fdb::{cfg::Config, client::FdbClient};
    use strata_bridge_primitives::{covenant::CovenantId, operator_table::PublicOperatorTable};
    use strata_bridge_sm::{
        deposit::{
            events::UserTakeBackEvent,
            state::{DepositState, SkipReason},
        },
        graph::{duties::GraphDuty, state::GraphState},
        operator_set::{ConfirmedExit, ExitKind, MembershipUpdate, OperatorSetSM},
        stake::state::StakeState,
    };
    use strata_bridge_test_utils::{
        bitcoin::{
            generate_block_with_height, generate_signature, generate_spending_tx, generate_txid,
        },
        musig2::generate_agg_nonce,
    };
    use strata_bridge_tx_graph::musig_functor::StakeFunctor;

    use super::*;
    use crate::{
        applicator::BatchOutput,
        persister::Persister,
        pipeline::process_block,
        sidecar_hook::{
            DepositParticipationRequest, ParticipationDecision, participation_decisions_for_event,
            testing::FixedHook,
        },
        sm_registry::{SMConfig, SMRegistry},
        testing::{
            DrtBuilder, INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_POV_IDX,
            insert_confirmed_stake, insert_deposit_activated_at, insert_deposit_with_graphs,
            insert_test_membership, make_confirmed_stake_sm, takeback_tx, test_deposit_sm_cfg,
            test_empty_registry, test_fdb_config, test_membership, test_membership_table,
            test_operator_table, test_populated_registry, test_registry_with_cap,
            test_safe_harbour_address, test_sm_config, test_stake_key, unavailable_bitcoin_client,
        },
    };

    const TEST_HEIGHT: BitcoinBlockHeight = 200;

    // ===== new_block_events tests =====

    #[test]
    fn new_block_events_empty_ids() {
        let events = new_block_events(&[], &[], &[], TEST_HEIGHT);
        assert!(events.is_empty());
    }

    #[test]
    fn new_block_events_deposits_only() {
        let deposit_ids = vec![0u32, 1, 2];
        let events = new_block_events(&deposit_ids, &[], &[], TEST_HEIGHT);

        assert_eq!(events.len(), 3);
        for (id, _event) in &events {
            assert!(matches!(id, SMId::Deposit(_)));
        }
    }

    #[test]
    fn new_block_events_graphs_only() {
        let graph_ids = vec![
            GraphIdx {
                deposit: 0,
                operator: 0,
            },
            GraphIdx {
                deposit: 0,
                operator: 1,
            },
        ];
        let events = new_block_events(&[], &graph_ids, &[], TEST_HEIGHT);

        assert_eq!(events.len(), 2);
        for (id, _event) in &events {
            assert!(matches!(id, SMId::Graph(_)));
        }
    }

    #[test]
    fn new_block_events_stakes_only() {
        let stake_ids = (0..3).map(test_stake_key).collect::<Vec<_>>();
        let events = new_block_events(&[], &[], &stake_ids, TEST_HEIGHT);

        assert_eq!(events.len(), 3);
        for (id, _event) in &events {
            assert!(matches!(id, SMId::Stake(_)));
        }
    }

    #[test]
    fn new_block_events_mixed() {
        let deposit_ids = vec![0u32, 1];
        let graph_ids = vec![
            GraphIdx {
                deposit: 0,
                operator: 0,
            },
            GraphIdx {
                deposit: 1,
                operator: 0,
            },
            GraphIdx {
                deposit: 1,
                operator: 1,
            },
        ];
        let stake_ids = (0..2).map(test_stake_key).collect::<Vec<_>>();
        let events = new_block_events(&deposit_ids, &graph_ids, &stake_ids, TEST_HEIGHT);

        assert_eq!(events.len(), 7);
    }

    #[test]
    fn new_block_events_correct_height() {
        let deposit_ids = vec![0u32];
        let graph_ids = vec![GraphIdx {
            deposit: 0,
            operator: 0,
        }];
        let stake_ids = vec![test_stake_key(0)];
        let events = new_block_events(&deposit_ids, &graph_ids, &stake_ids, TEST_HEIGHT);

        for (_id, event) in events {
            match event {
                SMEvent::InitializeStake { .. } => {
                    panic!("block advancement must not initialize stakes")
                }
                SMEvent::OperatorSet(_) => panic!("membership must be finalized by the pre-pass"),
                SMEvent::Deposit(boxed) => match *boxed {
                    DepositEvent::NewBlock(ref nb) => assert_eq!(nb.block_height, TEST_HEIGHT),
                    other => panic!("expected NewBlock, got {other}"),
                },
                SMEvent::Graph(boxed) => match *boxed {
                    GraphEvent::NewBlock(ref nb) => assert_eq!(nb.block_height, TEST_HEIGHT),
                    other => panic!("expected NewBlock, got {other}"),
                },
                SMEvent::Stake(boxed) => match *boxed {
                    StakeEvent::NewBlock(ref nb) => assert_eq!(nb.block_height, TEST_HEIGHT),
                    other => panic!("expected NewBlock, got {other}"),
                },
            }
        }
    }

    // ===== try_register_deposit tests =====

    /// Returns `table`'s covenant at [`INITIAL_BLOCK_HEIGHT`] as finalized for a block.
    fn block_covenant_for(table: &OperatorTable) -> BlockCovenant {
        BlockCovenant {
            covenant: CovenantId::from_operator_table(table, INITIAL_BLOCK_HEIGHT).unwrap(),
            operator_table: table.clone().into_public(),
        }
    }

    /// Pre-populates `registry` with one Confirmed stake per operator so that the
    /// stake-readiness gate in [`try_register_deposit`] passes.
    fn confirm_all_stakes(registry: &mut SMRegistry, operator_table: &OperatorTable) {
        for op_idx in operator_table.operator_idxs() {
            insert_confirmed_stake(registry, op_idx, operator_table.clone(), generate_txid());
        }
    }

    // ===== deposit cap tests =====

    /// Runs `drt` through [`try_register_deposit`] and returns the duties it emitted.
    fn register_drt(
        registry: &mut SMRegistry,
        operator_table: &OperatorTable,
        cfg: &Arc<DepositSMCfg>,
        drt: &Transaction,
    ) -> Vec<UnifiedDuty> {
        let mut applicator = Applicator::new(registry, None);
        let duties = try_register_deposit(
            cfg,
            &block_covenant_for(operator_table),
            operator_table.pov_idx(),
            &mut applicator,
            drt,
            TEST_HEIGHT,
        )
        .unwrap();
        let _ = applicator.finish();
        duties
    }

    /// Spends the deposit-request output of `drt` on the take-back path.
    fn takeback_of(drt: &Transaction) -> Transaction {
        takeback_tx(OutPoint::new(drt.compute_txid(), DRT_OUTPUT_INDEX as u32))
    }

    /// Runs `txs` as one buried block through [`process_deposit_graph_pass`].
    fn process_buried_block(
        registry: &mut SMRegistry,
        operator_table: &OperatorTable,
        txs: Vec<Transaction>,
    ) {
        insert_test_membership(registry, TEST_HEIGHT);
        let mut block = generate_block_with_height(TEST_HEIGHT);
        block.txdata.extend(txs);
        let block_event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };
        let mut applicator = Applicator::new(registry, None);
        process_deposit_graph_pass(&mut applicator, operator_table, true, &block_event).unwrap();
        let _ = applicator.finish();
    }

    fn graph_ids_of(registry: &SMRegistry, deposit_idx: DepositIdx) -> usize {
        registry
            .get_graph_ids()
            .into_iter()
            .filter(|graph_idx| graph_idx.deposit == deposit_idx)
            .count()
    }

    // ===== local participation decision tests =====

    /// A registry that holds new deposits for a participation decision, with every stake
    /// confirmed, and one DRT registered (and held) at deposit index 0.
    fn registry_with_held_drt() -> (SMRegistry, OperatorTable, Transaction) {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_empty_registry();
        registry.hold_new_deposits();
        confirm_all_stakes(&mut registry, &operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();
        assert!(
            register_drt(&mut registry, &operator_table, &cfg, &drt).is_empty(),
            "a held deposit emits no duties"
        );
        (registry, operator_table, drt)
    }

    /// Whether every graph of `deposit_idx` waits for this node's participation decision.
    fn graphs_wait(registry: &SMRegistry, deposit_idx: DepositIdx) -> bool {
        registry
            .graphs()
            .filter(|(graph_idx, _)| graph_idx.deposit == deposit_idx)
            .all(|(_, graph)| {
                matches!(
                    graph.state(),
                    GraphState::Created {
                        awaiting_participation: true,
                        ..
                    }
                )
            })
    }

    #[test]
    fn a_held_drt_keeps_its_index_and_its_graphs_wait_until_the_hook_decides() {
        let (registry, operator_table, drt) = registry_with_held_drt();
        let held = registry.get_deposit(&0).unwrap();
        assert!(
            matches!(held.state(), DepositState::Registered { .. }),
            "expected a held deposit, got {}",
            held.state()
        );
        assert_eq!(graph_ids_of(&registry, 0), N_TEST_OPERATORS);
        assert!(
            graphs_wait(&registry, 0),
            "the graphs wait for the decision"
        );
        assert_eq!(
            registry.num_active_deposits(),
            1,
            "a held deposit takes a slot"
        );
        assert_eq!(
            registry.next_deposit_idx(registry.last_deposit_idx(), &operator_table, TEST_POV_IDX),
            Ok(1),
            "the index stays allocated, in step with the other operators"
        );

        let hook = FixedHook::default();
        assert!(
            participation_decisions_for_event(
                &crate::events_mux::UnifiedEvent::SidecarHookDecision,
                &registry,
                &hook
            )
            .is_empty()
        );
        assert_eq!(
            hook.asked(),
            vec![DepositParticipationRequest {
                deposit_idx: 0,
                covenant: held.context().covenant(),
                deposit_request_outpoint: OutPoint::new(
                    drt.compute_txid(),
                    DRT_OUTPUT_INDEX as u32
                ),
                amount: test_deposit_sm_cfg().deposit_amount(),
            }]
        );
    }

    #[test]
    fn taking_part_releases_the_waiting_graphs_in_one_causal_group() {
        let (mut registry, _, _) = registry_with_held_drt();
        let graph_contexts: Vec<_> = registry
            .graphs()
            .filter(|(graph_idx, _)| graph_idx.deposit == 0)
            .map(|(_, graph)| (graph.context().clone(), graph.cfg().clone()))
            .collect();
        assert_eq!(graph_contexts.len(), N_TEST_OPERATORS);
        let hook = FixedHook::default();
        hook.decide(0, ParticipationDecision::Participate);
        // A ready approval must not run at the end of an unrelated event. A queued
        // takeback or safe-harbour observation gets its turn in the mux first.
        assert!(
            participation_decisions_for_event(
                &crate::events_mux::UnifiedEvent::RetryTick,
                &registry,
                &hook
            )
            .is_empty()
        );
        let decisions = participation_decisions_for_event(
            &crate::events_mux::UnifiedEvent::SidecarHookDecision,
            &registry,
            &hook,
        );
        assert_eq!(decisions, vec![(0, ParticipationDecision::Participate)]);

        let mut applicator = Applicator::new(&mut registry, None);
        for (deposit_idx, decision) in decisions {
            applicator
                .apply_participation_decision(deposit_idx, decision)
                .unwrap();
        }
        let BatchOutput { tracker, duties } = applicator.finish();

        assert!(matches!(
            registry.get_deposit(&0).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        for (graph_context, graph_cfg) in &graph_contexts {
            let graph = registry.get_graph(&graph_context.graph_idx).unwrap();
            assert_eq!(
                graph.context(),
                graph_context,
                "each graph keeps the bindings of the registration block"
            );
            assert_eq!(graph.cfg(), graph_cfg);
            assert!(matches!(
                graph.state(),
                GraphState::Created {
                    awaiting_participation: false,
                    ..
                }
            ));
        }
        assert!(
            matches!(
                duties.as_slice(),
                [UnifiedDuty::Graph(GraphDuty::GenerateGraphData { .. })]
            ),
            "only this node's own graph has data to generate: {duties:?}"
        );
        let groups = tracker.into_batches();
        assert_eq!(
            groups.len(),
            1,
            "the deposit and its released graphs persist together"
        );
        assert_eq!(groups[0].len(), 1 + N_TEST_OPERATORS);
        assert!(
            participation_decisions_for_event(
                &crate::events_mux::UnifiedEvent::SidecarHookDecision,
                &registry,
                &hook
            )
            .is_empty(),
            "a deposit that left Registered is not asked about again"
        );
    }

    #[test]
    fn declining_makes_the_deposit_terminal_and_frees_its_slot() {
        let (mut registry, _, _) = registry_with_held_drt();
        let mut applicator = Applicator::new(&mut registry, None);
        applicator
            .apply_participation_decision(0, ParticipationDecision::Decline)
            .unwrap();
        let BatchOutput { tracker, duties } = applicator.finish();

        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Skipped(SkipReason::ScreeningFailed)
        );
        assert!(duties.is_empty());
        assert_eq!(
            tracker
                .into_batches()
                .into_iter()
                .flatten()
                .collect::<Vec<_>>(),
            vec![SMId::Deposit(0)]
        );
        assert_eq!(graph_ids_of(&registry, 0), N_TEST_OPERATORS);
        assert!(
            graphs_wait(&registry, 0),
            "the graphs of a declined deposit keep waiting"
        );
        assert_eq!(registry.num_active_deposits(), 0);
    }

    #[test]
    fn a_late_decision_cannot_revive_a_taken_back_deposit() {
        let (mut registry, _, drt) = registry_with_held_drt();
        let mut applicator = Applicator::new(&mut registry, None);
        applicator
            .apply_batch(vec![(
                SMId::Deposit(0),
                SMEvent::Deposit(Box::new(DepositEvent::UserTakeBack(UserTakeBackEvent {
                    tx: takeback_of(&drt),
                }))),
            )])
            .unwrap();
        let _ = applicator.finish();
        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Aborted
        );
        assert!(
            registry
                .graphs()
                .filter(|(graph_idx, _)| graph_idx.deposit == 0)
                .all(|(_, graph)| matches!(graph.state(), GraphState::Aborted { .. })),
            "the takeback aborts the waiting graphs too"
        );
        let graphs = registry
            .graphs()
            .map(|(_, graph)| graph.clone())
            .collect::<Vec<_>>();

        for decision in [
            ParticipationDecision::Participate,
            ParticipationDecision::Decline,
        ] {
            let mut applicator = Applicator::new(&mut registry, None);
            applicator
                .apply_participation_decision(0, decision)
                .unwrap();
            let BatchOutput { tracker, duties } = applicator.finish();
            assert!(duties.is_empty());
            assert!(tracker.into_batches().is_empty(), "nothing to persist");
            assert_eq!(
                registry.get_deposit(&0).unwrap().state(),
                &DepositState::Aborted
            );
            assert_eq!(
                registry
                    .graphs()
                    .map(|(_, graph)| graph.clone())
                    .collect::<Vec<_>>(),
                graphs
            );
        }
    }

    #[test]
    fn no_participation_decision_is_asked_under_safe_harbour() {
        let (mut registry, _, _) = registry_with_held_drt();
        registry.activate_safe_harbour(test_safe_harbour_address());
        let hook = FixedHook::default();
        hook.decide(0, ParticipationDecision::Participate);
        assert!(
            participation_decisions_for_event(
                &crate::events_mux::UnifiedEvent::SidecarHookDecision,
                &registry,
                &hook
            )
            .is_empty()
        );
        assert!(hook.asked().is_empty());
    }

    #[test]
    fn without_a_hook_a_drt_is_registered_with_its_graphs() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_empty_registry();
        confirm_all_stakes(&mut registry, &operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();
        assert_eq!(
            register_drt(&mut registry, &operator_table, &cfg, &drt).len(),
            1,
            "only this node's own graph has data to generate"
        );
        assert!(matches!(
            registry.get_deposit(&0).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        assert_eq!(graph_ids_of(&registry, 0), N_TEST_OPERATORS);
    }

    #[test]
    fn a_registered_deposit_takes_a_slot_under_the_cap() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        registry.hold_new_deposits();
        confirm_all_stakes(&mut registry, &operator_table);
        let first = DrtBuilder::aligned(&operator_table, &cfg).build();
        let second = DrtBuilder::aligned(&operator_table, &cfg).build();

        assert!(register_drt(&mut registry, &operator_table, &cfg, &first).is_empty());
        assert!(matches!(
            registry.get_deposit(&0).unwrap().state(),
            DepositState::Registered { .. }
        ));
        assert!(register_drt(&mut registry, &operator_table, &cfg, &second).is_empty());
        assert_eq!(
            registry.get_deposit(&1).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached),
            "a deposit waiting for the sidecar hook holds the only slot"
        );
    }

    #[test]
    fn a_repeated_decision_changes_nothing() {
        use ParticipationDecision::{Decline, Participate};

        for (first, second) in [
            (Participate, Participate),
            (Participate, Decline),
            (Decline, Participate),
            (Decline, Decline),
        ] {
            let (mut registry, _, _) = registry_with_held_drt();
            let mut applicator = Applicator::new(&mut registry, None);
            applicator.apply_participation_decision(0, first).unwrap();
            let _ = applicator.finish();
            let state = registry.get_deposit(&0).unwrap().state().clone();
            let graphs = graph_ids_of(&registry, 0);

            let mut applicator = Applicator::new(&mut registry, None);
            applicator.apply_participation_decision(0, second).unwrap();
            let BatchOutput { tracker, duties } = applicator.finish();
            assert!(duties.is_empty(), "{first:?} then {second:?}");
            assert!(
                tracker.into_batches().is_empty(),
                "{first:?} then {second:?}"
            );
            assert_eq!(registry.get_deposit(&0).unwrap().state(), &state);
            assert_eq!(graph_ids_of(&registry, 0), graphs);
        }
    }

    #[test]
    fn try_register_deposit_skips_drt_at_cap() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        confirm_all_stakes(&mut registry, &operator_table);
        let first = DrtBuilder::aligned(&operator_table, &cfg).build();
        let second = DrtBuilder::aligned(&operator_table, &cfg).build();
        assert_eq!(
            register_drt(&mut registry, &operator_table, &cfg, &first).len(),
            1,
            "the first DRT takes the only slot"
        );

        let mut applicator = Applicator::new(&mut registry, None);
        let duties = try_register_deposit(
            &cfg,
            &block_covenant_for(&operator_table),
            operator_table.pov_idx(),
            &mut applicator,
            &second,
            TEST_HEIGHT,
        )
        .unwrap();
        let BatchOutput { tracker, .. } = applicator.finish();
        let persisted: BTreeSet<SMId> = tracker.into_batches().into_iter().flatten().collect();

        assert!(duties.is_empty(), "a skipped deposit emits no duties");
        assert_eq!(
            registry.num_deposits(),
            2,
            "the deposit is registered all the same"
        );
        assert_eq!(
            registry.get_deposit(&1).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached)
        );
        assert_eq!(
            graph_ids_of(&registry, 1),
            0,
            "no graphs for a skipped deposit"
        );
        assert_eq!(
            registry.next_deposit_idx(registry.last_deposit_idx(), &operator_table, TEST_POV_IDX),
            Ok(2),
            "the skipped deposit consumed its index"
        );
        assert!(persisted.contains(&SMId::Deposit(1)));
        assert_eq!(
            registry.num_active_deposits(),
            1,
            "skipped deposits do not count"
        );
    }

    #[test]
    fn registration_continues_only_its_own_covenants_indices() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_empty_registry();
        confirm_all_stakes(&mut registry, &operator_table);
        let historical_idx = 50;
        insert_deposit_activated_at(&mut registry, historical_idx, INITIAL_BLOCK_HEIGHT - 10);
        let offset = registry.cfg().deposit_index_offset;

        for expected in [offset, offset + 1] {
            let drt = DrtBuilder::aligned(&operator_table, &cfg).build();
            register_drt(&mut registry, &operator_table, &cfg, &drt);
            let (registered_idx, _) = registry
                .deposits()
                .find(|(_, sm)| sm.context().deposit_request_outpoint().txid == drt.compute_txid())
                .expect("the request must be registered");
            assert_eq!(
                *registered_idx, expected,
                "A covenant's requests must follow its own retained indices, not the historical \
                 covenant's index {historical_idx}"
            );
        }
    }

    #[test]
    fn index_held_by_another_covenant_halts_until_the_offset_is_raised() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_empty_registry();
        confirm_all_stakes(&mut registry, &operator_table);
        let offset = registry.cfg().deposit_index_offset;
        let holder = insert_deposit_activated_at(&mut registry, offset, INITIAL_BLOCK_HEIGHT - 10);
        let block_covenant = block_covenant_for(&operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();

        let mut applicator = Applicator::new(&mut registry, None);
        let result = try_register_deposit(
            &cfg,
            &block_covenant,
            operator_table.pov_idx(),
            &mut applicator,
            &drt,
            TEST_HEIGHT,
        );
        let BatchOutput { tracker, .. } = applicator.finish();
        let expected = DepositIndexCollision {
            deposit_idx: offset,
            covenant: block_covenant.covenant,
            holder,
        };
        assert!(
            matches!(
                &result,
                Err(ProcessError::DepositIndexCollision(collision)) if **collision == expected
            ),
            "A request allocated another covenant's index must halt with {expected:?}, got \
             {result:?}"
        );
        assert!(
            tracker.into_batches().is_empty(),
            "A colliding request must not stage any state for persistence"
        );
        assert_eq!(
            registry.num_deposits(),
            1,
            "A colliding request must leave the registry unchanged"
        );

        let raised = offset + 100;
        registry.set_deposit_index_offset(raised);
        register_drt(&mut registry, &operator_table, &cfg, &drt);
        assert_eq!(
            registry
                .get_deposit(&raised)
                .expect("the request must be admitted after the offset is raised")
                .context()
                .deposit_request_outpoint()
                .txid,
            drt.compute_txid(),
            "The replayed request must receive the raised offset"
        );
    }

    #[test]
    fn try_register_deposit_admits_under_cap() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(2));
        confirm_all_stakes(&mut registry, &operator_table);

        for _ in 0..2 {
            let drt = DrtBuilder::aligned(&operator_table, &cfg).build();
            assert_eq!(
                register_drt(&mut registry, &operator_table, &cfg, &drt).len(),
                1
            );
        }

        assert_eq!(registry.num_active_deposits(), 2);
    }

    #[test]
    fn try_register_deposit_unlimited_without_cap() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_populated_registry(5);
        confirm_all_stakes(&mut registry, &operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();

        assert_eq!(
            register_drt(&mut registry, &operator_table, &cfg, &drt).len(),
            1
        );
        assert_eq!(registry.num_active_deposits(), 6);
    }

    #[test]
    fn try_register_deposit_cap_zero_skips_every_drt() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(0));
        confirm_all_stakes(&mut registry, &operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();

        assert!(register_drt(&mut registry, &operator_table, &cfg, &drt).is_empty());
        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached)
        );
        assert_eq!(graph_ids_of(&registry, 0), 0);
    }

    #[test]
    fn try_register_deposit_counts_only_live_deposits() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        confirm_all_stakes(&mut registry, &operator_table);
        let drt_a = DrtBuilder::aligned(&operator_table, &cfg).build();
        let drt_b = DrtBuilder::aligned(&operator_table, &cfg).build();
        let drt_c = DrtBuilder::aligned(&operator_table, &cfg).build();
        register_drt(&mut registry, &operator_table, &cfg, &drt_a);
        assert!(register_drt(&mut registry, &operator_table, &cfg, &drt_b).is_empty());

        // The user takes A back: its slot is free again, but B stays skipped for good.
        let mut applicator = Applicator::new(&mut registry, None);
        applicator
            .apply_batch(vec![(
                SMId::Deposit(0),
                SMEvent::Deposit(Box::new(DepositEvent::UserTakeBack(UserTakeBackEvent {
                    tx: takeback_of(&drt_a),
                }))),
            )])
            .unwrap();
        let _ = applicator.finish();
        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Aborted
        );

        assert_eq!(
            register_drt(&mut registry, &operator_table, &cfg, &drt_c).len(),
            1,
            "the next DRT takes the freed slot"
        );
        assert_eq!(
            registry.get_deposit(&1).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached)
        );
        assert_eq!(
            registry.next_deposit_idx(registry.last_deposit_idx(), &operator_table, TEST_POV_IDX),
            Ok(3)
        );
    }

    #[test]
    fn process_block_takeback_frees_slot_for_later_drt_in_same_block() {
        let operator_table = test_membership_table();
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        confirm_all_stakes(&mut registry, &operator_table);
        let drt_a = DrtBuilder::aligned(&operator_table, &cfg).build();
        let drt_b = DrtBuilder::aligned(&operator_table, &cfg).build();

        process_buried_block(
            &mut registry,
            &operator_table,
            vec![drt_a.clone(), takeback_of(&drt_a), drt_b],
        );

        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Aborted
        );
        assert!(
            matches!(
                registry.get_deposit(&1).unwrap().state(),
                DepositState::Accepted { .. }
            ),
            "the slot freed earlier in the block admits the later DRT"
        );
        assert_eq!(graph_ids_of(&registry, 1), N_TEST_OPERATORS);
    }

    #[test]
    fn process_block_admits_drt_rolled_from_a_takeback_in_the_same_tx() {
        // A wallet may spend a recovered DRT output straight into a new request; the spend
        // settles before the new request is counted against the cap.
        let operator_table = test_membership_table();
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        confirm_all_stakes(&mut registry, &operator_table);
        let drt_a = DrtBuilder::aligned(&operator_table, &cfg).build();
        let mut drt_b = DrtBuilder::aligned(&operator_table, &cfg).build();
        drt_b.input.push(takeback_of(&drt_a).input[0].clone());

        process_buried_block(&mut registry, &operator_table, vec![drt_a, drt_b]);

        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Aborted
        );
        assert!(matches!(
            registry.get_deposit(&1).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        assert_eq!(graph_ids_of(&registry, 1), N_TEST_OPERATORS);
    }

    #[test]
    fn process_block_skips_later_drt_when_one_slot_is_left() {
        // Every operator replays the same block, so the slot goes to the earlier transaction.
        let operator_table = test_membership_table();
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        confirm_all_stakes(&mut registry, &operator_table);
        let drt_a = DrtBuilder::aligned(&operator_table, &cfg).build();
        let drt_b = DrtBuilder::aligned(&operator_table, &cfg).build();

        process_buried_block(&mut registry, &operator_table, vec![drt_a.clone(), drt_b]);

        assert!(matches!(
            registry.get_deposit(&0).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        assert_eq!(
            registry
                .get_deposit(&0)
                .unwrap()
                .context()
                .deposit_request_outpoint()
                .txid,
            drt_a.compute_txid()
        );
        assert_eq!(
            registry.get_deposit(&1).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached)
        );
        assert_eq!(graph_ids_of(&registry, 1), 0);
    }

    #[test]
    fn takeback_of_skipped_drt_is_harmless() {
        let operator_table = test_membership_table();
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(0));
        confirm_all_stakes(&mut registry, &operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();
        register_drt(&mut registry, &operator_table, &cfg, &drt);

        process_buried_block(&mut registry, &operator_table, vec![takeback_of(&drt)]);

        assert_eq!(
            registry.get_deposit(&0).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached)
        );
    }

    #[test]
    fn lowered_cap_skips_new_drts_but_evicts_nothing() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_registry_with_cap(Some(1));
        for deposit_idx in 0..3 {
            insert_deposit_with_graphs(&mut registry, deposit_idx);
        }
        confirm_all_stakes(&mut registry, &operator_table);
        let drt = DrtBuilder::aligned(&operator_table, &cfg).build();

        assert!(register_drt(&mut registry, &operator_table, &cfg, &drt).is_empty());
        assert_eq!(
            registry.get_deposit(&3).unwrap().state(),
            &DepositState::Skipped(SkipReason::CapReached)
        );
        assert_eq!(registry.num_active_deposits(), 3, "nothing is evicted");
    }

    #[test]
    fn try_register_deposit_silent_when_stakes_not_ready() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_populated_registry(0); // no stakes

        let tx = DrtBuilder::aligned(&operator_table, &cfg).build();

        let mut applicator = Applicator::new(&mut registry, None);
        let duties = try_register_deposit(
            &cfg,
            &block_covenant_for(&operator_table),
            TEST_POV_IDX,
            &mut applicator,
            &tx,
            TEST_HEIGHT,
        )
        .unwrap();
        let BatchOutput { tracker, .. } = applicator.finish();

        assert!(
            duties.is_empty(),
            "stake-readiness gate must not emit duties",
        );
        assert_eq!(
            registry.num_deposits(),
            0,
            "stake-readiness gate must not register a DSM",
        );
        assert!(
            tracker.into_batches().is_empty(),
            "stake-readiness gate must not record any SMs",
        );
    }

    #[test]
    fn try_register_deposit_rejects_unavailable_covenant_member() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let confirmed =
            make_confirmed_stake_sm(TEST_POV_IDX, operator_table.clone(), generate_txid());
        let StakeState::Confirmed {
            last_block_height,
            stake_data,
            summary,
            signatures,
        } = confirmed.state().clone()
        else {
            panic!("fixture must supply a confirmed stake");
        };
        let preimage = [0x42; 32];
        let unstaking_txid = summary.unstaking;
        let unavailable_states = [
            StakeState::Created { last_block_height },
            StakeState::PreimageRevealed {
                last_block_height,
                stake_data,
                summary,
                preimage,
                unstaking_intent_block_height: TEST_HEIGHT,
                signatures,
            },
            StakeState::Unstaked {
                preimage,
                unstaking_txid,
            },
            StakeState::Slashed {
                summary,
                slash_txid: generate_txid(),
                preimage: None,
            },
        ];
        let tx = DrtBuilder::aligned(&operator_table, &cfg).build();
        for state in unavailable_states {
            let mut registry = test_populated_registry(0);
            for operator in operator_table.operator_idxs() {
                let mut stake =
                    make_confirmed_stake_sm(operator, operator_table.clone(), generate_txid());
                if operator == TEST_POV_IDX {
                    stake.state = state.clone();
                }
                registry.insert_stake(stake).unwrap();
            }
            let mut applicator = Applicator::new(&mut registry, None);
            let duties = try_register_deposit(
                &cfg,
                &block_covenant_for(&operator_table),
                TEST_POV_IDX,
                &mut applicator,
                &tx,
                TEST_HEIGHT,
            )
            .unwrap();
            let BatchOutput {
                duties: applied_duties,
                tracker,
            } = applicator.finish();
            assert!(
                duties.is_empty(),
                "A member in {state} must prevent initial duties"
            );
            assert!(
                applied_duties.is_empty(),
                "A member in {state} must prevent applied duties"
            );
            assert_eq!(
                registry.num_deposits(),
                0,
                "A member in {state} must prevent deposit registration"
            );
            assert!(
                registry.get_graph_ids().is_empty(),
                "A member in {state} must prevent graph registration"
            );
            assert!(
                tracker.into_batches().is_empty(),
                "A member in {state} must leave persistence batches empty"
            );
        }
    }

    #[test]
    fn try_register_deposit_silent_on_validate_rejection() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_populated_registry(0);
        confirm_all_stakes(&mut registry, &operator_table);

        // A random transaction fails the envelope pre-filter inside try_register_deposit.
        let random_tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };

        let mut applicator = Applicator::new(&mut registry, None);
        let duties = try_register_deposit(
            &cfg,
            &block_covenant_for(&operator_table),
            TEST_POV_IDX,
            &mut applicator,
            &random_tx,
            TEST_HEIGHT,
        )
        .unwrap();
        let _ = applicator.finish();

        assert!(
            duties.is_empty(),
            "validate-rejected DRT must not emit duties",
        );
        assert_eq!(
            registry.num_deposits(),
            0,
            "validate-rejected DRT must not register a DSM",
        );
    }

    #[test]
    fn try_register_deposit_silent_when_safe_harbour_active() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_populated_registry(0);
        confirm_all_stakes(&mut registry, &operator_table);
        registry.activate_safe_harbour(test_safe_harbour_address());

        // An otherwise-admissible DRT: without the latch it would register a DSM.
        let tx = DrtBuilder::aligned(&operator_table, &cfg).build();

        let mut applicator = Applicator::new(&mut registry, None);
        let duties = try_register_deposit(
            &cfg,
            &block_covenant_for(&operator_table),
            TEST_POV_IDX,
            &mut applicator,
            &tx,
            TEST_HEIGHT,
        )
        .unwrap();
        let BatchOutput { tracker, .. } = applicator.finish();

        assert!(duties.is_empty(), "halt gate must not emit duties");
        assert_eq!(
            registry.num_deposits(),
            0,
            "halt gate must not register a DSM",
        );
        assert!(
            registry.get_graph_ids().is_empty(),
            "halt gate must not register GraphSMs",
        );
        assert!(
            tracker.into_batches().is_empty(),
            "halt gate must not record any SMs",
        );
    }

    #[test]
    fn replayed_drt_does_not_register_live_or_terminal_deposit_again() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let tx = DrtBuilder::aligned(&table, &cfg).build();
        let mut registry = test_populated_registry(0);
        confirm_all_stakes(&mut registry, &table);
        let mut applicator = Applicator::new(&mut registry, None);
        assert_eq!(
            try_register_deposit(
                &cfg,
                &block_covenant_for(&table),
                TEST_POV_IDX,
                &mut applicator,
                &tx,
                TEST_HEIGHT,
            )
            .unwrap()
            .len(),
            1
        );
        applicator.finish();
        let original = registry.get_deposit(&0).unwrap().clone();
        for state in [original.state.clone(), DepositState::Aborted] {
            let mut restored = test_populated_registry(0);
            confirm_all_stakes(&mut restored, &table);
            let mut deposit = original.clone();
            deposit.state = state;
            restored.insert_deposit(0, deposit.clone()).unwrap();
            for (id, graph) in registry.graphs() {
                restored.insert_graph(*id, graph.clone()).unwrap();
            }
            let ids = restored.get_all_ids();
            let mut applicator = Applicator::new(&mut restored, None);
            let duties = try_register_deposit(
                &cfg,
                &block_covenant_for(&table),
                TEST_POV_IDX,
                &mut applicator,
                &tx,
                TEST_HEIGHT,
            )
            .unwrap();
            let BatchOutput { tracker, .. } = applicator.finish();
            assert!(duties.is_empty(), "replay must not emit constructor duties");
            assert!(tracker.into_batches().is_empty());
            assert_eq!(restored.get_all_ids(), ids);
            assert_eq!(restored.get_deposit(&0), Some(&deposit));
        }
    }

    #[tokio::test]
    async fn deposit_registration_recovers_from_any_committed_batch_subset() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut registry = test_populated_registry(0);
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT + 1);
        confirm_all_stakes(&mut registry, &table);
        let initial = registry.clone();
        let mut block = generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1);
        for _ in 0..2 {
            block
                .txdata
                .push(DrtBuilder::aligned(&table, &registry.cfg().deposit).build());
        }
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };
        let mut applicator = Applicator::new(&mut registry, None);
        process_deposit_graph_pass(&mut applicator, &table, true, &event).unwrap();
        let BatchOutput { tracker, .. } = applicator.finish();
        let batches = tracker.into_batches();
        for deposit in 0..2 {
            let group = batches
                .iter()
                .find(|group| group.contains(&SMId::Deposit(deposit)))
                .unwrap();
            let expected: BTreeSet<_> = once(SMId::Deposit(deposit))
                .chain(
                    table
                        .operator_idxs()
                        .into_iter()
                        .map(|operator| SMId::Graph(GraphIdx { deposit, operator })),
                )
                .collect();
            assert_eq!(
                *group, expected,
                "each deposit and its graphs must commit together"
            );
        }
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-drt-boundary-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let expected_requests: BTreeSet<_> = registry
            .deposits()
            .map(|(_, sm)| sm.context().deposit_request_outpoint())
            .collect();
        // Every subset is a possible interrupted write sequence when groups are unordered.
        for committed_mask in 0..(1 << batches.len()) {
            for id in initial.get_all_ids() {
                persister
                    .persist_batch(BTreeSet::from([id]), &initial)
                    .await
                    .unwrap();
            }
            for (position, batch) in batches.iter().enumerate() {
                if committed_mask & (1 << position) != 0 {
                    persister
                        .persist_batch(batch.clone(), &registry)
                        .await
                        .unwrap();
                }
            }
            let mut restored = persister
                .recover_registry(registry.cfg().clone())
                .await
                .unwrap();
            let committed_deposits: Vec<_> = restored
                .deposits()
                .map(|(id, sm)| (*id, sm.clone()))
                .collect();
            let committed_graphs: Vec<_> = restored
                .graphs()
                .map(|(id, sm)| (*id, sm.clone()))
                .collect();
            let start_height = restored.earliest_processed_block_height().unwrap();
            assert!(start_height <= INITIAL_BLOCK_HEIGHT + 1);
            let mut emitted_duties = Vec::new();
            for height in start_height..=INITIAL_BLOCK_HEIGHT + 1 {
                let replay = if height == INITIAL_BLOCK_HEIGHT + 1 {
                    event.clone()
                } else {
                    BlockEvent {
                        block: generate_block_with_height(height),
                        status: BlockStatus::Buried,
                    }
                };
                let batch = process_block(&bitcoin_client, &mut restored, &table, &replay)
                    .await
                    .unwrap();
                persister
                    .persist_batches(batch.tracker, &restored)
                    .await
                    .unwrap();
                let duties = batch.duties;
                emitted_duties.extend(duties);
            }
            assert_eq!(emitted_duties.len(), 2 - committed_deposits.len());
            let recovered = persister
                .recover_registry(registry.cfg().clone())
                .await
                .unwrap();
            assert_eq!(recovered.num_deposits(), 2);
            assert_eq!(recovered.get_graph_ids().len(), 2 * N_TEST_OPERATORS);
            assert_eq!(
                recovered
                    .deposits()
                    .map(|(_, sm)| sm.context().deposit_request_outpoint())
                    .collect::<BTreeSet<_>>(),
                expected_requests
            );
            // Replay preserves committed identities even if an earlier uncommitted request
            // receives the next available local index. Canonical indexing belongs to STR-3670.
            for (id, deposit) in committed_deposits {
                assert_eq!(recovered.get_deposit(&id), Some(&deposit));
            }
            for (id, graph) in committed_graphs {
                assert_eq!(recovered.get_graph(&id), Some(&graph));
            }
            for id in recovered.get_deposit_ids() {
                for operator in table.operator_idxs() {
                    assert!(
                        recovered
                            .get_graph(&GraphIdx {
                                deposit: id,
                                operator
                            })
                            .is_some()
                    );
                }
            }
            assert_eq!(
                recovered.earliest_processed_block_height(),
                Some(INITIAL_BLOCK_HEIGHT + 1)
            );
            for deposit in recovered.get_deposit_ids() {
                db.delete_deposit_cascade(deposit).await.unwrap();
            }
        }
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn block_final_stake_confirmation_admits_both_drts_without_replay_duplicates() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut registry = test_populated_registry(0);
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT);
        let stake_tx = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        for operator in table.operator_idxs() {
            let mut sm = make_confirmed_stake_sm(operator, table.clone(), generate_txid());
            if operator == TEST_POV_IDX {
                let StakeState::Confirmed {
                    last_block_height,
                    stake_data,
                    mut summary,
                    ..
                } = sm.state
                else {
                    unreachable!();
                };
                summary.stake = stake_tx.compute_txid();
                let fields = StakeFunctor {
                    unstaking_intent: [()],
                    unstaking: [(), ()],
                };
                sm.state = StakeState::UnstakingSigned {
                    last_block_height,
                    stake_data,
                    summary,
                    agg_nonces: fields.map(|_| generate_agg_nonce()).boxed(),
                    signatures: fields.map(|_| generate_signature()).boxed(),
                };
            }
            registry.insert_stake(sm).unwrap();
        }
        let skipped = DrtBuilder::aligned(&table, &registry.cfg().deposit).build();
        let skipped_outpoint = OutPoint::new(skipped.compute_txid(), DRT_OUTPUT_INDEX as u32);
        let admitted = DrtBuilder::aligned(&table, &registry.cfg().deposit).build();
        let admitted_outpoint = OutPoint::new(admitted.compute_txid(), DRT_OUTPUT_INDEX as u32);
        let mut block = generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1);
        block.txdata.extend([skipped, stake_tx, admitted]);
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-drt-readiness-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let batch = process_block(&bitcoin_client, &mut registry, &table, &event)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &registry)
            .await
            .unwrap();
        let duties = batch.duties;
        assert_eq!(duties.len(), 2);
        assert_eq!(registry.num_deposits(), 2);
        assert_eq!(
            registry
                .get_deposit(&0)
                .unwrap()
                .context()
                .deposit_request_outpoint(),
            skipped_outpoint
        );
        assert_eq!(
            registry
                .get_deposit(&1)
                .unwrap()
                .context()
                .deposit_request_outpoint(),
            admitted_outpoint
        );

        let mut restored = persister
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        assert_eq!(
            restored.earliest_processed_block_height(),
            Some(INITIAL_BLOCK_HEIGHT + 1)
        );
        assert_eq!(restored.num_deposits(), 2);
        assert_eq!(restored.get_deposit(&0), registry.get_deposit(&0));
        let membership = restored.get_operator_set().unwrap();
        let block_covenant = membership
            .covenant_at(membership.last_block_height())
            .unwrap();
        assert!(
            restored.covenant_readiness(&block_covenant).is_ok(),
            "restored stakes must keep the covenant ready"
        );
        let original = restored.get_deposit(&0).unwrap().clone();
        let batch = process_block(&bitcoin_client, &mut restored, &table, &event)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        let duties = batch.duties;
        assert!(duties.is_empty());
        assert_eq!(restored.num_deposits(), 2);
        assert_eq!(restored.get_deposit(&0), Some(&original));
        let mut recovered = persister
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        let ids = recovered.get_all_ids();
        let before = recovered.clone();
        let batch = process_block(&bitcoin_client, &mut recovered, &table, &event)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &recovered)
            .await
            .unwrap();
        let duties = batch.duties;
        assert!(duties.is_empty());
        for id in before.get_deposit_ids() {
            assert_eq!(recovered.get_deposit(&id), before.get_deposit(&id));
        }
        for id in before.get_graph_ids() {
            assert_eq!(recovered.get_graph(&id), before.get_graph(&id));
        }
        assert_eq!(recovered.get_all_ids(), ids);
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[test]
    fn try_register_deposit_registers_dsm_for_aligned_drt() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut registry = test_populated_registry(0);
        confirm_all_stakes(&mut registry, &operator_table);

        let tx = DrtBuilder::aligned(&operator_table, &cfg).build();

        let mut applicator = Applicator::new(&mut registry, None);
        let duties = try_register_deposit(
            &cfg,
            &block_covenant_for(&operator_table),
            TEST_POV_IDX,
            &mut applicator,
            &tx,
            TEST_HEIGHT,
        )
        .unwrap();
        let _ = applicator.finish();

        assert_eq!(
            registry.num_deposits(),
            1,
            "aligned DRT must register exactly one DSM"
        );
        assert_eq!(
            registry.get_graph_ids().len(),
            N_TEST_OPERATORS,
            "one GraphSM per active operator is expected"
        );
        assert_eq!(
            duties.len(),
            1,
            "exactly one GenerateGraphData duty is emitted, for the POV operator only"
        );
        let UnifiedDuty::Graph(GraphDuty::GenerateGraphData {
            covenant: duty_covenant,
            operator_table: duty_operator_table,
            ..
        }) = &duties[0]
        else {
            panic!("expected GenerateGraphData duty, got {:?}", duties[0]);
        };
        assert_eq!(
            *duty_covenant,
            CovenantId::from_operator_table(&operator_table, INITIAL_BLOCK_HEIGHT).unwrap()
        );
        assert_eq!(
            duty_operator_table, &operator_table,
            "initial graph duty must carry the active operator-table snapshot"
        );
    }

    #[test]
    fn new_graphs_use_the_stake_amount_of_their_bound_stakes() {
        let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let cfg = test_deposit_sm_cfg();
        let mut startup = test_sm_config();
        let stake_amount = startup.stake.protocol_params.stake_amount;
        Arc::make_mut(&mut startup.graph)
            .game_graph_params
            .stake_amount = stake_amount + bitcoin::Amount::from_sat(1);
        let mut registry = SMRegistry::new(startup);
        confirm_all_stakes(&mut registry, &operator_table);

        let tx = DrtBuilder::aligned(&operator_table, &cfg).build();
        let mut applicator = Applicator::new(&mut registry, None);
        try_register_deposit(
            &cfg,
            &block_covenant_for(&operator_table),
            TEST_POV_IDX,
            &mut applicator,
            &tx,
            TEST_HEIGHT,
        )
        .unwrap();
        let _ = applicator.finish();

        assert_eq!(registry.get_graph_ids().len(), N_TEST_OPERATORS);
        for (_, gsm) in registry.graphs() {
            assert_eq!(gsm.cfg().game_graph_params.stake_amount, stake_amount);
        }
    }

    /// Returns the covenants finalized before and after `exited` leaves [`test_membership`].
    fn covenants_around_exit(exited: OperatorIdx) -> (BlockCovenant, BlockCovenant) {
        let mut membership = test_membership();
        let exit_height = INITIAL_BLOCK_HEIGHT + 1;
        membership
            .apply_block(
                exit_height,
                &[ConfirmedExit {
                    operator_idx: exited,
                    txid: generate_txid(),
                    tx_index: 1,
                    kind: ExitKind::Slash,
                }],
            )
            .unwrap();
        (
            membership.covenant_at(INITIAL_BLOCK_HEIGHT).unwrap(),
            membership.covenant_at(exit_height).unwrap(),
        )
    }

    fn register(
        registry: &mut SMRegistry,
        covenant: &BlockCovenant,
        tx: &Transaction,
    ) -> Vec<UnifiedDuty> {
        let cfg = registry.cfg().deposit.clone();
        let mut applicator = Applicator::new(registry, None);
        let duties = try_register_deposit(
            &cfg,
            covenant,
            TEST_POV_IDX,
            &mut applicator,
            tx,
            TEST_HEIGHT,
        )
        .unwrap();
        applicator.finish();
        duties
    }

    #[test]
    fn registration_validates_requests_against_the_block_final_covenant() {
        let exited = N_TEST_OPERATORS as OperatorIdx - 1;
        let (initial, successor) = covenants_around_exit(exited);
        let successor_table = successor
            .operator_table
            .clone()
            .with_pov(TEST_POV_IDX)
            .unwrap();
        let mut registry = test_empty_registry();
        confirm_all_stakes(&mut registry, &successor_table);
        let cfg = registry.cfg().deposit.clone();
        let stale = DrtBuilder::aligned(
            &initial
                .operator_table
                .clone()
                .with_pov(TEST_POV_IDX)
                .unwrap(),
            &cfg,
        )
        .build();
        let current = DrtBuilder::aligned(&successor_table, &cfg).build();

        register(&mut registry, &successor, &stale);
        assert_eq!(
            registry.num_deposits(),
            0,
            "A request for the pre-exit covenant must not be registered after the exit"
        );

        register(&mut registry, &successor, &current);
        let deposit = registry
            .get_deposit(&0)
            .expect("a request for the block-final covenant must be registered");
        assert_eq!(
            deposit.context().deposit_request_outpoint(),
            OutPoint::new(current.compute_txid(), DRT_OUTPUT_INDEX as u32),
            "The block-final request must receive the first index"
        );
        assert!(
            deposit
                .context()
                .operator_table()
                .has_same_membership(&successor.operator_table),
            "The deposit must retain the block-final covenant's membership"
        );
        assert_eq!(
            deposit.context().covenant(),
            successor.covenant,
            "The deposit must record the block-final covenant"
        );
    }

    /// Inserts a confirmed stake for `operator` in the signing set of `table`, with an unstaking
    /// image unique to that stake.
    fn insert_bound_stake(registry: &mut SMRegistry, operator: OperatorIdx, table: &OperatorTable) {
        let mut sm = make_confirmed_stake_sm(operator, table.clone(), generate_txid());
        if let StakeState::Confirmed { stake_data, .. } = &mut sm.state {
            stake_data.unstaking_image = sha256::Hash::hash(generate_txid().as_byte_array());
        }
        registry.insert_stake(sm).unwrap();
    }

    /// Asserts that each graph of `deposit_idx` belongs to a member of `covenant` and is bound
    /// to that member's own stake in `covenant`.
    fn assert_graphs_bound_to(
        registry: &SMRegistry,
        deposit_idx: DepositIdx,
        covenant: CovenantId,
        members: &BTreeSet<OperatorIdx>,
    ) {
        let graphs: Vec<_> = registry
            .graphs()
            .filter(|(idx, _)| idx.deposit == deposit_idx)
            .collect();
        assert_eq!(
            graphs
                .iter()
                .map(|(idx, _)| idx.operator)
                .collect::<BTreeSet<_>>(),
            *members,
            "deposit {deposit_idx} must have one graph per member of its covenant"
        );
        for (idx, graph) in graphs {
            let ctx = graph.context();
            let StakeState::Confirmed {
                stake_data,
                summary,
                ..
            } = registry
                .get_stake(&StakeKey::new(covenant, idx.operator))
                .expect("every member has a stake in the covenant")
                .state()
            else {
                panic!("fixture stakes are confirmed");
            };
            assert_eq!(
                ctx.covenant, covenant,
                "graph {idx} must belong to its deposit's covenant"
            );
            assert_eq!(
                ctx.stake_outpoint,
                OutPoint::new(summary.stake, StakeTx::STAKE_VOUT),
                "graph {idx} must be bound to its owner's stake in the same covenant"
            );
            assert_eq!(
                ctx.unstaking_image, stake_data.unstaking_image,
                "graph {idx} must carry the image of the same stake as its outpoint"
            );
        }
    }

    #[test]
    fn graphs_keep_their_own_covenants_stakes_across_an_exit() {
        let exited = N_TEST_OPERATORS as OperatorIdx - 1;
        let (initial, successor) = covenants_around_exit(exited);
        let initial_table = initial
            .operator_table
            .clone()
            .with_pov(TEST_POV_IDX)
            .unwrap();
        let successor_table = successor
            .operator_table
            .clone()
            .with_pov(TEST_POV_IDX)
            .unwrap();
        let mut registry = test_empty_registry();
        for table in [&initial_table, &successor_table] {
            for operator in table.operator_idxs() {
                insert_bound_stake(&mut registry, operator, table);
            }
        }
        let cfg = registry.cfg().deposit.clone();

        register(
            &mut registry,
            &initial,
            &DrtBuilder::aligned(&initial_table, &cfg).build(),
        );
        let historical: Vec<_> = registry
            .graphs()
            .map(|(_, graph)| graph.context().clone())
            .collect();
        registry.set_deposit_index_offset(1);
        register(
            &mut registry,
            &successor,
            &DrtBuilder::aligned(&successor_table, &cfg).build(),
        );

        assert_graphs_bound_to(
            &registry,
            0,
            initial.covenant,
            &initial_table.operator_idxs(),
        );
        assert_graphs_bound_to(
            &registry,
            1,
            successor.covenant,
            &successor_table.operator_idxs(),
        );
        assert_eq!(
            registry
                .graphs()
                .filter(|(idx, _)| idx.deposit == 0)
                .map(|(_, graph)| graph.context().clone())
                .collect::<Vec<_>>(),
            historical,
            "admitting a successor deposit must leave earlier graphs untouched"
        );
    }

    #[test]
    fn a_later_activation_of_the_same_signing_set_reuses_its_stakes() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let earlier = block_covenant_for(&table);
        let later = BlockCovenant {
            covenant: CovenantId {
                activation_height: INITIAL_BLOCK_HEIGHT + 100,
                ..earlier.covenant
            },
            operator_table: earlier.operator_table.clone(),
        };
        let mut registry = test_empty_registry();
        for operator in table.operator_idxs() {
            insert_bound_stake(&mut registry, operator, &table);
        }
        let cfg = registry.cfg().deposit.clone();

        register(
            &mut registry,
            &earlier,
            &DrtBuilder::aligned(&table, &cfg).build(),
        );
        registry.set_deposit_index_offset(1);
        register(
            &mut registry,
            &later,
            &DrtBuilder::aligned(&table, &cfg).build(),
        );

        assert_graphs_bound_to(&registry, 0, earlier.covenant, &table.operator_idxs());
        assert_graphs_bound_to(&registry, 1, later.covenant, &table.operator_idxs());
        for operator in table.operator_idxs() {
            let stake_outpoint = |deposit| {
                registry
                    .get_graph(&GraphIdx { deposit, operator })
                    .expect("graph registered")
                    .context()
                    .stake_outpoint
            };
            assert_eq!(
                stake_outpoint(0),
                stake_outpoint(1),
                "operator {operator}'s graphs at different activations of one signing set must share its stake"
            );
        }
    }

    #[test]
    fn registration_skips_covenants_without_the_local_operator() {
        let offset = 1200;
        let (initial, foreign) = covenants_around_exit(TEST_POV_IDX);
        let initial_table = initial
            .operator_table
            .clone()
            .with_pov(TEST_POV_IDX)
            .unwrap();
        let mut registry = SMRegistry::new(SMConfig {
            deposit_index_offset: offset,
            ..test_sm_config()
        });
        confirm_all_stakes(&mut registry, &initial_table);
        let cfg = registry.cfg().deposit.clone();
        let other_member = *foreign.operator_table.operator_idxs().first().unwrap();
        let foreign_request = DrtBuilder::aligned(
            &foreign
                .operator_table
                .clone()
                .with_pov(other_member)
                .unwrap(),
            &cfg,
        )
        .build();

        register(&mut registry, &foreign, &foreign_request);
        assert_eq!(
            registry.num_deposits(),
            0,
            "A request for a covenant without the local operator must not consume the offset"
        );

        let request = DrtBuilder::aligned(&initial_table, &cfg).build();
        register(&mut registry, &initial, &request);
        assert_eq!(
            registry.get_deposit_ids(),
            vec![offset],
            "The first request the local operator can process must receive the offset"
        );
    }

    #[test]
    fn registration_requires_membership_to_resolve_the_block_covenant() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let mut registry = test_empty_registry();
        confirm_all_stakes(&mut registry, &table);
        let mut block = generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1);
        block
            .txdata
            .push(DrtBuilder::aligned(&table, &registry.cfg().deposit).build());
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };

        let mut applicator = Applicator::new(&mut registry, None);
        process_deposit_graph_pass(&mut applicator, &table, true, &event).unwrap();
        applicator.finish();
        assert_eq!(
            registry.num_deposits(),
            0,
            "Without membership the block's covenant is unknown, so no request may be registered"
        );
    }

    #[test]
    fn a_ready_successor_admits_requests_in_its_exit_block() {
        let exited = N_TEST_OPERATORS as OperatorIdx - 1;
        let exit_height = INITIAL_BLOCK_HEIGHT + 1;
        let mut membership = test_membership();
        membership
            .apply_block(
                exit_height,
                &[ConfirmedExit {
                    operator_idx: exited,
                    txid: generate_txid(),
                    tx_index: 1,
                    kind: ExitKind::Slash,
                }],
            )
            .unwrap();
        let successor = membership.covenant_at(exit_height).unwrap();
        let successor_table = successor
            .operator_table
            .clone()
            .with_pov(TEST_POV_IDX)
            .unwrap();
        let mut registry = test_empty_registry();
        registry.insert_operator_set(membership).unwrap();
        for operator in successor_table.operator_idxs() {
            insert_bound_stake(&mut registry, operator, &successor_table);
        }
        let request = DrtBuilder::aligned(&successor_table, &registry.cfg().deposit).build();
        let mut block = generate_block_with_height(exit_height);
        block.txdata.push(request.clone());
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };

        let mut applicator = Applicator::new(&mut registry, None);
        process_deposit_graph_pass(&mut applicator, &successor_table, true, &event).unwrap();
        applicator.finish();

        let deposit = registry
            .get_deposit(&registry.cfg().deposit_index_offset)
            .expect("a request for the ready successor must be admitted in its exit block");
        assert_eq!(
            deposit.context().deposit_request_outpoint().txid,
            request.compute_txid(),
            "The successor's request must receive the configured offset"
        );
        assert_eq!(
            deposit.context().covenant(),
            successor.covenant,
            "The deposit must record the successor covenant"
        );
    }

    /// Inserts `operator`'s signed stake in the signing set of `table` and returns the transaction
    /// that confirms it.
    fn insert_signed_stake(
        registry: &mut SMRegistry,
        operator: OperatorIdx,
        table: &OperatorTable,
    ) -> Transaction {
        let stake_tx = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        let mut sm = make_confirmed_stake_sm(operator, table.clone(), generate_txid());
        let StakeState::Confirmed {
            last_block_height,
            mut stake_data,
            mut summary,
            ..
        } = sm.state
        else {
            unreachable!("fixture stakes are confirmed");
        };
        stake_data.unstaking_image = sha256::Hash::hash(generate_txid().as_byte_array());
        summary.stake = stake_tx.compute_txid();
        let fields = StakeFunctor {
            unstaking_intent: [()],
            unstaking: [(), ()],
        };
        sm.state = StakeState::UnstakingSigned {
            last_block_height,
            stake_data,
            summary,
            agg_nonces: fields.map(|_| generate_agg_nonce()).boxed(),
            signatures: fields.map(|_| generate_signature()).boxed(),
        };
        registry.insert_stake(sm).unwrap();
        stake_tx
    }

    /// Returns each registered request outpoint with its index and recorded covenant.
    fn admissions(registry: &SMRegistry) -> Vec<(OutPoint, DepositIdx, CovenantId)> {
        registry
            .deposits()
            .map(|(&idx, sm)| {
                (
                    sm.context().deposit_request_outpoint(),
                    idx,
                    sm.context().covenant(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn activation_block_admits_requests_around_the_final_stake_across_restarts() {
        let bitcoin_client = unavailable_bitcoin_client();
        let activation = INITIAL_BLOCK_HEIGHT + 1;
        let removed = N_TEST_OPERATORS as OperatorIdx - 1;
        let membership = OperatorSetSM::new(
            INITIAL_BLOCK_HEIGHT,
            test_membership().registrations().clone(),
            vec![MembershipUpdate {
                activation_height: activation,
                additions: BTreeSet::new(),
                removals: BTreeSet::from([removed]),
            }],
        )
        .unwrap();
        let initial_table = membership
            .current_operator_table()
            .unwrap()
            .with_pov(TEST_POV_IDX)
            .unwrap();
        let mut projected = membership.clone();
        projected.apply_block(activation, &[]).unwrap();
        let successor = projected.covenant_at(activation).unwrap();
        let successor_table = successor
            .operator_table
            .clone()
            .with_pov(TEST_POV_IDX)
            .unwrap();

        let mut initial = test_empty_registry();
        initial.insert_operator_set(membership).unwrap();
        let historical_idx = 40;
        let historical = insert_deposit_activated_at(&mut initial, historical_idx, 1);
        let final_stake = insert_signed_stake(&mut initial, TEST_POV_IDX, &successor_table);
        for operator in successor_table.operator_idxs() {
            if operator != TEST_POV_IDX {
                insert_bound_stake(&mut initial, operator, &successor_table);
            }
        }
        let cfg = initial.cfg().deposit.clone();
        let before = DrtBuilder::aligned(&successor_table, &cfg).build();
        let stale = DrtBuilder::aligned(&initial_table, &cfg).build();
        let after = DrtBuilder::aligned(&successor_table, &cfg).build();
        let mut block = generate_block_with_height(activation);
        block
            .txdata
            .extend([before.clone(), final_stake, stale, after.clone()]);
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };
        let offset = initial.cfg().deposit_index_offset;
        let outpoint = |tx: &Transaction| OutPoint::new(tx.compute_txid(), DRT_OUTPUT_INDEX as u32);
        let expected = vec![
            (outpoint(&before), offset, successor.covenant),
            (outpoint(&after), offset + 1, successor.covenant),
            (OutPoint::default(), historical_idx, historical),
        ];

        let mut uninterrupted = initial.clone();
        let batch = process_block(
            &bitcoin_client,
            &mut uninterrupted,
            &successor_table,
            &event,
        )
        .await
        .unwrap();
        assert_eq!(
            admissions(&uninterrupted),
            expected,
            "Requests on either side of the final stake must be admitted to the block-final \
             covenant in order, the stale request rejected, and the historical index ignored"
        );

        // Production commits a prefix of these batches; recovery must converge from every one.
        let batches = batch.tracker.into_batches();
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-activation-admission-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        for committed in 0..=batches.len() {
            for id in initial.get_all_ids() {
                persister
                    .persist_batch(BTreeSet::from([id]), &initial)
                    .await
                    .unwrap();
            }
            for batch in &batches[..committed] {
                persister
                    .persist_batch(batch.clone(), &uninterrupted)
                    .await
                    .unwrap();
            }

            let mut restored = persister
                .recover_registry(initial.cfg().clone())
                .await
                .unwrap();
            let start_height = restored.earliest_processed_block_height().unwrap();
            for height in start_height..=activation {
                let replay = if height == activation {
                    event.clone()
                } else {
                    BlockEvent {
                        block: generate_block_with_height(height),
                        status: BlockStatus::Buried,
                    }
                };
                let batch =
                    process_block(&bitcoin_client, &mut restored, &successor_table, &replay)
                        .await
                        .unwrap();
                persister
                    .persist_batches(batch.tracker, &restored)
                    .await
                    .unwrap();
            }

            let recovered = persister
                .recover_registry(initial.cfg().clone())
                .await
                .unwrap();
            assert_eq!(
                admissions(&recovered),
                expected,
                "Recovery after {committed} of {} committed batches must admit the same \
                 requests under the same indices",
                batches.len()
            );
            for deposit in [offset, offset + 1] {
                db.delete_deposit_cascade(deposit).await.unwrap();
            }
        }
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn index_collision_halts_block_processing_until_the_offset_is_raised() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut initial = test_empty_registry();
        insert_test_membership(&mut initial, INITIAL_BLOCK_HEIGHT);
        confirm_all_stakes(&mut initial, &table);
        let offset = initial.cfg().deposit_index_offset;
        insert_deposit_activated_at(&mut initial, offset, 1);
        let request = DrtBuilder::aligned(&table, &initial.cfg().deposit).build();
        let mut block = generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1);
        block.txdata.push(request.clone());
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-index-collision-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let persister = Persister::new(Arc::new(client));
        for id in initial.get_all_ids() {
            persister
                .persist_batch(BTreeSet::from([id]), &initial)
                .await
                .unwrap();
        }

        for attempt in ["first processing", "recovery with the same offset"] {
            let mut restored = persister
                .recover_registry(initial.cfg().clone())
                .await
                .unwrap();
            let result = process_block(&bitcoin_client, &mut restored, &table, &event).await;
            assert!(
                matches!(
                    result,
                    Err(PipelineError::Process(ProcessError::DepositIndexCollision(
                        _
                    )))
                ),
                "{attempt} must halt on the collision instead of skipping the request"
            );
        }

        let raised = offset + 100;
        let mut restored = persister
            .recover_registry(SMConfig {
                deposit_index_offset: raised,
                ..initial.cfg().clone()
            })
            .await
            .unwrap();
        let batch = process_block(&bitcoin_client, &mut restored, &table, &event)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        assert_eq!(
            restored
                .get_deposit(&raised)
                .map(|sm| sm.context().deposit_request_outpoint()),
            Some(OutPoint::new(
                request.compute_txid(),
                DRT_OUTPUT_INDEX as u32
            )),
            "Recovery with a raised offset must admit the request under that offset"
        );
        drop(persister);
        drop(guard);
    }

    /// Builds a covenant member that registers deposits from `offset` when it has none.
    fn seeded_member(
        local_operator: OperatorIdx,
        offset: DepositIdx,
    ) -> (SMRegistry, OperatorTable) {
        let table = test_membership()
            .current_operator_table()
            .unwrap()
            .with_pov(local_operator)
            .unwrap();
        let mut registry = SMRegistry::new(SMConfig {
            deposit_index_offset: offset,
            ..test_sm_config()
        });
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT);
        confirm_all_stakes(&mut registry, &table);
        (registry, table)
    }

    /// Returns each registered request outpoint with its index and covenant membership.
    fn registered_mapping(
        registry: &SMRegistry,
    ) -> Vec<(OutPoint, DepositIdx, PublicOperatorTable)> {
        registry
            .deposits()
            .map(|(&idx, sm)| {
                (
                    sm.context().deposit_request_outpoint(),
                    idx,
                    sm.context().operator_table().clone().into_public(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn seeded_joiner_and_participant_assign_identical_indices() {
        let bitcoin_client = unavailable_bitcoin_client();
        let history = 3;
        let joiner_operator = N_TEST_OPERATORS as OperatorIdx - 1;
        let (mut participant, participant_table) = seeded_member(TEST_POV_IDX, history);
        for idx in 0..history {
            insert_deposit_with_graphs(&mut participant, idx);
        }
        let (mut joiner, joiner_table) = seeded_member(joiner_operator, history);

        let mut block = generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1);
        for _ in 0..2 {
            block
                .txdata
                .push(DrtBuilder::aligned(&participant_table, &participant.cfg().deposit).build());
        }
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };

        process_block(
            &bitcoin_client,
            &mut participant,
            &participant_table,
            &event,
        )
        .await
        .unwrap();
        process_block(&bitcoin_client, &mut joiner, &joiner_table, &event)
            .await
            .unwrap();
        let shared: Vec<_> = registered_mapping(&participant)
            .into_iter()
            .filter(|(_, idx, _)| *idx >= history)
            .collect();
        assert_eq!(
            shared.iter().map(|(_, idx, _)| *idx).collect::<Vec<_>>(),
            vec![history, history + 1],
            "Both requests in the block must receive consecutive indices after the participant's history"
        );
        assert_eq!(
            registered_mapping(&joiner),
            shared,
            "A correctly seeded joiner must assign the participant's outpoint, index, and covenant"
        );

        process_block(&bitcoin_client, &mut joiner, &joiner_table, &event)
            .await
            .unwrap();
        assert_eq!(
            registered_mapping(&joiner),
            shared,
            "Replaying the block must not register the requests again or renumber them"
        );
    }

    #[tokio::test]
    async fn wrong_offset_makes_a_joiner_disagree_with_peers() {
        let bitcoin_client = unavailable_bitcoin_client();
        let history = 3;
        let joiner_operator = N_TEST_OPERATORS as OperatorIdx - 1;
        let (mut participant, participant_table) = seeded_member(TEST_POV_IDX, history);
        for idx in 0..history {
            insert_deposit_with_graphs(&mut participant, idx);
        }
        let (mut joiner, joiner_table) = seeded_member(joiner_operator, history + 1);

        let mut block = generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1);
        block
            .txdata
            .push(DrtBuilder::aligned(&participant_table, &participant.cfg().deposit).build());
        let event = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };

        process_block(
            &bitcoin_client,
            &mut participant,
            &participant_table,
            &event,
        )
        .await
        .unwrap();
        process_block(&bitcoin_client, &mut joiner, &joiner_table, &event)
            .await
            .unwrap();
        assert_eq!(
            participant.get_deposit_ids().last(),
            Some(&history),
            "The participant must index the request after its history"
        );
        assert_eq!(
            joiner.get_deposit_ids(),
            vec![history + 1],
            "A joiner seeded with the wrong offset must keep that index rather than correct it"
        );
    }
}

#[cfg(test)]
mod covenant_routing_tests {
    use strata_bridge_sm::stake::context::StakeSMCtx;
    use strata_bridge_test_utils::bitcoin::{generate_spending_tx, generate_txid};
    use strata_bridge_tx_graph::transactions::stake::StakeTx;

    use super::*;
    use crate::testing::{
        N_TEST_OPERATORS, TEST_POV_IDX, make_confirmed_stake_sm, test_empty_registry,
        test_extended_operator_table, test_operator_table,
    };

    #[test]
    fn source_outpoint_routes_only_its_historical_stake() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let historical = make_confirmed_stake_sm(TEST_POV_IDX, table.clone(), generate_txid());
        let old_key = historical.context().stake_key();
        let mut successor = make_confirmed_stake_sm(TEST_POV_IDX, table.clone(), generate_txid());
        successor.context =
            StakeSMCtx::new(TEST_POV_IDX, test_extended_operator_table(TEST_POV_IDX));
        let new_key = successor.context().stake_key();
        let source = OutPoint::new(
            historical.state().stake_txid().unwrap(),
            StakeTx::STAKE_VOUT,
        );
        let mut registry = test_empty_registry();
        registry.insert_stake(historical).unwrap();
        registry.insert_stake(successor.clone()).unwrap();
        assert_eq!(registry.resolve_stake_outpoint(&source), Some(old_key));
        let tx = generate_spending_tx(source, &[]);
        let events = classify_stake_tx(&registry, &tx, 201);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, SMId::Stake(old_key));
        for (key, event) in events {
            registry.process_event(&key, event).unwrap();
        }
        assert!(registry.get_stake(&old_key).unwrap().state().is_slashed());
        assert_eq!(registry.get_stake(&new_key), Some(&successor));
        assert_eq!(registry.resolve_stake_outpoint(&source), Some(old_key));
        assert!(registry.resolve_stake_outpoint(&OutPoint::null()).is_none());
    }

    #[test]
    fn duplicate_source_outpoints_are_not_routed_to_multiple_covenants() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let first = make_confirmed_stake_sm(TEST_POV_IDX, table.clone(), generate_txid());
        let source = OutPoint::new(first.state().stake_txid().unwrap(), StakeTx::STAKE_VOUT);
        let mut second = first.clone();
        second.context = StakeSMCtx::new(TEST_POV_IDX, test_extended_operator_table(TEST_POV_IDX));
        let mut registry = test_empty_registry();
        registry.insert_stake(first).unwrap();
        registry.insert_stake(second).unwrap();
        assert!(registry.resolve_stake_outpoint(&source).is_none());
        let tx = generate_spending_tx(source, &[]);
        assert!(classify_stake_tx(&registry, &tx, 201).is_empty());
    }
}
