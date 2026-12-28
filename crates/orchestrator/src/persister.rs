//! Contains functionality related to persisting data to disk for crash recovery.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Instant,
};

use strata_asm_bridge_types::SafeHarborAddress;
use strata_bridge_db::{fdb::client::FdbClient, traits::BridgeDb, types::WriteBatch};
use strata_bridge_sm::graph::config::GraphSMCfg;
use thiserror::Error;
use tracing::{error, info};

use crate::{
    observability,
    sm_registry::{RegistryInsertError, SMConfig, SMRegistry},
    sm_types::SMId,
};

/// An internal ID for tracking persistence batches.
type GroupId = usize;

/// Tracks which state machines must be persisted together based on signal causality.
#[derive(Debug, Clone, Default)]
pub struct PersistenceTracker {
    /// The next group ID to use for a new batch of persistence operations.
    next_group_id: GroupId,

    /// A mapping from group IDs to the set of state machine IDs that are being persisted in that
    /// batch.
    groups: HashMap<GroupId, BTreeSet<SMId>>,

    /// A mapping from state machine IDs to the group ID of the batch that is currently persisting
    /// that state machine.
    membership: HashMap<SMId, GroupId>,
}

impl PersistenceTracker {
    /// Creates a new empty persistence tracker.
    pub fn new() -> Self {
        Self {
            next_group_id: 0,
            groups: HashMap::new(),
            membership: HashMap::new(),
        }
    }

    /// Assign a state machine to a new group (called for each initial target).
    ///
    /// If the SM was already recorded, this is a no-op.
    pub fn record(&mut self, sm_id: SMId) {
        if self.membership.contains_key(&sm_id) {
            return;
        }

        let group_id = self.next_group_id;
        self.next_group_id += 1;

        self.groups.entry(group_id).or_default().insert(sm_id);
        self.membership.insert(sm_id, group_id);
    }

    /// Record that `source` produced a signal that reached `target`.
    ///
    /// Target joins `source`'s group, and if `target` was already in a different group, the two
    /// groups are merged.
    pub fn link(&mut self, source: SMId, target: SMId) {
        let source_group_id = match self.membership.get(&source) {
            Some(group_id) => *group_id,
            None => {
                // If the source is not recorded, we record it in a new group.
                self.record(source);
                self.membership[&source] // panic-safe because we just recorded it above
            }
        };

        let target_group_id = match self.membership.get(&target) {
            Some(group_id) => *group_id,
            None => {
                // If the target is not recorded, we record it in the source's group.
                self.groups
                    .entry(source_group_id)
                    .or_default()
                    .insert(target);
                self.membership.insert(target, source_group_id);
                return;
            }
        };

        if source_group_id == target_group_id {
            return;
        }

        // Merge the two groups by moving all members of the target group to the source group.
        let target_members = self.groups.remove(&target_group_id).unwrap_or_default();
        for member in target_members {
            self.groups
                .entry(source_group_id)
                .or_default()
                .insert(member);
            self.membership.insert(member, source_group_id);
        }
    }

    /// Consume the tracker and return independent persistence batches in unspecified order.
    pub fn into_batches(self) -> Vec<BTreeSet<SMId>> {
        let mut batches: Vec<_> = self.groups.into_values().collect();
        // Persist membership and stakes before deposit/graph state. Keep registrations in
        // index order so replay cannot allocate a missing request after a later persisted index.
        batches.sort_unstable_by_key(|batch| {
            let is_gate = batch
                .iter()
                .any(|id| matches!(id, SMId::OperatorSet | SMId::Stake(_)));
            let deposit_index = batch.iter().find_map(|id| match id {
                SMId::Deposit(index) => Some(*index),
                _ => None,
            });
            (!is_gate, deposit_index)
        });
        batches
    }
}

/// Persister is responsible for persisting state machine states to disk and recovering them during
/// startup.
#[derive(Debug, Clone)]
pub struct Persister {
    db: Arc<FdbClient>,
    #[cfg(test)]
    remaining_batches: Option<Arc<AtomicUsize>>,
}

impl Persister {
    /// Creates a new persister with the given database instance.
    pub const fn new(db: Arc<FdbClient>) -> Self {
        Self {
            db,
            #[cfg(test)]
            remaining_batches: None,
        }
    }

    /// Allows `count` batch-write attempts before injecting a persistence error.
    #[cfg(test)]
    pub(crate) fn fail_after_batches(&mut self, count: usize) {
        self.remaining_batches = Some(Arc::new(AtomicUsize::new(count)));
    }

    /// Persists each tracked causal group, stopping if any group fails to commit.
    pub async fn persist_batches(
        &self,
        tracker: PersistenceTracker,
        registry: &SMRegistry,
    ) -> Result<(), PersistError> {
        let batches = tracker.into_batches();
        info!(count = %batches.len(), "persisting updated state machines batches");
        for batch in batches {
            self.persist_batch(batch, registry).await?;
        }
        Ok(())
    }

    /// Persists the state of the given state machines to disk as a single atomic batch.
    pub async fn persist_batch(
        &self,
        batch: BTreeSet<SMId>,
        sm_registry: &SMRegistry,
    ) -> Result<(), PersistError> {
        #[cfg(test)]
        if let Some(remaining) = &self.remaining_batches
            && remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_err()
        {
            return Err(PersistError::InjectedFailure);
        }
        let started = Instant::now();
        let batch_size = batch.len();
        let write_batch = match build_write_batch(batch, sm_registry) {
            Ok(write_batch) => write_batch,
            Err(error) => {
                observability::record_persistence(
                    "error",
                    observability::persist_error_class(&error),
                    started.elapsed(),
                );
                error!(%error, batch_size, "failed to build state-machine persistence batch");
                return Err(error);
            }
        };

        match self.db.persist_batch(&write_batch).await {
            Ok(()) => {
                observability::record_persistence("success", "none", started.elapsed());
                Ok(())
            }
            Err(source) => {
                let error = PersistError::DbErr(source);
                observability::record_persistence(
                    "error",
                    observability::persist_error_class(&error),
                    started.elapsed(),
                );
                error!(%error, batch_size, "failed to persist state-machine batch");
                Err(error)
            }
        }
    }

    /// Persists the frozen safe-harbour `address` to disk so the activation latch survives a
    /// restart without re-consulting the (non-final) ASM tip.
    pub async fn persist_safe_harbour(
        &self,
        address: &SafeHarborAddress,
    ) -> Result<(), PersistError> {
        self.db
            .set_safe_harbour(address.clone())
            .await
            .map_err(PersistError::DbErr)
    }

    /// Build the entire registry using the most recently persisted state from disk.
    ///
    /// Also recovers the safe-harbour latch: if a frozen address was persisted before the
    /// restart, the registry is re-latched from it so the node stays in safe-harbour mode.
    pub async fn recover_registry(&self, config: SMConfig) -> Result<SMRegistry, PersistError> {
        // TODO: <https://alpenlabs.atlassian.net/browse/STR-4458>
        // Migrate existing stakes, graphs, and reservations before recovery, preserving funding
        // identity so the upgrade never requires replacement stake.
        let persisted = self
            .db
            .get_persisted_state()
            .await
            .map_err(PersistError::DbErr)?;
        let live_graph_cfg = config.graph.clone();
        let mut registry = SMRegistry::new(config);

        for (deposit_idx, deposit_sm) in persisted.deposits {
            registry.insert_deposit(deposit_idx, deposit_sm)?;
        }
        for (graph_idx, mut graph_sm) in persisted.graphs {
            graph_sm.cfg = with_local_proof_cfg(&graph_sm.cfg, &live_graph_cfg);
            registry.insert_graph(graph_idx, graph_sm)?;
        }
        for (stake_key, stake_sm) in persisted.stakes {
            if stake_key != stake_sm.context().stake_key() {
                return Err(PersistError::StakeIdentityMismatch);
            }
            registry.insert_stake(stake_sm)?;
        }
        if let Some(operator_set) = persisted.operator_set {
            registry.insert_operator_set(operator_set)?;
        }
        if let Some(address) = persisted.safe_harbour {
            registry.activate_safe_harbour(address);
        }

        Ok(registry)
    }
}

/// Returns `stored` with its operator-local proof pacing fields taken from `live`.
fn with_local_proof_cfg(stored: &GraphSMCfg, live: &GraphSMCfg) -> Arc<GraphSMCfg> {
    Arc::new(GraphSMCfg {
        proof_delay_blocks: live.proof_delay_blocks,
        proof_retry_blocks: live.proof_retry_blocks,
        counterproof_delay_blocks: live.counterproof_delay_blocks,
        ..stored.clone()
    })
}

/// Error type for problems arising during persistence operations.
#[derive(Debug, Error)]
pub enum PersistError {
    /// An injected persistence failure.
    #[cfg(test)]
    #[error("injected persistence failure")]
    InjectedFailure,

    /// Error indicating a failure to persist a batch of state machines to disk.
    #[error("persistence error: {0:?}")]
    DbErr(<FdbClient as BridgeDb>::Error),

    /// Error indicating duplicate or invalid registry state during recovery.
    #[error("registry invariant violation: {0}")]
    RegistryInvariant(#[from] RegistryInsertError),

    /// The stored row key conflicts with its stake context.
    #[error("stored stake key does not match its context")]
    StakeIdentityMismatch,
    /// A tracked state machine was absent when its atomic write batch was constructed.
    #[error("state machine {0} is missing from the registry during persistence")]
    MissingStateMachine(SMId),
}

fn build_write_batch(
    batch: BTreeSet<SMId>,
    sm_registry: &SMRegistry,
) -> Result<WriteBatch, PersistError> {
    let mut write_batch = WriteBatch::new();

    for sm_id in batch {
        match sm_id {
            SMId::OperatorSet => {
                let operator_set = sm_registry
                    .get_operator_set()
                    .ok_or(PersistError::MissingStateMachine(sm_id))?;
                write_batch.set_operator_set(operator_set.clone());
            }
            SMId::Deposit(deposit_idx) => {
                let deposit_sm = sm_registry
                    .get_deposit(&deposit_idx)
                    .ok_or(PersistError::MissingStateMachine(sm_id))?;
                write_batch.add_deposit(deposit_sm.clone());
            }
            SMId::Graph(graph_idx) => {
                let graph_sm = sm_registry
                    .get_graph(&graph_idx)
                    .ok_or(PersistError::MissingStateMachine(sm_id))?;
                write_batch.add_graph(graph_sm.clone());
            }
            SMId::Stake(operator_idx) => {
                let stake_sm = sm_registry
                    .get_stake(&operator_idx)
                    .ok_or(PersistError::MissingStateMachine(sm_id))?;
                write_batch.add_stake(stake_sm.clone());
            }
        }
    }

    Ok(write_batch)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use strata_bridge_primitives::types::GraphIdx;

    use super::*;
    use crate::testing::{test_empty_registry, test_stake_key};

    fn deposit(idx: u32) -> SMId {
        SMId::Deposit(idx)
    }

    fn graph(deposit: u32, operator: u32) -> SMId {
        SMId::Graph(GraphIdx { deposit, operator })
    }

    /// Helper: collect all SM IDs from all batches into a single sorted set.
    fn all_ids(batches: &[BTreeSet<SMId>]) -> BTreeSet<SMId> {
        batches.iter().flat_map(|b| b.iter().copied()).collect()
    }

    #[test]
    fn record_creates_singleton_group() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert!(batches[0].contains(&deposit(0)));
    }

    #[test]
    fn building_batch_fails_if_tracked_state_machine_is_missing() {
        let registry = test_empty_registry();
        let missing_id = deposit(99);
        let batch = BTreeSet::from([missing_id]);

        let result = build_write_batch(batch, &registry);
        let Err(error) = result else {
            panic!("missing state machine must fail the entire persistence batch");
        };

        assert!(matches!(
            error,
            PersistError::MissingStateMachine(id) if id == missing_id
        ));
    }

    #[test]
    fn record_multiple_creates_separate_groups() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));
        tracker.record(deposit(1));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 2);
    }

    #[test]
    fn record_duplicate_is_noop() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));
        tracker.record(deposit(0));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
    }

    #[test]
    fn link_merges_two_groups() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));
        tracker.record(deposit(1));
        tracker.link(deposit(0), deposit(1));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert!(batches[0].contains(&deposit(0)));
        assert!(batches[0].contains(&deposit(1)));
    }

    #[test]
    fn link_unrecorded_source_auto_records() {
        let mut tracker = PersistenceTracker::new();
        // Neither A nor B recorded yet.
        tracker.link(deposit(0), deposit(1));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert!(batches[0].contains(&deposit(0)));
        assert!(batches[0].contains(&deposit(1)));
    }

    #[test]
    fn link_unrecorded_target_joins_source_group() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));
        tracker.link(deposit(0), deposit(1));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert!(batches[0].contains(&deposit(0)));
        assert!(batches[0].contains(&deposit(1)));
    }

    #[test]
    fn link_same_group_is_noop() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));
        tracker.record(deposit(1));
        tracker.link(deposit(0), deposit(1));
        // Linking again within the same group should not duplicate.
        tracker.link(deposit(0), deposit(1));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 2);
    }

    #[test]
    fn link_transitive_merge() {
        let mut tracker = PersistenceTracker::new();
        tracker.record(deposit(0));
        tracker.record(deposit(1));
        tracker.record(deposit(2));

        tracker.link(deposit(0), deposit(1));
        tracker.link(deposit(1), deposit(2));

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 3);
    }

    #[test]
    fn link_mixed_sm_types() {
        let mut tracker = PersistenceTracker::new();
        let d = deposit(0);
        let g = graph(0, 1);

        tracker.record(d);
        tracker.record(g);
        tracker.link(d, g);

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 1);
        assert!(batches[0].contains(&d));
        assert!(batches[0].contains(&g));
    }

    #[test]
    fn into_batches_empty_returns_empty() {
        let tracker = PersistenceTracker::new();
        let batches = tracker.into_batches();
        assert!(batches.is_empty());
    }

    #[test]
    fn membership_and_stakes_commit_before_deposits_and_graphs() {
        let mut tracker = PersistenceTracker::new();
        let initialized_stake = SMId::Stake(test_stake_key(0));
        let historical_stake = SMId::Stake(test_stake_key(1));
        tracker.link(deposit(2), graph(2, 0));
        tracker.record(graph(0, 0));
        tracker.record(historical_stake);
        tracker.link(deposit(1), graph(1, 0));
        tracker.link(SMId::OperatorSet, initialized_stake);

        let batches = tracker.into_batches();
        assert_eq!(batches.len(), 5);
        assert_eq!(
            all_ids(&batches[..2]),
            BTreeSet::from([SMId::OperatorSet, initialized_stake, historical_stake])
        );
        assert!(batches[..2].contains(&BTreeSet::from([SMId::OperatorSet, initialized_stake])));
        assert_eq!(batches[2], BTreeSet::from([graph(0, 0)]));
        assert_eq!(batches[3], BTreeSet::from([deposit(1), graph(1, 0)]));
        assert_eq!(batches[4], BTreeSet::from([deposit(2), graph(2, 0)]));
    }

    #[test]
    fn into_batches_preserves_all_sms() {
        let mut tracker = PersistenceTracker::new();
        let ids = vec![deposit(0), deposit(1), graph(0, 0), graph(1, 0)];
        for &id in &ids {
            tracker.record(id);
        }
        // Link some together.
        tracker.link(deposit(0), graph(0, 0));

        let batches = tracker.into_batches();
        let collected = all_ids(&batches);
        let expected: BTreeSet<SMId> = ids.into_iter().collect();
        assert_eq!(collected, expected);
    }
}

#[cfg(test)]
mod covenant_storage_tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use btc_tracker::event::{BlockEvent, BlockStatus};
    use strata_bridge_db::fdb::cfg::Config;
    use strata_bridge_exec::sidecar_hook::{DepositParticipationRequest, ParticipationRequests};
    use strata_bridge_primitives::types::BitcoinBlockHeight;
    use strata_bridge_sm::{
        deposit::{duties::DepositDuty, state::DepositState},
        graph::state::GraphState,
        operator_set::OperatorSetEvent,
        stake::{context::StakeSMCtx, machine::StakeSM},
    };
    use strata_bridge_test_utils::bitcoin::generate_block_with_height;

    use super::*;
    use crate::{
        applicator::{Applicator, BatchOutput},
        events_classifier::onchain::process_deposit_graph_pass,
        events_mux::UnifiedEvent,
        sm_registry::{IgnoredEventReason, ProcessOutcome},
        sm_types::UnifiedDuty,
        testing::{
            INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_POV_IDX, apply_offchain_event,
            insert_deposit_with_graphs, test_empty_registry, test_extended_operator_table,
            test_fdb_config, test_operator_set_sm, test_operator_table, test_populated_registry,
            test_safe_harbour_address, test_sm_config, test_stake_sm_cfg,
        },
    };

    /// A deposit that waits for its participation decision survives a restart with its graphs. If
    /// the restarted node has no sidecar hook any more, the next new block accepts the deposit, and
    /// it is persisted together with every released graph.
    #[tokio::test]
    async fn a_waiting_deposit_recovers_and_is_accepted_after_the_hook_is_removed() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-participation-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());

        let mut registry = SMRegistry::new(SMConfig {
            sidecar_hook_enabled: true,
            ..test_sm_config()
        });
        insert_deposit_with_graphs(&mut registry, 7);
        let ids = registry.get_all_ids().into_iter().collect();
        persister.persist_batch(ids, &registry).await.unwrap();

        let mut recovered = persister.recover_registry(test_sm_config()).await.unwrap();
        assert_eq!(recovered.get_deposit(&7), registry.get_deposit(&7));
        assert!(matches!(
            recovered.get_deposit(&7).unwrap().state(),
            DepositState::Registered { .. }
        ));
        assert!(recovered.graphs().eq(registry.graphs()));
        assert_eq!(recovered.last_deposit_idx(), Some(7));

        let batch = answer_after_next_block(&mut recovered).await;
        assert_eq!(batch.tracker.clone().into_batches().len(), 1);
        persister
            .persist_batches(batch.tracker, &recovered)
            .await
            .unwrap();

        let after_decision = persister.recover_registry(test_sm_config()).await.unwrap();
        assert!(matches!(
            after_decision.get_deposit(&7).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        assert_eq!(after_decision.get_graph_ids().len(), N_TEST_OPERATORS);
        assert!(after_decision.graphs().eq(recovered.graphs()));
        drop(persister);
        drop(db);
        drop(guard);
    }

    /// Runs the first retry tick and then the next new block after a restart without a sidecar
    /// hook, answers the one participation request, which the block emits, and applies the
    /// answer.
    async fn answer_after_next_block(registry: &mut SMRegistry) -> BatchOutput {
        let tick = apply_offchain_event(registry, &UnifiedEvent::RetryTick);
        assert!(!asks_for_participation(&tick), "{:?}", tick.duties);

        let block = apply_new_block(registry, INITIAL_BLOCK_HEIGHT + 1);
        let [
            UnifiedDuty::Deposit(DepositDuty::RequestParticipation {
                deposit_idx,
                covenant,
                deposit_request_outpoint,
                amount,
            }),
        ] = block.duties.as_slice()
        else {
            panic!("expected one participation request, got {:?}", block.duties);
        };
        let request = DepositParticipationRequest {
            deposit_idx: *deposit_idx,
            covenant: *covenant,
            deposit_request_outpoint: *deposit_request_outpoint,
            amount: *amount,
        };
        let (requests, mut answers) = ParticipationRequests::new();
        requests.ask(None, &request, Duration::ZERO).await;
        let answer = answers.try_recv().expect("no hook answers at once");
        apply_offchain_event(registry, &UnifiedEvent::ParticipationDecided(answer))
    }

    /// Applies an empty block at `height` to every deposit and graph.
    fn apply_new_block(registry: &mut SMRegistry, height: BitcoinBlockHeight) -> BatchOutput {
        let mut block = generate_block_with_height(height);
        // The test deposit's request output is the null outpoint, which a coinbase spends. Without
        // this the block would count as a takeback.
        block.txdata[0].input[0].previous_output.vout = 0;
        let block = BlockEvent {
            block,
            status: BlockStatus::Buried,
        };
        let mut applicator = Applicator::new(registry, Some(TEST_POV_IDX));
        process_deposit_graph_pass(
            &mut applicator,
            &test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
            true,
            &block,
        )
        .expect("an empty block must not halt the node");
        applicator.finish()
    }

    fn asks_for_participation(batch: &BatchOutput) -> bool {
        batch.duties.iter().any(|duty| {
            matches!(
                duty,
                UnifiedDuty::Deposit(DepositDuty::RequestParticipation { .. })
            )
        })
    }

    /// The same flow as above without the database: a node restarted without its sidecar hook
    /// accepts a deposit left in `Registered` and releases its graphs, in one causal group.
    #[tokio::test]
    async fn without_a_hook_the_next_block_accepts_a_waiting_deposit() {
        let mut registry = SMRegistry::new(SMConfig {
            sidecar_hook_enabled: true,
            ..test_sm_config()
        });
        insert_deposit_with_graphs(&mut registry, 7);

        let batch = answer_after_next_block(&mut registry).await;

        assert!(matches!(
            registry.get_deposit(&7).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        assert!(registry.graphs().all(|(_, graph)| matches!(
            graph.state(),
            GraphState::Created {
                awaiting_participation: false,
                ..
            }
        )));
        let groups = batch.tracker.into_batches();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 1 + N_TEST_OPERATORS);
        let next_block = apply_new_block(&mut registry, INITIAL_BLOCK_HEIGHT + 2);
        assert!(
            !asks_for_participation(&next_block),
            "a decided deposit is not asked about again"
        );
    }

    #[test]
    fn write_batch_preserves_multiple_covenants_for_one_operator() {
        let mut registry = test_empty_registry();
        let mut keys = BTreeSet::new();
        for table in [
            test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
            test_extended_operator_table(TEST_POV_IDX),
        ] {
            let (sm, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, table),
                101,
            );
            keys.insert(SMId::Stake(sm.context().stake_key()));
            registry.insert_stake(sm).unwrap();
        }
        let batch = build_write_batch(keys.clone(), &registry).unwrap();
        assert_eq!(batch.stakes().len(), 2);
        assert_eq!(
            batch
                .stakes()
                .iter()
                .map(|sm| SMId::Stake(sm.context().stake_key()))
                .collect::<BTreeSet<_>>(),
            keys,
        );
    }

    #[test]
    fn operator_set_cannot_be_silently_omitted_from_a_write_batch() {
        let mut registry = test_empty_registry();
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        let batch = build_write_batch(BTreeSet::from([SMId::OperatorSet]), &registry).unwrap();
        assert_eq!(batch.operator_set(), registry.get_operator_set());
        assert!(matches!(
            build_write_batch(BTreeSet::from([SMId::OperatorSet]), &test_empty_registry()),
            Err(PersistError::MissingStateMachine(SMId::OperatorSet))
        ));
    }

    #[tokio::test]
    async fn persisted_groups_restore_membership_and_historical_stakes() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-persister-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let mut registry = test_populated_registry(1);
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        for (table, height) in [
            (test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX), 100),
            (test_extended_operator_table(TEST_POV_IDX), 200),
        ] {
            let (sm, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, table),
                height,
            );
            registry.insert_stake(sm).unwrap();
        }
        let address = test_safe_harbour_address();
        persister.persist_safe_harbour(&address).await.unwrap();
        registry.activate_safe_harbour(address);
        for id in registry.get_all_ids() {
            persister
                .persist_batch(BTreeSet::from([id]), &registry)
                .await
                .unwrap();
        }
        drop(persister);
        let restarted = Persister::new(db.clone());
        let restored = restarted
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        assert_eq!(restored.get_operator_set(), registry.get_operator_set());
        assert_eq!(restored.get_stake_ids(), registry.get_stake_ids());
        for key in registry.get_stake_ids() {
            assert_eq!(restored.get_stake(&key), registry.get_stake(&key));
        }
        for id in registry.get_deposit_ids() {
            assert_eq!(restored.get_deposit(&id), registry.get_deposit(&id));
        }
        for id in registry.get_graph_ids() {
            assert_eq!(restored.get_graph(&id), registry.get_graph(&id));
        }
        assert_eq!(
            restored.safe_harbour_address(),
            registry.safe_harbour_address()
        );

        let before = db.get_persisted_state().await.unwrap();
        assert!(matches!(
            restarted
                .persist_batch(
                    BTreeSet::from([SMId::OperatorSet, SMId::Deposit(99)]),
                    &registry
                )
                .await,
            Err(PersistError::MissingStateMachine(_))
        ));
        assert_eq!(db.get_persisted_state().await.unwrap(), before);

        // Only the membership group commits before a simulated interruption. Recovery must
        // replay from the lagging machines, even when membership is several blocks ahead.
        for block_height in 101..=103 {
            registry
                .process_event(
                    &SMId::OperatorSet,
                    OperatorSetEvent::NewBlock {
                        block_height,
                        exits: vec![],
                    }
                    .into(),
                )
                .unwrap();
        }
        restarted
            .persist_batch(BTreeSet::from([SMId::OperatorSet]), &registry)
            .await
            .unwrap();
        let mut recovered = restarted
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        assert_eq!(recovered.earliest_processed_block_height(), Some(100));
        assert_eq!(
            recovered.get_operator_set().unwrap().last_block_height(),
            103
        );
        for block_height in 101..=103 {
            assert!(matches!(
                recovered
                    .process_event(
                        &SMId::OperatorSet,
                        OperatorSetEvent::NewBlock {
                            block_height,
                            exits: vec![]
                        }
                        .into(),
                    )
                    .unwrap(),
                ProcessOutcome::Ignored {
                    reason: IgnoredEventReason::Duplicate,
                    ..
                }
            ));
        }
        assert_eq!(recovered.get_operator_set(), registry.get_operator_set());

        let key = registry.get_stake_ids()[0];
        let wrong_sm = registry
            .get_stake(&registry.get_stake_ids()[1])
            .unwrap()
            .clone();
        db.set_stake_state(key, wrong_sm).await.unwrap();
        assert!(matches!(
            restarted.recover_registry(registry.cfg().clone()).await,
            Err(PersistError::StakeIdentityMismatch)
        ));
        drop(restarted);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn recovery_continues_allocation_without_reapplying_a_changed_offset() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-persister-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());

        let first_offset = 1200;
        let mut registry = SMRegistry::new(SMConfig {
            deposit_index_offset: first_offset,
            ..test_sm_config()
        });
        let first = registry
            .next_deposit_idx(
                None,
                &test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
                TEST_POV_IDX,
            )
            .unwrap();
        insert_deposit_with_graphs(&mut registry, first);
        insert_deposit_with_graphs(&mut registry, first + 1);
        for id in registry.get_all_ids() {
            persister
                .persist_batch(BTreeSet::from([id]), &registry)
                .await
                .unwrap();
        }

        for offset in [0, first_offset, 5000] {
            let restored = persister
                .recover_registry(SMConfig {
                    deposit_index_offset: offset,
                    ..test_sm_config()
                })
                .await
                .unwrap();
            assert_eq!(
                restored.get_deposit_ids(),
                registry.get_deposit_ids(),
                "Recovery with offset {offset} must restore the persisted indices unchanged"
            );
            assert_eq!(
                restored.next_deposit_idx(
                    restored.last_deposit_idx(),
                    &test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
                    TEST_POV_IDX
                ),
                Ok(first + 2),
                "Recovery with offset {offset} must continue after the persisted maximum"
            );
        }

        drop(persister);
        drop(db);
        drop(guard);
    }
}

#[cfg(test)]
mod sm_config_tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use bitcoin::{Amount, relative};
    use strata_bridge_db::fdb::{cfg::Config, client::MustDrop};
    use strata_bridge_p2p_types::NagRequestPayload;
    use strata_bridge_primitives::types::{DepositIdx, GraphIdx, OperatorIdx};
    use strata_bridge_sm::{
        graph::{
            duties::GraphDuty,
            events::{GraphEvent, NagReceivedEvent},
        },
        stake::{context::StakeSMCtx, machine::StakeSM},
    };

    use super::*;
    use crate::{
        sm_registry::ProcessOutcome,
        sm_types::UnifiedDuty,
        testing::{
            N_TEST_OPERATORS, TEST_POV_IDX, insert_deposit_with_graphs, test_fdb_config,
            test_operator_table, test_populated_registry,
        },
    };

    async fn persister() -> (Persister, Arc<FdbClient>, MustDrop) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-sm-config-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        (Persister::new(db.clone()), db, guard)
    }

    async fn persist_all(persister: &Persister, registry: &SMRegistry) {
        persister
            .persist_batch(registry.get_all_ids().into_iter().collect(), registry)
            .await
            .unwrap();
    }

    /// The same config with a higher operator fee and a longer contest timelock.
    fn with_changed_params(cfg: &SMConfig) -> SMConfig {
        let mut deposit = (*cfg.deposit).clone();
        deposit.operator_fee += Amount::from_sat(100);
        let mut graph = (*cfg.graph).clone();
        graph.game_graph_params.contest_timelock =
            relative::Height::from_height(graph.game_graph_params.contest_timelock.value() + 10);
        let mut stake = *cfg.stake;
        stake.protocol_params.unstaking_timelock =
            relative::Height::from_height(stake.protocol_params.unstaking_timelock.value() + 10);
        SMConfig {
            deposit: Arc::new(deposit),
            graph: Arc::new(graph),
            stake: Arc::new(stake),
            ..cfg.clone()
        }
    }

    fn graph(deposit: DepositIdx, operator: OperatorIdx) -> GraphIdx {
        GraphIdx { deposit, operator }
    }

    #[tokio::test]
    async fn deposits_keep_their_config_across_a_params_change() {
        let (persister, db, guard) = persister().await;
        let registry = test_populated_registry(1);
        persist_all(&persister, &registry).await;
        let original = registry.cfg().clone();

        let changed = with_changed_params(&original);
        let mut restored = persister.recover_registry(changed.clone()).await.unwrap();
        assert_eq!(restored.get_deposit(&0).unwrap().cfg(), &original.deposit);
        assert_eq!(
            restored.get_graph(&graph(0, 0)).unwrap().cfg(),
            &original.graph
        );

        insert_deposit_with_graphs(&mut restored, 1);
        assert_eq!(restored.get_deposit(&1).unwrap().cfg(), &changed.deposit);
        assert_eq!(
            restored.get_graph(&graph(1, 0)).unwrap().cfg(),
            &changed.graph
        );
        persist_all(&persister, &restored).await;

        // Restarting on the original params again moves neither deposit.
        let again = persister.recover_registry(original.clone()).await.unwrap();
        assert_eq!(again.get_deposit(&0).unwrap().cfg(), &original.deposit);
        assert_eq!(again.get_deposit(&1).unwrap().cfg(), &changed.deposit);
        assert_eq!(again.get_graph(&graph(1, 0)).unwrap().cfg(), &changed.graph);

        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn stakes_keep_their_config_across_a_params_change() {
        let (persister, db, guard) = persister().await;
        let mut registry = test_populated_registry(1);
        let original = registry.cfg().clone();
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let (stake, _) = StakeSM::new(
            original.stake.clone(),
            StakeSMCtx::new(TEST_POV_IDX, table),
            101,
        );
        let stake_key = stake.context().stake_key();
        registry.insert_stake(stake).unwrap();
        persist_all(&persister, &registry).await;

        let changed = with_changed_params(&original);
        let restored = persister.recover_registry(changed.clone()).await.unwrap();
        assert_ne!(changed.stake, original.stake);
        assert_eq!(
            restored.get_stake(&stake_key).unwrap().cfg(),
            &original.stake
        );

        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn recovered_graphs_take_the_live_bridge_proof_settings() {
        let (persister, db, guard) = persister().await;
        let registry = test_populated_registry(1);
        persist_all(&persister, &registry).await;
        let original = registry.cfg().clone();

        let mut graph_cfg = (*with_changed_params(&original).graph).clone();
        graph_cfg.proof_delay_blocks += 3;
        graph_cfg.proof_retry_blocks = graph_cfg.proof_retry_blocks.saturating_add(2);
        graph_cfg.counterproof_delay_blocks += 4;
        let changed = SMConfig {
            graph: Arc::new(graph_cfg.clone()),
            ..original.clone()
        };

        let restored = persister.recover_registry(changed).await.unwrap();
        let expected = GraphSMCfg {
            proof_delay_blocks: graph_cfg.proof_delay_blocks,
            proof_retry_blocks: graph_cfg.proof_retry_blocks,
            counterproof_delay_blocks: graph_cfg.counterproof_delay_blocks,
            ..(*original.graph).clone()
        };
        assert_ne!(expected, *original.graph);
        assert_ne!(expected, graph_cfg);
        assert_eq!(**restored.get_graph(&graph(0, 0)).unwrap().cfg(), expected);

        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn recovered_deposits_keep_their_stored_config_when_the_live_timeout_changes() {
        let (persister, db, guard) = persister().await;
        let registry = test_populated_registry(1);
        persist_all(&persister, &registry).await;
        let original = registry.cfg().clone();

        let mut deposit_cfg = (*with_changed_params(&original).deposit).clone();
        deposit_cfg.cooperative_payout_timeout_blocks += 10;
        let changed = SMConfig {
            deposit: Arc::new(deposit_cfg.clone()),
            ..original.clone()
        };

        let restored = persister.recover_registry(changed).await.unwrap();
        assert_eq!(*restored.cfg().deposit, deposit_cfg);
        assert_eq!(restored.get_deposit(&0), registry.get_deposit(&0));

        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn graph_duties_carry_their_graphs_config_after_a_params_change() {
        let (persister, db, guard) = persister().await;
        let registry = test_populated_registry(1);
        persist_all(&persister, &registry).await;

        let mut restored = persister
            .recover_registry(with_changed_params(registry.cfg()))
            .await
            .unwrap();
        let graph_idx = graph(0, TEST_POV_IDX);
        let outcome = restored
            .process_event(
                &SMId::Graph(graph_idx),
                GraphEvent::NagReceived(NagReceivedEvent {
                    payload: NagRequestPayload::GraphData { graph_idx },
                    sender_operator_idx: TEST_POV_IDX + 1,
                })
                .into(),
            )
            .unwrap();
        let ProcessOutcome::Applied(output) = outcome else {
            panic!("graph data nag must apply, got {outcome:?}");
        };
        let [UnifiedDuty::Graph(GraphDuty::GenerateGraphData { cfg, .. })] =
            output.duties.as_slice()
        else {
            panic!(
                "expected one GenerateGraphData duty, got {:?}",
                output.duties
            );
        };
        assert_eq!(*cfg, registry.cfg().graph);
        assert_ne!(*cfg, restored.cfg().graph);

        drop(persister);
        drop(db);
        drop(guard);
    }
}
