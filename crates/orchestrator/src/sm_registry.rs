//! The state machine registry: stores all active state machines and provides methods for
//! querying, resolving operators, and driving state transitions.

use std::{
    borrow::Cow,
    collections::{BTreeMap, btree_map::Entry},
    fmt::{Debug, Display},
    sync::Arc,
    time::Instant,
};

use bitcoin::{
    OutPoint,
    hashes::{Hash, sha256},
};
use strata_asm_bridge_types::SafeHarborAddress;
use strata_bridge_primitives::{
    covenant::{CovenantId, StakeKey},
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, DepositIdx, GameIndex, GraphIdx, OperatorIdx},
};
use strata_bridge_sm::{
    cross_sm_context::CrossSmContext,
    deposit::{
        config::DepositSMCfg, duties::DepositDuty, events::DepositEvent, machine::DepositSM,
        state::DepositState,
    },
    errors::BridgeSMError,
    graph::{config::GraphSMCfg, events::GraphEvent, machine::GraphSM},
    operator_set::{BlockCovenant, OperatorSetError, OperatorSetEvent, OperatorSetSM},
    signals,
    stake::{config::StakeSMCfg, events::StakeEvent, machine::StakeSM},
    state_machine::{SMOutput, StateMachine},
};
use strata_bridge_tx_graph::transactions::stake::StakeTx;
use thiserror::Error;
use tracing::{debug, debug_span, error, info, warn};

use crate::{
    current_covenant::{self, CurrentCovenant, CurrentCovenantError},
    errors::{ProcessError, ProcessOutput},
    observability,
    sm_types::{OperatorKey, SMEvent, SMId, UnifiedDuty},
    stake_readiness::{self, CovenantStakes, ReadinessError},
};

/// Configuration given to newly created state machines.
#[derive(Debug, Clone)]
pub struct SMConfig {
    /// Configuration for new deposit state machines and the live cooperative payout timeout.
    pub deposit: Arc<DepositSMCfg>,
    /// Configuration for new graph state machines.
    pub graph: Arc<GraphSMCfg>,
    /// Configuration for new stake state machines.
    pub stake: Arc<StakeSMCfg>,
    /// The index allocated to the first deposit when no deposits are registered.
    pub deposit_index_offset: DepositIdx,
    /// Node-local cap on the deposits this node admits at once; `None` means unlimited. See
    /// [`SMRegistry::num_active_deposits`] for what counts.
    pub max_active_deposits: Option<u32>,
    /// Whether a sidecar hook decides on each deposit; if not, this node takes part in all of
    /// them. A new deposit under the cap then stays in `Registered` until the hook decides.
    pub sidecar_hook_enabled: bool,
}

/// Whether a deposit no longer occupies bridge capacity.
///
/// Exhaustive on purpose: a new state must decide whether it still counts toward the deposit
/// cap, since a wrong default would either leak capacity or let the bridge exceed the cap.
const fn is_terminal(state: &DepositState) -> bool {
    match state {
        DepositState::Spent { .. } | DepositState::Aborted | DepositState::Skipped(_) => true,
        DepositState::Registered { .. }
        | DepositState::Accepted { .. }
        | DepositState::GraphGenerated { .. }
        | DepositState::DepositNoncesCollected { .. }
        | DepositState::DepositPartialsCollected { .. }
        | DepositState::Deposited { .. }
        | DepositState::Assigned { .. }
        | DepositState::Fulfilled { .. }
        | DepositState::PayoutDescriptorReceived { .. }
        | DepositState::PayoutNoncesCollected { .. }
        | DepositState::CooperativePathFailed { .. }
        | DepositState::SweepNoncesPending { .. }
        | DepositState::SweepNoncesCollected { .. } => false,
    }
}

/// The registry that holds all the active state machines in `strata-bridge`.
#[derive(Debug, Clone)]
pub struct SMRegistry {
    /// Static configuration shared by all state machines.
    cfg: SMConfig,
    /// The state machines responsible for processing deposits, indexed by their deposit index.
    deposits: BTreeMap<DepositIdx, DepositSM>,
    /// The state machines responsible for processing graphs, indexed by their graph index.
    // NOTE: (@Rajil1213) if performance becomes an issue when looking up graph state machines by
    // deposit index, change this to a `BTreeMap<DepositIdx, BTreeMap<OperatorIdx, GraphSM>>` or
    // maintain a separate index for that mapping.
    graphs: BTreeMap<GraphIdx, GraphSM>,
    /// Independent stake instances, indexed by covenant and permanent operator index.
    stakes: BTreeMap<StakeKey, StakeSM>,
    /// Public membership, installed once by bootstrap or restored from storage.
    // TODO: <https://alpenlabs.atlassian.net/browse/STR-3621>
    // Initialize membership during startup reconciliation and make this field required.
    operator_set: Option<OperatorSetSM>,
    /// The latched safe-harbour destination address, set once when the ASM reports the safe
    /// harbour as activated. This is sticky and monotonic: the first write wins and it is never
    /// cleared, so it survives a tip reorg that flips the ASM flag back to inactive. `None` means
    /// safe harbour has not been observed as activated on this node.
    safe_harbour: Option<SafeHarborAddress>,
}

/// Invariant errors when inserting state machines into the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RegistryInsertError {
    /// A deposit SM already exists at this key.
    #[error("deposit state machine already exists at index {0}")]
    DepositAlreadyExists(DepositIdx),
    /// A graph SM already exists at this key.
    #[error("graph state machine already exists at index {0:?}")]
    GraphAlreadyExists(GraphIdx),
    /// A stake SM already exists at this key.
    #[error("stake state machine already exists for operator {0}")]
    StakeAlreadyExists(StakeKey),
    /// Equal identities must have the same full indexed membership.
    #[error("conflicting membership for stake {0}")]
    CovenantMembershipMismatch(StakeKey),
    /// No further deposit index can be allocated with a game index.
    #[error("deposit index exhausted at {0}; cannot allocate a new deposit index")]
    DepositIdxExhausted(DepositIdx),
    /// The configured offset is reserved for a covenant that includes the local operator.
    #[error("deposit index offset requires a covenant that includes local operator {0}")]
    OffsetOutsideLocalCovenant(OperatorIdx),
    /// Public membership was already installed; existing history must not be overwritten.
    #[error("operator set state machine already exists")]
    OperatorSetAlreadyExists,
}

/// Reason why a state machine event was ignored as non-fatal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgnoredEventReason {
    /// The event was a duplicate of previously-processed input.
    Duplicate,
    /// The event was rejected because it is no longer relevant.
    Rejected(String),
}

/// Outcome from processing an event through a state machine.
#[derive(Debug, Clone)]
pub enum ProcessOutcome {
    /// The event was applied successfully and produced output.
    Applied(ProcessOutput),
    /// The event was ignored as a known non-fatal condition.
    Ignored {
        /// The state machine that received the ignored event.
        id: SMId,
        /// The event that was ignored.
        event: SMEvent,
        /// Why the event was ignored.
        reason: IgnoredEventReason,
    },
}

impl SMRegistry {
    /// Creates a new empty registry with the given configuration.
    pub const fn new(cfg: SMConfig) -> Self {
        Self {
            cfg,
            deposits: BTreeMap::new(),
            graphs: BTreeMap::new(),
            stakes: BTreeMap::new(),
            operator_set: None,
            safe_harbour: None,
        }
    }

    /// Gets a reference to the registry configuration.
    pub const fn cfg(&self) -> &SMConfig {
        &self.cfg
    }

    // ── Safe Harbour ──────────────────────────────────────────────────

    /// Latches the frozen safe-harbour `address` on the first activation.
    ///
    /// Monotonic: the first write wins and subsequent calls are no-ops, even with a different
    /// address. This is what makes the flag reorg-safe — once a node has observed activation it
    /// stays in safe-harbour mode regardless of what the (non-final) ASM tip later reports.
    ///
    /// Returns `true` if this call latched the address (i.e. it was the first activation), and
    /// `false` if the safe harbour was already latched.
    pub fn activate_safe_harbour(&mut self, address: SafeHarborAddress) -> bool {
        if self.safe_harbour.is_some() {
            return false;
        }
        self.safe_harbour = Some(address);
        true
    }

    /// Returns the latched safe-harbour address, or `None` if safe harbour is not active.
    pub const fn safe_harbour_address(&self) -> Option<&SafeHarborAddress> {
        self.safe_harbour.as_ref()
    }

    /// Returns `true` iff safe harbour has been latched on this node.
    pub const fn safe_harbour_active(&self) -> bool {
        self.safe_harbour.is_some()
    }

    /// Number of deposits the deposit cap bounds: those holding funds in the bridge plus the
    /// deposit requests still being signed. Spent, aborted and skipped deposits do not count.
    pub fn num_active_deposits(&self) -> usize {
        self.deposits
            .values()
            .filter(|sm| !is_terminal(sm.state()))
            .count()
    }

    /// Whether this node's deposit cap leaves no room for another deposit.
    pub fn deposit_cap_reached(&self) -> bool {
        self.cfg
            .max_active_deposits
            .is_some_and(|cap| self.num_active_deposits() >= cap as usize)
    }

    /// Gets the total number of deposit state machines currently in the registry.
    pub fn num_deposits(&self) -> usize {
        self.deposits.len()
    }

    /// Gets the total number of stake state machines currently in the registry.
    pub fn num_stakes(&self) -> usize {
        self.stakes.len()
    }

    /// Gets a list of IDs of all deposit state machines currently in the registry.
    pub fn get_deposit_ids(&self) -> Vec<DepositIdx> {
        self.deposits.keys().copied().collect()
    }

    /// Gets a list of IDs of all graph state machines currently in the registry.
    pub fn get_graph_ids(&self) -> Vec<GraphIdx> {
        self.graphs.keys().copied().collect()
    }

    /// Gets the keys of all stake state machines.
    pub fn get_stake_ids(&self) -> Vec<StakeKey> {
        self.stakes.keys().copied().collect()
    }

    /// Gets the IDs of all the state machines currently in the registry.
    pub fn get_all_ids(&self) -> Vec<SMId> {
        self.deposits
            .keys()
            .map(|deposit_idx| SMId::Deposit(*deposit_idx))
            .chain(self.graphs.keys().map(|graph_idx| SMId::Graph(*graph_idx)))
            .chain(self.stakes.keys().map(|op_idx| SMId::Stake(*op_idx)))
            .chain(self.operator_set.as_ref().map(|_| SMId::OperatorSet))
            .collect()
    }

    /// The earliest progress among all state machines that still process blocks.
    ///
    /// Recovery replays this height inclusively: all existing cursors may have committed while
    /// a deposit created in that block is still absent. Terminal machines have no cursor and
    /// are ignored.
    pub fn earliest_processed_block_height(&self) -> Option<BitcoinBlockHeight> {
        self.deposits
            .values()
            .filter_map(|sm| sm.state().last_processed_block_height().copied())
            .chain(
                self.graphs
                    .values()
                    .filter_map(|sm| sm.state().last_processed_block_height().copied()),
            )
            .chain(
                self.stakes
                    .values()
                    .filter_map(|sm| sm.state().last_processed_block_height()),
            )
            .chain(
                self.operator_set
                    .as_ref()
                    .map(OperatorSetSM::last_block_height),
            )
            .min()
    }

    /// Returns the greatest processed height among membership and nonterminal stake states.
    ///
    /// Returns `None` if neither membership nor a nonterminal stake is present.
    pub fn latest_gate_height(&self) -> Option<BitcoinBlockHeight> {
        self.stakes
            .values()
            .filter_map(|sm| sm.state().last_processed_block_height())
            .chain(
                self.operator_set
                    .as_ref()
                    .map(OperatorSetSM::last_block_height),
            )
            // Partial commits can leave these states at different heights. Using the maximum
            // prevents replay from admitting older deposits with later membership or readiness.
            .max()
    }

    /// Installs the singleton membership component without replacing an existing history.
    pub fn insert_operator_set(&mut self, sm: OperatorSetSM) -> Result<(), RegistryInsertError> {
        if self.operator_set.is_some() {
            return Err(RegistryInsertError::OperatorSetAlreadyExists);
        }
        self.operator_set = Some(sm);
        Ok(())
    }

    /// The finalized public membership view, independent of local StakeSM availability.
    pub const fn get_operator_set(&self) -> Option<&OperatorSetSM> {
        self.operator_set.as_ref()
    }

    /// Gets a reference to the deposit state machine identified by `id`, if it exists in the
    /// registry.
    pub fn get_deposit(&self, deposit_idx: &DepositIdx) -> Option<&DepositSM> {
        self.deposits.get(deposit_idx)
    }

    /// Gets a reference to the graph state machine identified by `id`, if it exists in the
    /// registry.
    pub fn get_graph(&self, graph_idx: &GraphIdx) -> Option<&GraphSM> {
        self.graphs.get(graph_idx)
    }

    /// Resolves a validated observation's source stake output without interpreting exit rules.
    /// Missing or ambiguous sources do not resolve to a local instance.
    pub fn resolve_stake_outpoint(&self, source: &OutPoint) -> Option<StakeKey> {
        let mut matches = self.stakes.iter().filter_map(|(key, sm)| {
            let stake_txid = sm.state().stake_txid()?;
            (OutPoint::new(stake_txid, StakeTx::STAKE_VOUT) == *source).then_some(*key)
        });
        let key = matches.next()?;
        matches.next().is_none().then_some(key)
    }

    /// Looks up a stake by its key.
    pub fn get_stake(&self, operator_idx: &StakeKey) -> Option<&StakeSM> {
        self.stakes.get(operator_idx)
    }

    /// Returns an iterator over all deposit state machines and their indices.
    pub fn deposits(&self) -> impl Iterator<Item = (&DepositIdx, &DepositSM)> {
        self.deposits.iter()
    }

    /// Returns an iterator over all graph state machines and their indices.
    pub fn graphs(&self) -> impl Iterator<Item = (&GraphIdx, &GraphSM)> {
        self.graphs.iter()
    }

    /// Returns an iterator over all stake state machines and their operator indices.
    pub fn stakes(&self) -> impl Iterator<Item = (&StakeKey, &StakeSM)> {
        self.stakes.iter()
    }

    /// Checks if an ID is present in the registry.
    pub fn contains_id(&self, id: &SMId) -> bool {
        match id {
            SMId::OperatorSet => self.operator_set.is_some(),
            SMId::Deposit(deposit_idx) => self.deposits.contains_key(deposit_idx),
            SMId::Graph(graph_idx) => self.graphs.contains_key(graph_idx),
            SMId::Stake(operator_idx) => self.stakes.contains_key(operator_idx),
        }
    }

    /// Returns the highest registered deposit index, if any.
    #[cfg(test)]
    pub fn last_deposit_idx(&self) -> Option<DepositIdx> {
        self.deposits.keys().next_back().copied()
    }

    /// Returns the highest retained deposit index admitted to `covenant`, if any.
    pub fn last_covenant_deposit_idx(&self, covenant: CovenantId) -> Option<DepositIdx> {
        self.deposits
            .iter()
            .filter(|(_, sm)| sm.context().covenant() == covenant)
            .map(|(deposit_idx, _)| *deposit_idx)
            .max()
    }

    /// Returns the index for a request addressed to `covenant`, following `previous`, the last
    /// index allocated in the request's sequence.
    ///
    /// A sequence without a previous index starts at the configured offset.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryInsertError::OffsetOutsideLocalCovenant`] if a sequence would be started
    /// for a covenant that excludes `local_operator`, and
    /// [`RegistryInsertError::DepositIdxExhausted`] if the next index has no [`GameIndex`].
    pub fn next_deposit_idx<Pov>(
        &self,
        previous: Option<DepositIdx>,
        covenant: &OperatorTable<Pov>,
        local_operator: OperatorIdx,
    ) -> Result<DepositIdx, RegistryInsertError> {
        let next_idx = match previous {
            Some(previous) => previous
                .checked_add(1)
                .ok_or(RegistryInsertError::DepositIdxExhausted(previous))?,
            None if covenant.contains_idx(&local_operator) => self.first_deposit_idx(),
            None => {
                return Err(RegistryInsertError::OffsetOutsideLocalCovenant(
                    local_operator,
                ));
            }
        };
        GameIndex::try_from(next_idx)
            .map_err(|_| RegistryInsertError::DepositIdxExhausted(next_idx))?;
        Ok(next_idx)
    }

    /// Replaces the configured offset, as a restart with a changed config would.
    #[cfg(test)]
    pub(crate) const fn set_deposit_index_offset(&mut self, offset: DepositIdx) {
        self.cfg.deposit_index_offset = offset;
    }

    /// Returns the index of the first deposit in a sequence.
    const fn first_deposit_idx(&self) -> DepositIdx {
        self.cfg.deposit_index_offset
    }

    /// Inserts a new deposit state machine into the registry with the given deposit index.
    ///
    /// Returns an error if a state machine with the same [`DepositIdx`] already exists.
    pub fn insert_deposit(
        &mut self,
        deposit_idx: DepositIdx,
        sm: DepositSM,
    ) -> Result<(), RegistryInsertError> {
        match self.deposits.entry(deposit_idx) {
            Entry::Vacant(entry) => {
                entry.insert(sm);
                Ok(())
            }
            Entry::Occupied(_) => {
                error!(
                    "Duplicate DepositSM insertion attempted for index {}",
                    deposit_idx
                );
                Err(RegistryInsertError::DepositAlreadyExists(deposit_idx))
            }
        }
    }

    /// Inserts a new graph state machine into the registry with the given graph index.
    ///
    /// Returns an error if a state machine with the same [`GraphIdx`] already exists.
    pub fn insert_graph(
        &mut self,
        graph_idx: GraphIdx,
        sm: GraphSM,
    ) -> Result<(), RegistryInsertError> {
        match self.graphs.entry(graph_idx) {
            Entry::Vacant(entry) => {
                entry.insert(sm);
                Ok(())
            }
            Entry::Occupied(_) => {
                error!(
                    "Duplicate GraphSM insertion attempted for index {:?}",
                    graph_idx
                );
                Err(RegistryInsertError::GraphAlreadyExists(graph_idx))
            }
        }
    }

    /// Inserts a stake under its immutable context identity.
    ///
    /// Rejects duplicate identities and conflicting indexed membership for the same signing set.
    pub fn insert_stake(&mut self, sm: StakeSM) -> Result<(), RegistryInsertError> {
        let operator_idx = sm.context().stake_key();
        if self.stakes.values().any(|existing| {
            existing.context().stake_key().aggregate_pubkey == operator_idx.aggregate_pubkey
                && !existing
                    .context()
                    .operator_table()
                    .has_same_membership(sm.context().operator_table())
        }) {
            return Err(RegistryInsertError::CovenantMembershipMismatch(
                operator_idx,
            ));
        }
        match self.stakes.entry(operator_idx) {
            Entry::Vacant(entry) => {
                entry.insert(sm);
                Ok(())
            }
            Entry::Occupied(_) => {
                error!(
                    "Duplicate StakeSM insertion attempted for operator {}",
                    operator_idx
                );
                Err(RegistryInsertError::StakeAlreadyExists(operator_idx))
            }
        }
    }

    /// Returns whether this exact stake is available for new deposits.
    pub fn is_operator_active_for_new_deposits(&self, key: &StakeKey) -> bool {
        self.stakes
            .get(key)
            .is_some_and(|sm| sm.state().is_stake_available())
    }

    /// Assesses whether every member of `block_covenant` holds a usable stake for its signing set.
    pub fn covenant_readiness(
        &self,
        block_covenant: &BlockCovenant,
    ) -> Result<CovenantStakes, ReadinessError> {
        stake_readiness::assess(block_covenant, &self.stakes)
    }

    /// Reports the covenant that is current after the last processed block and whether it admits
    /// deposits.
    ///
    /// Returns `None` before membership is initialized.
    pub fn current_covenant(&self) -> Result<Option<CurrentCovenant>, CurrentCovenantError> {
        self.operator_set
            .as_ref()
            .map(|membership| {
                current_covenant::assess(
                    membership,
                    &self.stakes,
                    self.safe_harbour_active(),
                    self.deposit_cap_reached(),
                )
            })
            .transpose()
    }

    /// Looks up the state machine identified by `id` and resolves the operator index using the
    /// given [`OperatorKey`].
    ///
    /// Returns `None` if the SM is not in the registry or the operator key cannot be resolved.
    pub fn lookup_operator(&self, id: &SMId, key: &OperatorKey<'_>) -> Option<OperatorIdx> {
        let table = match id {
            // Public membership has no local signing role or peer-message protocol.
            SMId::OperatorSet => return None,
            SMId::Deposit(idx) => self.deposits.get(idx)?.context().operator_table(),
            SMId::Graph(idx) => self.graphs.get(idx)?.context().operator_table(),
            SMId::Stake(idx) => self.stakes.get(idx)?.context().operator_table(),
        };
        match key {
            OperatorKey::Pov => Some(table.pov_idx()),
            OperatorKey::Peer(p2p_key) => table.p2p_key_to_idx(p2p_key),
        }
    }

    /// Processes an event through the state machine identified by `id`.
    ///
    /// Looks up the SM, matches it against the event variant, runs the state transition, and
    /// returns unified output. The caller does not need to know the concrete SM type.
    pub fn process_event(
        &mut self,
        id: &SMId,
        event: SMEvent,
    ) -> Result<ProcessOutcome, ProcessError> {
        let sm_kind = observability::sm_kind(id);
        let periodic_label = periodic_event_label(&event);
        let is_periodic = periodic_label.is_some();
        let from_state = self.state_kind(id).unwrap_or("missing");
        // Event-processing diagnostics, not a transition record: every routed event, including
        // each unchanged nag/retry tick on every tracked SM, opens this span. It stays at DEBUG so
        // its close line never reaches default INFO output.
        let span = debug_span!(
            "bridge_sm_event",
            sm_kind,
            sm_id = %id,
            event = %event,
            from_state,
            to_state = tracing::field::Empty,
            result = tracing::field::Empty,
        );
        let _entered = span.enter();
        // `process_event_inner` consumes the event; keep its label so a transition logged below the
        // DEBUG span still names its cause. Periodic events fan out to every SM on each tick, so
        // they use a static label; only the rarer non-periodic events are formatted.
        let event_label: Cow<'static, str> = match periodic_label {
            Some(label) => Cow::Borrowed(label),
            None => Cow::Owned(event.to_string()),
        };
        let started = Instant::now();
        let outcome = self.process_event_inner(id, event);
        let to_state = self.state_kind(id).unwrap_or("missing");
        let result = transition_result(&outcome);

        span.record("to_state", to_state);
        span.record("result", result);
        observability::record_sm_event(sm_kind, result, started.elapsed());

        // A transition is an output that reports a mutation, not a from/to name change: a
        // mutation can stay within one state variant. Ignored-outcome and fatal-error severity is
        // left to the applicator and pipeline respectively.
        if let Ok(ProcessOutcome::Applied(output)) = &outcome
            && output.did_mutate()
        {
            observability::record_transition(sm_kind, from_state, to_state);
            // Periodic events (blocks, nag/retry ticks) mutate bookkeeping such as the last seen
            // height on every SM; those stay at DEBUG. A variant change is a lifecycle step and is
            // reported at INFO whatever triggered it.
            if is_periodic && from_state == to_state {
                debug!(
                    sm_kind,
                    sm_id = %id,
                    event = %event_label,
                    from_state,
                    to_state,
                    duty_count = output.duties.len(),
                    signal_count = output.signals.len(),
                    "state-machine transition applied"
                );
            } else {
                info!(
                    sm_kind,
                    sm_id = %id,
                    event = %event_label,
                    from_state,
                    to_state,
                    duty_count = output.duties.len(),
                    signal_count = output.signals.len(),
                    "state-machine transition applied"
                );
            }
        }

        outcome
    }

    fn process_event_inner(
        &mut self,
        id: &SMId,
        event: SMEvent,
    ) -> Result<ProcessOutcome, ProcessError> {
        let cross_sm_context = self.resolve_cross_sm_context(id);
        let live_payout_timeout = self.cfg.deposit.cooperative_payout_timeout_blocks();

        match (id, event) {
            (SMId::OperatorSet, SMEvent::OperatorSet(event)) => {
                let sm = self
                    .operator_set
                    .as_mut()
                    .ok_or(ProcessError::SMNotFound(*id))?;
                let original = SMEvent::OperatorSet(event.clone());
                match sm.process_event((), *event) {
                    Ok(output) => Ok(applied_process_outcome(output, |duty| match duty {})),
                    Err(OperatorSetError::NonconsecutiveBlock {
                        processed,
                        received,
                    }) if received <= processed => Ok(ProcessOutcome::Ignored {
                        id: *id,
                        event: original,
                        reason: IgnoredEventReason::Duplicate,
                    }),
                    Err(error) => Err(error.into()),
                }
            }
            (SMId::Deposit(idx), SMEvent::Deposit(deposit_event)) => {
                let sm = self
                    .deposits
                    .get_mut(idx)
                    .ok_or(ProcessError::SMNotFound(*id))?;
                let event = SMEvent::Deposit(deposit_event.clone());
                sm.process_event(live_payout_timeout, *deposit_event)
                    .map(|out| {
                        let mut out = out;
                        out.duties
                            .extend(sm.run_post_stf_hook(&live_payout_timeout, &cross_sm_context));
                        // Anyone holding the POV's unstaking preimage can burn the claim that
                        // would reimburse a fulfillment.
                        if cross_sm_context.unstaking_preimage().is_some() {
                            out.duties.retain(|duty| {
                                let is_fulfillment = matches!(
                                    duty,
                                    DepositDuty::RequestFulfillmentDecision { .. }
                                        | DepositDuty::FulfillWithdrawalRequest { .. }
                                );
                                if is_fulfillment {
                                    warn!(
                                        deposit_idx = %idx,
                                        "dropping withdrawal fulfillment: the POV's unstaking preimage is revealed"
                                    );
                                }
                                !is_fulfillment
                            });
                        }
                        applied_process_outcome(out, UnifiedDuty::Deposit)
                    })
                    .or_else(|err| process_result_from_sm_error(id, event, err))
            }

            (SMId::Graph(idx), SMEvent::Graph(graph_event)) => {
                let sm = self
                    .graphs
                    .get_mut(idx)
                    .ok_or(ProcessError::SMNotFound(*id))?;
                let event = SMEvent::Graph(graph_event.clone());
                sm.process_event((), *graph_event)
                    .map(|out| {
                        let mut out = out;
                        out.duties
                            .extend(sm.run_post_stf_hook(&(), &cross_sm_context));
                        applied_process_outcome(out, UnifiedDuty::Graph)
                    })
                    .or_else(|err| process_result_from_sm_error(id, event, err))
            }

            (SMId::Stake(idx), SMEvent::Stake(stake_event)) => {
                let sm = self
                    .stakes
                    .get_mut(idx)
                    .ok_or(ProcessError::SMNotFound(*id))?;
                let event = SMEvent::Stake(stake_event.clone());
                sm.process_event((), *stake_event)
                    .map(|out| {
                        let mut out = out;
                        out.duties
                            .extend(sm.run_post_stf_hook(&(), &cross_sm_context));
                        applied_process_outcome(out, |duty| UnifiedDuty::Stake {
                            stake_key: sm.context().stake_key(),
                            duty,
                        })
                    })
                    .or_else(|err| process_result_from_sm_error(id, event, err))
            }

            (id, event) => Err(ProcessError::InvalidInvocation(*id, event)),
        }
    }

    fn state_kind(&self, id: &SMId) -> Option<&'static str> {
        match id {
            SMId::OperatorSet => self.operator_set.as_ref().map(|_| "tracking"),
            SMId::Deposit(idx) => self
                .deposits
                .get(idx)
                .map(|sm| observability::deposit_state_kind(sm.state())),
            SMId::Graph(idx) => self
                .graphs
                .get(idx)
                .map(|sm| observability::graph_state_kind(sm.state())),
            SMId::Stake(idx) => self
                .stakes
                .get(idx)
                .map(|sm| observability::stake_state_kind(sm.state())),
        }
    }

    /// Resolves auxiliary state from sibling state machines for the destination `id`.
    ///
    /// This context is intentionally not routed as a signal: resolving it does not create a
    /// causal persistence edge from the source SM to the destination SM.
    fn resolve_cross_sm_context(&self, id: &SMId) -> CrossSmContext {
        match id {
            SMId::Graph(graph_idx) => self.resolve_graph_cross_sm_context(graph_idx),
            SMId::Deposit(deposit_idx) => self.resolve_deposit_cross_sm_context(deposit_idx),
            SMId::Stake(_) | SMId::OperatorSet => CrossSmContext::default(),
        }
    }

    /// Resolves context needed by a deposit state machine from the POV operator's stake state
    /// machine in the deposit's covenant.
    fn resolve_deposit_cross_sm_context(&self, deposit_idx: &DepositIdx) -> CrossSmContext {
        let Some(deposit_sm) = self.deposits.get(deposit_idx) else {
            return CrossSmContext::default();
        };
        let deposit_ctx = deposit_sm.context();
        let pov_stake_key = StakeKey::new(
            deposit_ctx.covenant(),
            deposit_ctx.operator_table().pov_idx(),
        );

        self.stakes
            .get(&pov_stake_key)
            .filter(|stake_sm| {
                stake_sm
                    .context()
                    .operator_table()
                    .has_same_membership(deposit_ctx.operator_table())
            })
            .and_then(|stake_sm| stake_sm.state().preimage())
            .map_or_else(
                CrossSmContext::default,
                CrossSmContext::with_unstaking_preimage,
            )
    }

    /// Resolves context needed by a graph state machine from its owner's stake state machine.
    fn resolve_graph_cross_sm_context(&self, graph_idx: &GraphIdx) -> CrossSmContext {
        let Some(graph_sm) = self.graphs.get(graph_idx) else {
            return CrossSmContext::default();
        };

        self.stakes
            .get(&graph_sm.context().stake_key())
            .filter(|stake_sm| {
                stake_sm
                    .context()
                    .operator_table()
                    .has_same_membership(graph_sm.context().operator_table())
            })
            .and_then(|stake_sm| {
                let preimage = stake_sm.state().preimage()?;
                (sha256::Hash::hash(&preimage) == graph_sm.context().unstaking_image())
                    .then_some(preimage)
            })
            .map_or_else(
                CrossSmContext::default,
                CrossSmContext::with_unstaking_preimage,
            )
    }
}

const fn transition_result(outcome: &Result<ProcessOutcome, ProcessError>) -> &'static str {
    match outcome {
        Ok(ProcessOutcome::Applied(output)) if output.did_mutate() => "applied_mutated",
        Ok(ProcessOutcome::Applied(_)) => "applied_unchanged",
        Ok(ProcessOutcome::Ignored {
            reason: IgnoredEventReason::Duplicate,
            ..
        }) => "duplicate",
        Ok(ProcessOutcome::Ignored {
            reason: IgnoredEventReason::Rejected(_),
            ..
        }) => "rejected",
        Err(_) => "invalid",
    }
}

/// Returns a static label for periodic events (blocks and nag/retry ticks), `None` otherwise.
fn periodic_event_label(event: &SMEvent) -> Option<&'static str> {
    match event {
        SMEvent::InitializeStake { .. } => None,
        SMEvent::OperatorSet(event) => match event.as_ref() {
            OperatorSetEvent::NewBlock { .. } => Some("OperatorSetEvent(NewBlock)"),
            _ => None,
        },
        SMEvent::Deposit(event) => match event.as_ref() {
            DepositEvent::NewBlock(_) => Some("DepositEvent(NewBlock)"),
            DepositEvent::RetryTick(_) => Some("DepositEvent(RetryTick)"),
            DepositEvent::NagTick(_) => Some("DepositEvent(NagTick)"),
            _ => None,
        },
        SMEvent::Graph(event) => match event.as_ref() {
            GraphEvent::NewBlock(_) => Some("GraphEvent(NewBlock)"),
            GraphEvent::RetryTick(_) => Some("GraphEvent(RetryTick)"),
            GraphEvent::NagTick(_) => Some("GraphEvent(NagTick)"),
            _ => None,
        },
        SMEvent::Stake(event) => match event.as_ref() {
            StakeEvent::NewBlock(_) => Some("StakeEvent(NewBlock)"),
            StakeEvent::RetryTick(_) => Some("StakeEvent(RetryTick)"),
            StakeEvent::NagTick(_) => Some("StakeEvent(NagTick)"),
            _ => None,
        },
    }
}

fn applied_process_outcome<D, S, MapDuty>(out: SMOutput<D, S>, map_duty: MapDuty) -> ProcessOutcome
where
    S: Into<signals::Signal>,
    MapDuty: FnMut(D) -> UnifiedDuty,
{
    let did_mutate = out.did_mutate();
    let output: ProcessOutput = SMOutput::with_duties_and_signals(
        out.duties.into_iter().map(map_duty).collect(),
        out.signals.into_iter().map(Into::into).collect(),
    );

    let output = if did_mutate {
        output
    } else {
        output.mark_unchanged()
    };

    ProcessOutcome::Applied(output)
}

fn process_result_from_sm_error<S, E>(
    id: &SMId,
    event: SMEvent,
    err: BridgeSMError<S, E>,
) -> Result<ProcessOutcome, ProcessError>
where
    S: Display + Debug,
    E: Display + Debug,
{
    match err {
        BridgeSMError::InvalidEvent { reason, state, .. } => Err(ProcessError::InvariantViolation(
            Box::new(*id),
            event,
            state.to_string(),
            reason.unwrap_or_else(|| "invalid event".to_string()),
        )),
        BridgeSMError::Duplicate { .. } => Ok(ProcessOutcome::Ignored {
            id: *id,
            event,
            reason: IgnoredEventReason::Duplicate,
        }),
        BridgeSMError::Rejected { reason, .. } => Ok(ProcessOutcome::Ignored {
            id: *id,
            event,
            reason: IgnoredEventReason::Rejected(reason),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZero,
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use bitcoin::{
        Amount, OutPoint, TxOut, Witness, consensus::encode::serialize_hex, hashes::Hash, key::rand,
    };
    use btc_tracker::event::{BlockEvent, BlockStatus};
    use strata_asm_proto_bridge_txs::{
        BRIDGE_SUBPROTOCOL_ID,
        constants::BridgeTxType,
        unstake::{expected_stake_connector_script_pubkey, stake_connector_script},
    };
    use strata_bridge_db::fdb::{cfg::Config, client::FdbClient};
    use strata_bridge_p2p_types::NagRequestPayload;
    use strata_bridge_primitives::types::{GraphIdx, P2POperatorPubKey};
    use strata_bridge_sm::{
        deposit::{
            events::{
                DepositEvent, NagReceivedEvent, NewBlockEvent as DepositNewBlock, RetryTickEvent,
            },
            state::SkipReason,
        },
        graph::{
            duties::GraphDuty,
            events::{GraphEvent, NewBlockEvent as GraphNewBlock},
            machine::generate_game_graph,
            state::GraphState,
        },
        operator_set::{ConfirmedExit, ExitKind},
        stake::{context::StakeSMCtx, state::StakeState},
    };
    use strata_bridge_test_utils::{
        bitcoin::{generate_block_with_height, generate_spending_tx, generate_xonly_pubkey},
        prelude::generate_txid,
    };
    use strata_bridge_tx_graph::game_graph::DepositParams;
    use strata_l1_txfmt::{ParseConfig, TagData};

    use super::*;
    use crate::{
        applicator::Applicator,
        events_classifier::onchain,
        events_mux::UnifiedEvent,
        persister::{PersistError, Persister},
        pipeline::process_block,
        sm_types::OperatorKey,
        testing::{
            DrtBuilder, INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_POV_IDX, apply_offchain_event,
            insert_confirmed_stake, insert_deposit_activated_at, insert_deposit_with_graphs,
            insert_test_membership, make_confirmed_stake_sm, mock_bitcoin_rpc, test_empty_registry,
            test_extended_operator_table, test_fdb_config, test_membership_table,
            test_operator_table, test_populated_registry, test_registry_with_cap, test_sm_config,
            test_stake_sm_cfg, unavailable_bitcoin_client,
        },
    };

    // ===== Basic CRUD tests =====

    #[test]
    fn deposit_events_use_the_live_payout_timeout_without_changing_stored_config() {
        let original = test_populated_registry(1);
        let mut deposit = original.get_deposit(&0).unwrap().clone();
        let stored_timeout = deposit.cfg().cooperative_payout_timeout_blocks();
        let stored_cfg = deposit.cfg().clone();
        let fulfillment_height = INITIAL_BLOCK_HEIGHT;
        deposit.state = DepositState::Fulfilled {
            last_block_height: fulfillment_height,
            assignee: TEST_POV_IDX,
            fulfillment_txid: generate_txid(),
            fulfillment_height,
            cooperative_payout_deadline: fulfillment_height + stored_timeout,
        };

        for live_timeout in [stored_timeout - 10, stored_timeout + 10, 0] {
            let mut cfg = original.cfg().clone();
            Arc::make_mut(&mut cfg.deposit).cooperative_payout_timeout_blocks = live_timeout;
            let mut registry = SMRegistry::new(cfg);
            registry.insert_deposit(0, deposit.clone()).unwrap();

            let block_height = fulfillment_height + live_timeout.max(1);
            let outcome = registry
                .process_event(
                    &SMId::Deposit(0),
                    DepositEvent::NewBlock(DepositNewBlock { block_height }).into(),
                )
                .unwrap();

            assert!(matches!(outcome, ProcessOutcome::Applied(_)));
            let recovered = registry.get_deposit(&0).unwrap();
            assert_eq!(recovered.cfg(), &stored_cfg);
            assert!(matches!(
                recovered.state(),
                DepositState::CooperativePathFailed { .. }
            ));
        }
    }

    #[test]
    fn recovered_deposit_with_stored_zero_timeout_retries_when_live_timeout_is_positive() {
        let original = test_populated_registry(1);
        let mut deposit = original.get_deposit(&0).unwrap().clone();
        Arc::make_mut(&mut deposit.cfg).cooperative_payout_timeout_blocks = 0;
        deposit.state = DepositState::Fulfilled {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            assignee: TEST_POV_IDX,
            fulfillment_txid: generate_txid(),
            fulfillment_height: INITIAL_BLOCK_HEIGHT,
            cooperative_payout_deadline: INITIAL_BLOCK_HEIGHT,
        };
        let mut registry = SMRegistry::new(original.cfg().clone());
        registry.insert_deposit(0, deposit).unwrap();

        let outcome = registry
            .process_event(
                &SMId::Deposit(0),
                DepositEvent::RetryTick(RetryTickEvent).into(),
            )
            .unwrap();

        let ProcessOutcome::Applied(output) = outcome else {
            panic!("retry tick must apply");
        };
        assert!(matches!(
            output.duties.as_slice(),
            [UnifiedDuty::Deposit(
                DepositDuty::RequestPayoutNonces { .. }
            )]
        ));
        assert_eq!(
            registry
                .get_deposit(&0)
                .unwrap()
                .cfg()
                .cooperative_payout_timeout_blocks(),
            0
        );

        let live_timeout = original.cfg().deposit.cooperative_payout_timeout_blocks();
        registry
            .process_event(
                &SMId::Deposit(0),
                DepositEvent::NewBlock(DepositNewBlock {
                    block_height: INITIAL_BLOCK_HEIGHT + live_timeout,
                })
                .into(),
            )
            .unwrap();
        assert!(matches!(
            registry.get_deposit(&0).unwrap().state(),
            DepositState::CooperativePathFailed { .. }
        ));
    }

    /// Without a hook every request is approved, so an assignment and a retry both end in a
    /// payment, under the configuration stored with the deposit.
    #[tokio::test]
    async fn fulfillment_assignment_and_retry_keep_the_deposits_fee_and_magic_bytes() {
        use strata_bridge_exec::sidecar_hook::FulfillmentRequests;
        use strata_bridge_screening_api::WithdrawalRequest;
        use strata_bridge_sm::{
            deposit::{
                duties::DepositDuty,
                events::{RetryTickEvent, WithdrawalAssignedEvent},
            },
            tx_classifier::{TxClassifier, is_fulfillment},
        };
        use strata_bridge_test_utils::bridge_fixtures::random_p2tr_desc;
        use strata_bridge_tx_graph::transactions::prelude::{
            WithdrawalFulfillmentData, WithdrawalFulfillmentTx,
        };

        let original = test_populated_registry(1);
        let mut deposit = original.get_deposit(&0).unwrap().clone();
        let stored = deposit.cfg().clone();
        deposit.state = DepositState::Deposited {
            last_block_height: INITIAL_BLOCK_HEIGHT,
        };
        let mut startup = original.cfg().clone();
        let startup_deposit = Arc::make_mut(&mut startup.deposit);
        startup_deposit.operator_fee += Amount::from_sat(100);
        startup_deposit.magic_bytes = [0x4e, 0x45, 0x57, 0x21].into();
        let mut registry = SMRegistry::new(startup.clone());
        registry.insert_deposit(0, deposit).unwrap();
        let recipient = random_p2tr_desc();

        for event in [
            DepositEvent::WithdrawalAssigned(WithdrawalAssignedEvent {
                assignee: TEST_POV_IDX,
                deadline: INITIAL_BLOCK_HEIGHT + 100,
                recipient_desc: recipient.clone(),
            }),
            DepositEvent::RetryTick(RetryTickEvent),
        ] {
            let ProcessOutcome::Applied(output) = registry
                .process_event(&SMId::Deposit(0), event.into())
                .unwrap()
            else {
                panic!("assignment and retry must apply");
            };
            let [
                UnifiedDuty::Deposit(DepositDuty::RequestFulfillmentDecision {
                    deposit_idx,
                    assignee,
                    deadline,
                    recipient_desc,
                    cfg,
                    ..
                }),
            ] = output.duties.as_slice()
            else {
                panic!("expected one decision request, got {:?}", output.duties);
            };
            let request = WithdrawalRequest {
                deposit_idx: *deposit_idx,
                assignee: *assignee,
                deadline: *deadline,
                amount: cfg.deposit_amount(),
                operator_fee: cfg.operator_fee(),
                destination: recipient_desc.clone(),
            };
            let (requests, mut decisions) = FulfillmentRequests::new();
            requests.ask(None, &request, Duration::ZERO).await;
            let decision = decisions.try_recv().expect("no hook approves at once");
            let batch =
                apply_offchain_event(&mut registry, &UnifiedEvent::FulfillmentDecided(decision));
            let [
                UnifiedDuty::Deposit(DepositDuty::FulfillWithdrawalRequest {
                    deposit_idx,
                    recipient_desc,
                    cfg,
                    ..
                }),
            ] = batch.duties.as_slice()
            else {
                panic!("expected one fulfillment duty, got {:?}", batch.duties);
            };
            assert_eq!(*cfg, stored);
            let tx = WithdrawalFulfillmentTx::new(
                WithdrawalFulfillmentData {
                    deposit_idx: *deposit_idx,
                    user_amount: cfg.deposit_amount() - cfg.operator_fee(),
                    magic_bytes: cfg.magic_bytes(),
                },
                recipient_desc.clone(),
            )
            .into_unsigned_tx();
            let sm = registry.get_deposit(&0).unwrap();
            assert!(matches!(
                sm.classify_tx(
                    &stored.cooperative_payout_timeout_blocks(),
                    &tx,
                    INITIAL_BLOCK_HEIGHT + 1
                ),
                Some(DepositEvent::FulfillmentConfirmed(_))
            ));
            // Either startup value would make this fulfillment unrecognizable.
            assert!(!is_fulfillment(
                cfg.magic_bytes(),
                *deposit_idx,
                cfg.deposit_amount(),
                startup.deposit.operator_fee,
                recipient_desc,
                &tx,
            ));
            assert!(!is_fulfillment(
                startup.deposit.magic_bytes,
                *deposit_idx,
                cfg.deposit_amount(),
                cfg.operator_fee(),
                recipient_desc,
                &tx,
            ));
        }
    }

    #[test]
    fn new_registry_is_empty() {
        let registry = test_empty_registry();
        assert_eq!(registry.num_deposits(), 0);
        assert!(registry.get_all_ids().is_empty());
    }

    #[test]
    fn num_active_deposits_excludes_spent_aborted_and_skipped() {
        // Deposits are never pruned, so capacity has to be measured by state.
        let mut registry = test_populated_registry(4);
        registry.deposits.get_mut(&0).unwrap().state = DepositState::Spent {
            fulfillment_txid: None,
            assignee: None,
        };
        registry.deposits.get_mut(&1).unwrap().state = DepositState::Aborted;
        registry.deposits.get_mut(&2).unwrap().state =
            DepositState::Skipped(SkipReason::CapReached);

        assert_eq!(registry.num_active_deposits(), 1);
        assert_eq!(
            registry.num_deposits(),
            4,
            "terminal deposits stay registered"
        );
    }

    #[test]
    fn deposit_cap_reached_compares_live_deposits_with_cap() {
        let mut registry = test_registry_with_cap(Some(1));
        assert!(!registry.deposit_cap_reached());

        insert_deposit_with_graphs(&mut registry, 0);
        assert!(registry.deposit_cap_reached());

        registry.deposits.get_mut(&0).unwrap().state = DepositState::Aborted;
        assert!(
            !registry.deposit_cap_reached(),
            "a freed slot reopens admission"
        );

        assert!(
            !test_populated_registry(3).deposit_cap_reached(),
            "no cap means no limit"
        );
    }

    // ===== Safe-harbour latch tests =====

    /// Builds a P2TR [`SafeHarborAddress`] from a 32-byte x-only pubkey payload.
    ///
    /// `new_p2tr` rejects payloads that are not valid on-curve x-coordinates (only ~half of all
    /// 32-byte values are), so `a`/`b` below use fills known to be valid; e.g. `[3u8; 32]` is not.
    fn safe_harbour_address(payload: [u8; 32]) -> SafeHarborAddress {
        let descriptor =
            bitcoin_bosd::Descriptor::new_p2tr(&payload).expect("valid x-only public key");
        SafeHarborAddress::try_from(descriptor).expect("p2tr descriptor accepted")
    }

    fn safe_harbour_address_a() -> SafeHarborAddress {
        safe_harbour_address([2u8; 32])
    }

    fn safe_harbour_address_b() -> SafeHarborAddress {
        safe_harbour_address([7u8; 32])
    }

    #[test]
    fn safe_harbour_defaults_to_inactive() {
        let registry = test_empty_registry();
        assert!(!registry.safe_harbour_active());
        assert_eq!(registry.safe_harbour_address(), None);
    }

    #[test]
    fn activate_safe_harbour_latches_address() {
        let mut registry = test_empty_registry();
        let address = safe_harbour_address_a();

        assert!(
            registry.activate_safe_harbour(address.clone()),
            "first activation must report it latched"
        );
        assert!(registry.safe_harbour_active());
        assert_eq!(registry.safe_harbour_address(), Some(&address));
    }

    #[test]
    fn activate_safe_harbour_is_monotonic_first_write_wins() {
        // Models the reorg/convergence property: once a node has latched the activation, a later
        // observation (even one carrying a different address) must not change or clear the latch.
        let mut registry = test_empty_registry();
        let first = safe_harbour_address_a();
        let second = safe_harbour_address_b();
        assert_ne!(first, second);

        assert!(registry.activate_safe_harbour(first.clone()));
        assert!(
            !registry.activate_safe_harbour(second),
            "a subsequent activation must be a no-op and report it did not latch"
        );

        assert!(registry.safe_harbour_active());
        assert_eq!(
            registry.safe_harbour_address(),
            Some(&first),
            "the originally latched address must be preserved"
        );
    }

    fn local_covenant() -> OperatorTable {
        test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX)
    }

    #[test]
    fn last_deposit_idx_is_the_highest_registered_index() {
        let mut registry = test_empty_registry();
        assert_eq!(
            registry.last_deposit_idx(),
            None,
            "An empty registry has no previous deposit"
        );
        insert_deposit_with_graphs(&mut registry, 7);
        insert_deposit_with_graphs(&mut registry, 3);
        assert_eq!(
            registry.last_deposit_idx(),
            Some(7),
            "The highest registered index must be reported regardless of insertion order"
        );
    }

    #[test]
    fn last_covenant_deposit_idx_ignores_other_covenants() {
        let mut registry = test_empty_registry();
        let earlier = insert_deposit_activated_at(&mut registry, 4, INITIAL_BLOCK_HEIGHT);
        let later = insert_deposit_activated_at(&mut registry, 1, INITIAL_BLOCK_HEIGHT + 10);
        insert_deposit_activated_at(&mut registry, 9, INITIAL_BLOCK_HEIGHT);
        insert_deposit_activated_at(&mut registry, 2, INITIAL_BLOCK_HEIGHT + 10);

        assert_eq!(
            registry.last_covenant_deposit_idx(earlier),
            Some(9),
            "A covenant's progress must be its own highest retained index"
        );
        assert_eq!(
            registry.last_covenant_deposit_idx(later),
            Some(2),
            "Larger indices of another covenant must not advance this covenant's progress"
        );
        let unused =
            CovenantId::from_operator_table(&local_covenant(), INITIAL_BLOCK_HEIGHT + 20).unwrap();
        assert_eq!(
            registry.last_covenant_deposit_idx(unused),
            None,
            "A covenant without admitted deposits must report empty progress"
        );
    }

    #[test]
    fn last_covenant_deposit_idx_counts_skipped_and_terminal_deposits() {
        let mut registry = test_empty_registry();
        let covenant = insert_deposit_activated_at(&mut registry, 3, INITIAL_BLOCK_HEIGHT);
        insert_deposit_activated_at(&mut registry, 5, INITIAL_BLOCK_HEIGHT);
        registry.deposits.get_mut(&3).unwrap().state = DepositState::Aborted;
        registry.deposits.get_mut(&5).unwrap().state =
            DepositState::Skipped(SkipReason::CapReached);

        assert_eq!(
            registry.last_covenant_deposit_idx(covenant),
            Some(5),
            "Retained skipped and terminal deposits must keep their indices allocated"
        );
    }

    #[test]
    fn next_deposit_idx_seeds_an_empty_sequence_from_the_offset() {
        for offset in [0, 1200] {
            let registry = SMRegistry::new(SMConfig {
                deposit_index_offset: offset,
                ..test_sm_config()
            });
            assert_eq!(
                registry.next_deposit_idx(None, &local_covenant(), TEST_POV_IDX),
                Ok(offset),
                "A sequence without a previous index must start at offset {offset}"
            );
        }
    }

    #[test]
    fn next_deposit_idx_continues_supplied_progress_regardless_of_the_offset() {
        let offset = 1200;
        let registry = SMRegistry::new(SMConfig {
            deposit_index_offset: offset,
            ..test_sm_config()
        });
        for previous in [7, offset, 5000] {
            assert_eq!(
                registry.next_deposit_idx(Some(previous), &local_covenant(), TEST_POV_IDX),
                Ok(previous + 1),
                "Progress {previous} must continue without reapplying offset {offset}"
            );
        }
    }

    #[test]
    fn next_deposit_idx_seeds_only_covenants_with_the_local_operator() {
        let registry = SMRegistry::new(SMConfig {
            deposit_index_offset: 1200,
            ..test_sm_config()
        });
        let foreign_operator = N_TEST_OPERATORS as OperatorIdx;
        assert_eq!(
            registry.next_deposit_idx(None, &local_covenant(), foreign_operator),
            Err(RegistryInsertError::OffsetOutsideLocalCovenant(
                foreign_operator
            )),
            "The offset must not seed a sequence for a covenant without the local operator"
        );
        assert_eq!(
            registry.next_deposit_idx(Some(4), &local_covenant(), foreign_operator),
            Ok(5),
            "Continuing an existing sequence must not depend on the offset check"
        );
    }

    #[test]
    fn insert_and_get_deposit() {
        let registry = test_populated_registry(1);
        assert!(registry.get_deposit(&0).is_some());
    }

    #[test]
    fn insert_and_get_graph() {
        let registry = test_populated_registry(1);
        let gidx = GraphIdx {
            deposit: 0,
            operator: 0,
        };
        assert!(registry.get_graph(&gidx).is_some());
    }

    #[test]
    fn insert_deposit_duplicate_returns_error_and_preserves_original() {
        let mut registry = test_populated_registry(1);
        let duplicate = registry
            .get_deposit(&0)
            .expect("fixture must contain deposit 0")
            .clone();

        let result = registry.insert_deposit(0, duplicate);
        assert_eq!(result, Err(RegistryInsertError::DepositAlreadyExists(0)));
        assert_eq!(registry.num_deposits(), 1);
        assert!(registry.get_deposit(&0).is_some());
    }

    #[test]
    fn insert_graph_duplicate_returns_error_and_preserves_original() {
        let mut registry = test_populated_registry(1);
        let gidx = GraphIdx {
            deposit: 0,
            operator: 0,
        };
        let duplicate = registry
            .get_graph(&gidx)
            .expect("fixture must contain graph (0, 0)")
            .clone();

        let result = registry.insert_graph(gidx, duplicate);
        assert_eq!(result, Err(RegistryInsertError::GraphAlreadyExists(gidx)));
        assert_eq!(registry.get_graph_ids().len(), N_TEST_OPERATORS);
        assert!(registry.get_graph(&gidx).is_some());
    }

    #[test]
    fn next_deposit_idx_non_empty_is_max_plus_one() {
        let registry = test_populated_registry(3);
        assert_eq!(
            registry.next_deposit_idx(registry.last_deposit_idx(), &local_covenant(), TEST_POV_IDX),
            Ok(3)
        );
    }

    #[test]
    fn next_deposit_idx_sparse_keys_returns_max_plus_one() {
        let mut registry = test_empty_registry();
        const MAX_IDX: DepositIdx = 9;
        let min_idx = rand::random::<DepositIdx>() % MAX_IDX;
        insert_deposit_with_graphs(&mut registry, min_idx);
        insert_deposit_with_graphs(&mut registry, MAX_IDX);

        assert_eq!(
            registry.next_deposit_idx(registry.last_deposit_idx(), &local_covenant(), TEST_POV_IDX),
            Ok(MAX_IDX + 1)
        );
    }

    #[test]
    fn next_deposit_idx_rejects_indices_without_a_game_index() {
        let last_game_idx = DepositIdx::MAX - 1;

        let registry = test_empty_registry();
        assert_eq!(
            registry.next_deposit_idx(Some(last_game_idx), &local_covenant(), TEST_POV_IDX),
            Err(RegistryInsertError::DepositIdxExhausted(DepositIdx::MAX)),
            "An index after {last_game_idx} has no game index and must not be allocated"
        );

        for (offset, expected) in [
            (last_game_idx, Ok(last_game_idx)),
            (
                DepositIdx::MAX,
                Err(RegistryInsertError::DepositIdxExhausted(DepositIdx::MAX)),
            ),
        ] {
            let registry = SMRegistry::new(SMConfig {
                deposit_index_offset: offset,
                ..test_sm_config()
            });
            assert_eq!(
                registry.next_deposit_idx(None, &local_covenant(), TEST_POV_IDX),
                expected,
                "A sequence may start at offset {offset} only if it has a game index"
            );
        }
    }

    #[test]
    fn next_deposit_idx_overflow_errors() {
        let mut registry = test_empty_registry();
        insert_deposit_with_graphs(&mut registry, DepositIdx::MAX);

        assert_eq!(
            registry.next_deposit_idx(registry.last_deposit_idx(), &local_covenant(), TEST_POV_IDX),
            Err(RegistryInsertError::DepositIdxExhausted(DepositIdx::MAX))
        );
    }

    #[test]
    fn contains_id_true_for_existing() {
        let registry = test_populated_registry(1);

        assert!(registry.contains_id(&SMId::Deposit(0)));
        assert!(registry.contains_id(&SMId::Graph(GraphIdx {
            deposit: 0,
            operator: 1,
        })));
    }

    #[test]
    fn contains_id_false_for_missing() {
        let registry = test_populated_registry(1);

        assert!(!registry.contains_id(&SMId::Deposit(99)));
        assert!(!registry.contains_id(&SMId::Graph(GraphIdx {
            deposit: 99,
            operator: 0,
        })));
    }

    #[test]
    fn get_all_ids_both_types() {
        let registry = test_populated_registry(1);
        let ids = registry.get_all_ids();

        // 1 deposit + N_TEST_OPERATORS graphs (test_populated_registry does not pre-bootstrap
        // stake SMs — tests that exercise stake-gated logic compose those explicitly).
        assert_eq!(ids.len(), 1 + N_TEST_OPERATORS);

        let has_deposit = ids.iter().any(|id| matches!(id, SMId::Deposit(0)));
        let graph_count = ids.iter().filter(|id| matches!(id, SMId::Graph(_))).count();

        assert!(has_deposit);
        assert_eq!(graph_count, N_TEST_OPERATORS);
    }

    // ===== lookup_operator tests =====

    #[test]
    fn lookup_operator_pov() {
        let registry = test_populated_registry(1);
        let id = SMId::Deposit(0);

        let op_idx = registry.lookup_operator(&id, &OperatorKey::Pov);
        assert_eq!(op_idx, Some(TEST_POV_IDX));
    }

    #[test]
    fn lookup_operator_peer_known() {
        let registry = test_populated_registry(1);
        let id = SMId::Deposit(0);

        // Get the P2P key of operator 1 from the operator table used to construct the SM
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let p2p_key = table.idx_to_p2p_key(&1).unwrap().clone();

        let op_idx = registry.lookup_operator(&id, &OperatorKey::Peer(&p2p_key));
        assert_eq!(op_idx, Some(1));
    }

    #[test]
    fn lookup_operator_peer_unknown() {
        let registry = test_populated_registry(1);
        let id = SMId::Deposit(0);

        // A P2P key that doesn't belong to any operator
        let unknown_key = P2POperatorPubKey::from(vec![0xFFu8; 33]);
        let op_idx = registry.lookup_operator(&id, &OperatorKey::Peer(&unknown_key));
        assert!(op_idx.is_none());
    }

    #[test]
    fn lookup_operator_missing_sm() {
        let registry = test_populated_registry(1);
        let id = SMId::Deposit(99);

        let op_idx = registry.lookup_operator(&id, &OperatorKey::Pov);
        assert!(op_idx.is_none());
    }

    // ===== cross-SM context tests =====

    #[test]
    fn graph_cross_sm_context_includes_owner_unstaking_preimage() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let preimage = [0x42; 32];

        registry
            .insert_stake(preimage_revealed_stake_sm(
                graph_idx.operator,
                table,
                preimage,
            ))
            .unwrap();

        bind_graph_stake(&mut registry, graph_idx, preimage);
        let context = registry.resolve_cross_sm_context(&SMId::Graph(graph_idx));
        assert_eq!(context.unstaking_preimage(), Some(preimage));
    }

    #[test]
    fn graph_cross_sm_context_does_not_use_different_operator_preimage() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };

        registry
            .insert_stake(preimage_revealed_stake_sm(2, table, [0x24; 32]))
            .unwrap();

        let context = registry.resolve_cross_sm_context(&SMId::Graph(graph_idx));
        assert_eq!(context.unstaking_preimage(), None);
    }

    #[test]
    fn deposit_cross_sm_context_includes_pov_unstaking_preimage() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let preimage = [0x42; 32];

        registry
            .insert_stake(preimage_revealed_stake_sm(TEST_POV_IDX, table, preimage))
            .unwrap();

        let context = registry.resolve_cross_sm_context(&SMId::Deposit(0));
        assert_eq!(
            context.unstaking_preimage(),
            Some(preimage),
            "a deposit sees the revealed preimage of the POV's own stake"
        );
    }

    #[test]
    fn deposit_cross_sm_context_does_not_use_other_operator_preimage() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);

        registry
            .insert_stake(preimage_revealed_stake_sm(
                TEST_POV_IDX + 1,
                table,
                [0x24; 32],
            ))
            .unwrap();

        let context = registry.resolve_cross_sm_context(&SMId::Deposit(0));
        assert_eq!(
            context.unstaking_preimage(),
            None,
            "another operator's revealed preimage does not concern the POV's fulfillments"
        );
    }

    /// Anyone holding the POV's unstaking preimage can burn the claim that would reimburse a
    /// fulfillment, so the registry drops the request to pay it after assignment and on retry.
    #[test]
    fn process_event_drops_fulfillment_after_pov_preimage_reveal() {
        use strata_bridge_sm::deposit::events::{RetryTickEvent, WithdrawalAssignedEvent};
        use strata_bridge_test_utils::bridge_fixtures::random_p2tr_desc;

        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        registry
            .insert_stake(preimage_revealed_stake_sm(TEST_POV_IDX, table, [0x42; 32]))
            .unwrap();
        registry.deposits.get_mut(&0).unwrap().state = DepositState::Deposited {
            last_block_height: INITIAL_BLOCK_HEIGHT,
        };

        for event in [
            DepositEvent::WithdrawalAssigned(WithdrawalAssignedEvent {
                assignee: TEST_POV_IDX,
                deadline: INITIAL_BLOCK_HEIGHT + 100,
                recipient_desc: random_p2tr_desc(),
            }),
            DepositEvent::RetryTick(RetryTickEvent),
        ] {
            let ProcessOutcome::Applied(output) = registry
                .process_event(&SMId::Deposit(0), event.into())
                .unwrap()
            else {
                panic!("assignment and retry must apply");
            };
            assert!(
                output.duties.is_empty(),
                "no fulfillment may be emitted after the POV's preimage is revealed, got {:?}",
                output.duties
            );
        }
        assert!(
            matches!(
                registry.get_deposit(&0).unwrap().state(),
                DepositState::Assigned { assignee, .. } if *assignee == TEST_POV_IDX
            ),
            "the assignment is still recorded"
        );
    }

    /// The preimage is revealed after the request went out and before its approval arrives, so the
    /// approval, which still matches the assignment, pays nothing.
    #[test]
    fn a_preimage_revealed_during_the_wait_for_an_approval_means_no_payment() {
        use strata_bridge_sm::deposit::events::{FulfillmentDecidedEvent, WithdrawalAssignedEvent};
        use strata_bridge_test_utils::bridge_fixtures::random_p2tr_desc;

        for is_revealed in [false, true] {
            let mut registry = test_populated_registry(1);
            let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            insert_confirmed_stake(&mut registry, TEST_POV_IDX, table, generate_txid());
            registry.deposits.get_mut(&0).unwrap().state = DepositState::Deposited {
                last_block_height: INITIAL_BLOCK_HEIGHT,
            };
            let apply = |registry: &mut SMRegistry, event: DepositEvent| {
                let ProcessOutcome::Applied(output) = registry
                    .process_event(&SMId::Deposit(0), event.into())
                    .unwrap()
                else {
                    panic!("assignment and approval must apply");
                };
                output.duties
            };

            let duties = apply(
                &mut registry,
                DepositEvent::WithdrawalAssigned(WithdrawalAssignedEvent {
                    assignee: TEST_POV_IDX,
                    deadline: INITIAL_BLOCK_HEIGHT + 100,
                    recipient_desc: random_p2tr_desc(),
                }),
            );
            assert!(matches!(
                duties.as_slice(),
                [UnifiedDuty::Deposit(
                    DepositDuty::RequestFulfillmentDecision { .. }
                )]
            ));

            if is_revealed {
                let deposit = registry.get_deposit(&0).unwrap().context();
                let key = StakeKey::new(deposit.covenant(), TEST_POV_IDX);
                reveal(&mut registry, &key, [0x42; 32]);
            }

            let duties = apply(
                &mut registry,
                DepositEvent::FulfillmentDecided(FulfillmentDecidedEvent::Approved {
                    deposit_idx: 0,
                    assignee: TEST_POV_IDX,
                }),
            );
            let pays = matches!(
                duties.as_slice(),
                [UnifiedDuty::Deposit(
                    DepositDuty::FulfillWithdrawalRequest { .. }
                )]
            );
            assert_eq!(pays, !is_revealed, "{duties:?}");
            assert_eq!(duties.is_empty(), is_revealed, "{duties:?}");
        }
    }

    // ===== process_event error tests =====

    #[test]
    fn process_event_sm_not_found() {
        let mut registry = test_populated_registry(1);
        let missing_id = SMId::Deposit(99);
        let event = SMEvent::Deposit(Box::new(DepositEvent::NewBlock(DepositNewBlock {
            block_height: 200,
        })));

        let result = registry.process_event(&missing_id, event);
        assert!(matches!(result, Err(ProcessError::SMNotFound(_))));
    }

    #[test]
    fn process_event_type_mismatch() {
        let mut registry = test_populated_registry(1);

        // Send a graph event to a deposit SM ID → InvalidInvocation
        let deposit_id = SMId::Deposit(0);
        let graph_event = SMEvent::Graph(Box::new(GraphEvent::NewBlock(GraphNewBlock {
            block_height: 200,
        })));

        let result = registry.process_event(&deposit_id, graph_event);
        assert!(matches!(result, Err(ProcessError::InvalidInvocation(_, _))));
    }

    #[test]
    fn inapplicable_nag_received_maps_to_ignored_outcome() {
        let mut registry = test_populated_registry(1);
        let deposit_id = SMId::Deposit(0);
        let event = SMEvent::Deposit(Box::new(DepositEvent::NagReceived(NagReceivedEvent {
            payload: NagRequestPayload::DepositNonce { deposit_idx: 0 },
            sender_operator_idx: 1,
        })));

        let result = registry.process_event(&deposit_id, event);

        assert!(matches!(
            result,
            Ok(ProcessOutcome::Ignored {
                id: SMId::Deposit(0),
                event: SMEvent::Deposit(_),
                reason: IgnoredEventReason::Rejected(reason),
            }) if reason.contains("Inapplicable DepositNonce nag")
                && reason.contains("expected state(s): GraphGenerated | DepositNoncesCollected")
                && reason.contains("payload=NagRequestPayload::DepositNonce")
        ));
    }

    #[test]
    fn process_event_appends_graph_post_stf_duties_from_cross_sm_context() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let preimage = [0x42; 32];

        registry
            .insert_stake(preimage_revealed_stake_sm(
                graph_idx.operator,
                table,
                preimage,
            ))
            .unwrap();
        set_graph_claimed_with_unstaking_image(&mut registry, graph_idx, preimage);

        let outcome = registry
            .process_event(
                &SMId::Graph(graph_idx),
                GraphEvent::NewBlock(GraphNewBlock {
                    block_height: INITIAL_BLOCK_HEIGHT + 1,
                })
                .into(),
            )
            .unwrap();

        let ProcessOutcome::Applied(output) = outcome else {
            panic!("expected applied outcome, got {outcome:?}");
        };
        assert!(
            output.duties.iter().any(|duty| {
                matches!(
                    duty,
                    UnifiedDuty::Graph(GraphDuty::PublishUnstakingBurn {
                        graph_idx: duty_graph_idx,
                        unstaking_preimage,
                        ..
                    }) if *duty_graph_idx == graph_idx && *unstaking_preimage == preimage
                )
            }),
            "expected PublishUnstakingBurn duty, got {:?}",
            output.duties
        );
    }

    #[test]
    fn sm_error_duplicate_maps_to_ignored_outcome() {
        let id = SMId::Deposit(7);
        let event = SMEvent::Deposit(Box::new(DepositEvent::NewBlock(DepositNewBlock {
            block_height: 200,
        })));

        let result = process_result_from_sm_error(
            &id,
            event,
            BridgeSMError::Duplicate {
                state: Box::new("state".to_string()),
                event: Box::new("event".to_string()),
            },
        );

        assert!(matches!(
            result,
            Ok(ProcessOutcome::Ignored {
                id: SMId::Deposit(7),
                event: SMEvent::Deposit(_),
                reason: IgnoredEventReason::Duplicate,
            })
        ));
    }

    #[test]
    fn sm_error_rejected_maps_to_ignored_outcome() {
        let id = SMId::Deposit(8);
        let event = SMEvent::Deposit(Box::new(DepositEvent::NewBlock(DepositNewBlock {
            block_height: 210,
        })));
        let reason = "stale event".to_string();

        let result = process_result_from_sm_error(
            &id,
            event,
            BridgeSMError::Rejected {
                state: Box::new("state".to_string()),
                reason: reason.clone(),
                event: Box::new("event".to_string()),
            },
        );

        assert!(matches!(
            result,
            Ok(ProcessOutcome::Ignored {
                id: SMId::Deposit(8),
                event: SMEvent::Deposit(_),
                reason: IgnoredEventReason::Rejected(reject_reason),
            }) if reject_reason == reason
        ));
    }

    #[test]
    fn sm_error_invalid_event_maps_to_fatal_process_error() {
        let id = SMId::Deposit(9);
        let event = SMEvent::Deposit(Box::new(DepositEvent::NewBlock(DepositNewBlock {
            block_height: 220,
        })));
        let reason = "invalid transition".to_string();

        let state_str = "state".to_string();
        let result = process_result_from_sm_error(
            &id,
            event.clone(),
            BridgeSMError::InvalidEvent {
                state: Box::new(state_str.clone()),
                event: Box::new("event".to_string()),
                reason: Some(reason.clone()),
            },
        );

        assert!(matches!(
            result,
            Err(ProcessError::InvariantViolation(dep_id, dep_event, state, err_reason))
                if err_reason == reason && state == state_str && *dep_id == id && dep_event == event
        ));
    }

    fn preimage_revealed_stake_sm(
        operator_idx: OperatorIdx,
        operator_table: OperatorTable,
        preimage: [u8; 32],
    ) -> StakeSM {
        let sm = make_confirmed_stake_sm(operator_idx, operator_table, generate_txid());
        let context = sm.context;
        let StakeState::Confirmed {
            stake_data,
            summary,
            signatures,
            ..
        } = sm.state
        else {
            unreachable!("test helper constructs Confirmed state");
        };

        StakeSM {
            context,
            cfg: test_stake_sm_cfg(),
            state: StakeState::PreimageRevealed {
                last_block_height: INITIAL_BLOCK_HEIGHT,
                stake_data,
                summary,
                preimage,
                unstaking_intent_block_height: INITIAL_BLOCK_HEIGHT,
                signatures,
            },
        }
    }

    fn bind_graph_stake(registry: &mut SMRegistry, graph_idx: GraphIdx, preimage: [u8; 32]) {
        let graph = registry.graphs.get_mut(&graph_idx).unwrap();
        let stake = registry.stakes.get(&graph.context.stake_key()).unwrap();
        graph.context.stake_outpoint =
            OutPoint::new(stake.state().stake_txid().unwrap(), StakeTx::STAKE_VOUT);
        graph.context.unstaking_image = sha256::Hash::hash(&preimage);
    }

    fn set_graph_claimed_with_unstaking_image(
        registry: &mut SMRegistry,
        graph_idx: GraphIdx,
        preimage: [u8; 32],
    ) {
        bind_graph_stake(registry, graph_idx, preimage);
        let cfg = registry.cfg.graph.clone();
        let graph = registry
            .graphs
            .get_mut(&graph_idx)
            .expect("test registry must contain graph");
        graph.context.unstaking_image = sha256::Hash::hash(&preimage);

        let graph_data = DepositParams {
            game_index: NonZero::new(graph_idx.deposit + 1).expect("deposit index + 1 is non-zero"),
            claim_funds: OutPoint::default(),
            deposit_outpoint: graph.context.deposit_outpoint(),
            adaptor_pubkeys: (0..N_TEST_OPERATORS - 1)
                .map(|_| generate_xonly_pubkey())
                .collect(),
            fault_pubkeys: (0..N_TEST_OPERATORS - 1)
                .map(|_| generate_xonly_pubkey())
                .collect(),
        };
        let graph_summary = generate_game_graph(&cfg, graph.context(), &graph_data)
            .expect("game graph is valid")
            .summarize();

        graph.state = GraphState::Claimed {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            graph_data,
            graph_summary,
            signatures: Default::default(),
            fulfillment_txid: Some(generate_txid()),
            fulfillment_block_height: Some(INITIAL_BLOCK_HEIGHT),
            claim_block_height: INITIAL_BLOCK_HEIGHT,
            stake_spent: None,
            payout_connector_spent: None,
            payout_blocker: None,
        };
    }

    fn test_covenant(table: &OperatorTable) -> CovenantId {
        CovenantId::from_operator_table(table, INITIAL_BLOCK_HEIGHT).unwrap()
    }

    #[tokio::test]
    async fn durable_first_pass_preserves_historical_preimage_for_second_pass_burn() {
        let table = test_membership_table();
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let preimage = [0x42; 32];
        let mut registry = test_empty_registry();
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT);
        for operator in table.operator_idxs() {
            registry
                .insert_stake(make_confirmed_stake_sm(
                    operator,
                    table.clone(),
                    generate_txid(),
                ))
                .unwrap();
        }
        let mut initial = BlockEvent {
            block: generate_block_with_height(100),
            status: BlockStatus::Buried,
        };
        initial
            .block
            .txdata
            .push(DrtBuilder::aligned(&table, &registry.cfg().deposit).build());
        let mut applicator = Applicator::new(&mut registry, Some(TEST_POV_IDX));
        onchain::process_deposit_graph_pass(&mut applicator, &table, true, &initial).unwrap();
        applicator.finish();
        set_graph_claimed_with_unstaking_image(&mut registry, graph_idx, preimage);
        let key = registry.graphs[&graph_idx].context.stake_key();
        let signing_key = table.aggregated_btc_key().x_only_public_key().0;
        let stake_hash = sha256::Hash::hash(&preimage).to_byte_array();
        let mut parent = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        parent.output.extend([
            TxOut {
                value: Amount::ZERO,
                script_pubkey: Default::default(),
            },
            TxOut {
                value: Amount::ONE_SAT,
                script_pubkey: expected_stake_connector_script_pubkey(stake_hash, signing_key),
            },
        ]);
        let StakeState::Confirmed { summary, .. } =
            &mut registry.stakes.get_mut(&key).unwrap().state
        else {
            unreachable!()
        };
        summary.stake = parent.compute_txid();
        bind_graph_stake(&mut registry, graph_idx, preimage);
        let source = registry.graphs[&graph_idx].context.stake_outpoint;
        let mut intent = generate_spending_tx(source, &[]);
        let tag = TagData::new(
            BRIDGE_SUBPROTOCOL_ID,
            BridgeTxType::Unstake as u8,
            graph_idx.operator.to_be_bytes().to_vec(),
        )
        .unwrap();
        intent.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ParseConfig::new(registry.cfg().deposit.magic_bytes)
                .encode_script_buf(&tag.as_ref())
                .unwrap(),
        });
        let script = stake_connector_script(stake_hash, signing_key);
        intent.input[0].witness = Witness::from_slice(&[
            preimage.to_vec(),
            vec![2; 64],
            script.into_bytes(),
            vec![3; 33],
        ]);
        let unstaking = generate_spending_tx(OutPoint::new(intent.compute_txid(), 0), &[]);
        let StakeState::Confirmed { summary, .. } =
            &mut registry.stakes.get_mut(&key).unwrap().state
        else {
            unreachable!()
        };
        summary.unstaking_intent = intent.compute_txid();
        summary.unstaking = unstaking.compute_txid();
        // A prepared successor must not supply the historical graph's preimage.
        let mut successor = preimage_revealed_stake_sm(1, table.clone(), [0x24; 32]);
        successor.context = StakeSMCtx::new(1, test_extended_operator_table(TEST_POV_IDX));
        registry.insert_stake(successor).unwrap();
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.extend([intent, unstaking]);
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-block-preimage-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        persister
            .persist_batch(registry.get_all_ids().into_iter().collect(), &registry)
            .await
            .unwrap();
        let mut failing = persister.clone();
        // Four stake cursor groups and the membership/initialization group precede graphs.
        failing.fail_after_batches(5);
        let reply = format!(
            r#"{{"result":"{}","error":null,"id":0}}"#,
            serialize_hex(&parent)
        );
        let (bitcoin_client, server) = mock_bitcoin_rpc(vec![reply]).await;
        let batch = process_block(&bitcoin_client, &mut registry, &table, &block)
            .await
            .unwrap();
        assert!(matches!(
            failing.persist_batches(batch.tracker, &registry).await,
            Err(PersistError::InjectedFailure)
        ));
        assert_eq!(server.await.unwrap().len(), 1);
        let bitcoin_client = unavailable_bitcoin_client();
        let mut restored = persister
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        assert!(
            matches!(restored.get_stake(&key).unwrap().state(), StakeState::Unstaked { preimage: actual, .. } if *actual == preimage),
            "the later transaction must still run after the intent sets the stake's height"
        );
        assert_eq!(
            restored
                .get_graph(&graph_idx)
                .unwrap()
                .state()
                .last_processed_block_height(),
            Some(&100)
        );
        let batch = process_block(&bitcoin_client, &mut restored, &table, &block)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        let duties = batch.duties;
        assert!(duties.iter().any(|duty| matches!(duty,
            UnifiedDuty::Graph(GraphDuty::PublishUnstakingBurn { graph_idx: target, unstaking_preimage, .. })
                if *target == graph_idx && *unstaking_preimage == preimage)), "historical preimage must reach the graph producer after recovery");
        assert!(!duties.iter().any(|duty| matches!(duty,
            UnifiedDuty::Graph(GraphDuty::PublishUnstakingBurn { unstaking_preimage, .. }) if *unstaking_preimage == [0x24; 32])));
        let batch = process_block(&bitcoin_client, &mut restored, &table, &block)
            .await
            .unwrap();
        assert!(batch.duties.is_empty());
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        drop(failing);
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[test]
    fn historical_graph_retains_preimage_after_unstaking_without_successor_fallback() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: TEST_POV_IDX,
        };
        let preimage = [0x42; 32];
        let historical = preimage_revealed_stake_sm(TEST_POV_IDX, table.clone(), preimage);
        let historical_key = historical.context().stake_key();
        // Matching images must not allow a successor to substitute for a missing historical stake.
        let mut successor = preimage_revealed_stake_sm(TEST_POV_IDX, table, preimage);
        successor.context =
            StakeSMCtx::new(TEST_POV_IDX, test_extended_operator_table(TEST_POV_IDX));
        registry.insert_stake(historical).unwrap();
        registry.insert_stake(successor).unwrap();
        bind_graph_stake(&mut registry, graph_idx, preimage);
        let original = registry.graphs[&graph_idx].context.clone();
        let id = SMId::Graph(graph_idx);
        assert_eq!(
            registry.resolve_cross_sm_context(&id).unstaking_preimage(),
            Some(preimage)
        );

        let historical = registry.stakes.get_mut(&historical_key).unwrap();
        let StakeState::PreimageRevealed {
            summary,
            preimage: revealed_preimage,
            ..
        } = historical.state()
        else {
            panic!("historical stake must have revealed its preimage");
        };
        historical.state = StakeState::Unstaked {
            preimage: *revealed_preimage,
            unstaking_txid: summary.unstaking,
        };
        assert_eq!(
            registry.resolve_stake_outpoint(&original.stake_outpoint),
            None
        );
        assert_eq!(
            registry.resolve_cross_sm_context(&id).unstaking_preimage(),
            Some(preimage)
        );

        registry
            .graphs
            .get_mut(&graph_idx)
            .unwrap()
            .context
            .unstaking_image = sha256::Hash::hash(&[0x24; 32]);
        assert_eq!(
            registry.resolve_cross_sm_context(&id).unstaking_preimage(),
            None
        );
        registry.graphs.get_mut(&graph_idx).unwrap().context = original;
        registry.stakes.remove(&historical_key);
        assert_eq!(
            registry.resolve_cross_sm_context(&id).unstaking_preimage(),
            None
        );
    }

    // ===== Covenant-scoped preimage delivery tests =====

    /// Inserts a confirmed stake for `operator` in the signing set of `table`, locked to the image
    /// of `preimage`.
    fn insert_stake_with_image(
        registry: &mut SMRegistry,
        operator: OperatorIdx,
        table: &OperatorTable,
        preimage: [u8; 32],
    ) -> StakeKey {
        let mut sm = make_confirmed_stake_sm(operator, table.clone(), generate_txid());
        if let StakeState::Confirmed { stake_data, .. } = &mut sm.state {
            stake_data.unstaking_image = sha256::Hash::hash(&preimage);
        }
        let key = sm.context().stake_key();
        registry.insert_stake(sm).unwrap();
        key
    }

    /// Moves a confirmed stake to [`StakeState::PreimageRevealed`] with `preimage`.
    fn reveal(registry: &mut SMRegistry, key: &StakeKey, preimage: [u8; 32]) {
        let sm = registry.stakes.get_mut(key).unwrap();
        let StakeState::Confirmed {
            stake_data,
            summary,
            signatures,
            ..
        } = sm.state.clone()
        else {
            panic!("only a confirmed stake can reveal its preimage");
        };
        sm.state = StakeState::PreimageRevealed {
            last_block_height: INITIAL_BLOCK_HEIGHT,
            stake_data,
            summary,
            preimage,
            unstaking_intent_block_height: INITIAL_BLOCK_HEIGHT,
            signatures,
        };
    }

    /// Binds `graph_idx` to the stake identified by `key`, as admission would.
    fn bind_to(registry: &mut SMRegistry, graph_idx: GraphIdx, key: &StakeKey) {
        let stake = &registry.stakes[key];
        let operator_table = stake.context().operator_table().clone();
        let (stake_data, summary) = match stake.state() {
            StakeState::Confirmed {
                stake_data,
                summary,
                ..
            }
            | StakeState::PreimageRevealed {
                stake_data,
                summary,
                ..
            } => (stake_data.clone(), *summary),
            state => panic!("graphs are bound to staked stakes, not {state}"),
        };
        let ctx = &mut registry.graphs.get_mut(&graph_idx).unwrap().context;
        ctx.covenant.aggregate_pubkey = key.aggregate_pubkey;
        ctx.operator_table = operator_table;
        ctx.stake_outpoint = OutPoint::new(summary.stake, StakeTx::STAKE_VOUT);
        ctx.unstaking_image = stake_data.unstaking_image;
    }

    fn resolved_preimage(registry: &SMRegistry, graph_idx: GraphIdx) -> Option<[u8; 32]> {
        registry
            .resolve_cross_sm_context(&SMId::Graph(graph_idx))
            .unstaking_preimage()
    }

    fn burn_preimage(
        registry: &mut SMRegistry,
        graph_idx: GraphIdx,
        block_height: BitcoinBlockHeight,
    ) -> Option<[u8; 32]> {
        let outcome = registry
            .process_event(
                &SMId::Graph(graph_idx),
                GraphEvent::NewBlock(GraphNewBlock { block_height }).into(),
            )
            .unwrap();
        let ProcessOutcome::Applied(output) = outcome else {
            panic!("expected applied outcome, got {outcome:?}");
        };
        output.duties.iter().find_map(|duty| match duty {
            UnifiedDuty::Graph(GraphDuty::PublishUnstakingBurn {
                graph_idx: duty_graph_idx,
                unstaking_preimage,
                ..
            }) if *duty_graph_idx == graph_idx => Some(*unstaking_preimage),
            _ => None,
        })
    }

    #[test]
    fn each_covenant_graph_resolves_only_its_own_stakes_preimage() {
        let mut registry = test_populated_registry(2);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let operator = 1;
        let (p0, p1) = ([0x10; 32], [0x11; 32]);
        let c0 = insert_stake_with_image(&mut registry, operator, &table, p0);
        let c1 = insert_stake_with_image(
            &mut registry,
            operator,
            &test_extended_operator_table(TEST_POV_IDX),
            p1,
        );
        let g0 = GraphIdx {
            deposit: 0,
            operator,
        };
        let g1 = GraphIdx {
            deposit: 1,
            operator,
        };
        bind_to(&mut registry, g0, &c0);
        bind_to(&mut registry, g1, &c1);

        reveal(&mut registry, &c0, p0);
        assert_eq!(
            resolved_preimage(&registry, g0),
            Some(p0),
            "the C0 graph must learn the C0 disclosure"
        );
        assert_eq!(
            resolved_preimage(&registry, g1),
            None,
            "the C1 graph must not learn another covenant's disclosure"
        );

        reveal(&mut registry, &c1, p1);
        assert_eq!(
            resolved_preimage(&registry, g0),
            Some(p0),
            "learning the C1 preimage must not overwrite the C0 graph's preimage"
        );
        assert_eq!(
            resolved_preimage(&registry, g1),
            Some(p1),
            "the C1 graph must learn its own disclosure"
        );
    }

    #[test]
    fn swapped_or_foreign_bindings_receive_no_preimage() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let own = insert_stake_with_image(&mut registry, 1, &table, [0x21; 32]);
        let other = insert_stake_with_image(&mut registry, 2, &table, [0x22; 32]);
        reveal(&mut registry, &own, [0x21; 32]);
        reveal(&mut registry, &other, [0x22; 32]);
        bind_to(&mut registry, graph_idx, &own);
        let bound = registry.graphs[&graph_idx].context.clone();
        assert_eq!(
            resolved_preimage(&registry, graph_idx),
            Some([0x21; 32]),
            "a correctly bound graph receives its owner's preimage"
        );

        let other_image = sha256::Hash::hash(&[0x22; 32]);
        registry
            .graphs
            .get_mut(&graph_idx)
            .unwrap()
            .context
            .unstaking_image = other_image;
        assert_eq!(
            resolved_preimage(&registry, graph_idx),
            None,
            "a graph carrying another stake's image must not receive a preimage"
        );

        let mut foreign_covenant = bound.clone();
        foreign_covenant.covenant = CovenantId::from_operator_table(
            &test_extended_operator_table(TEST_POV_IDX),
            bound.covenant.activation_height,
        )
        .unwrap();
        registry.graphs.get_mut(&graph_idx).unwrap().context = foreign_covenant;
        assert_eq!(
            resolved_preimage(&registry, graph_idx),
            None,
            "a graph of a covenant without its owner's stake must not borrow another covenant's"
        );
    }

    #[test]
    fn slashing_after_an_intent_keeps_the_preimage_for_the_burn() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let preimage = [0x42; 32];
        let revealed = preimage_revealed_stake_sm(graph_idx.operator, table, preimage);
        let key = revealed.context().stake_key();
        registry.insert_stake(revealed).unwrap();
        set_graph_claimed_with_unstaking_image(&mut registry, graph_idx, preimage);

        let stake = registry.stakes.get_mut(&key).unwrap();
        let StakeState::PreimageRevealed { summary, .. } = stake.state().clone() else {
            panic!("fixture stake has revealed its preimage");
        };
        stake.state = StakeState::Slashed {
            summary,
            slash_txid: generate_txid(),
            preimage: Some(preimage),
        };

        assert_eq!(
            burn_preimage(&mut registry, graph_idx, INITIAL_BLOCK_HEIGHT + 1),
            Some(preimage),
            "a preimage revealed before the slash must still burn the owner's live claims"
        );
    }

    #[test]
    fn eviction_from_membership_does_not_withhold_the_preimage() {
        let mut registry = test_populated_registry(1);
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let preimage = [0x42; 32];
        registry
            .insert_stake(preimage_revealed_stake_sm(
                graph_idx.operator,
                table,
                preimage,
            ))
            .unwrap();
        set_graph_claimed_with_unstaking_image(&mut registry, graph_idx, preimage);

        registry
            .operator_set
            .as_mut()
            .unwrap()
            .apply_block(
                INITIAL_BLOCK_HEIGHT + 1,
                &[ConfirmedExit {
                    operator_idx: graph_idx.operator,
                    txid: generate_txid(),
                    tx_index: 1,
                    kind: ExitKind::UnstakingIntent,
                }],
            )
            .unwrap();
        assert!(
            !registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap()
                .contains_idx(&graph_idx.operator),
            "fixture must evict the graph owner"
        );

        assert_eq!(
            burn_preimage(&mut registry, graph_idx, INITIAL_BLOCK_HEIGHT + 1),
            Some(preimage),
            "leaving the operator set must not discard a preimage historical graphs need"
        );
    }

    #[test]
    fn a_graph_that_becomes_burnable_later_still_receives_the_preimage() {
        let mut registry = test_populated_registry(1);
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 1,
        };
        let preimage = [0x42; 32];
        registry
            .insert_stake(preimage_revealed_stake_sm(
                graph_idx.operator,
                table,
                preimage,
            ))
            .unwrap();
        bind_graph_stake(&mut registry, graph_idx, preimage);

        assert_eq!(
            burn_preimage(&mut registry, graph_idx, INITIAL_BLOCK_HEIGHT + 1),
            None,
            "a graph without a claim has nothing to burn"
        );

        set_graph_claimed_with_unstaking_image(&mut registry, graph_idx, preimage);
        assert_eq!(
            burn_preimage(&mut registry, graph_idx, INITIAL_BLOCK_HEIGHT + 2),
            Some(preimage),
            "a claim posted after the disclosure must still be burned"
        );
    }

    // ===== Stake SM gating / readiness tests =====

    #[test]
    fn is_operator_active_tracks_confirmed_state() {
        let mut registry = test_empty_registry();
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);

        assert!(
            !registry.is_operator_active_for_new_deposits(&StakeKey::new(
                test_covenant(&table),
                TEST_POV_IDX
            ))
        );

        insert_confirmed_stake(&mut registry, TEST_POV_IDX, table.clone(), generate_txid());

        assert!(registry.is_operator_active_for_new_deposits(&StakeKey::new(
            test_covenant(&table),
            TEST_POV_IDX
        )));
    }

    #[test]
    fn covenant_readiness_binds_registered_stake_outputs() {
        let mut registry = test_empty_registry();
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let stake_txid = generate_txid();
        for op_idx in table.operator_idxs() {
            let tx_for_op = if op_idx == TEST_POV_IDX {
                stake_txid
            } else {
                generate_txid()
            };
            insert_confirmed_stake(&mut registry, op_idx, table.clone(), tx_for_op);
        }

        let block_covenant = BlockCovenant {
            covenant: test_covenant(&table),
            operator_table: table.clone().into_public(),
        };
        let ready = registry.covenant_readiness(&block_covenant).unwrap();
        assert_eq!(
            ready.stakes[&TEST_POV_IDX].outpoint,
            OutPoint::new(stake_txid, StakeTx::STAKE_VOUT),
            "readiness must bind the registry's confirmed stake output"
        );
    }
}

#[cfg(test)]
mod covenant_tests {
    use strata_bridge_primitives::operator_table::PublicOperatorTable;
    use strata_bridge_sm::stake::{
        context::StakeSMCtx,
        events::{NagTickEvent, NewBlockEvent},
    };

    use super::*;
    use crate::testing::{
        N_TEST_OPERATORS, TEST_POV_IDX, test_empty_registry, test_extended_operator_table,
        test_operator_table, test_stake_sm_cfg,
    };

    pub(super) fn stakes_in_two_covenants() -> (StakeSM, StakeSM) {
        let (first, _) = StakeSM::new(
            test_stake_sm_cfg(),
            StakeSMCtx::new(
                TEST_POV_IDX,
                test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
            ),
            101,
        );
        let (second, _) = StakeSM::new(
            test_stake_sm_cfg(),
            StakeSMCtx::new(TEST_POV_IDX, test_extended_operator_table(TEST_POV_IDX)),
            101,
        );
        (first, second)
    }

    #[test]
    fn same_owner_in_two_covenants_progresses_independently() {
        let (first, second) = stakes_in_two_covenants();
        let first_key = first.context().stake_key();
        let second_key = second.context().stake_key();
        let mut registry = test_empty_registry();
        registry.insert_stake(first.clone()).unwrap();
        registry.insert_stake(second.clone()).unwrap();
        assert!(
            matches!(registry.insert_stake(first), Err(RegistryInsertError::StakeAlreadyExists(k)) if k == first_key)
        );
        registry
            .process_event(
                &SMId::Stake(first_key),
                StakeEvent::NewBlock(NewBlockEvent { block_height: 102 }).into(),
            )
            .unwrap();
        assert_eq!(
            registry
                .get_stake(&first_key)
                .unwrap()
                .state()
                .last_processed_block_height(),
            Some(102)
        );
        assert_eq!(
            registry.get_stake(&second_key),
            Some(&second),
            "progress in one covenant must not touch the owner's stake in another"
        );
        let absent = StakeKey::new(
            CovenantId::from_operator_table(
                &test_operator_table(N_TEST_OPERATORS + 2, TEST_POV_IDX),
                300,
            )
            .unwrap(),
            TEST_POV_IDX,
        );
        assert!(
            registry.get_stake(&absent).is_none(),
            "a covenant without a stake must not resolve to another covenant's"
        );
    }

    #[test]
    fn nag_duties_retain_their_stake_key() {
        let (first, second) = stakes_in_two_covenants();
        let keys = [first.context().stake_key(), second.context().stake_key()];
        let mut registry = test_empty_registry();
        registry.insert_stake(first).unwrap();
        registry.insert_stake(second).unwrap();
        for expected in keys {
            let output = registry
                .process_event(
                    &SMId::Stake(expected),
                    StakeEvent::NagTick(NagTickEvent).into(),
                )
                .unwrap();
            let ProcessOutcome::Applied(output) = output else {
                panic!("nag tick must apply");
            };
            assert_eq!(output.duties.len(), 1);
            let UnifiedDuty::Stake { stake_key, .. } = &output.duties[0] else {
                panic!("stake duty expected");
            };
            assert_eq!(*stake_key, expected);
        }
    }

    #[test]
    fn equal_identity_with_different_indexed_membership_is_rejected() {
        let (first, _) = stakes_in_two_covenants();
        let key = first.context().stake_key();
        let table = first.context().operator_table();
        let entries = table
            .operator_idxs()
            .into_iter()
            .map(|idx| {
                (
                    idx + 10,
                    table.idx_to_p2p_key(&idx).unwrap().clone(),
                    table.idx_to_btc_key(&idx).unwrap(),
                )
            })
            .collect();
        let remapped = PublicOperatorTable::from_entries(entries).unwrap();
        let ctx = StakeSMCtx::new(
            key.operator + 10,
            remapped.with_pov(table.pov_idx() + 10).unwrap(),
        );
        let (other, _) = StakeSM::new(test_stake_sm_cfg(), ctx, 101);
        let mut registry = test_empty_registry();
        registry.insert_stake(first).unwrap();
        assert!(matches!(
            registry.insert_stake(other),
            Err(RegistryInsertError::CovenantMembershipMismatch(_))
        ));
    }
}

#[cfg(test)]
mod operator_set_tests {
    use std::collections::BTreeSet;

    use bitcoin::{Txid, hashes::Hash};
    use strata_bridge_sm::{
        operator_set::{
            ConfirmedExit, ExitKind, OperatorSetError, OperatorSetEvent, OperatorSetSM,
        },
        stake::{context::StakeSMCtx, machine::StakeSM},
    };

    use super::{IgnoredEventReason, ProcessOutcome, RegistryInsertError};
    use crate::{
        applicator::{Applicator, BatchOutput},
        errors::ProcessError,
        events_mux::UnifiedEvent,
        events_router,
        sm_types::SMId,
        testing::{test_empty_registry, test_operator_set_sm, test_stake_sm_cfg},
    };

    fn exit_block(operator_idx: u32) -> OperatorSetEvent {
        OperatorSetEvent::NewBlock {
            block_height: 101,
            exits: vec![ConfirmedExit {
                operator_idx,
                txid: Txid::from_byte_array([7; 32]),
                tx_index: 3,
                kind: ExitKind::Slash,
            }],
        }
    }

    #[test]
    fn singleton_registration_is_addressable_and_cannot_overwrite_existing_history() {
        let mut registry = test_empty_registry();
        let sm = test_operator_set_sm();
        registry.insert_operator_set(sm.clone()).unwrap();
        assert_eq!(
            registry.get_all_ids(),
            vec![SMId::OperatorSet],
            "The singleton membership machine must appear in registry-wide enumeration"
        );
        assert!(registry.contains_id(&SMId::OperatorSet));
        assert_eq!(
            registry.insert_operator_set(sm.clone()),
            Err(RegistryInsertError::OperatorSetAlreadyExists),
            "A second insertion must be rejected instead of overwriting membership history"
        );
        assert_eq!(
            registry.get_operator_set(),
            Some(&sm),
            "Rejecting a duplicate insertion must preserve the original membership machine"
        );
        assert!(events_router::route(&UnifiedEvent::NagTick, &registry).is_empty());
        assert!(events_router::route(&UnifiedEvent::RetryTick, &registry).is_empty());
    }

    #[test]
    fn observer_and_participant_derive_identical_membership_and_initialization_intent() {
        let mut observer = test_empty_registry();
        let mut participant = test_empty_registry();
        let membership = test_operator_set_sm();
        let table = membership
            .current_operator_table()
            .unwrap()
            .with_pov(0)
            .unwrap();
        for operator_idx in table.operator_idxs() {
            let (stake, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(operator_idx, table.clone()),
                100,
            );
            participant.insert_stake(stake).unwrap();
        }
        observer.insert_operator_set(membership.clone()).unwrap();
        participant.insert_operator_set(membership).unwrap();
        let mut outputs = Vec::new();
        for registry in [&mut observer, &mut participant] {
            let ProcessOutcome::Applied(output) = registry
                .process_event(&SMId::OperatorSet, exit_block(1).into())
                .unwrap()
            else {
                panic!("membership transition must apply")
            };
            assert!(output.duties.is_empty());
            outputs.push(output.signals);
            let sm = registry.get_operator_set().unwrap();
            assert_eq!(
                sm.current_covenant().activation_height,
                100,
                "Automatic exits must preserve the admin boundary regardless of local stake availability"
            );
            assert_eq!(
                sm.current_operator_table().unwrap().operator_idxs(),
                BTreeSet::from([0]),
                "Observers and participants must both remove the exited index from public membership"
            );
        }
        assert_eq!(
            outputs[0], outputs[1],
            "Local stake availability must not change membership initialization intent"
        );
        assert_eq!(
            observer.get_operator_set(),
            participant.get_operator_set(),
            "Observers and participants must derive identical complete membership state"
        );
        assert_eq!(
            observer.num_stakes(),
            0,
            "An observer must track membership without any local stake machines"
        );
        assert_eq!(
            participant.num_stakes(),
            2,
            "Membership processing must not remove or create participant stake machines"
        );
    }

    #[test]
    fn restored_membership_rejects_duplicate_block_without_another_signal() {
        let mut registry = test_empty_registry();
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        registry
            .process_event(&SMId::OperatorSet, exit_block(1).into())
            .unwrap();
        let sm = registry.get_operator_set().unwrap();
        let restored: OperatorSetSM =
            postcard::from_bytes(&postcard::to_allocvec(sm).unwrap()).unwrap();
        let signals = restored.initialization_signals().unwrap();
        let mut recovered_registry = test_empty_registry();
        recovered_registry.insert_operator_set(restored).unwrap();
        assert!(matches!(
            recovered_registry
                .process_event(&SMId::OperatorSet, exit_block(1).into())
                .unwrap(),
            ProcessOutcome::Ignored {
                reason: IgnoredEventReason::Duplicate,
                ..
            }
        ));
        assert_eq!(
            recovered_registry.get_operator_set(),
            registry.get_operator_set(),
            "Ignoring a duplicate block must preserve the restored membership state"
        );
        assert_eq!(
            recovered_registry
                .get_operator_set()
                .unwrap()
                .initialization_signals()
                .unwrap(),
            signals,
            "Ignoring a duplicate block must preserve the finalized covenant initialization intent"
        );
    }

    #[test]
    fn ordinary_block_is_tracked_for_persistence_without_staking_duties() {
        let mut registry = test_empty_registry();
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        let mut applicator = Applicator::new(&mut registry, None);
        applicator
            .apply_batch([(
                SMId::OperatorSet,
                OperatorSetEvent::NewBlock {
                    block_height: 101,
                    exits: vec![],
                }
                .into(),
            )])
            .unwrap();
        let BatchOutput { duties, tracker } = applicator.finish();
        assert!(duties.is_empty());
        assert_eq!(
            tracker.into_batches(),
            vec![BTreeSet::from([SMId::OperatorSet])],
            "Advancing the membership processing height must mark the singleton for persistence"
        );
    }

    #[test]
    fn impossible_exit_sequence_is_fatal_and_leaves_registry_membership_unchanged() {
        let mut registry = test_empty_registry();
        let sm = test_operator_set_sm();
        registry.insert_operator_set(sm.clone()).unwrap();
        let OperatorSetEvent::NewBlock {
            block_height,
            mut exits,
        } = exit_block(1)
        else {
            unreachable!()
        };
        exits.push(ConfirmedExit {
            operator_idx: 0,
            txid: Txid::from_byte_array([8; 32]),
            tx_index: 4,
            ..exits[0].clone()
        });
        let event = OperatorSetEvent::NewBlock {
            block_height,
            exits,
        };
        assert!(matches!(
            registry.process_event(&SMId::OperatorSet, event.into()),
            Err(ProcessError::OperatorSet(OperatorSetError::EmptyMembership))
        ));
        assert_eq!(
            registry.get_operator_set(),
            Some(&sm),
            "Rejecting a last-member exit must roll back the earlier exit in the same block"
        );
    }
}

#[cfg(test)]
mod recovery_height_tests {
    use bitcoin::{Txid, hashes::Hash};
    use strata_bridge_sm::{
        deposit::state::DepositState,
        graph::state::GraphState,
        operator_set::OperatorSetEvent,
        stake::{context::StakeSMCtx, machine::StakeSM, state::StakeState},
    };

    use crate::{
        sm_types::SMId,
        testing::{
            N_TEST_OPERATORS, TEST_POV_IDX, make_confirmed_stake_sm, test_empty_registry,
            test_extended_operator_table, test_operator_set_sm, test_operator_table,
            test_populated_registry, test_stake_sm_cfg,
        },
    };

    #[test]
    fn recovery_height_is_absent_without_live_state_machines() {
        assert_eq!(
            test_empty_registry().earliest_processed_block_height(),
            None
        );
        let mut registry = test_populated_registry(1);
        registry.deposits.get_mut(&0).unwrap().state = DepositState::Aborted;
        for sm in registry.graphs.values_mut() {
            sm.state = GraphState::Slashed {
                claim_txid: Txid::from_byte_array([1; 32]),
                contest_txid: Txid::from_byte_array([2; 32]),
                slash_txid: Txid::from_byte_array([3; 32]),
            };
        }
        let mut stake = make_confirmed_stake_sm(
            TEST_POV_IDX,
            test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
            Txid::all_zeros(),
        );
        let StakeState::Confirmed { summary, .. } = &stake.state else {
            unreachable!("stake fixture is confirmed");
        };
        stake.state = StakeState::Slashed {
            summary: *summary,
            slash_txid: Txid::all_zeros(),
            preimage: None,
        };
        registry.insert_stake(stake).unwrap();
        assert_eq!(registry.earliest_processed_block_height(), None);
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        assert_eq!(registry.earliest_processed_block_height(), Some(100));
    }

    #[test]
    fn each_state_machine_can_limit_recovery_height() {
        let mut baseline = test_populated_registry(1);
        baseline
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        let (stake, _) = StakeSM::new(
            test_stake_sm_cfg(),
            StakeSMCtx::new(
                TEST_POV_IDX,
                test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX),
            ),
            100,
        );
        baseline.insert_stake(stake).unwrap();
        for lagging in baseline.get_all_ids() {
            let mut registry = baseline.clone();
            for (id, sm) in &mut registry.deposits {
                if SMId::Deposit(*id) != lagging {
                    let DepositState::Accepted {
                        last_block_height, ..
                    } = &mut sm.state
                    else {
                        unreachable!();
                    };
                    *last_block_height = 102;
                }
            }
            for (id, sm) in &mut registry.graphs {
                if SMId::Graph(*id) != lagging {
                    sm.state = GraphState::Created {
                        last_block_height: 102,
                        awaiting_participation: false,
                    };
                }
            }
            for (id, sm) in &mut registry.stakes {
                if SMId::Stake(*id) != lagging {
                    sm.state = StakeState::Created {
                        last_block_height: 102,
                    };
                }
            }
            if lagging != SMId::OperatorSet {
                for block_height in 101..=102 {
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
            }
            assert_eq!(
                registry.earliest_processed_block_height(),
                Some(100),
                "{lagging:?}"
            );
        }
    }

    #[test]
    fn historical_stakes_limit_recovery_without_deposits() {
        let mut registry = test_empty_registry();
        for (table, height) in [
            (test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX), 100),
            (test_extended_operator_table(TEST_POV_IDX), 200),
        ] {
            let (stake, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, table),
                height,
            );
            registry.insert_stake(stake).unwrap();
        }
        assert_eq!(registry.earliest_processed_block_height(), Some(100));
    }

    #[test]
    fn membership_limits_recovery_without_deposits_or_stakes() {
        let mut registry = test_empty_registry();
        registry
            .insert_operator_set(test_operator_set_sm())
            .unwrap();
        assert_eq!(registry.earliest_processed_block_height(), Some(100));
    }
}
