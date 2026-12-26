//! The main event loop that wires all pipeline stages together:
//! `EventsMux` → classify → `Applicator::apply_batch` → persist → dispatch.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use bitcoind_async_client::Client as BitcoinClient;
use btc_tracker::event::BlockEvent;
use strata_bridge_p2p_types::{NagRequestPayload, UnsignedGossipsubMsg};
use strata_bridge_primitives::{
    operator_set_schedule::OperatorSetSchedule,
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, OperatorIdx},
};
use strata_bridge_sm::deposit::state::DepositState;
use tracing::{Instrument, Span, debug, debug_span, error, info, info_span, trace, warn};

use crate::{
    applicator::{Applicator, BatchOutput},
    duty_dispatcher::DutyDispatcher,
    errors::PipelineError,
    events_classifier::{offchain, onchain},
    events_mux::{EventsMux, SafeHarbourEvent, UnifiedEvent},
    events_router,
    nag_dedup::NagDedup,
    observability,
    persister::Persister,
    safe_harbour_scan::safe_harbour_scan,
    sidecar_hook::{self, ParticipationDecision, SidecarHook},
    sm_registry::SMRegistry,
    sm_types::UnifiedDuty,
    stake_publication::StakePublicationGate,
};

/// The main pipeline that drives the orchestrator.
///
/// Continuously pulls events from the multiplexer, classifies and routes them to state machines,
/// processes them through the [`Applicator`], persists state changes, and dispatches duties to
/// executors.
#[expect(missing_debug_implementations)]
pub struct Pipeline {
    event_mux: EventsMux,
    bitcoin_client: BitcoinClient,
    registry: SMRegistry,
    persister: Persister,
    dispatcher: DutyDispatcher,
    nag_dedup: NagDedup,
    stake_publication: StakePublicationGate,
    sidecar_hook: Option<Arc<dyn SidecarHook>>,
    /// Whether the hook had a decision ready after the last committed batch. The mux then yields a
    /// [`UnifiedEvent::SidecarHookDecision`] once every queued observation is handled.
    sidecar_poll_due: bool,
}

impl Pipeline {
    /// Creates a new pipeline with all required components.
    ///
    /// A peer nag is dropped if a reply to the same request was sent within `nag_dedup_window`, or
    /// was dispatched within `nag_dedup_in_flight_timeout` and has not settled; a zero window
    /// disables this.
    ///
    /// Stake publications that `stake_publication` withholds are not dispatched.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is an independent pipeline component or setting"
    )]
    pub fn new(
        event_mux: EventsMux,
        registry: SMRegistry,
        persister: Persister,
        dispatcher: DutyDispatcher,
        bitcoin_client: BitcoinClient,
        nag_dedup_window: Duration,
        nag_dedup_in_flight_timeout: Duration,
        stake_publication: StakePublicationGate,
    ) -> Self {
        Self {
            event_mux,
            bitcoin_client,
            registry,
            persister,
            dispatcher,
            nag_dedup: NagDedup::new(nag_dedup_window, nag_dedup_in_flight_timeout),
            stake_publication,
            sidecar_hook: None,
            sidecar_poll_due: false,
        }
    }

    /// Attaches a sidecar hook that decides whether this node takes part in each new deposit and
    /// whether it pays each withdrawal assigned to it.
    ///
    /// From then on, every deposit request under the cap starts in `Registered`, with its graphs
    /// waiting, and stays there until `hook` decides, including one recovered in `Registered`.
    /// The pipeline asks `hook` after every batch it commits. `decision_rx` is the channel on
    /// which the hook signals that a decision is ready.
    ///
    /// The fulfillment executor checks `hook` before it pays a withdrawal, next to its deadline
    /// check; see [`strata_bridge_exec::sidecar_hook`]. The pipeline holds no withdrawal duty.
    ///
    /// Without a hook (`[sidecar]` not in the config), a new deposit starts in `Accepted` as
    /// before, [`Self::run`] accepts any deposit recovered in `Registered` without screening, and
    /// withdrawals are paid as before.
    pub fn with_sidecar_hook(
        mut self,
        hook: Arc<dyn SidecarHook>,
        decision_rx: tokio::sync::mpsc::Receiver<()>,
    ) -> Self {
        self.registry.hold_new_deposits();
        self.event_mux.sidecar_hook_decision_rx = Some(decision_rx);
        self.dispatcher.set_sidecar_hook(hook.clone());
        self.sidecar_hook = Some(hook);
        self
    }

    /// Runs the main event loop until shutdown.
    ///
    /// On shutdown, sends the signal through the oneshot channel and returns.
    ///
    /// The `initial_operator_table` needs to be constructed from a params file or similar source of
    /// truth for now. Eventually, this will be queried from the Operator State Machine in the
    /// registry.
    ///
    /// Before entering the main event loop, this method bootstraps one
    /// [`StakeSM`](strata_bridge_sm::stake::machine::StakeSM) per operator in
    /// the `initial_operator_table`. Any stake SMs already recovered from the database are
    /// preserved; only missing ones are created. The `start_height` is used as the initial block
    /// height for newly created stake SMs (typically the chain tip or the persisted cursor).
    ///
    /// When a persisted safe-harbour latch is recovered, the sweep/abort scan is also seeded once
    /// before the loop.
    pub async fn run(
        self,
        initial_operator_table: OperatorTable,
        registrations: OperatorSetSchedule,
        start_height: BitcoinBlockHeight,
    ) -> Result<(), PipelineError> {
        self.run_with_observer(initial_operator_table, registrations, start_height, || {})
            .await
    }

    /// Runs the main event loop and calls `on_event` after each non-shutdown event is received.
    pub async fn run_with_observer(
        mut self,
        initial_operator_table: OperatorTable,
        registrations: OperatorSetSchedule,
        start_height: BitcoinBlockHeight,
        mut on_event: impl FnMut(),
    ) -> Result<(), PipelineError> {
        observability::describe_metrics();
        if let Err(error) = self
            .bootstrap_membership(
                registrations,
                initial_operator_table.pov_idx(),
                start_height,
            )
            .instrument(info_span!("bridge_stake_bootstrap"))
            .await
        {
            error!(%error, "failed to bootstrap stake state machines");
            return Err(error);
        }

        // A recovered latch may cover deposits that were never scanned, and no buried block is
        // guaranteed to arrive to retry: seed sweeps and aborts once before the loop.
        if self.registry.safe_harbour_active() {
            info!("recovered an active safe-harbour latch; seeding the sweep/abort scan");
            let mut applicator =
                Applicator::new(&mut self.registry, Some(initial_operator_table.pov_idx()));
            apply_safe_harbour_scan(&mut applicator)?;
            let batch = applicator.finish();
            self.commit_batch(batch, None).await?;
        }

        // Without a sidecar hook nothing screens deposits: a deposit recovered in `Registered`,
        // for example after `[sidecar]` was removed from the config, is accepted without
        // screening. Under safe harbour the scan above has aborted every registered deposit.
        if self.sidecar_hook.is_none() && !self.registry.safe_harbour_active() {
            let mut applicator =
                Applicator::new(&mut self.registry, Some(initial_operator_table.pov_idx()));
            if accept_registered_deposits(&mut applicator)? > 0 {
                let batch = applicator.finish();
                self.commit_batch(batch, None).await?;
            }
        }

        // With a hook, ask about every deposit recovered in `Registered` now: the next batch may
        // be a long way off.
        self.ask_sidecar_hook();

        loop {
            // Stage 1: Multiplex event streams
            let event = self
                .event_mux
                .next_with_sidecar_poll(self.sidecar_poll_due)
                .await;
            if matches!(event, UnifiedEvent::SidecarHookDecision) {
                // The decisions are applied below, and the hook is asked again after the commit.
                self.sidecar_poll_due = false;
            }

            // Handle non-routable events (consume `event` on early exit, rebind otherwise)
            let event = match event {
                UnifiedEvent::Shutdown => {
                    info!("received shutdown signal, breaking out of event loop");
                    return Ok(());
                }

                // Routable events — pass through to the classification stage
                routable => routable,
            };
            let event_kind = observability::unified_event_kind(&event);
            let started = Instant::now();
            on_event();

            let span = bridge_event_span(
                event_kind,
                matches!(&event, UnifiedEvent::NagTick | UnifiedEvent::RetryTick)
                    || is_nag_request(&event),
            );
            let outcome = async {
                trace!(?event, "processing routable event");

                // Safe harbour is registry-level, not SM-scoped: latch and persist it before
                // borrowing the registry for the applicator. Only a first latch proceeds to the
                // scan below; replayed activations from the monotonic feed are skipped.
                if let UnifiedEvent::SafeHarbour(safe_harbour) = &event
                    && !self.process_safe_harbour(safe_harbour.clone()).await?
                {
                    return Ok::<(), PipelineError>(());
                }

                if let UnifiedEvent::Block(block_event) = &event {
                    // A failed pass terminates this pipeline and discards its in-memory changes.
                    // Persistence and duty dispatch require both passes to succeed.
                    let batch = process_block(
                        &self.bitcoin_client,
                        &mut self.registry,
                        &initial_operator_table,
                        block_event,
                    )
                    .await?;

                    self.commit_batch(batch, None).await?;

                    return Ok(());
                }

                // Stage 2+3: Classify and process through Applicator.
                let mut applicator =
                    Applicator::new(&mut self.registry, Some(initial_operator_table.pov_idx()));
                let mut nag_reply = None;

                match &event {
                    // On first latch: sweep and abort immediately rather than waiting for the next
                    // buried block.
                    UnifiedEvent::SafeHarbour(_) => apply_safe_harbour_scan(&mut applicator)?,

                    // The selected wakeup is handled after routing, before persistence.
                    UnifiedEvent::SidecarHookDecision => {}

                    _ => {
                        trace!(
                            ?event,
                            "classifying event and determining target state machines"
                        );
                        let sm_ids = events_router::route(&event, applicator.registry());
                        let target_count = sm_ids.len();
                        let mut expected_drop_count = 0;
                        let seed_events: Vec<_> = sm_ids
                            .into_iter()
                            .filter_map(|sm_id| {
                                match offchain::classify_routed(
                                    &sm_id,
                                    &event,
                                    applicator.registry(),
                                ) {
                                    offchain::ClassificationOutcome::Classified(sm_event) => {
                                        Some((sm_id, sm_event))
                                    }
                                    offchain::ClassificationOutcome::ExpectedDrop => {
                                        expected_drop_count += 1;
                                        None
                                    }
                                    offchain::ClassificationOutcome::Unclassified => None,
                                }
                            })
                            .collect();
                        let classified_count = seed_events.len();
                        let routing_result =
                            routing_result(target_count, classified_count, expected_drop_count);
                        observability::record_routing(event_kind, routing_result);

                        if target_count == 0
                            && !matches!(&event, UnifiedEvent::NagTick | UnifiedEvent::RetryTick)
                        {
                            debug!(event_kind, "event did not route to any state machine");
                        } else if should_warn_on_unclassified_event(
                            &event,
                            target_count,
                            classified_count,
                        ) {
                            warn!(
                                event_kind,
                                target_count,
                                "event routed but did not classify into a state-machine event"
                            );
                        }

                        match peer_nag(&event).filter(|_| !seed_events.is_empty()) {
                            Some((kind, payload))
                                if self.nag_dedup.should_drop(payload, Instant::now()) =>
                            {
                                observability::record_nag_deduped(kind);
                                debug!(
                                    ?payload,
                                    "dropping nag: a reply was recently sent or is in flight"
                                );
                            }
                            nag => {
                                nag_reply = nag.map(|(_, payload)| payload.clone());
                                applicator.apply_batch(seed_events)?;
                            }
                        }
                    }
                }

                if let Some(hook) = &self.sidecar_hook {
                    for (idx, decision) in sidecar_hook::participation_decisions_for_event(
                        &event,
                        applicator.registry(),
                        hook.as_ref(),
                    ) {
                        applicator.apply_participation_decision(idx, decision)?;
                    }
                }
                let batch = applicator.finish();
                self.commit_batch(batch, nag_reply.as_ref()).await?;

                Ok::<(), PipelineError>(())
            }
            .instrument(span.clone())
            .await;

            match outcome {
                Ok(()) => {
                    span.record("result", "success");
                    span.record("error_class", "none");
                    observability::record_pipeline_event_finished(
                        event_kind,
                        "success",
                        "none",
                        started.elapsed(),
                    );
                }
                Err(processing_error) => {
                    let error_class = observability::pipeline_error_class(&processing_error);
                    span.record("result", "error");
                    span.record("error_class", error_class);
                    observability::record_pipeline_event_finished(
                        event_kind,
                        "error",
                        error_class,
                        started.elapsed(),
                    );
                    error!(
                        parent: &span,
                        error = %processing_error,
                        error_class,
                        event_kind,
                        "bridge event processing failed"
                    );
                    return Err(processing_error);
                }
            }
        }
    }

    /// Latches and persists a safe-harbour activation, returning whether this call latched.
    ///
    /// Idempotent and monotonic: only the first activation latches, persists the frozen address
    /// (so the latch survives a restart), and logs. Subsequent activations — including re-emitted
    /// ones from the monotonic feed — are no-ops. Non-activation observations are ignored, so a
    /// tip reorg that flips the ASM flag back to inactive never un-latches the node.
    async fn process_safe_harbour(
        &mut self,
        event: SafeHarbourEvent,
    ) -> Result<bool, PipelineError> {
        if !event.activated {
            return Ok(false);
        }
        let Some(address) = event.address else {
            warn!("ASM reported safe harbour active without an address; ignoring");
            return Ok(false);
        };

        if !self.registry.activate_safe_harbour(address.clone()) {
            return Ok(false);
        }

        info!("safe harbour activated; latching frozen address and halting new custody");
        self.persister.persist_safe_harbour(&address).await?;
        Ok(true)
    }

    /// Persists all causal groups before dispatching any duties.
    /// If persistence fails, no duties are dispatched.
    async fn commit_batch(
        &mut self,
        batch: BatchOutput,
        nag_reply: Option<&NagRequestPayload>,
    ) -> Result<(), PipelineError> {
        self.persister
            .persist_batches(batch.tracker, &self.registry)
            .await?;
        self.dispatch_duties(batch.duties, nag_reply);
        self.ask_sidecar_hook();
        Ok(())
    }

    /// Asks the sidecar hook about every deposit in `Registered`, as after every committed batch.
    ///
    /// Asking lets the hook start an evaluation it has not started yet. A decision that is
    /// already ready is applied on the next [`UnifiedEvent::SidecarHookDecision`], so a takeback
    /// or safe-harbour observation already queued lands first.
    fn ask_sidecar_hook(&mut self) {
        if let Some(hook) = &self.sidecar_hook
            && !sidecar_hook::participation_decisions(&self.registry, hook.as_ref()).is_empty()
        {
            self.sidecar_poll_due = true;
        }
    }

    /// Dispatches duties, dropping the suppressed ones while safe harbour is active. Duties that
    /// reply to `nag_reply` are tracked so that repeat nags for it can be dropped.
    fn dispatch_duties(&self, duties: Vec<UnifiedDuty>, nag_reply: Option<&NagRequestPayload>) {
        let safe_harbour_active = self.registry.safe_harbour_active();
        let membership = self
            .registry
            .get_operator_set()
            .expect("membership is initialized before any duty is dispatched");
        for duty in duties {
            // While safe harbour is active no withdrawal advances:
            // the withdrawal-path duties are dropped here, which also covers the graph SMs and
            // the switch-over window before a deposit enters the sweep flow.
            // Defensive duties (contest, counterproof, slash, unstaking burn) always dispatch
            if safe_harbour_active && duty.should_suppress_under_safe_harbour() {
                info!(
                    ?duty,
                    "safe harbour active; suppressing withdrawal-path duty"
                );
                continue;
            }
            if let Some(reason) = self.stake_publication.withholding(membership, &duty) {
                debug!(%duty, %reason, "withholding stake publication");
                continue;
            }
            match nag_reply {
                Some(payload) => {
                    let dispatched_at = Instant::now();
                    self.nag_dedup
                        .reply_dispatched(payload.clone(), dispatched_at);
                    let (nag_dedup, payload) = (self.nag_dedup.clone(), payload.clone());
                    self.dispatcher.dispatch_then(duty, move |succeeded| {
                        nag_dedup.reply_settled(payload, dispatched_at, succeeded, Instant::now());
                    });
                }
                None => self.dispatcher.dispatch(duty),
            }
        }
    }

    /// Initializes and persists membership and missing stakes before dispatching their duties.
    async fn bootstrap_membership(
        &mut self,
        registrations: OperatorSetSchedule,
        local_operator: OperatorIdx,
        start_height: BitcoinBlockHeight,
    ) -> Result<(), PipelineError> {
        let height = self.registry.latest_gate_height().unwrap_or(start_height);
        let mut applicator = Applicator::new(&mut self.registry, Some(local_operator));
        applicator.initialize_operator_set(registrations, height)?;
        let batch = applicator.finish();
        self.commit_batch(batch, None).await?;

        if let Some(membership) = self.registry.get_operator_set() {
            let covenant = membership.current_covenant();
            info!(
                aggregate_pubkey = %covenant.aggregate_pubkey,
                activation_height = %covenant.activation_height,
                "active bridge covenant"
            );
        }

        Ok(())
    }
}

/// Applies both block passes and returns their accumulated changes and duties.
///
/// On error, discard the registry and recover durable state before processing further events.
pub(super) async fn process_block(
    bitcoin_client: &BitcoinClient,
    registry: &mut SMRegistry,
    operator_table: &OperatorTable,
    block_event: &BlockEvent,
) -> Result<BatchOutput, PipelineError> {
    let height = block_event
        .block
        .bip34_block_height()
        .expect("valid block height");

    let gate_height = registry.latest_gate_height();

    // Older replayed blocks must not register deposits using later membership/stake state.
    // Reaching the gate permits admission checks; it does not establish deposit readiness.
    let block_reaches_gate = gate_height.is_none_or(|gate| height >= gate);

    let mut applicator = Applicator::new(registry, Some(operator_table.pov_idx()));

    onchain::process_stake_pass(&mut applicator, block_event, bitcoin_client).await?;
    onchain::process_deposit_graph_pass(
        &mut applicator,
        operator_table,
        block_reaches_gate,
        block_event,
    )?;

    apply_safe_harbour_scan(&mut applicator)?;

    Ok(applicator.finish())
}

/// Accepts every deposit in `Registered` without screening, as when no sidecar hook is attached.
/// Returns how many it accepted.
fn accept_registered_deposits(applicator: &mut Applicator<'_>) -> Result<usize, PipelineError> {
    let registered: Vec<_> = applicator
        .registry()
        .deposits()
        .filter(|(_, sm)| matches!(sm.state(), DepositState::Registered { .. }))
        .map(|(&deposit_idx, _)| deposit_idx)
        .collect();
    for &deposit_idx in &registered {
        info!(
            %deposit_idx,
            "no sidecar hook is attached; accepting a registered deposit without screening"
        );
        applicator.apply_participation_decision(deposit_idx, ParticipationDecision::Participate)?;
    }
    Ok(registered.len())
}

/// Seeds the safe-harbour sweep/abort scan through the applicator; a no-op while the latch is
/// unset.
fn apply_safe_harbour_scan(applicator: &mut Applicator<'_>) -> Result<(), PipelineError> {
    let scan_events = safe_harbour_scan(applicator.registry());
    if !scan_events.is_empty() {
        info!(count = %scan_events.len(), "seeding safe-harbour sweep/abort events");
        applicator.apply_batch(scan_events)?;
    }
    Ok(())
}

const fn routing_result(
    target_count: usize,
    classified_count: usize,
    expected_drop_count: usize,
) -> &'static str {
    if target_count == 0 {
        "no_targets"
    } else if classified_count > 0 {
        "classified"
    } else if expected_drop_count == target_count {
        "expected_drop"
    } else {
        "no_classification"
    }
}

/// Returns whether an event that produced no state-machine event needs the pipeline's generic
/// warning. Nag requests report their specific drop reason in the router or classifier, so another
/// warning here would either be misleading for an expected wrong-recipient drop or duplicate a
/// more useful warning.
const fn should_warn_on_unclassified_event(
    event: &UnifiedEvent,
    target_count: usize,
    classified_count: usize,
) -> bool {
    target_count > 0 && classified_count == 0 && !is_nag_request(event)
}

/// Returns the kind and payload of a nag received from a peer. Our own nags come back as ouroboros
/// messages and never target this node.
const fn peer_nag(event: &UnifiedEvent) -> Option<(&'static str, &NagRequestPayload)> {
    match event {
        UnifiedEvent::GossipMessage(message) => match &message.unsigned {
            UnsignedGossipsubMsg::NagRequestExchange(nag) => {
                Some((message.unsigned.kind(), &nag.payload))
            }
            _ => None,
        },
        _ => None,
    }
}

const fn is_nag_request(event: &UnifiedEvent) -> bool {
    match event {
        UnifiedEvent::OuroborosMessage(message) => matches!(
            &message.publish,
            UnsignedGossipsubMsg::NagRequestExchange(_)
        ),
        UnifiedEvent::GossipMessage(message) => matches!(
            &message.unsigned,
            UnsignedGossipsubMsg::NagRequestExchange(_)
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use strata_bridge_p2p_service::message_handler::OuroborosMessage;
    use strata_bridge_p2p_types::{
        GossipsubMsg, NagRequest, NagRequestPayload, UnsignedGossipsubMsg,
    };
    use strata_bridge_sm::{deposit::state::DepositState, graph::state::GraphState};

    use super::*;
    use crate::testing::{
        as_registered, as_waiting, test_empty_registry, test_populated_registry,
        test_safe_harbour_address,
    };

    fn nag_request() -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
            recipient: vec![0; 32].into(),
            payload: NagRequestPayload::DepositNonce { deposit_idx: 0 },
        })
    }

    #[test]
    fn scan_helper_is_a_noop_while_not_latched() {
        let mut registry = test_populated_registry(1);
        let mut applicator = Applicator::new(&mut registry, None);

        apply_safe_harbour_scan(&mut applicator).unwrap();

        let BatchOutput { duties, tracker } = applicator.finish();
        assert!(duties.is_empty());
        assert!(tracker.into_batches().is_empty());
    }

    /// Without a sidecar hook, a deposit recovered in `Registered` (for example after
    /// `[sidecar]` was removed from the config) moves to `Accepted` and releases its waiting
    /// graphs, in one causal group.
    #[test]
    fn without_a_hook_a_registered_deposit_is_accepted_without_screening() {
        let populated = test_populated_registry(1);
        let waiting: Vec<_> = populated
            .graphs()
            .filter(|(graph_idx, _)| graph_idx.deposit == 0)
            .map(|(_, graph)| as_waiting(graph))
            .collect();
        assert!(!waiting.is_empty());
        let mut registry = test_empty_registry();
        registry
            .insert_deposit(0, as_registered(populated.get_deposit(&0).unwrap()))
            .unwrap();
        for graph in &waiting {
            registry
                .insert_graph(graph.context().graph_idx(), graph.clone())
                .unwrap();
        }

        let mut applicator = Applicator::new(&mut registry, None);
        assert_eq!(accept_registered_deposits(&mut applicator).unwrap(), 1);
        let BatchOutput { tracker, .. } = applicator.finish();

        assert!(matches!(
            registry.get_deposit(&0).unwrap().state(),
            DepositState::Accepted { .. }
        ));
        for graph in &waiting {
            assert!(matches!(
                registry
                    .get_graph(&graph.context().graph_idx())
                    .unwrap()
                    .state(),
                GraphState::Created {
                    awaiting_participation: false,
                    ..
                }
            ));
        }
        let groups = tracker.into_batches();
        assert_eq!(
            groups.len(),
            1,
            "the deposit and its graphs persist together"
        );
        assert_eq!(groups[0].len(), 1 + waiting.len());

        let mut applicator = Applicator::new(&mut registry, None);
        assert_eq!(
            accept_registered_deposits(&mut applicator).unwrap(),
            0,
            "an accepted deposit is not accepted again"
        );
    }

    #[test]
    fn scan_helper_applies_transitions_on_a_latched_registry() {
        let mut registry = test_populated_registry(1);
        registry.activate_safe_harbour(test_safe_harbour_address());
        let mut applicator = Applicator::new(&mut registry, None);

        apply_safe_harbour_scan(&mut applicator).unwrap();

        // The populated registry's deposit sits in the safe window (`Accepted`), so seeding the
        // scan must abort it, not just enumerate it.
        assert_eq!(
            applicator
                .registry()
                .get_deposit(&0)
                .expect("deposit SM must exist")
                .state(),
            &DepositState::Aborted,
        );

        let BatchOutput { tracker, .. } = applicator.finish();
        assert!(
            !tracker.into_batches().is_empty(),
            "scan-seeded transitions must be tracked for persistence"
        );
    }

    #[test]
    fn unclassified_peer_nag_does_not_emit_generic_warning() {
        let event = UnifiedEvent::GossipMessage(GossipsubMsg {
            signature: Vec::new(),
            key: vec![1; 32].into(),
            unsigned: nag_request(),
        });

        assert!(!should_warn_on_unclassified_event(&event, 1, 0));
    }

    #[test]
    fn unclassified_ouroboros_nag_does_not_emit_generic_warning() {
        let event = UnifiedEvent::OuroborosMessage(OuroborosMessage {
            publish: nag_request(),
        });

        assert!(!should_warn_on_unclassified_event(&event, 1, 0));
    }

    #[test]
    fn other_unclassified_routed_events_still_emit_generic_warning() {
        assert!(should_warn_on_unclassified_event(
            &UnifiedEvent::NagTick,
            1,
            0
        ));
    }

    #[test]
    fn classified_or_unrouted_events_do_not_emit_generic_warning() {
        let event = UnifiedEvent::NagTick;

        assert!(!should_warn_on_unclassified_event(&event, 1, 1));
        assert!(!should_warn_on_unclassified_event(&event, 0, 0));
    }

    #[test]
    fn only_peer_nags_are_deduplicated() {
        let peer = UnifiedEvent::GossipMessage(GossipsubMsg {
            signature: Vec::new(),
            key: vec![1; 32].into(),
            unsigned: nag_request(),
        });
        let own = UnifiedEvent::OuroborosMessage(OuroborosMessage {
            publish: nag_request(),
        });

        assert_eq!(
            peer_nag(&peer),
            Some((
                "nag_deposit_nonce",
                &NagRequestPayload::DepositNonce { deposit_idx: 0 }
            ))
        );
        assert_eq!(peer_nag(&own), None);
        assert_eq!(peer_nag(&UnifiedEvent::NagTick), None);
    }

    #[test]
    fn routing_result_separates_expected_drops_from_failures() {
        assert_eq!(routing_result(0, 0, 0), "no_targets");
        assert_eq!(routing_result(1, 1, 0), "classified");
        assert_eq!(routing_result(1, 0, 1), "expected_drop");
        assert_eq!(routing_result(1, 0, 0), "no_classification");
        assert_eq!(routing_result(2, 0, 1), "no_classification");
    }
}

#[cfg(test)]
mod stake_initialization_tests {
    //! Initialization through membership signals, persistence, and routed retry events.

    use std::{
        collections::BTreeSet,
        iter::{once, repeat_n},
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxOut, Witness, XOnlyPublicKey,
        consensus::encode::serialize_hex,
        hashes::{Hash, sha256},
        secp256k1::SECP256K1,
    };
    use bitcoind_async_client::Client as BitcoinClient;
    use btc_tracker::event::{BlockEvent, BlockStatus};
    use strata_asm_proto_bridge_txs::unstake::{
        UnstakeTxHeaderAux, expected_stake_connector_script_pubkey, stake_connector_script,
    };
    use strata_bridge_db::{
        fdb::{cfg::Config, client::FdbClient},
        traits::BridgeDb,
        types::{FundingAssignment, StakeFundingReservation},
    };
    use strata_bridge_p2p_types::{
        GossipsubMsg, NagRequest, NagRequestPayload, UnsignedGossipsubMsg,
    };
    use strata_bridge_primitives::{
        covenant::StakeKey,
        operator_set_schedule::{OperatorSetSchedule, ScheduledOperator},
        operator_table::PublicOperatorTable,
        types::OperatorIdx,
    };
    use strata_bridge_sm::{
        deposit::state::DepositState,
        graph::{
            duties::{GraphDuty, NagDuty},
            state::GraphState,
        },
        operator_set::{
            ExitKind, MembershipCause, MembershipUpdate, OperatorSetEvent, OperatorSetSM,
            OperatorSetSignal,
        },
        stake::{
            duties::StakeDuty,
            events::{StakeDataReceivedEvent, StakeEvent},
            state::StakeState,
        },
    };
    use strata_bridge_test_utils::{
        bitcoin::{
            generate_block_with_height, generate_signature, generate_spending_tx, generate_txid,
        },
        musig2::generate_agg_nonce,
    };
    use strata_bridge_tx_graph::{musig_functor::StakeFunctor, transactions::prelude::StakeTx};
    use strata_l1_txfmt::ParseConfig;
    use tokio::task::JoinHandle;

    use crate::{
        applicator::{Applicator, BatchOutput},
        errors::{PipelineError, ProcessError},
        events_classifier::{exits::parse_exit, offchain, onchain},
        events_mux::UnifiedEvent,
        events_router,
        persister::{PersistError, Persister},
        signals_router,
        sm_registry::{RegistryInsertError, SMRegistry},
        sm_types::{SMId, UnifiedDuty},
        stake_publication::{StakePublicationGate, Withholding},
        testing::{
            DrtBuilder, INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_MAGIC_BYTES, TEST_POV_IDX,
            make_confirmed_stake_sm, mock_bitcoin_rpc, random_p2tr_desc, test_empty_registry,
            test_fdb_config, test_membership, test_membership_table, test_operator_table,
            test_populated_registry, test_registration, test_slash, unavailable_bitcoin_client,
        },
    };

    fn registry() -> SMRegistry {
        let membership = OperatorSetSM::new(
            INITIAL_BLOCK_HEIGHT,
            test_membership().registrations().clone(),
            vec![MembershipUpdate {
                activation_height: 102,
                additions: BTreeSet::new(),
                removals: BTreeSet::from([1]),
            }],
        )
        .unwrap();
        let mut registry = test_empty_registry();
        registry.insert_operator_set(membership).unwrap();
        registry
    }

    fn nn_script(table: &PublicOperatorTable) -> ScriptBuf {
        ScriptBuf::new_p2tr(
            SECP256K1,
            table.aggregated_btc_key().x_only_public_key().0,
            None,
        )
    }

    async fn mock_exit_inputs(
        block: &mut BlockEvent,
        scripts: impl IntoIterator<Item = ScriptBuf>,
    ) -> (BitcoinClient, JoinHandle<Vec<String>>) {
        let mut scripts = scripts.into_iter();
        let mut replies = Vec::new();
        for tx in &mut block.block.txdata {
            if let Some(parsed) = parse_exit(TEST_MAGIC_BYTES.into(), tx) {
                let mut parent = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
                parent.output.push(TxOut {
                    value: Amount::ONE_SAT,
                    script_pubkey: scripts.next().expect("one script per exit"),
                });
                let input_index = match parsed.kind() {
                    ExitKind::Slash => 1,
                    ExitKind::UnstakingIntent => 0,
                };
                tx.input[input_index].previous_output = OutPoint::new(parent.compute_txid(), 0);
                replies.push(format!(
                    r#"{{"result":"{}","error":null,"id":0}}"#,
                    serialize_hex(&parent),
                ));
            }
        }
        assert!(scripts.next().is_none(), "one script per exit");
        mock_bitcoin_rpc(replies).await
    }

    fn test_intent(operator: u32, key: XOnlyPublicKey) -> Transaction {
        let mut tx = test_slash(operator);
        tx.input.truncate(1);
        tx.output[0].script_pubkey = ParseConfig::new(TEST_MAGIC_BYTES.into())
            .encode_script_buf(&UnstakeTxHeaderAux::new(operator).build_tag_data().as_ref())
            .unwrap();
        tx.input[0].witness = Witness::from_slice(&[
            vec![1; 32],
            vec![2; 64],
            stake_connector_script([1; 32], key).into_bytes(),
            vec![3; 33],
        ]);
        tx
    }

    fn apply_signals(
        applicator: &mut Applicator<'_>,
        signals: Vec<OperatorSetSignal>,
    ) -> Result<(), PipelineError> {
        for signal in signals {
            let events = signals_router::route_signal(applicator.registry(), signal.into())?;
            applicator.apply_batch(events)?;
        }
        Ok(())
    }

    fn advance_membership(applicator: &mut Applicator<'_>, height: u64) {
        applicator
            .apply_batch([(
                SMId::OperatorSet,
                OperatorSetEvent::NewBlock {
                    block_height: height,
                    exits: vec![],
                }
                .into(),
            )])
            .unwrap();
    }

    fn prepare(registry: &mut SMRegistry) -> BatchOutput {
        let mut applicator = Applicator::new(registry, Some(0));
        applicator.prepare_next_covenant().unwrap();
        applicator.finish()
    }

    fn publication_key(duties: &[UnifiedDuty]) -> StakeKey {
        assert_eq!(duties.len(), 1, "only the local owner publishes stake data");
        match &duties[0] {
            UnifiedDuty::Stake {
                stake_key,
                duty: StakeDuty::PublishStakeData { operator_idx, .. },
            } => {
                assert_eq!(*operator_idx, 0);
                assert_eq!(stake_key.operator, *operator_idx);
                *stake_key
            }
            other => panic!("expected constructor duty, got {other:?}"),
        }
    }

    fn retry(registry: &mut SMRegistry) -> BatchOutput {
        apply_routed(registry, UnifiedEvent::RetryTick)
    }

    fn apply_routed(registry: &mut SMRegistry, event: UnifiedEvent) -> BatchOutput {
        let events = events_router::route(&event, registry)
            .into_iter()
            .map(
                |id| match offchain::classify_routed(&id, &event, registry) {
                    offchain::ClassificationOutcome::Classified(event) => (id, event),
                    other => panic!("event must classify: {other:?}"),
                },
            )
            .collect::<Vec<_>>();
        let mut applicator = Applicator::new(registry, Some(0));
        applicator.apply_batch(events).unwrap();
        applicator.finish()
    }

    #[tokio::test]
    async fn processed_membership_replay_skips_exit_lookup_and_advances_lagging_machines() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_operator_table(3, 0);
        for height in [99, 100] {
            let mut registry = registry();
            let membership = registry.get_operator_set().unwrap().clone();
            let mut stake = make_confirmed_stake_sm(1, table.clone(), generate_txid());
            let StakeState::Confirmed {
                last_block_height, ..
            } = &mut stake.state
            else {
                unreachable!()
            };
            *last_block_height = height - 1;
            let stake_key = stake.context().stake_key();
            let mut exit = test_slash(1);
            exit.input[1].previous_output =
                OutPoint::new(stake.state().stake_txid().unwrap(), StakeTx::STAKE_VOUT);
            registry.insert_stake(stake).unwrap();
            let populated = test_populated_registry(1);
            for (&idx, sm) in populated.deposits() {
                let mut deposit = sm.clone();
                deposit.state = DepositState::Deposited {
                    last_block_height: height - 1,
                };
                registry.insert_deposit(idx, deposit).unwrap();
            }
            for (&idx, sm) in populated.graphs() {
                let mut graph = sm.clone();
                let GraphState::Created {
                    last_block_height, ..
                } = &mut graph.state
                else {
                    unreachable!()
                };
                *last_block_height = height - 1;
                registry.insert_graph(idx, graph).unwrap();
            }
            let mut block = BlockEvent {
                block: generate_block_with_height(height),
                status: BlockStatus::Buried,
            };
            block.block.txdata.push(exit);
            let batch = super::process_block(&bitcoin_client, &mut registry, &table, &block)
                .await
                .unwrap();
            assert_eq!(registry.get_operator_set(), Some(&membership));
            assert!(matches!(
                registry.get_stake(&stake_key).unwrap().state(),
                StakeState::Slashed { .. }
            ));
            for (_, deposit) in registry.deposits() {
                assert_eq!(deposit.state().last_processed_block_height(), Some(&height));
            }
            for (_, graph) in registry.graphs() {
                assert_eq!(graph.state().last_processed_block_height(), Some(&height));
            }
            assert!(batch.duties.is_empty());
            let persisted: BTreeSet<_> =
                batch.tracker.into_batches().into_iter().flatten().collect();
            assert_eq!(
                persisted,
                registry
                    .get_all_ids()
                    .into_iter()
                    .filter(|id| *id != SMId::OperatorSet)
                    .collect()
            );
        }
    }

    #[tokio::test]
    async fn forged_slash_does_not_remove_a_registered_operator() {
        let mut registry = registry();
        let before = registry.get_operator_set().unwrap().current_covenant();
        let target = registry
            .get_operator_set()
            .unwrap()
            .prepare_covenant(102)
            .unwrap()
            .signals
            .into_iter()
            .map(|OperatorSetSignal::InitializeStake { stake_key, .. }| stake_key.aggregate_pubkey)
            .next()
            .expect("the configured update changes membership");
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.push(test_slash(1));
        let (bitcoin_client, server) = mock_exit_inputs(&mut block, [ScriptBuf::new()]).await;
        let mut applicator = Applicator::new(&mut registry, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        server.await.unwrap();
        let batch = applicator.finish();
        let membership = registry.get_operator_set().unwrap();
        assert_eq!(membership.current_covenant(), before);
        assert!(!membership.exited_operators().contains(&1));
        assert_eq!(
            published_signing_sets(&batch.duties),
            vec![target],
            "A forged slash must not initialize a successor; only the configured target is prepared"
        );
    }

    #[tokio::test]
    async fn historical_intent_is_valid_without_a_local_stake_and_forged_intents_are_ignored() {
        let mut registry = registry();
        let original = registry
            .get_operator_set()
            .unwrap()
            .current_operator_table()
            .unwrap();
        let old_key = original.aggregated_btc_key().x_only_public_key().0;
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.push(test_slash(0));
        let (bitcoin_client, server) = mock_exit_inputs(&mut block, [nn_script(&original)]).await;
        let mut applicator = Applicator::new(&mut registry, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        server.await.unwrap();
        assert!(applicator.finish().duties.is_empty());

        // The operator has exited, so this node observes the successor without local stakes.
        assert_eq!(registry.num_stakes(), 0);
        let attacker_key = test_operator_table(1, 0)
            .aggregated_btc_key()
            .x_only_public_key()
            .0;
        block.block = generate_block_with_height(102);
        block.block.txdata.extend([
            test_intent(1, attacker_key),
            test_intent(1, old_key),
            test_intent(1, old_key),
        ]);
        let (bitcoin_client, server) = mock_exit_inputs(
            &mut block,
            [
                expected_stake_connector_script_pubkey([1; 32], attacker_key),
                ScriptBuf::new(),
                expected_stake_connector_script_pubkey([1; 32], old_key),
            ],
        )
        .await;
        let mut applicator = Applicator::new(&mut registry, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        server.await.unwrap();
        assert!(applicator.finish().duties.is_empty());
        let membership = registry.get_operator_set().unwrap();
        assert!(membership.exited_operators().contains(&1));
        let exits: Vec<_> = membership
            .membership_history()
            .iter()
            .filter_map(|snapshot| match &snapshot.cause {
                MembershipCause::Exit(exit) => Some(exit),
                _ => None,
            })
            .collect();
        assert_eq!(exits.len(), 2);
        assert_eq!(
            exits[1].txid,
            block.block.txdata.last().unwrap().compute_txid()
        );
        assert_eq!(registry.num_stakes(), 0);
    }

    #[tokio::test]
    async fn same_block_exit_validation_uses_only_configurations_established_so_far() {
        for reversed in [false, true] {
            let mut registry = registry();
            let original = registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap();
            let intermediate = PublicOperatorTable::from_entries(
                original
                    .operator_idxs()
                    .into_iter()
                    .filter(|idx| *idx != 1)
                    .map(|idx| {
                        (
                            idx,
                            original.idx_to_p2p_key(&idx).unwrap().clone(),
                            original.idx_to_btc_key(&idx).unwrap(),
                        )
                    })
                    .collect(),
            )
            .unwrap();
            let mut block = BlockEvent {
                block: generate_block_with_height(101),
                status: BlockStatus::Buried,
            };
            let (operators, scripts) = if reversed {
                ([2, 1], [nn_script(&intermediate), nn_script(&original)])
            } else {
                ([1, 2], [nn_script(&original), nn_script(&intermediate)])
            };
            block.block.txdata.extend(operators.map(test_slash));
            let (bitcoin_client, server) = mock_exit_inputs(&mut block, scripts).await;
            let mut applicator = Applicator::new(&mut registry, Some(0));
            onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
                .await
                .unwrap();
            server.await.unwrap();
            let batch = applicator.finish();
            publication_key(&batch.duties);
            let members = registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap()
                .operator_idxs();
            assert_eq!(
                members,
                if reversed {
                    BTreeSet::from([0, 2])
                } else {
                    BTreeSet::from([0])
                }
            );
        }
    }

    #[tokio::test]
    async fn late_exit_fetch_failure_discards_uncommitted_block_effects_on_recovery() {
        let table = test_operator_table(3, 0);
        let mut registry = registry();
        let covenant = registry.get_operator_set().unwrap().current_covenant();
        let stake_tx = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        for operator in table.operator_idxs() {
            let mut stake = make_confirmed_stake_sm(operator, table.clone(), generate_txid());
            if operator == 0 {
                let StakeState::Confirmed {
                    last_block_height,
                    stake_data,
                    mut summary,
                    ..
                } = stake.state
                else {
                    unreachable!()
                };
                summary.stake = stake_tx.compute_txid();
                let fields = StakeFunctor {
                    unstaking_intent: [()],
                    unstaking: [(), ()],
                };
                stake.state = StakeState::UnstakingSigned {
                    last_block_height,
                    stake_data,
                    summary,
                    agg_nonces: fields.map(|_| generate_agg_nonce()).boxed(),
                    signatures: fields.map(|_| generate_signature()).boxed(),
                };
            }
            registry.insert_stake(stake).unwrap();
        }
        let initial = registry.clone();
        let stake_key = StakeKey::new(covenant, 0);
        let mut parent = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        parent.output.push(TxOut {
            value: Amount::ONE_SAT,
            script_pubkey: nn_script(&table.clone().into_public()),
        });
        let mut first_exit = test_slash(1);
        first_exit.input[1].previous_output = OutPoint::new(parent.compute_txid(), 0);
        let second_exit = test_slash(2);
        let failed_input = parse_exit(TEST_MAGIC_BYTES.into(), &second_exit)
            .unwrap()
            .source();
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.extend([
            stake_tx,
            first_exit,
            DrtBuilder::aligned(&table, &registry.cfg().deposit).build(),
            second_exit,
        ]);
        let (bitcoin_client, server) = mock_bitcoin_rpc(vec![
            format!(
                r#"{{"result":"{}","error":null,"id":0}}"#,
                serialize_hex(&parent)
            ),
            r#"{"result":null,"error":{"code":-5,"message":"missing input"},"id":0}"#.into(),
        ])
        .await;
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-late-exit-fetch-{suffix}"),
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

        let Err(error) = super::process_block(&bitcoin_client, &mut registry, &table, &block).await
        else {
            panic!("failed fetch must not yield a committable batch");
        };
        assert!(
            matches!(error, PipelineError::ExitInput { outpoint, .. } if outpoint == failed_input)
        );
        assert_eq!(server.await.unwrap().len(), 2);
        assert!(
            matches!(
                registry.get_stake(&stake_key).unwrap().state(),
                StakeState::Confirmed { .. }
            ),
            "the earlier stake confirmation must run before the later fetch fails"
        );
        assert_eq!(registry.get_operator_set(), initial.get_operator_set());
        assert_eq!(registry.num_deposits(), 0);
        assert_eq!(registry.graphs().count(), 0);

        // A fatal processing error discards the pipeline's registry and pending duties.
        drop(registry);
        let mut restored = persister
            .recover_registry(initial.cfg().clone())
            .await
            .unwrap();
        for (key, stake) in initial.stakes() {
            assert_eq!(restored.get_stake(key), Some(stake));
        }
        assert_eq!(restored.get_operator_set(), initial.get_operator_set());
        let (bitcoin_client, server) = mock_exit_inputs(
            &mut block,
            repeat_n(nn_script(&table.clone().into_public()), 2),
        )
        .await;
        let batch = super::process_block(&bitcoin_client, &mut restored, &table, &block)
            .await
            .unwrap();
        assert_eq!(server.await.unwrap().len(), 2);
        assert_eq!(publication_key(&batch.duties).operator, 0);
        assert_eq!(
            restored
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap()
                .operator_idxs(),
            BTreeSet::from([0])
        );
        assert_eq!(restored.num_deposits(), 0);
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn same_block_parent_is_fetched_during_the_membership_stake_pass() {
        let table = test_operator_table(3, 0);
        let mut registry = registry();
        let mut parent = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        parent.output.push(TxOut {
            value: Amount::ONE_SAT,
            script_pubkey: nn_script(&table.clone().into_public()),
        });
        let mut exit = test_slash(1);
        exit.input[1].previous_output = OutPoint::new(parent.compute_txid(), 0);
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.extend([parent.clone(), exit]);
        let (bitcoin_client, server) = mock_bitcoin_rpc(vec![format!(
            r#"{{"result":"{}","error":null,"id":0}}"#,
            serialize_hex(&parent),
        )])
        .await;
        let batch = super::process_block(&bitcoin_client, &mut registry, &table, &block)
            .await
            .unwrap();
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains(&parent.compute_txid().to_string()));
        assert!(
            registry
                .get_operator_set()
                .unwrap()
                .exited_operators()
                .contains(&1)
        );
        assert_eq!(publication_key(&batch.duties).operator, 0);
    }

    #[tokio::test]
    async fn block_exits_precede_admin_and_initialize_only_the_final_membership() {
        let bitcoin_client = unavailable_bitcoin_client();
        let mut registry = registry();
        let script = nn_script(
            &registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap(),
        );
        // No local StakeSM exists for either the known exit or the unknown registration.
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        let mut applicator = Applicator::new(&mut registry, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        let [prepared] = published_signing_sets(&applicator.finish().duties)[..] else {
            panic!("the configured successor must be prepared before its activation");
        };
        let prepared_keys = registry.get_stake_ids();
        block.block = generate_block_with_height(102);
        block
            .block
            .txdata
            .extend([test_slash(99), test_slash(1), test_slash(1), test_slash(2)]);
        let (bitcoin_client, server) =
            mock_exit_inputs(&mut block, repeat_n(script.clone(), 4)).await;
        let exit_index = block.block.txdata.len() as u32 - 3;
        let mut applicator = Applicator::new(&mut registry, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        server.await.unwrap();
        let batch = applicator.finish();
        let final_key = publication_key(&batch.duties);
        assert_ne!(
            final_key.aggregate_pubkey, prepared,
            "exits in the activation block must not reuse stakes prepared for another covenant"
        );
        assert_eq!(
            registry
                .get_stake_ids()
                .into_iter()
                .collect::<BTreeSet<_>>(),
            once(final_key).chain(prepared_keys).collect(),
            "the final covenant must receive fresh stakes while prepared stakes are retained"
        );
        let membership = registry.get_operator_set().unwrap();
        assert_ne!(
            membership
                .covenant_at(102)
                .unwrap()
                .covenant
                .aggregate_pubkey,
            prepared,
            "the prepared covenant must never become current"
        );
        let history = membership.membership_history();
        assert_eq!(history.len(), 4, "initial, two unique exits, admin no-op");
        assert!(matches!(
            &history[1].cause,
            MembershipCause::Exit(exit) if exit.operator_idx == 1 && exit.tx_index == exit_index
        ));
        assert!(matches!(&history[2].cause, MembershipCause::Exit(exit) if exit.operator_idx == 2));
        assert!(matches!(
            &history[3].cause,
            MembershipCause::Admin {
                effective: false,
                ..
            }
        ));
        assert_eq!(membership.current_covenant().activation_height, 100);
        assert_eq!(
            &membership.membership_history().last().unwrap().members,
            &BTreeSet::from([0])
        );
        assert!(
            batch
                .tracker
                .into_batches()
                .contains(&BTreeSet::from([SMId::OperatorSet, SMId::Stake(final_key)])),
            "the final covenant's stake must persist with the membership that requested it"
        );
        let before = membership.clone();
        let bitcoin_client = unavailable_bitcoin_client();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        let replay = applicator.finish();
        assert!(replay.duties.is_empty());
        assert!(replay.tracker.into_batches().is_empty());
        assert_eq!(registry.get_operator_set(), Some(&before));
    }

    #[tokio::test]
    async fn observer_tracks_exits_and_admin_without_creating_participant_stakes() {
        let mut registry = registry();
        let script = nn_script(
            &registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap(),
        );
        for height in [101, 102] {
            let mut block = BlockEvent {
                block: generate_block_with_height(height),
                status: BlockStatus::Buried,
            };
            if height == 101 {
                block.block.txdata.push(test_slash(0));
            }
            let (bitcoin_client, server) = mock_exit_inputs(
                &mut block,
                repeat_n(script.clone(), usize::from(height == 101)),
            )
            .await;
            let mut applicator = Applicator::new(&mut registry, Some(0));
            onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
                .await
                .unwrap();
            server.await.unwrap();
            assert!(applicator.finish().duties.is_empty());
        }
        assert_eq!(registry.num_stakes(), 0);
        let membership = registry.get_operator_set().unwrap();
        assert_eq!(
            &membership.membership_history().last().unwrap().members,
            &BTreeSet::from([2])
        );
        assert_eq!(membership.current_covenant().activation_height, 102);
    }

    #[tokio::test]
    async fn successor_membership_closes_admission_but_keeps_historical_work_running() {
        let bitcoin_client = unavailable_bitcoin_client();
        let source = registry();
        let mut registry = test_empty_registry();
        registry
            .insert_operator_set(source.get_operator_set().unwrap().clone())
            .unwrap();
        let table = test_membership_table();
        let covenant = registry.get_operator_set().unwrap().current_covenant();
        for operator in table.operator_idxs() {
            registry
                .insert_stake(make_confirmed_stake_sm(
                    operator,
                    table.clone(),
                    generate_txid(),
                ))
                .unwrap();
        }
        let mut initial_block = BlockEvent {
            block: generate_block_with_height(100),
            status: BlockStatus::Buried,
        };
        initial_block
            .block
            .txdata
            .push(DrtBuilder::aligned(&table, &registry.cfg().deposit).build());
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-successor-admission-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let batch = super::process_block(&bitcoin_client, &mut registry, &table, &initial_block)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &registry)
            .await
            .unwrap();
        let duties = batch.duties;
        assert_eq!(duties.len(), 1);
        let mut request = DrtBuilder::aligned(&table, &registry.cfg().deposit).build();
        request.input[0].previous_output = OutPoint::new(generate_txid(), 0);
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.extend([request, test_slash(1)]);
        let (bitcoin_client, server) =
            mock_exit_inputs(&mut block, [nn_script(&table.clone().into_public())]).await;
        let batch = super::process_block(&bitcoin_client, &mut registry, &table, &block)
            .await
            .unwrap();
        server.await.unwrap();
        persister
            .persist_batches(batch.tracker, &registry)
            .await
            .unwrap();
        let duties = batch.duties;
        assert_eq!(
            registry.num_deposits(),
            1,
            "old-covenant DRT must not enter after membership changes"
        );
        assert_ne!(
            registry.get_operator_set().unwrap().current_covenant(),
            covenant
        );
        assert_eq!(
            registry.num_stakes(),
            5,
            "three historical and two successor stakes"
        );
        publication_key(&duties);
        assert_eq!(
            registry
                .get_deposit(&0)
                .unwrap()
                .state()
                .last_processed_block_height(),
            Some(&101)
        );
        for (_, graph) in registry.graphs() {
            assert_eq!(graph.state().last_processed_block_height(), Some(&101));
        }
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[test]
    fn params_bootstrap_schedules_boundaries_and_preserves_existing_stakes() {
        let source = registry();
        let registrations = OperatorSetSchedule::new(
            source
                .get_operator_set()
                .unwrap()
                .registrations()
                .iter()
                .map(|op| {
                    ScheduledOperator::new(
                        op.index(),
                        op.covenant_key(),
                        op.p2p_key().clone(),
                        op.payout_descriptor().clone(),
                        op.activation_height(),
                        (op.index() == 1).then_some(102),
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap();
        let mut registry = test_empty_registry();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        applicator
            .initialize_operator_set(registrations.clone(), 100)
            .unwrap();
        let initial = applicator.finish();
        let membership = registry.get_operator_set().unwrap();
        let [current, prepared] = published_signing_sets(&initial.duties)[..] else {
            panic!("startup must publish for the current covenant and the configured successor");
        };
        assert_eq!(current, membership.current_covenant().aggregate_pubkey);
        assert_eq!(
            prepared,
            prepared_signing_set(membership, 102),
            "startup must prepare the configured successor before its activation"
        );
        assert_eq!(
            registry.num_stakes(),
            5,
            "three current stakes and two prepared successor stakes"
        );
        assert_eq!(
            registry.get_operator_set().unwrap().pending_updates(),
            &[MembershipUpdate {
                activation_height: 102,
                additions: BTreeSet::new(),
                removals: BTreeSet::from([1]),
            }]
        );
        let stakes = registry
            .stakes()
            .map(|(key, sm)| (*key, sm.clone()))
            .collect::<Vec<_>>();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        applicator
            .initialize_operator_set(registrations, 999)
            .unwrap();
        let replay = applicator.finish();
        assert!(replay.duties.is_empty());
        assert!(replay.tracker.into_batches().is_empty());
        assert_eq!(
            registry
                .stakes()
                .map(|(key, sm)| (*key, sm.clone()))
                .collect::<Vec<_>>(),
            stakes
        );
    }

    #[tokio::test]
    async fn membership_transition_initializes_exact_members_at_processing_height() {
        let bitcoin_client = unavailable_bitcoin_client();
        let mut registry = registry();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        advance_membership(&mut applicator, 101);
        advance_membership(&mut applicator, 102);
        let BatchOutput { duties, tracker } = applicator.finish();
        let key = publication_key(&duties);
        assert_eq!(
            registry.get_stake_ids(),
            vec![key, StakeKey { operator: 2, ..key }]
        );
        assert_eq!(
            tracker.into_batches(),
            vec![BTreeSet::from([
                SMId::OperatorSet,
                SMId::Stake(key),
                SMId::Stake(StakeKey { operator: 2, ..key }),
            ])]
        );
        for (_, sm) in registry.stakes() {
            assert_eq!(
                sm.state(),
                &StakeState::Created {
                    last_block_height: 102
                }
            );
        }

        // Constructor advancement already accounts for 102; the ordinary block path must not
        // deliver another current-height event or persist it again. The next block advances once.
        for (height, advances) in [(102, false), (103, true), (103, false)] {
            let mut applicator = Applicator::new(&mut registry, Some(0));
            onchain::process_stake_pass(
                &mut applicator,
                &BlockEvent {
                    block: generate_block_with_height(height),
                    status: BlockStatus::Buried,
                },
                &bitcoin_client,
            )
            .await
            .unwrap();
            let BatchOutput { duties, tracker } = applicator.finish();
            assert!(duties.is_empty());
            let batches = tracker.into_batches();
            assert_eq!(
                batches.is_empty(),
                !advances,
                "advance each stake only once at {height}"
            );
            for (_, sm) in registry.stakes() {
                assert_eq!(sm.state().last_processed_block_height(), Some(height));
            }
        }
    }

    /// Returns the signing sets of `duties`' stake publications, in emission order.
    fn published_signing_sets(duties: &[UnifiedDuty]) -> Vec<XOnlyPublicKey> {
        duties
            .iter()
            .map(|duty| match duty {
                UnifiedDuty::Stake {
                    stake_key,
                    duty: StakeDuty::PublishStakeData { .. },
                } => stake_key.aggregate_pubkey,
                other => panic!("expected constructor duty, got {other:?}"),
            })
            .collect()
    }

    /// Returns the signing set that `membership` prepares for its update at `height`.
    fn prepared_signing_set(membership: &OperatorSetSM, height: u64) -> XOnlyPublicKey {
        let OperatorSetSignal::InitializeStake { stake_key, .. } = membership
            .prepare_covenant(height)
            .unwrap()
            .signals
            .into_iter()
            .next()
            .expect("the update at the height changes membership");
        stake_key.aggregate_pubkey
    }

    #[tokio::test]
    async fn block_processing_prepares_and_revises_the_next_covenant() {
        let activation = 103;
        let mut registry = test_empty_registry();
        registry
            .insert_operator_set(
                OperatorSetSM::new(
                    INITIAL_BLOCK_HEIGHT,
                    test_membership().registrations().clone(),
                    vec![MembershipUpdate {
                        activation_height: activation,
                        additions: BTreeSet::new(),
                        removals: BTreeSet::from([1]),
                    }],
                )
                .unwrap(),
            )
            .unwrap();
        let script = nn_script(
            &registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap(),
        );
        let process = async |registry: &mut SMRegistry, height, txs: Vec<Transaction>| {
            let mut block = BlockEvent {
                block: generate_block_with_height(height),
                status: BlockStatus::Buried,
            };
            let exits = txs.len();
            block.block.txdata.extend(txs);
            let (bitcoin_client, server) =
                mock_exit_inputs(&mut block, repeat_n(script.clone(), exits)).await;
            let mut applicator = Applicator::new(registry, Some(0));
            onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
                .await
                .unwrap();
            server.await.unwrap();
            applicator.finish()
        };

        let first = process(&mut registry, 101, vec![]).await;
        let [target] = published_signing_sets(&first.duties)[..] else {
            panic!("the local owner must publish exactly one prepared stake");
        };
        assert_eq!(
            target,
            prepared_signing_set(registry.get_operator_set().unwrap(), activation),
            "the prepared stake must belong to the signing set of the configured update"
        );
        let target_keys: Vec<_> = [0, 2]
            .map(|operator| StakeKey {
                aggregate_pubkey: target,
                operator,
            })
            .into();
        assert_eq!(
            registry.get_stake_ids(),
            target_keys,
            "Every projected member must receive a prepared stake"
        );
        assert_eq!(
            first.tracker.into_batches(),
            vec![
                once(SMId::OperatorSet)
                    .chain(target_keys.iter().copied().map(SMId::Stake))
                    .collect::<BTreeSet<_>>()
            ],
            "Prepared stakes must persist with the membership update that requested them"
        );
        let membership = registry.get_operator_set().unwrap();
        assert_eq!(membership.last_block_height(), 101);
        assert_eq!(
            membership.current_covenant().activation_height,
            INITIAL_BLOCK_HEIGHT,
            "Preparation must not activate the future covenant"
        );
        for key in &target_keys {
            assert_eq!(
                registry
                    .get_stake(key)
                    .unwrap()
                    .state()
                    .last_processed_block_height(),
                Some(101),
                "Prepared stakes must start at the current processing position"
            );
        }

        let revised = process(&mut registry, 102, vec![test_slash(2)]).await;
        let membership = registry.get_operator_set().unwrap();
        let [successor, revised_target] = published_signing_sets(&revised.duties)[..] else {
            panic!("an exit must request both its automatic successor and the revised target");
        };
        assert_eq!(successor, membership.current_covenant().aggregate_pubkey);
        assert_eq!(
            revised_target,
            prepared_signing_set(membership, activation),
            "the revised stake must belong to the revised projection"
        );
        assert_ne!(revised_target, target);
        let projected: BTreeSet<_> = membership
            .prepare_covenant(activation)
            .unwrap()
            .signals
            .into_iter()
            .map(|OperatorSetSignal::InitializeStake { stake_key, .. }| stake_key.aggregate_pubkey)
            .collect();
        assert_eq!(
            projected,
            BTreeSet::from([revised_target]),
            "The exit must invalidate the earlier projection"
        );
        for key in &target_keys {
            assert!(
                registry.get_stake(key).is_some(),
                "Superseded prepared stakes must be retained"
            );
        }

        let activated = process(&mut registry, activation, vec![]).await;
        assert!(
            activated.duties.is_empty(),
            "Activation must reuse the revised prepared stake"
        );
        assert_eq!(
            registry
                .get_operator_set()
                .unwrap()
                .current_covenant()
                .aggregate_pubkey,
            revised_target,
            "activation must make the revised signing set current"
        );
    }

    /// Operator admitted after startup and scheduled to leave again.
    const TEMPORARY_MEMBER: OperatorIdx = 3;

    /// Initializes the standard members plus [`TEMPORARY_MEMBER`] for `[admission, departure)`
    /// and returns the registry with its startup duties.
    fn registry_with_temporary_member(
        admission: u64,
        departure: u64,
    ) -> (SMRegistry, Vec<UnifiedDuty>) {
        let mut registrations: Vec<_> = test_membership().registrations().iter().cloned().collect();
        registrations.push(test_registration(
            TEMPORARY_MEMBER,
            admission,
            Some(departure),
        ));
        let mut registry = test_empty_registry();
        let mut applicator = Applicator::new(&mut registry, Some(TEST_POV_IDX));
        applicator
            .initialize_operator_set(
                OperatorSetSchedule::new(registrations).unwrap(),
                INITIAL_BLOCK_HEIGHT,
            )
            .unwrap();
        let duties = applicator.finish().duties;
        (registry, duties)
    }

    /// Runs the stake pass over a buried block at `height` that confirms `exits`, each spending
    /// an output locked to `script`.
    async fn process_stake_block(
        registry: &mut SMRegistry,
        height: u64,
        exits: Vec<Transaction>,
        script: &ScriptBuf,
    ) -> BatchOutput {
        let mut block = BlockEvent {
            block: generate_block_with_height(height),
            status: BlockStatus::Buried,
        };
        let count = exits.len();
        block.block.txdata.extend(exits);
        let (bitcoin_client, server) =
            mock_exit_inputs(&mut block, repeat_n(script.clone(), count)).await;
        let mut applicator = Applicator::new(registry, Some(TEST_POV_IDX));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        server.await.unwrap();
        applicator.finish()
    }

    /// Returns the stakes whose data `duties` publish.
    fn published_stakes(duties: &[UnifiedDuty]) -> Vec<StakeKey> {
        duties
            .iter()
            .filter_map(|duty| match duty {
                UnifiedDuty::Stake {
                    stake_key,
                    duty: StakeDuty::PublishStakeData { .. },
                } => Some(*stake_key),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_returning_signing_set_reuses_its_stakes() {
        let (mut registry, startup) = registry_with_temporary_member(102, 104);
        let membership = registry.get_operator_set().unwrap();
        let original = membership.current_covenant();
        let script = nn_script(&membership.current_operator_table().unwrap());
        assert_eq!(
            published_stakes(&startup).len(),
            2,
            "startup must stake in the current covenant and the one admitting the new member"
        );

        let mut later = Vec::new();
        for height in INITIAL_BLOCK_HEIGHT + 1..=104 {
            later.extend(
                process_stake_block(&mut registry, height, vec![], &script)
                    .await
                    .duties,
            );
        }

        let returned = registry.get_operator_set().unwrap().current_covenant();
        assert_eq!(
            returned.aggregate_pubkey, original.aggregate_pubkey,
            "the departure must restore the original signing set"
        );
        assert_ne!(
            returned, original,
            "the departure must be a separate admin activation"
        );
        assert!(
            published_stakes(&later).is_empty(),
            "a returning signing set must reuse its stakes instead of publishing new ones"
        );
        assert_eq!(
            registry.num_stakes(),
            N_TEST_OPERATORS + N_TEST_OPERATORS + 1,
            "only the original and the extended signing sets may hold stakes"
        );
    }

    #[tokio::test]
    async fn an_early_exit_returns_the_signing_set_to_its_original_stakes() {
        let (mut registry, startup) = registry_with_temporary_member(102, 105);
        let original = registry.get_operator_set().unwrap().current_covenant();
        let mut later = Vec::new();
        for height in INITIAL_BLOCK_HEIGHT + 1..=102 {
            let script = nn_script(
                &registry
                    .get_operator_set()
                    .unwrap()
                    .current_operator_table()
                    .unwrap(),
            );
            later.extend(
                process_stake_block(&mut registry, height, vec![], &script)
                    .await
                    .duties,
            );
        }
        let extended_script = nn_script(
            &registry
                .get_operator_set()
                .unwrap()
                .current_operator_table()
                .unwrap(),
        );
        later.extend(
            process_stake_block(
                &mut registry,
                103,
                vec![test_slash(TEMPORARY_MEMBER)],
                &extended_script,
            )
            .await
            .duties,
        );

        let survivor = registry.get_operator_set().unwrap().current_covenant();
        assert_eq!(
            survivor.aggregate_pubkey, original.aggregate_pubkey,
            "the exit must restore the original signing set"
        );
        assert_eq!(
            survivor.activation_height, 102,
            "the exit must keep the admin activation height of the extended covenant"
        );

        for height in 104..=105 {
            let script = nn_script(
                &registry
                    .get_operator_set()
                    .unwrap()
                    .current_operator_table()
                    .unwrap(),
            );
            later.extend(
                process_stake_block(&mut registry, height, vec![], &script)
                    .await
                    .duties,
            );
        }
        assert_eq!(
            published_stakes(&startup).len(),
            2,
            "startup must stake in the current covenant and the one admitting the new member"
        );
        assert!(
            published_stakes(&later).is_empty(),
            "neither the exit nor the cancelled departure may publish new stakes"
        );
        assert_eq!(
            registry.num_stakes(),
            N_TEST_OPERATORS + N_TEST_OPERATORS + 1,
            "only the original and the extended signing sets may hold stakes"
        );
    }

    #[test]
    fn preparation_and_duplicate_signals_preserve_staking_progress() {
        let mut registry = registry();
        let membership = registry.get_operator_set().unwrap().clone();
        let signals = membership.prepare_covenant(102).unwrap().signals;
        let BatchOutput { duties, tracker } = prepare(&mut registry);
        let key = publication_key(&duties);
        assert_eq!(
            key.aggregate_pubkey,
            prepared_signing_set(&membership, 102),
            "the owner must stake in the prepared signing set"
        );
        assert_eq!(
            registry
                .get_stake(&key)
                .unwrap()
                .state()
                .last_processed_block_height(),
            Some(100)
        );
        assert_eq!(registry.get_operator_set(), Some(&membership));
        assert!(tracker.into_batches()[0].contains(&SMId::OperatorSet));

        let mut applicator = Applicator::new(&mut registry, Some(0));
        applicator
            .apply_batch([(
                SMId::Stake(key),
                StakeEvent::StakeDataReceived(StakeDataReceivedEvent {
                    stake_funds: OutPoint::null(),
                    unstaking_image: sha256::Hash::hash(&[7; 32]),
                    unstaking_output_desc: random_p2tr_desc(),
                })
                .into(),
            )])
            .unwrap();
        applicator.finish();
        let before = registry.get_stake(&key).unwrap().clone();
        assert!(matches!(
            before.state(),
            StakeState::StakeGraphGenerated { .. }
        ));

        let mut applicator = Applicator::new(&mut registry, Some(0));
        apply_signals(&mut applicator, signals.clone()).unwrap();
        apply_signals(&mut applicator, signals).unwrap();
        let BatchOutput { duties, tracker } = applicator.finish();
        assert!(duties.is_empty());
        assert!(tracker.into_batches().is_empty());
        assert_eq!(registry.get_stake(&key), Some(&before));

        let mut applicator = Applicator::new(&mut registry, Some(0));
        advance_membership(&mut applicator, 101);
        advance_membership(&mut applicator, 102);
        advance_membership(&mut applicator, 102);
        let BatchOutput { duties, .. } = applicator.finish();
        assert!(
            duties.is_empty(),
            "activation must reuse the prepared instances"
        );
        assert_eq!(registry.num_stakes(), 2);
        assert_eq!(registry.get_stake(&key), Some(&before));
        let BatchOutput { duties, .. } = retry(&mut registry);
        assert!(
            duties.is_empty(),
            "publication recovery stops after stake data arrives"
        );
    }

    #[test]
    fn current_and_future_setup_progress_side_by_side() {
        let mut registry = registry();
        let membership = registry.get_operator_set().unwrap().clone();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        apply_signals(
            &mut applicator,
            membership.initialization_signals().unwrap(),
        )
        .unwrap();
        let current = publication_key(&applicator.finish().duties);
        let future = publication_key(&prepare(&mut registry).duties);

        assert_eq!(
            current.aggregate_pubkey,
            membership.current_covenant().aggregate_pubkey,
            "the owner stakes in the current covenant"
        );
        assert_eq!(
            future.aggregate_pubkey,
            prepared_signing_set(&membership, 102),
            "the owner also stakes in the prepared successor"
        );

        let mut applicator = Applicator::new(&mut registry, Some(0));
        applicator
            .apply_batch([(
                SMId::Stake(future),
                StakeEvent::StakeDataReceived(StakeDataReceivedEvent {
                    stake_funds: OutPoint::null(),
                    unstaking_image: sha256::Hash::hash(&[9; 32]),
                    unstaking_output_desc: random_p2tr_desc(),
                })
                .into(),
            )])
            .unwrap();
        applicator.finish();

        assert!(
            matches!(
                registry.get_stake(&future).unwrap().state(),
                StakeState::StakeGraphGenerated { .. }
            ),
            "future setup advances on its own data"
        );
        assert!(
            matches!(
                registry.get_stake(&current).unwrap().state(),
                StakeState::Created { .. }
            ),
            "future data must not advance the current stake"
        );
        assert_eq!(
            publication_key(&retry(&mut registry).duties),
            current,
            "only the stake still missing its data is retried"
        );
    }

    #[test]
    fn only_current_and_next_covenant_stakes_are_published() {
        let gate = StakePublicationGate::new(INITIAL_BLOCK_HEIGHT);
        let mut registry = registry();
        let membership = registry.get_operator_set().unwrap().clone();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        apply_signals(
            &mut applicator,
            membership.initialization_signals().unwrap(),
        )
        .unwrap();
        let current = publication_key(&applicator.finish().duties);
        let next = publication_key(&prepare(&mut registry).duties);
        assert!(
            retry(&mut registry).duties.iter().all(|duty| gate
                .withholding(registry.get_operator_set().unwrap(), duty)
                .is_none()),
            "Stakes for the current and next covenant must be published"
        );

        let mut applicator = Applicator::new(&mut registry, Some(0));
        advance_membership(&mut applicator, 101);
        advance_membership(&mut applicator, 102);
        applicator.finish();
        assert_eq!(
            registry
                .get_operator_set()
                .unwrap()
                .current_covenant()
                .aggregate_pubkey,
            next.aggregate_pubkey,
            "The prepared covenant must be current after its activation"
        );

        let retried = retry(&mut registry).duties;
        assert_eq!(
            BTreeSet::from_iter(published_signing_sets(&retried)),
            BTreeSet::from([current.aggregate_pubkey, next.aggregate_pubkey]),
            "Both stakes must still be awaiting their data"
        );
        let (published, withheld): (Vec<_>, Vec<_>) = retried.into_iter().partition(|duty| {
            gate.withholding(registry.get_operator_set().unwrap(), duty)
                .is_none()
        });
        assert_eq!(
            published_signing_sets(&published),
            vec![next.aggregate_pubkey],
            "The stake for the live covenant must be published"
        );
        assert_eq!(
            withheld
                .iter()
                .map(|duty| gate.withholding(registry.get_operator_set().unwrap(), duty))
                .collect::<Vec<_>>(),
            vec![Some(Withholding::Superseded)],
            "The stake for the superseded covenant must be withheld as superseded"
        );

        let unstaking = UnifiedDuty::Stake {
            stake_key: current,
            duty: StakeDuty::PublishUnstakingTx {
                signed_tx: generate_spending_tx(OutPoint::null(), &[]),
            },
        };
        assert_eq!(
            gate.withholding(registry.get_operator_set().unwrap(), &unstaking),
            None,
            "Only the funding and broadcast of a stake are withheld for superseded covenants"
        );
    }

    #[tokio::test]
    async fn replay_publishes_only_the_live_covenant_once_it_reaches_the_publication_height() {
        let publication_height = 103;
        let gate = StakePublicationGate::new(publication_height);
        let registrations = OperatorSetSchedule::new(
            test_membership()
                .registrations()
                .iter()
                .map(|op| {
                    ScheduledOperator::new(
                        op.index(),
                        op.covenant_key(),
                        op.p2p_key().clone(),
                        op.payout_descriptor().clone(),
                        op.activation_height(),
                        (op.index() == 1).then_some(publication_height),
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap();
        let table = test_membership_table();
        let assert_held = |registry: &SMRegistry, duties: &[UnifiedDuty], step: &str| {
            assert!(
                !published_signing_sets(duties).is_empty(),
                "{step} must request a stake publication"
            );
            for duty in duties {
                assert_eq!(
                    gate.withholding(registry.get_operator_set().unwrap(), duty),
                    Some(Withholding::Premature { publication_height }),
                    "{step} must not publish a stake before the publication height"
                );
            }
        };

        let mut registry = test_empty_registry();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        applicator
            .initialize_operator_set(registrations, INITIAL_BLOCK_HEIGHT)
            .unwrap();
        let bootstrap = applicator.finish().duties;
        assert_held(&registry, &bootstrap, "Bootstrap");

        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        block.block.txdata.push(test_slash(2));
        let (bitcoin_client, server) =
            mock_exit_inputs(&mut block, [nn_script(&table.clone().into_public())]).await;
        let slash = super::process_block(&bitcoin_client, &mut registry, &table, &block)
            .await
            .unwrap()
            .duties;
        server.await.unwrap();
        assert_held(&registry, &slash, "A replayed slash");

        let bitcoin_client = unavailable_bitcoin_client();
        for height in 102..=publication_height {
            let block = BlockEvent {
                block: generate_block_with_height(height),
                status: BlockStatus::Buried,
            };
            let batch = super::process_block(&bitcoin_client, &mut registry, &table, &block)
                .await
                .unwrap();
            assert!(
                batch.duties.is_empty(),
                "Block {height} must not request further stakes"
            );
        }

        let live = registry.get_operator_set().unwrap().current_covenant();
        let retried = retry(&mut registry).duties;
        assert_eq!(
            published_signing_sets(&retried).len(),
            4,
            "The original, prepared, post-slash, and re-prepared stakes must all await their data"
        );
        let published: Vec<_> = retried
            .into_iter()
            .filter(|duty| {
                gate.withholding(registry.get_operator_set().unwrap(), duty)
                    .is_none()
            })
            .collect();
        assert_eq!(
            published_signing_sets(&published),
            vec![live.aggregate_pubkey],
            "Only the stake for the live covenant must be published after the replay"
        );
    }

    #[tokio::test]
    async fn preparation_recovers_from_every_write_boundary_and_is_reused_at_activation() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let initial = registry();
        let preparing = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        let activating = BlockEvent {
            block: generate_block_with_height(102),
            status: BlockStatus::Buried,
        };
        let mut expected = initial.clone();
        let batch = super::process_block(&bitcoin_client, &mut expected, &table, &preparing)
            .await
            .unwrap();
        let prepared = publication_key(&batch.duties);
        let batches = batch.tracker.into_batches();
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-preparation-recovery-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());

        for committed in 0..=batches.len() {
            for key in expected.get_stake_ids() {
                db.delete_stake_state(key).await.unwrap();
            }
            persister
                .persist_batch(initial.get_all_ids().into_iter().collect(), &initial)
                .await
                .unwrap();
            for batch in &batches[..committed] {
                persister
                    .persist_batch(batch.clone(), &expected)
                    .await
                    .unwrap();
            }

            let mut restored = persister
                .recover_registry(initial.cfg().clone())
                .await
                .unwrap();
            let replay = super::process_block(&bitcoin_client, &mut restored, &table, &preparing)
                .await
                .unwrap();
            assert_eq!(
                replay.duties.is_empty(),
                committed == batches.len(),
                "replay after {committed} committed batches must re-request only lost preparation"
            );
            persister
                .persist_batches(replay.tracker, &restored)
                .await
                .unwrap();
            assert_eq!(
                restored.stakes().collect::<Vec<_>>(),
                expected.stakes().collect::<Vec<_>>(),
                "recovery after {committed} committed batches must reproduce the prepared stakes"
            );
            assert!(
                retry(&mut restored).duties.iter().any(|duty| matches!(
                    duty,
                    UnifiedDuty::Stake {
                        stake_key,
                        duty: StakeDuty::PublishStakeData { .. }
                    } if *stake_key == prepared
                )),
                "retry must recover publication of the prepared stake if its dispatch was lost"
            );

            let activation =
                super::process_block(&bitcoin_client, &mut restored, &table, &activating)
                    .await
                    .unwrap();
            assert!(
                activation.duties.is_empty(),
                "activation after recovery must reuse the prepared stakes"
            );
            assert_eq!(
                restored
                    .get_operator_set()
                    .unwrap()
                    .current_covenant()
                    .aggregate_pubkey,
                prepared.aggregate_pubkey,
                "activation after recovery must make the prepared signing set current"
            );
        }
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[test]
    fn conflicting_recreation_identifies_exact_stake_and_preserves_progress() {
        let mut registry = registry();
        let BatchOutput { duties, .. } = prepare(&mut registry);
        let key = publication_key(&duties);
        let before = registry.get_stake(&key).unwrap().clone();
        let table = before.context().operator_table();
        // Same aggregate and activation height, but conflicting immutable P2P membership.
        let conflicting = PublicOperatorTable::from_entries(
            table
                .operator_idxs()
                .into_iter()
                .map(|idx| {
                    (
                        idx,
                        vec![idx as u8 + 10; 32].into(),
                        table.idx_to_btc_key(&idx).unwrap(),
                    )
                })
                .collect(),
        )
        .unwrap();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        let error = apply_signals(
            &mut applicator,
            vec![OperatorSetSignal::InitializeStake {
                stake_key: key,
                operator_table: conflicting,
            }],
        )
        .unwrap_err();
        assert!(
            matches!(error, PipelineError::Process(ProcessError::RegistryInsert(RegistryInsertError::CovenantMembershipMismatch(actual))) if actual == key)
        );
        assert!(error.to_string().contains(&key.to_string()));
        let BatchOutput { duties, tracker } = applicator.finish();
        assert!(duties.is_empty());
        assert!(tracker.into_batches().is_empty());
        assert_eq!(registry.get_stake(&key), Some(&before));
    }

    #[test]
    fn observers_and_removed_or_unrelated_operators_emit_no_constructor_duties() {
        for local_operator in [None, Some(1), Some(99)] {
            let mut registry = registry();
            let mut applicator = Applicator::new(&mut registry, local_operator);
            advance_membership(&mut applicator, 101);
            advance_membership(&mut applicator, 102);
            let BatchOutput { duties, tracker } = applicator.finish();
            assert!(duties.is_empty());
            assert_eq!(registry.num_stakes(), 0);
            assert_eq!(
                tracker.into_batches(),
                vec![BTreeSet::from([SMId::OperatorSet])]
            );
            assert_eq!(
                registry
                    .get_operator_set()
                    .unwrap()
                    .current_operator_table()
                    .unwrap()
                    .operator_idxs(),
                BTreeSet::from([0, 2])
            );
        }
    }

    #[tokio::test]
    async fn partial_deposit_registration_preserves_indices_and_peer_nag_recovery() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut initial = registry();
        let covenant = initial.get_operator_set().unwrap().current_covenant();
        for operator in table.operator_idxs() {
            initial
                .insert_stake(make_confirmed_stake_sm(
                    operator,
                    table.clone(),
                    generate_txid(),
                ))
                .unwrap();
        }
        let mut block = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        for _ in 0..4 {
            let mut request = DrtBuilder::aligned(&table, &initial.cfg().deposit).build();
            request.input[0].previous_output = OutPoint::new(generate_txid(), 0);
            block.block.txdata.push(request);
        }
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-registration-crash-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let mut expected = initial.clone();
        let batch = super::process_block(&bitcoin_client, &mut expected, &table, &block)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &expected)
            .await
            .unwrap();
        let duties = batch.duties;
        assert_eq!(
            duties.len(),
            5,
            "four registrations and the configured successor's prepared stake"
        );
        for committed_deposits in 0..=4 {
            for id in expected.get_deposit_ids() {
                db.delete_deposit(id).await.unwrap();
            }
            persister
                .persist_batch(initial.get_all_ids().into_iter().collect(), &initial)
                .await
                .unwrap();
            let mut working = initial.clone();
            let mut failing = persister.clone();
            // Three stake cursors and membership must all precede every registration.
            failing.fail_after_batches(4 + committed_deposits);
            let batch = super::process_block(&bitcoin_client, &mut working, &table, &block)
                .await
                .unwrap();
            let result = failing.persist_batches(batch.tracker, &working).await;
            if committed_deposits < 4 {
                assert!(matches!(result, Err(PersistError::InjectedFailure)));
            } else {
                result.unwrap();
                assert_eq!(
                    batch.duties.len(),
                    5,
                    "four registrations and the configured successor's prepared stake"
                );
            }
            let mut restored = persister
                .recover_registry(initial.cfg().clone())
                .await
                .unwrap();
            assert_eq!(
                restored.get_deposit_ids(),
                (0..committed_deposits as u32).collect::<Vec<_>>(),
                "partial registration must persist a prefix in transaction order"
            );
            for id in restored.get_deposit_ids() {
                assert_eq!(
                    restored
                        .graphs()
                        .filter(|(idx, _)| idx.deposit == id)
                        .count(),
                    3,
                    "a deposit and all its graphs must recover atomically"
                );
            }
            let batch = super::process_block(&bitcoin_client, &mut restored, &table, &block)
                .await
                .unwrap();
            persister
                .persist_batches(batch.tracker, &restored)
                .await
                .unwrap();
            let duties = batch.duties;
            assert_eq!(
                duties.len(),
                4 - committed_deposits,
                "replay constructs only registrations whose commit was lost"
            );
            assert_eq!(
                restored.deposits().collect::<Vec<_>>(),
                expected.deposits().collect::<Vec<_>>()
            );
            assert_eq!(
                restored.graphs().collect::<Vec<_>>(),
                expected.graphs().collect::<Vec<_>>()
            );
            let batch = super::process_block(&bitcoin_client, &mut restored, &table, &block)
                .await
                .unwrap();
            assert!(batch.duties.is_empty());
            persister
                .persist_batches(batch.tracker, &restored)
                .await
                .unwrap();
            assert!(!retry(&mut restored).duties.iter().any(|duty| matches!(
                duty,
                UnifiedDuty::Graph(GraphDuty::GenerateGraphData { .. })
            )));
            // A watchtower missing the owner's graph data requests it through the normal nag
            // path, including when the owner's constructor dispatch was lost in the crash.
            let mut peer = test_empty_registry();
            for (&id, graph) in restored.graphs().filter(|(id, _)| id.operator == 0) {
                let mut graph = graph.clone();
                graph.context.operator_table = graph
                    .context
                    .operator_table
                    .clone()
                    .into_public()
                    .with_pov(1)
                    .unwrap();
                peer.insert_graph(id, graph).unwrap();
            }
            let nags = apply_routed(&mut peer, UnifiedEvent::NagTick).duties;
            assert_eq!(
                nags.len(),
                4,
                "each recovered graph must request its missing data"
            );
            for duty in nags {
                let UnifiedDuty::Graph(GraphDuty::Nag {
                    duty:
                        NagDuty::NagGraphData {
                            graph_idx,
                            operator_idx,
                            operator_pubkey,
                        },
                }) = duty
                else {
                    panic!("expected a graph data nag, got {duty:?}");
                };
                assert_eq!(operator_idx, 0);
                let request = UnifiedEvent::GossipMessage(GossipsubMsg {
                    signature: vec![],
                    key: table.idx_to_p2p_key(&1).unwrap().clone(),
                    unsigned: UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
                        recipient: operator_pubkey,
                        payload: NagRequestPayload::GraphData { graph_idx },
                    }),
                });
                let response = apply_routed(&mut restored, request);
                assert!(
                    matches!(response.duties.as_slice(),
                    [UnifiedDuty::Graph(GraphDuty::GenerateGraphData { graph_idx: target, covenant: actual, .. })]
                        if *target == graph_idx && *actual == covenant),
                    "peer nag must recover graph construction from its persisted context"
                );
                assert!(response.tracker.into_batches().is_empty());
            }
        }
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn every_block_write_boundary_recovers() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut initial = registry();
        for operator in table.operator_idxs() {
            initial
                .insert_stake(make_confirmed_stake_sm(
                    operator,
                    table.clone(),
                    generate_txid(),
                ))
                .unwrap();
        }
        let mut preceding = BlockEvent {
            block: generate_block_with_height(101),
            status: BlockStatus::Buried,
        };
        for _ in 0..2 {
            let mut request = DrtBuilder::aligned(&table, &initial.cfg().deposit).build();
            request.input[0].previous_output = OutPoint::new(generate_txid(), 0);
            preceding.block.txdata.push(request);
        }
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-block-crash-matrix-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let batch = super::process_block(&bitcoin_client, &mut initial, &table, &preceding)
            .await
            .unwrap();
        persister
            .persist_batches(batch.tracker, &initial)
            .await
            .unwrap();
        let duties = batch.duties;
        assert_eq!(
            duties.len(),
            3,
            "two registrations and the configured successor's prepared stake"
        );
        let block = BlockEvent {
            block: generate_block_with_height(102),
            status: BlockStatus::Buried,
        };
        let mut expected = initial.clone();
        let mut applicator = Applicator::new(&mut expected, Some(0));
        onchain::process_stake_pass(&mut applicator, &block, &bitcoin_client)
            .await
            .unwrap();
        let first = applicator.finish();
        assert!(
            first.duties.is_empty(),
            "activation must reuse the successor stakes prepared at 101"
        );
        let first_writes = first.tracker.into_batches().len();
        assert_eq!(
            first_writes, 6,
            "three historical stakes, two prepared successor stakes, and membership"
        );
        let successor = StakeKey::new(expected.get_operator_set().unwrap().current_covenant(), 0);
        let mut applicator = Applicator::new(&mut expected, Some(0));
        onchain::process_deposit_graph_pass(&mut applicator, &table, true, &block).unwrap();
        let second = applicator.finish();
        assert!(second.duties.is_empty());
        let second_writes = second.tracker.into_batches().len();
        assert_eq!(second_writes, 8, "two deposits and six historical graphs");
        let total_writes = first_writes + second_writes;
        // Includes before pass one, every partial first/second pass, and after all commits
        // before dispatch. Group order is deliberately unspecified.
        for writes in 0..=total_writes {
            for key in expected.get_stake_ids() {
                if initial.get_stake(&key).is_none() {
                    db.delete_stake_state(key).await.unwrap();
                }
            }
            persister
                .persist_batch(initial.get_all_ids().into_iter().collect(), &initial)
                .await
                .unwrap();
            let mut working = initial.clone();
            let mut failing = persister.clone();
            failing.fail_after_batches(writes);
            let batch = super::process_block(&bitcoin_client, &mut working, &table, &block)
                .await
                .unwrap();
            let result = failing.persist_batches(batch.tracker, &working).await;
            if writes < total_writes {
                assert!(
                    matches!(result, Err(PersistError::InjectedFailure)),
                    "boundary {writes} must fail persistence: {result:?}"
                );
            } else {
                result.unwrap();
                assert!(batch.duties.is_empty());
            }
            let mut restored = persister
                .recover_registry(initial.cfg().clone())
                .await
                .unwrap();
            if writes < first_writes {
                for (id, sm) in restored.deposits() {
                    assert_eq!(
                        Some(sm),
                        initial.get_deposit(id),
                        "second-pass state committed before first-pass persistence completed"
                    );
                }
                for (id, sm) in restored.graphs() {
                    assert_eq!(Some(sm), initial.get_graph(id));
                }
            } else {
                assert_eq!(restored.get_operator_set(), expected.get_operator_set());
                assert_eq!(
                    restored.stakes().collect::<Vec<_>>(),
                    expected.stakes().collect::<Vec<_>>()
                );
            }
            // The production recovery start can include H-1 when only part of H committed.
            let batch = super::process_block(&bitcoin_client, &mut restored, &table, &preceding)
                .await
                .unwrap();
            persister
                .persist_batches(batch.tracker, &restored)
                .await
                .unwrap();
            let batch = super::process_block(&bitcoin_client, &mut restored, &table, &block)
                .await
                .unwrap();
            persister
                .persist_batches(batch.tracker, &restored)
                .await
                .unwrap();
            assert_eq!(
                restored.get_operator_set(),
                expected.get_operator_set(),
                "boundary {writes}"
            );
            assert_eq!(
                restored.stakes().collect::<Vec<_>>(),
                expected.stakes().collect::<Vec<_>>()
            );
            assert_eq!(
                restored.deposits().collect::<Vec<_>>(),
                expected.deposits().collect::<Vec<_>>()
            );
            assert_eq!(
                restored.graphs().collect::<Vec<_>>(),
                expected.graphs().collect::<Vec<_>>()
            );
            let batch = super::process_block(&bitcoin_client, &mut restored, &table, &block)
                .await
                .unwrap();
            assert!(batch.duties.is_empty());
            persister
                .persist_batches(batch.tracker, &restored)
                .await
                .unwrap();
            // If the crash lost constructor dispatch, ordinary retry recovers publication.
            let retried = retry(&mut restored);
            assert!(retried.duties.iter().any(|duty| matches!(duty,
                UnifiedDuty::Stake { stake_key, duty: StakeDuty::PublishStakeData { .. } }
                    if *stake_key == successor)));
        }
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn initialization_failure_and_post_commit_recovery_preserve_funding_identity() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-stake-initialization-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let mut registry = registry();
        let cfg = registry.cfg().clone();
        persister
            .persist_batch(BTreeSet::from([SMId::OperatorSet]), &registry)
            .await
            .unwrap();
        let original_membership = registry.get_operator_set().unwrap().clone();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        advance_membership(&mut applicator, 101);
        advance_membership(&mut applicator, 102);
        let mut batch = applicator.finish();
        let key = publication_key(&batch.duties);
        // A missing causal dependency fails real batch construction before committing any stake.
        batch.tracker.link(SMId::OperatorSet, SMId::Deposit(999));
        let result = persister.persist_batches(batch.tracker, &registry).await;
        assert!(matches!(
            result,
            Err(PersistError::MissingStateMachine(SMId::Deposit(999)))
        ));
        assert!(db.get_persisted_state().await.unwrap().stakes.is_empty());
        assert_eq!(
            db.get_persisted_state().await.unwrap().operator_set,
            Some(original_membership)
        );

        // Recover from the last durable state, as the pipeline does after its fatal error.
        registry = persister.recover_registry(cfg.clone()).await.unwrap();
        let mut applicator = Applicator::new(&mut registry, Some(0));
        advance_membership(&mut applicator, 101);
        advance_membership(&mut applicator, 102);
        let batch = applicator.finish();
        assert_eq!(publication_key(&batch.duties), key);
        // Simulate losing the process after commit but before constructor dispatch.
        persister
            .persist_batches(batch.tracker, &registry)
            .await
            .unwrap();
        drop(batch.duties);
        let mut recovered = persister.recover_registry(cfg.clone()).await.unwrap();
        assert_eq!(recovered.get_operator_set(), registry.get_operator_set());
        assert_eq!(recovered.get_stake_ids(), registry.get_stake_ids());
        let mut applicator = Applicator::new(&mut recovered, Some(0));
        advance_membership(&mut applicator, 102);
        let signals = applicator
            .registry()
            .get_operator_set()
            .unwrap()
            .initialization_signals()
            .unwrap();
        apply_signals(&mut applicator, signals).unwrap();
        let BatchOutput { duties, tracker } = applicator.finish();
        assert!(
            duties.is_empty(),
            "duplicate initialization does not fund again"
        );
        assert!(tracker.into_batches().is_empty());
        let BatchOutput { duties, tracker } = retry(&mut recovered);
        assert_eq!(publication_key(&duties), key);
        assert!(
            tracker.into_batches().is_empty(),
            "recover the duty without resetting progress"
        );

        // The executor's stake-keyed reservation path keeps the original funding on retry,
        // including a crash after reservation but before stake data is delivered back to the SM.
        let mut tx = generate_spending_tx(OutPoint::null(), &[]);
        tx.output.push(TxOut::NULL);
        let reservation = StakeFundingReservation {
            unsigned_tx: tx,
            prevouts: vec![TxOut::NULL],
            stake_output_vout: 0,
        };
        assert_eq!(
            db.get_or_set_stake_funding_reservation(key, reservation.clone())
                .await
                .unwrap(),
            FundingAssignment::Created(reservation.clone())
        );
        let mut recovered = persister.recover_registry(cfg).await.unwrap();
        let batch = retry(&mut recovered);
        persister
            .persist_batches(batch.tracker, &recovered)
            .await
            .unwrap();
        let resumed_key = publication_key(&batch.duties);
        assert_eq!(resumed_key, key);
        let mut replacement = reservation.clone();
        replacement.unsigned_tx.output[0].value = Amount::from_sat(42);
        assert_eq!(
            db.get_or_set_stake_funding_reservation(resumed_key, replacement)
                .await
                .unwrap(),
            FundingAssignment::Existing(reservation.clone())
        );
        assert_eq!(
            db.get_stake_funding_reservation(key).await.unwrap(),
            Some(reservation)
        );
        assert_eq!(recovered.num_stakes(), 2);
        drop(persister);
        drop(db);
        drop(guard);
    }
}

#[cfg(test)]
mod block_persistence_tests {
    use std::{
        collections::BTreeSet,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bitcoin::OutPoint;
    use btc_tracker::event::BlockStatus;
    use strata_bridge_db::fdb::{cfg::Config, client::FdbClient};
    use strata_bridge_primitives::covenant::StakeKey;
    use strata_bridge_sm::stake::state::StakeState;
    use strata_bridge_test_utils::{
        bitcoin::{
            generate_block_with_height, generate_signature, generate_spending_tx, generate_txid,
        },
        musig2::generate_agg_nonce,
    };
    use strata_bridge_tx_graph::musig_functor::StakeFunctor;

    use super::*;
    use crate::{
        sm_types::SMId,
        testing::{
            DrtBuilder, INITIAL_BLOCK_HEIGHT, TEST_POV_IDX, insert_test_membership,
            make_confirmed_stake_sm, test_fdb_config, test_membership_table,
            test_populated_registry, unavailable_bitcoin_client,
        },
    };

    #[tokio::test]
    async fn replay_below_a_partially_persisted_stake_gate_cannot_admit_deposits() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut registry = test_populated_registry(0);
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT);
        let covenant = registry.get_operator_set().unwrap().current_covenant();
        for operator in table.operator_idxs() {
            registry
                .insert_stake(make_confirmed_stake_sm(
                    operator,
                    table.clone(),
                    generate_txid(),
                ))
                .unwrap();
        }
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-partial-stake-gate-{suffix}"),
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

        let mut next = BlockEvent {
            block: generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1),
            status: BlockStatus::Buried,
        };
        let batch = process_block(&bitcoin_client, &mut registry, &table, &next)
            .await
            .unwrap();
        assert!(batch.duties.is_empty());
        // A crash can retain a stake's first-pass write without membership's write.
        persister
            .persist_batch(
                BTreeSet::from([SMId::Stake(StakeKey::new(covenant, TEST_POV_IDX))]),
                &registry,
            )
            .await
            .unwrap();
        let mut restored = persister
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        assert_eq!(
            restored.get_operator_set().unwrap().last_block_height(),
            INITIAL_BLOCK_HEIGHT
        );
        assert_eq!(
            restored.latest_gate_height(),
            Some(INITIAL_BLOCK_HEIGHT + 1)
        );
        let block_covenant = restored
            .get_operator_set()
            .unwrap()
            .covenant_at(INITIAL_BLOCK_HEIGHT)
            .unwrap();
        assert!(restored.covenant_readiness(&block_covenant).is_ok());

        // Membership matches this block and all stakes are ready: only the gate blocks admission.
        let mut old = BlockEvent {
            block: generate_block_with_height(INITIAL_BLOCK_HEIGHT),
            status: BlockStatus::Buried,
        };
        old.block
            .txdata
            .push(DrtBuilder::aligned(&table, &restored.cfg().deposit).build());
        let batch = process_block(&bitcoin_client, &mut restored, &table, &old)
            .await
            .unwrap();
        assert!(batch.duties.is_empty());
        assert_eq!(restored.num_deposits(), 0);
        assert!(restored.graphs().next().is_none());

        // A fresh request at the gate height must still be admitted.
        let mut request = DrtBuilder::aligned(&table, &restored.cfg().deposit).build();
        request.input[0].previous_output = OutPoint::new(generate_txid(), 0);
        next.block.txdata.push(request);
        let batch = process_block(&bitcoin_client, &mut restored, &table, &next)
            .await
            .unwrap();
        assert_eq!(batch.duties.len(), 1);
        assert_eq!(restored.num_deposits(), 1);
        assert_eq!(restored.graphs().count(), table.operator_idxs().len());
        drop(persister);
        drop(db);
        drop(guard);
    }

    #[tokio::test]
    async fn durable_block_replay_cannot_admit_an_older_unready_request() {
        let bitcoin_client = unavailable_bitcoin_client();
        let table = test_membership_table();
        let mut registry = test_populated_registry(0);
        insert_test_membership(&mut registry, INITIAL_BLOCK_HEIGHT);
        let stake_tx = generate_spending_tx(OutPoint::new(generate_txid(), 0), &[]);
        for operator in table.operator_idxs() {
            let mut stake = make_confirmed_stake_sm(operator, table.clone(), generate_txid());
            if operator == TEST_POV_IDX {
                let StakeState::Confirmed {
                    last_block_height,
                    stake_data,
                    mut summary,
                    ..
                } = stake.state
                else {
                    unreachable!()
                };
                summary.stake = stake_tx.compute_txid();
                let fields = StakeFunctor {
                    unstaking_intent: [()],
                    unstaking: [(), ()],
                };
                stake.state = StakeState::UnstakingSigned {
                    last_block_height,
                    stake_data,
                    summary,
                    agg_nonces: fields.map(|_| generate_agg_nonce()).boxed(),
                    signatures: fields.map(|_| generate_signature()).boxed(),
                };
            }
            registry.insert_stake(stake).unwrap();
        }
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (client, guard) = FdbClient::setup(Config {
            root_directory: format!("test-block-gate-{suffix}"),
            ..test_fdb_config()
        })
        .await
        .unwrap();
        let db = Arc::new(client);
        let persister = Persister::new(db.clone());
        let mut old = BlockEvent {
            block: generate_block_with_height(INITIAL_BLOCK_HEIGHT + 1),
            status: BlockStatus::Buried,
        };
        old.block
            .txdata
            .push(DrtBuilder::aligned(&table, &registry.cfg().deposit).build());
        let batch = process_block(&bitcoin_client, &mut registry, &table, &old)
            .await
            .unwrap();
        assert!(batch.duties.is_empty());
        persister
            .persist_batches(batch.tracker, &registry)
            .await
            .unwrap();
        assert_eq!(registry.num_deposits(), 0);
        let mut next = BlockEvent {
            block: generate_block_with_height(INITIAL_BLOCK_HEIGHT + 2),
            status: BlockStatus::Buried,
        };
        next.block.txdata.push(stake_tx);
        next.block
            .txdata
            .push(DrtBuilder::aligned(&table, &registry.cfg().deposit).build());
        let batch = process_block(&bitcoin_client, &mut registry, &table, &next)
            .await
            .unwrap();
        assert_eq!(batch.duties.len(), 1);
        persister
            .persist_batches(batch.tracker, &registry)
            .await
            .unwrap();
        let mut restored = persister
            .recover_registry(registry.cfg().clone())
            .await
            .unwrap();
        let deposit = restored.get_deposit(&0).unwrap().clone();
        let batch = process_block(&bitcoin_client, &mut restored, &table, &old)
            .await
            .unwrap();
        assert!(batch.duties.is_empty());
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        let batch = process_block(&bitcoin_client, &mut restored, &table, &next)
            .await
            .unwrap();
        assert!(batch.duties.is_empty());
        persister
            .persist_batches(batch.tracker, &restored)
            .await
            .unwrap();
        assert_eq!(restored.num_deposits(), 1);
        assert_eq!(restored.get_deposit(&0), Some(&deposit));
        assert_eq!(
            restored.latest_gate_height(),
            Some(INITIAL_BLOCK_HEIGHT + 2)
        );
        drop(persister);
        drop(db);
        drop(guard);
    }
}

/// Opens the root span for one top-level event.
///
/// Nag and retry ticks, and the nag requests peers send on their own ticks, repeat for every
/// tracked state machine, so their span (and its close line under `FmtSpan::CLOSE`) stays at
/// DEBUG; any failure is still reported by the `error!` the caller emits with explicit fields.
pub(crate) fn bridge_event_span(event_kind: &'static str, routine: bool) -> Span {
    if routine {
        debug_span!(
            "bridge_event",
            event_kind,
            result = tracing::field::Empty,
            error_class = tracing::field::Empty,
        )
    } else {
        info_span!(
            "bridge_event",
            event_kind,
            result = tracing::field::Empty,
            error_class = tracing::field::Empty,
        )
    }
}
