//! The sidecar hook in the pipeline: asking about deposits waiting in `Registered`.
//!
//! The hook itself, [`SidecarHook`], and its request and decision types live in
//! [`strata_bridge_exec::sidecar_hook`], so that the fulfillment executor can ask it too; they are
//! re-exported here.
//!
//! With a hook attached through
//! [`Pipeline::with_sidecar_hook`](crate::pipeline::Pipeline::with_sidecar_hook) (`[sidecar]` set
//! in the config), every deposit request under the cap starts in [`DepositState::Registered`]
//! with its graphs waiting, and stays there until the hook decides:
//! [`ParticipationDecision::Participate`] moves it to [`DepositState::Accepted`] and its graphs
//! stop waiting, [`ParticipationDecision::Decline`] moves it to `Skipped(ScreeningFailed)`. The
//! pipeline asks after every committed batch, and a ready answer is applied on the next
//! [`UnifiedEvent::SidecarHookDecision`]. Without a hook, a new deposit starts in
//! [`DepositState::Accepted`] as before, and one left in [`DepositState::Registered`] when
//! `[sidecar]` was removed from the config is accepted at startup. The deposit index is allocated
//! as usual, so indices stay aligned across operators, and a registered deposit keeps observing
//! Bitcoin and counts against the active-deposit cap.
//!
//! The withdrawal check runs in the fulfillment executor, next to its deadline check; the
//! pipeline holds nothing. Under safe harbour nothing is asked: registered deposits are aborted
//! and withdrawal duties are suppressed.

pub use strata_bridge_exec::sidecar_hook::{
    DepositParticipationRequest, FulfillmentDecision, ParticipationDecision,
    SIDECAR_RETRY_INTERVAL, SidecarHook, WithdrawalFulfillmentRequest,
};
use strata_bridge_primitives::types::DepositIdx;
use strata_bridge_sm::deposit::state::DepositState;

use crate::{events_mux::UnifiedEvent, sm_registry::SMRegistry};

/// Returns the decisions to apply for `event`: on a [`UnifiedEvent::SidecarHookDecision`], the
/// ready decisions from [`participation_decisions`]; on any other event, none, so a queued
/// takeback or safe-harbour observation always lands before a decision.
pub(crate) fn participation_decisions_for_event(
    event: &UnifiedEvent,
    registry: &SMRegistry,
    hook: &dyn SidecarHook,
) -> Vec<(DepositIdx, ParticipationDecision)> {
    if !matches!(event, UnifiedEvent::SidecarHookDecision) {
        return Vec::new();
    }
    participation_decisions(registry, hook)
}

/// Asks `hook` about every deposit in [`DepositState::Registered`] and returns the decisions that
/// are ready.
///
/// Nothing is asked while safe harbour is active: the safe-harbour scan aborts registered
/// deposits.
pub(crate) fn participation_decisions(
    registry: &SMRegistry,
    hook: &dyn SidecarHook,
) -> Vec<(DepositIdx, ParticipationDecision)> {
    if registry.safe_harbour_active() {
        return Vec::new();
    }
    registry
        .deposits()
        .filter(|(_, sm)| matches!(sm.state(), DepositState::Registered { .. }))
        .filter_map(|(&deposit_idx, sm)| {
            let request = DepositParticipationRequest {
                deposit_idx,
                covenant: sm.context().covenant(),
                deposit_request_outpoint: sm.context().deposit_request_outpoint(),
                // The deposit's own configuration, which fixed its amount at registration.
                amount: sm.cfg().deposit_amount(),
            };
            hook.deposit_participation(&request)
                .map(|decision| (deposit_idx, decision))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod testing {
    use std::{collections::BTreeMap, sync::Mutex};

    use super::*;

    /// A hook that answers deposits from a fixed table, records every deposit request it is asked
    /// about, and never decides a withdrawal.
    #[derive(Debug, Default)]
    pub(crate) struct FixedHook {
        decisions: Mutex<BTreeMap<DepositIdx, ParticipationDecision>>,
        asked: Mutex<Vec<DepositParticipationRequest>>,
    }

    impl FixedHook {
        /// Answers `decision` for `deposit_idx` from now on.
        pub(crate) fn decide(&self, deposit_idx: DepositIdx, decision: ParticipationDecision) {
            self.decisions.lock().unwrap().insert(deposit_idx, decision);
        }

        /// Returns every participation request asked so far, in order.
        pub(crate) fn asked(&self) -> Vec<DepositParticipationRequest> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl SidecarHook for FixedHook {
        fn deposit_participation(
            &self,
            request: &DepositParticipationRequest,
        ) -> Option<ParticipationDecision> {
            self.asked.lock().unwrap().push(*request);
            self.decisions
                .lock()
                .unwrap()
                .get(&request.deposit_idx)
                .copied()
        }

        fn withdrawal_fulfillment(
            &self,
            _request: &WithdrawalFulfillmentRequest,
        ) -> Option<FulfillmentDecision> {
            None
        }
    }
}
