//! Provides interface for dispatching duties to the appropriate executors.

use std::{any::Any, fmt::Display, panic::AssertUnwindSafe, sync::Arc, time::Instant};

use futures::FutureExt;
use strata_bridge_exec::{
    config::ExecutionConfig, deposit::execute_deposit_duty, errors::ExecutorError,
    graph::execute_graph_duty, output_handles::OutputHandles, sidecar_hook::SidecarHook,
    stake::execute_stake_duty,
};
use tracing::{Instrument, Span, debug, debug_span, error, info_span};

use crate::{observability, sm_types::UnifiedDuty};

// TODO: <https://alpenlabs.atlassian.net/browse/STR-2698>
// Add a `duty_tracker` to track executed, pending, and failed duties for retries and better error
// handling.

/// The `DutyDispatcher` is responsible for dispatching duties emitted by the state machines to the
/// appropriate executors.
#[expect(missing_debug_implementations)]
pub struct DutyDispatcher {
    cfg: Arc<ExecutionConfig>,
    handles: Arc<OutputHandles>,
    /// The sidecar hook the fulfillment executor asks before it pays a withdrawal, if any.
    sidecar_hook: Option<Arc<dyn SidecarHook>>,
}

impl DutyDispatcher {
    /// Creates a new `DutyDispatcher` with the given configuration and output handles.
    pub const fn new(cfg: Arc<ExecutionConfig>, handles: Arc<OutputHandles>) -> Self {
        Self {
            cfg,
            handles,
            sidecar_hook: None,
        }
    }

    /// Makes the fulfillment executor check `hook` before it pays a withdrawal.
    pub(crate) fn set_sidecar_hook(&mut self, hook: Arc<dyn SidecarHook>) {
        self.sidecar_hook = Some(hook);
    }

    /// Dispatches a duty to the appropriate executor.
    ///
    /// Each such duty execution is designed to be fire-and-forget, meaning that the duty is
    /// executed in a separate task and any errors that occur during execution are logged but do not
    /// affect the main flow of the program. This allows the `DutyDispatcher` to continue
    /// dispatching other duties without being blocked by any individual duty execution, while still
    /// ensuring that any issues with duty execution are recorded for later analysis and debugging.
    /// This, however, assumes that each duty execution is **idempotent**. The burden to maintain
    /// this property falls upon the implementers of the duty executors, and it is crucial for
    /// ensuring the robustness and reliability of the overall system.
    pub fn dispatch(&self, duty: UnifiedDuty) {
        self.dispatch_then(duty, |_| {});
    }

    /// Dispatches a duty like [`Self::dispatch`], then calls `on_settled` from the duty task with
    /// whether the execution succeeded.
    pub fn dispatch_then(&self, duty: UnifiedDuty, on_settled: impl FnOnce(bool) + Send + 'static) {
        let duty_kind = observability::duty_kind(&duty);
        observability::record_duty(duty_kind, "dispatched", "none");

        let cfg = self.cfg.clone();
        let handles = self.handles.clone();
        let sidecar_hook = self.sidecar_hook.clone();
        let span = duty_span(duty_kind, &duty, observability::is_nag_duty(&duty));
        let task = async move {
            let started = Instant::now();
            observability::record_duty_started(duty_kind);
            let execution = execute_duty(cfg, handles, sidecar_hook.as_deref(), &duty);

            let succeeded = match AssertUnwindSafe(execution).catch_unwind().await {
                Ok(Ok(())) => {
                    observability::record_duty(duty_kind, "success", "none");
                    observability::record_duty_duration(duty_kind, "success", started.elapsed());
                    tracing::Span::current().record("result", "success");
                    debug!(duty_kind, "duty execution completed");
                    true
                }
                Ok(Err(execution_error)) => {
                    let error_class = observability::executor_error_class(&execution_error);
                    observability::record_duty(duty_kind, "error", error_class);
                    observability::record_duty_duration(duty_kind, "error", started.elapsed());
                    tracing::Span::current().record("result", "error");
                    // Carry the duty itself: a nag duty's span is below INFO, so the span prefix
                    // will not identify it in default output.
                    error!(
                        error = %execution_error,
                        error_class,
                        duty_kind,
                        duty = %duty,
                        "duty execution failed"
                    );
                    false
                }
                Err(panic_payload) => {
                    observability::record_duty(duty_kind, "panic", "panic");
                    observability::record_duty_duration(duty_kind, "panic", started.elapsed());
                    tracing::Span::current().record("result", "panic");
                    error!(
                        panic = panic_payload_message(panic_payload.as_ref()),
                        duty_kind,
                        duty = %duty,
                        "duty execution panicked"
                    );
                    false
                }
            };

            observability::record_duty_settled(duty_kind);
            on_settled(succeeded);
        }
        .instrument(span);

        // Duty tasks are intentionally detached, but all executor errors and task panics are
        // handled inside the task before the join handle is dropped.
        drop(tokio::task::spawn(task));
    }
}

/// Opens the span a dispatched duty executes in.
///
/// Nag duties are re-emitted on every nag tick while peers are missing data, so their span stays
/// at DEBUG; execution failures are still logged at ERROR inside it.
pub(crate) fn duty_span(duty_kind: &'static str, duty: &dyn Display, nag: bool) -> Span {
    if nag {
        debug_span!(
            "bridge_duty_execution",
            duty_kind,
            duty = %duty,
            result = tracing::field::Empty,
        )
    } else {
        info_span!(
            "bridge_duty_execution",
            duty_kind,
            duty = %duty,
            result = tracing::field::Empty,
        )
    }
}

async fn execute_duty(
    cfg: Arc<ExecutionConfig>,
    handles: Arc<OutputHandles>,
    sidecar_hook: Option<&dyn SidecarHook>,
    duty: &UnifiedDuty,
) -> Result<(), ExecutorError> {
    match duty {
        UnifiedDuty::Deposit(deposit_duty) => {
            execute_deposit_duty(cfg, handles, sidecar_hook, deposit_duty).await
        }
        UnifiedDuty::Graph(graph_duty) => execute_graph_duty(cfg, handles, graph_duty).await,
        UnifiedDuty::Stake { stake_key, duty } => {
            execute_stake_duty(cfg, handles, *stake_key, duty).await
        }
    }
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> &str {
    if let Some(message) = payload.downcast_ref::<&'static str>() {
        message
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.as_str()
    } else {
        "non-string panic payload"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_payload_message_preserves_string_context() {
        let owned = "owned panic".to_owned();
        let borrowed = "borrowed panic";

        assert_eq!(panic_payload_message(&owned), "owned panic");
        assert_eq!(panic_payload_message(&borrowed), "borrowed panic");
        assert_eq!(panic_payload_message(&42_u64), "non-string panic payload");
    }
}
