//! The sidecar hook in the pipeline: asking about deposits waiting in `Registered`.
//!
//! The hook itself, [`SidecarHook`], and its request and decision types live in
//! [`strata_bridge_exec::sidecar_hook`]; they are re-exported here.

pub use strata_bridge_exec::sidecar_hook::{
    DepositParticipationRequest, ParticipationDecision, SIDECAR_RETRY_INTERVAL, SidecarHook,
};
