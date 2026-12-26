//! The bridge node's client for its sidecar.
//!
//! [`SidecarClient`] is the orchestrator's `SidecarHook` backed by a sidecar service: it asks the
//! service over JSON-RPC, using the contract in [`strata_bridge_sidecar_api`].
//!
//! The pipeline asks the hook about every deposit waiting in `Registered` after every committed
//! batch, and the fulfillment executor asks before it pays a withdrawal, so the client answers
//! from memory and never blocks. The first ask for a request starts a call in the background and
//! returns no decision. When a deposit call finishes, the client wakes the pipeline
//! (`SidecarHookDecision`), which asks again and applies the answer. A withdrawal answer wakes
//! nothing: the executor attempt that asked waits for it, and otherwise the duty's next attempt
//! (every buried block and retry tick) asks again.
//! A failed call, or a `Defer`, is asked again 2 s later. An answer counts while it is valid.
//!
//! # Layout
//!
//! - `config`: the node's `[sidecar]` section and the client's fixed limits.
//! - `client`: [`SidecarClient`]: building it, the answers it holds, and `poll`.
//! - `worker`: the one background task that runs the calls.
//! - `hook`: `SidecarHook` for [`SidecarClient`].

mod client;
mod config;
mod hook;
mod worker;

pub use client::SidecarClient;
pub use config::SidecarConfig;
