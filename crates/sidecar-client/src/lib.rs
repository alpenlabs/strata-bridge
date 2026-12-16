//! The bridge node's client for its sidecar.
//!
//! [`SidecarClient`] asks a sidecar service over JSON-RPC, using the contract in
//! [`strata_bridge_sidecar_api`].
//!
//! The client answers from memory and never blocks. The first ask for a request starts a call in
//! the background and returns no decision. When a deposit call finishes, the client wakes whoever
//! holds the receiver from [`SidecarClient::take_wakeups`], which asks again. A withdrawal answer
//! wakes nothing: whoever asked polls for it.
//! A failed call, or a `Defer`, is asked again 2 s later. An answer counts while it is valid.
//!
//! # Layout
//!
//! - `config`: the node's `[sidecar]` section and the client's fixed limits.
//! - `client`: [`SidecarClient`]: building it, the answers it holds, and `poll`.
//! - `worker`: the one background task that runs the calls.

mod client;
mod config;
mod worker;

pub use client::SidecarClient;
pub use config::SidecarConfig;
