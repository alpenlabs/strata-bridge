//! The bridge node's client for its screening sidecar.
//!
//! [`ScreeningClient`] is the bridge's
//! [`SidecarHook`](strata_bridge_exec::sidecar_hook::SidecarHook) backed by a screening service: it
//! asks the service over JSON-RPC, using the contract in [`strata_bridge_screening_api`], and
//! retries until the service decides or the retries run out.

mod client;
mod config;

pub use client::ScreeningClient;
pub use config::ScreeningSidecarConfig;
