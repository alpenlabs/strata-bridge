//! This crate contains the various executors that perform duties emitted extrernally.
//!
//! The functions and modules defined here are designed to perform actions. An action is any
//! effectful operation that needs to be executed as part of the bridge's operation. This includes
//! tasks such as sending transactions, interacting with external services, etc.
//!
//! Each executor function has the following properties:
//! - It is an effectful function.
//! - It is an idempotent function i.e., its effects are deterministic and can be safely retried.
//! - It can be run asynchronously and independently of other executors.

mod chain;
pub mod config;
pub mod cpfp;
pub mod deposit;
pub mod errors;
pub mod fees;
pub mod graph;
mod mosaic_setup;
pub mod output_handles;
pub mod retry;
pub mod sidecar_hook;
pub mod stake;

#[cfg(test)]
use serial_test as _;
