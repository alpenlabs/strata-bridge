//! The screening API: the contract between a bridge node and the service that screens its actions.
//!
//! A bridge operator can attach a separate service that decides whether this node may take two of
//! its own actions. The bridge asks; the service answers. This crate holds the only types both
//! sides share, so either side can be built and reviewed without the other.
//!
//! ```text
//! bridge                                          service
//!   │  screening_assess(AssessmentRequest)           │
//!   │ ─────────────────────────────────────────────► │
//!   │                                   Assessment   │
//!   │ ◄───────────────────────────────────────────── │
//! ```
//!
//! - [`AssessmentRequest`] carries one [`Action`]: a [`DepositRequest`] this node may take part in,
//!   or a [`WithdrawalRequest`] assigned to this node to pay.
//! - [`Assessment`] answers with a [`Decision`] (`Proceed`, `Decline` or `Defer`), bound to the
//!   [`RequestId`] of that request, and valid only for a bounded time.
//!
//! These types say what is exchanged. The [`wire`] module alone says how it is encoded, and
//! [`rpc`] declares the JSON-RPC method, whose client side is behind the `client` feature. See also
//! `docs/screening-api.md`.
//!
//! # Rules both sides rely on
//!
//! - **Silence is never a decision.** The bridge acts only on a `Proceed` or `Decline` that passes
//!   [`Assessment::valid_for`]. No answer, a transport error, a malformed, stale or mismatched
//!   answer, and `Defer` all leave the action waiting, and the bridge asks again later.
//! - **`Defer` is not an error.** A healthy service that cannot decide yet (a lookup is slow, data
//!   has not arrived, a manual review is queued) answers `Defer`.
//! - **Deployment settings stay in configuration.** Which network each side runs on, which policy
//!   the service applies, and how the two are paired are set and checked at deployment, not carried
//!   on the wire. The only compatibility field is [`PROTOCOL_VERSION`].

mod assessment;
mod request;

pub mod rpc;
pub mod wire;

pub use assessment::{Assessment, Decision, unix_ms};
pub use request::{
    Action, AssessmentRequest, DepositRequest, PROTOCOL_VERSION, RequestId, Version,
    WithdrawalRequest,
};
