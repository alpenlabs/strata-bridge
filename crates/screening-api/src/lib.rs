//! The screening API: the contract between a bridge node and the service that screens its actions.
//!
//! A bridge operator can attach a separate service that decides whether this node may take two of
//! its own actions. The bridge asks; the service answers. This crate holds the only types both
//! sides share, so either side can be built and reviewed without the other.
//!
//! - [`AssessmentRequest`] carries one [`Action`]: a [`DepositRequest`] this node may take part in,
//!   or a [`WithdrawalRequest`] assigned to this node to pay.
//! - [`Assessment`] answers with a [`Decision`] (`Proceed`, `Decline` or `Defer`), bound to the
//!   [`RequestId`] of that request, and valid only for a bounded time.

mod assessment;
mod request;

pub use assessment::{Assessment, Decision, unix_ms};
pub use request::{
    Action, AssessmentRequest, DepositRequest, PROTOCOL_VERSION, RequestId, Version,
    WithdrawalRequest,
};
