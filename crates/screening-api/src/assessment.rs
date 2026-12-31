//! The service's answer: a [`Decision`], wrapped in an [`Assessment`] bound to one request.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::RequestId;

/// What the service decided about the action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The node may take the action.
    Proceed,
    /// The node must not take the action.
    Decline,
    /// No decision yet. The node treats it like no answer: the action waits and it asks again.
    Defer,
}

/// The answer to one [`AssessmentRequest`](crate::AssessmentRequest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// The ID of the request this answers.
    pub request_id: RequestId,
    /// The decision.
    pub decision: Decision,
    /// A stable, machine-readable reason, for logs and reports.
    pub reason: String,
    /// When the service decided, in Unix milliseconds.
    pub assessed_at_ms: u64,
    /// When the answer stops counting, in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// The current time in Unix milliseconds. A clock before 1970 reads as zero; then only an answer
/// stamped at exactly zero could still count.
pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}
