//! Public membership and covenant history, independent of local staking participation.
//!
//! Inputs are authorized registrations, ordered admin updates, and validated on-chain exits.
//! Membership transitions retain historical identities and reject intermediate empty sets.

mod exits;
mod machine;
mod schedule;
mod state;
mod transitions;

pub use exits::{ExitObservation, ParsedExit};
pub use machine::{OperatorSetEvent, OperatorSetOutput, OperatorSetSignal};
pub use schedule::MembershipUpdate;
pub use state::{
    BlockCovenant, ConfirmedExit, ExitKind, MembershipCause, MembershipSnapshot, OperatorSetError,
    OperatorSetProjection, OperatorSetSM,
};

#[cfg(test)]
mod tests;
