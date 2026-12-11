//! Migrating the bridge's stored state from one schema version to the next.
//!
//! A migration converts every row of an older schema version through a chain of [`Step`]s, and
//! reports a digest of the result for operators to compare.

mod digest;
mod step;

pub use digest::digest_rows;
pub use step::{MigratedRow, STEPS, Step, StepError};
