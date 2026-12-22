//! Migrating the bridge's stored state from one schema version to the next.
//!
//! A migration copies the data of an older schema version forward into the directory of this
//! build's [`SCHEMA_VERSION`](strata_bridge_db::schema::SCHEMA_VERSION), converting every row
//! through a chain of [`Step`](step::Step)s. The source is sealed first and never rewritten, so it
//! stays available for rollback until it is pruned.

mod check;
mod digest;
mod frozen;
mod runner;
mod step;
mod v1_to_v2;
mod v2_to_v3;

pub(crate) use check::check_version;
pub(crate) use runner::{Outcome, migrate, prune, undo};
pub(crate) use step::STEPS;

#[cfg(test)]
mod tests;
