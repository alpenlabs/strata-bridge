//! Migrating the bridge's stored state from one schema version to the next.
//!
//! The rows of an older schema version reach this build's
//! [`SCHEMA_VERSION`](strata_bridge_db::schema::SCHEMA_VERSION) through a chain of
//! [`Step`](step::Step)s, one per version.

mod check;
mod step;

pub(crate) use check::check_version;
pub(crate) use step::STEPS;
