//! One schema version's conversion to the next.

use std::fmt::{self, Display};

use serde::de::DeserializeOwned;
use strata_bridge_db::fdb::dirs::SubSpaceId;

use super::{v1_to_v2::V1ToV2, v2_to_v3::V2ToV3};

/// Why a step could not convert a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StepError(pub(crate) String);

impl Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A converted row: key without its subspace prefix and value, or `None` to drop the row.
pub(crate) type MigratedRow = Option<(Vec<u8>, Vec<u8>)>;

/// Converts rows stored at schema version [`Step::source_version`] to the next version.
///
/// A step decodes rows with that version's frozen types, never the current ones, since the
/// current types are what changed. It must be deterministic: operators compare the digests of
/// their migrated data.
pub(crate) trait Step: Send + Sync {
    /// Schema version this step reads. It writes the next version.
    fn source_version(&self) -> u32;

    /// Converts one stored row of `table`. `key` is the row's key without its subspace prefix.
    /// Returns the converted key and value, or `None` to drop the row.
    fn migrate_row(
        &self,
        table: SubSpaceId,
        key: &[u8],
        value: &[u8],
    ) -> Result<MigratedRow, StepError>;
}

/// Every migration step this build ships, in version order. A build at schema version N
/// carries the steps from each supported older version up to N.
pub(crate) const STEPS: &[&dyn Step] = &[&V1ToV2, &V2ToV3];

/// Selects the contiguous chain of steps from `source` to `target`.
pub(super) fn chain<'a>(
    steps: &[&'a dyn Step],
    source: u32,
    target: u32,
) -> Result<Vec<&'a dyn Step>, StepError> {
    (source..target)
        .map(|version| {
            steps
                .iter()
                .copied()
                .find(|step| step.source_version() == version)
                .ok_or_else(|| {
                    StepError(format!(
                        "this release has no migration step from schema v{version} to v{}",
                        version + 1
                    ))
                })
        })
        .collect()
}

/// A state machine row split at its state.
#[derive(Debug)]
pub(super) struct SplitRow<'a, Prefix> {
    /// The row's context and configuration.
    pub(super) prefix: Prefix,
    /// The bytes `prefix` was decoded from.
    pub(super) prefix_bytes: &'a [u8],
    /// The state's variant index.
    pub(super) index: u32,
    /// The state's fields.
    pub(super) payload: &'a [u8],
}

/// Splits a state machine row into its context and configuration, decoded as `Prefix`, its
/// state's variant index, and the state's payload.
pub(super) fn split_row<Prefix: DeserializeOwned>(
    value: &[u8],
) -> Result<SplitRow<'_, Prefix>, StepError> {
    let (prefix, state) = postcard::take_from_bytes::<Prefix>(value)
        .map_err(|err| StepError(format!("context or configuration does not decode: {err}")))?;
    let prefix_bytes = &value[..value.len() - state.len()];
    let (index, payload) = postcard::take_from_bytes::<u32>(state)
        .map_err(|err| StepError(format!("state index does not decode: {err}")))?;
    Ok(SplitRow {
        prefix,
        prefix_bytes,
        index,
        payload,
    })
}

/// Appends `value` as postcard encodes a variant index.
pub(super) fn push_varint(row: &mut Vec<u8>, value: u32) {
    row.extend(postcard::to_allocvec(&value).expect("a u32 always encodes"));
}
