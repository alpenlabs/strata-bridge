//! Recording golden rows: encoded state machines committed as the reference bytes of a schema
//! version.
//!
//! The db crate checks that every recorded row still decodes strictly with the current types.
//! Recording never overwrites a file, so rows of a released schema are never re-recorded.

use std::{fs, path::PathBuf};

/// Directory of the schema version being recorded. Keep in step with `SCHEMA_VERSION` in the
/// db crate: after a version bump, record the new version's rows before the old ones change.
const GOLDEN_SCHEMA_DIR: &str = "v2";

/// Writes `bytes` as the golden row `name` of `table`, unless that row was already recorded.
pub(crate) fn record_golden_row(table: &str, name: &str, bytes: &[u8]) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../db/golden")
        .join(GOLDEN_SCHEMA_DIR)
        .join(table);
    fs::create_dir_all(&dir).expect("golden directory must be creatable");
    let path = dir.join(format!("{name}.hex"));
    if path.exists() {
        return;
    }
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    fs::write(&path, hex + "\n").expect("golden row must be writable");
}
