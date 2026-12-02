use strata_bridge_db::schema::{TABLES, decode_value_strict};
use strata_bridge_sm::graph::state::{GraphState, PayoutBlockData};

use super::*;

/// The v1 golden rows of `table`, named by variant.
fn v1_golden_rows(table: &str) -> Vec<(String, Vec<u8>)> {
    crate::tests::golden_rows(1, table)
        .into_iter()
        .map(|(stem, bytes)| (stem.split('_').nth(1).unwrap_or(&stem).to_string(), bytes))
        .collect()
}

fn migrate(table: SubSpaceId, value: &[u8]) -> Result<Vec<u8>, StepError> {
    let (key, value) = V1ToV2
        .migrate_row(table, b"key", value)?
        .expect("no row is dropped");
    assert_eq!(key, b"key", "keys are unchanged");
    Ok(value)
}

/// Variants whose stored layout is the same at both versions.
const UNCHANGED_DEPOSITS: &[&str] = &[
    "Created",
    "GraphGenerated",
    "DepositNoncesCollected",
    "DepositPartialsCollected",
    "Deposited",
    "Assigned",
    "Fulfilled",
    "PayoutDescriptorReceived",
    "PayoutNoncesCollected",
    "Aborted",
    "Skipped",
];
const UNCHANGED_GRAPHS: &[&str] = &[
    "Created",
    "GraphGenerated",
    "AdaptorsVerified",
    "NoncesCollected",
    "GraphSigned",
    "Assigned",
    "Fulfilled",
    "Aborted",
];

#[test]
fn every_v1_deposit_row_migrates_to_a_strict_v2_row() {
    let rows = v1_golden_rows("deposits");
    assert_eq!(rows.len(), 15);
    for (variant, bytes) in rows {
        let migrated = migrate(SubSpaceId::Deposits, &bytes).unwrap();
        let sm = decode_value_strict::<DepositSM>(&migrated)
            .unwrap_or_else(|err| panic!("{variant}: {err}"));
        assert_eq!(sm.state().to_string(), variant);
        let old: StoredDepositSM = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(sm.context(), &old.context);
        assert_eq!(sm.cfg(), &old.cfg);
        if UNCHANGED_DEPOSITS.contains(&variant.as_str()) {
            assert_eq!(migrated, bytes, "{variant} is stored the same at v2");
        } else {
            assert_ne!(migrated, bytes, "{variant} gains fields at v2");
        }
    }
}

#[test]
fn every_v1_graph_row_migrates_to_a_strict_v2_row() {
    let rows = v1_golden_rows("graphs");
    assert_eq!(rows.len(), 19);
    for (variant, bytes) in rows {
        let migrated = migrate(SubSpaceId::Graphs, &bytes).unwrap();
        let sm = decode_value_strict::<GraphSM>(&migrated)
            .unwrap_or_else(|err| panic!("{variant}: {err}"));
        assert_eq!(sm.state().to_string(), variant);
        let old: StoredGraphSM = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(sm.context(), &old.context);
        assert_eq!(sm.cfg(), &old.cfg);
        assert_eq!(sm.state().payout_block_data(), PayoutBlockData::default());
        if UNCHANGED_GRAPHS.contains(&variant.as_str()) {
            assert_eq!(migrated, bytes, "{variant} is stored the same at v2");
        } else {
            assert_ne!(migrated, bytes, "{variant} gains fields at v2");
        }
    }
}

#[test]
fn a_slashed_graph_keeps_its_txids_and_records_no_contest_txid() {
    let (_, bytes) = v1_golden_rows("graphs")
        .into_iter()
        .find(|(variant, _)| variant == "Slashed")
        .unwrap();
    let old: StoredGraphSM = postcard::from_bytes(&bytes).unwrap();
    let graph::GraphState::Slashed {
        claim_txid,
        slash_txid,
    } = old.state
    else {
        panic!("the golden row is slashed");
    };
    let migrated = migrate(SubSpaceId::Graphs, &bytes).unwrap();
    let sm = decode_value_strict::<GraphSM>(&migrated).unwrap();
    assert_eq!(
        sm.state(),
        &GraphState::Slashed {
            claim_txid,
            contest_txid: None,
            slash_txid,
        }
    );
}

#[test]
fn other_tables_are_copied_unchanged() {
    for table in TABLES {
        if matches!(table.subspace, SubSpaceId::Deposits | SubSpaceId::Graphs) {
            continue;
        }
        let name: &str = table.subspace.into();
        for (_, bytes) in v1_golden_rows(name) {
            assert_eq!(migrate(table.subspace, &bytes).unwrap(), bytes, "{name}");
        }
    }
}

#[test]
fn rows_not_at_v1_are_rejected() {
    let (_, bytes) = v1_golden_rows("deposits")
        .into_iter()
        .find(|(variant, _)| variant == "CooperativePathFailed")
        .unwrap();
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(migrate(SubSpaceId::Deposits, &trailing).is_err());
    assert!(migrate(SubSpaceId::Deposits, &bytes[..bytes.len() - 1]).is_err());

    // A row already at v2 carries the new field after the v1 fields.
    let migrated = migrate(SubSpaceId::Deposits, &bytes).unwrap();
    assert!(migrate(SubSpaceId::Deposits, &migrated).is_err());
}
