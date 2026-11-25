//! Pinning tests for [`GraphState`](crate::graph::state::GraphState)'s persisted encoding.

use std::collections::BTreeSet;

use super::mock_states::all_state_variants;

/// Variant names in declaration order, which postcard uses as the encoded variant index.
const VARIANTS_IN_ORDER: [&str; 17] = [
    "Created",
    "GraphGenerated",
    "AdaptorsVerified",
    "NoncesCollected",
    "GraphSigned",
    "Assigned",
    "Fulfilled",
    "Claimed",
    "Contested",
    "BridgeProofPosted",
    "BridgeProofTimedout",
    "CounterProofPosted",
    "AllNackd",
    "Acked",
    "Withdrawn",
    "Slashed",
    "Aborted",
];

/// A failure here means the enum was reordered, which needs a database migration rather
/// than a recompile.
#[test]
fn graph_state_variant_indices_are_stable() {
    let mut seen = BTreeSet::new();

    for state in all_state_variants() {
        let name = state.to_string();
        let expected_index = VARIANTS_IN_ORDER
            .iter()
            .position(|variant| *variant == name)
            .unwrap_or_else(|| panic!("{name} is missing from VARIANTS_IN_ORDER"));
        let encoded = postcard::to_allocvec(&state).expect("state must serialize");
        assert_eq!(
            encoded.first().copied(),
            Some(expected_index as u8),
            "{name} must encode as variant index {expected_index}"
        );
        seen.insert(name);
    }

    let expected: BTreeSet<String> = VARIANTS_IN_ORDER.iter().map(ToString::to_string).collect();
    assert_eq!(seen, expected, "every variant must be covered");
}
