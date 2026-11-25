//! Pinning tests for [`StakeState`]'s persisted encoding.

use super::*;
use crate::stake::state::StakeState;

/// One state of each variant, paired with the variant index postcard encodes it as.
fn variant_cases() -> [(u8, StakeState); 8] {
    [
        (
            0,
            StakeState::Created {
                last_block_height: STAKE_HEIGHT,
            },
        ),
        (
            1,
            StakeState::StakeGraphGenerated {
                last_block_height: STAKE_HEIGHT,
                stake_data: TEST_STAKE_DATA.clone(),
                summary: *TEST_GRAPH_SUMMARY,
                pub_nonces: TEST_PUB_NONCES_MAP.clone(),
            },
        ),
        (
            2,
            StakeState::UnstakingNoncesCollected {
                last_block_height: STAKE_HEIGHT,
                stake_data: TEST_STAKE_DATA.clone(),
                summary: *TEST_GRAPH_SUMMARY,
                pub_nonces: TEST_PUB_NONCES_MAP.clone(),
                agg_nonces: TEST_AGG_NONCES.clone().boxed(),
                partial_signatures: TEST_PARTIAL_SIGS_MAP.clone(),
            },
        ),
        (
            3,
            StakeState::UnstakingSigned {
                last_block_height: STAKE_HEIGHT,
                stake_data: TEST_STAKE_DATA.clone(),
                summary: *TEST_GRAPH_SUMMARY,
                agg_nonces: TEST_AGG_NONCES.clone().boxed(),
                signatures: Box::new(*TEST_FINAL_SIGS),
            },
        ),
        (
            4,
            StakeState::Confirmed {
                last_block_height: STAKE_HEIGHT,
                stake_data: TEST_STAKE_DATA.clone(),
                summary: *TEST_GRAPH_SUMMARY,
                signatures: Box::new(Some(*TEST_FINAL_SIGS)),
            },
        ),
        (
            5,
            StakeState::PreimageRevealed {
                last_block_height: STAKE_HEIGHT,
                stake_data: TEST_STAKE_DATA.clone(),
                preimage: TEST_UNSTAKING_PREIMAGE,
                unstaking_intent_block_height: UNSTAKING_INTENT_HEIGHT,
                summary: *TEST_GRAPH_SUMMARY,
                signatures: Box::new(Some(*TEST_FINAL_SIGS)),
            },
        ),
        (
            6,
            StakeState::Unstaked {
                preimage: TEST_UNSTAKING_PREIMAGE,
                unstaking_txid: TEST_GRAPH_SUMMARY.unstaking,
            },
        ),
        (
            7,
            StakeState::Slashed {
                summary: *TEST_GRAPH_SUMMARY,
                slash_txid: slash_tx().compute_txid(),
                preimage: None,
            },
        ),
    ]
}

/// A failure here means the enum was reordered, which needs a database migration rather
/// than a recompile.
#[test]
fn stake_state_variant_indices_are_stable() {
    for (expected_index, state) in variant_cases() {
        let encoded = postcard::to_allocvec(&state).expect("state must serialize");
        assert_eq!(
            encoded.first().copied(),
            Some(expected_index),
            "{state} must encode as variant index {expected_index}"
        );
    }
}

#[test]
#[ignore = "records golden rows; run explicitly when a schema version is added"]
fn record_golden_stake_rows() {
    for (index, state) in variant_cases() {
        let name = format!("{index:02}_{state}");
        let bytes = postcard::to_allocvec(&create_state_machine(state)).expect("must serialize");
        crate::testing::golden::record_golden_row("stakes", &name, &bytes);
    }
}
