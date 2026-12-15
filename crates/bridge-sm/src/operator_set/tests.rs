use std::{collections::BTreeSet, slice};

use bitcoin::{
    OutPoint, ScriptBuf, Txid, XOnlyPublicKey,
    hashes::Hash,
    hex::FromHex,
    secp256k1::{PublicKey, SECP256K1, Secp256k1, SecretKey},
};
use bitcoin_bosd::Descriptor;
use strata_asm_proto_bridge_txs::slash::{SlashInfo, SlashTxHeaderAux};
use strata_bridge_primitives::{
    covenant::{CovenantId, StakeKey},
    operator_set_schedule::{OperatorSetSchedule, ScheduledOperator},
    scripts::prelude::get_aggregated_pubkey,
    types::{OperatorIdx, P2POperatorPubKey},
};

use super::{
    BlockCovenant, ConfirmedExit, ExitKind, ExitObservation, MembershipUpdate, OperatorSetError,
    OperatorSetEvent, OperatorSetSM, OperatorSetSignal, ParsedExit,
};
use crate::{projection::ProtocolProjection, state_machine::StateMachine};

fn operator(index: u32, activation: u64, deactivation: Option<u64>) -> ScheduledOperator {
    let secret = SecretKey::from_slice(&[u8::try_from(index + 1).unwrap(); 32]).unwrap();
    let key: XOnlyPublicKey = PublicKey::from_secret_key(&Secp256k1::new(), &secret)
        .x_only_public_key()
        .0;
    let p2p_hex = [
        "0de7729dcbeb5069136ee4bff1c4f2fd822fe8fbc9b518df434d4f0c6312d8f5",
        "255ab0da6d468a22910a7cf54021763417c63c28bbafd4e2359daf103bb61e9d",
        "aeabd3a377c160590a0927bca0cb315eaebf5acc87476fbb317c6260b6f123c6",
        "5866666666666666666666666666666666666666666666666666666666666666",
    ][index as usize];
    let p2p = Vec::from_hex(p2p_hex).unwrap();
    ScheduledOperator::new(
        index,
        key,
        P2POperatorPubKey::from(p2p),
        Descriptor::new_p2tr(&key.serialize()).unwrap(),
        activation,
        deactivation,
    )
    .unwrap()
}

fn schedule() -> OperatorSetSchedule {
    OperatorSetSchedule::new(vec![
        operator(0, 10, None),
        operator(1, 10, Some(20)),
        operator(2, 20, None),
    ])
    .unwrap()
}

/// Aggregates the covenant keys of the given [`schedule`] registrations without going through an
/// operator table.
fn signing_set_key(members: &[OperatorIdx]) -> XOnlyPublicKey {
    let registrations = schedule();
    get_aggregated_pubkey(members.iter().map(|&index| {
        registrations
            .get(index)
            .expect("member must be registered in the schedule")
            .covenant_public_key()
    }))
}

fn update(height: u64, additions: &[u32], removals: &[u32]) -> MembershipUpdate {
    MembershipUpdate {
        activation_height: height,
        additions: additions.iter().copied().collect(),
        removals: removals.iter().copied().collect(),
    }
}

#[test]
fn initialization_retains_history_and_sparse_public_membership() {
    let activation_height = 20;
    let retained_operator = 0;
    let removed_operator = 1;
    let added_operator = 2;

    let registrations = schedule();
    let sm = OperatorSetSM::new(activation_height, registrations.clone(), vec![]).unwrap();
    assert_eq!(
        sm.registrations(),
        &registrations,
        "Initialization must retain inactive registrations alongside active ones"
    );
    let table = sm.current_operator_table().unwrap();
    assert_eq!(
        table.operator_idxs(),
        BTreeSet::from([retained_operator, added_operator]),
        "Membership at height {activation_height} must exclude operator {removed_operator} and retain operators {retained_operator} and {added_operator}"
    );
    assert_eq!(
        sm.exited_operators(),
        &BTreeSet::from([removed_operator]),
        "A configured removal at the starting height must prevent later reactivation"
    );
    assert_eq!(
        sm.current_covenant(),
        CovenantId::from_operator_table(&table, activation_height).unwrap(),
        "The initial covenant must use active membership and the admin boundary at height {activation_height}"
    );
    assert!(table.clone().with_pov(removed_operator).is_none());
    assert_eq!(
        table
            .clone()
            .with_pov(retained_operator)
            .unwrap()
            .into_public(),
        table,
        "Selecting a local participant must not change the public membership table"
    );
}

#[test]
fn admin_boundary_includes_removal_of_latest_registration() {
    let retained_operator = 0;
    let removed_operator = 1;
    let initial_activation_height = 10;
    let later_activation_height = 20;
    let removal_height = 30;
    let initialization_height = removal_height + 1;

    let registrations = OperatorSetSchedule::new(vec![
        operator(retained_operator, initial_activation_height, None),
        operator(
            removed_operator,
            later_activation_height,
            Some(removal_height),
        ),
    ])
    .unwrap();
    let sm = OperatorSetSM::new(initialization_height, registrations, vec![]).unwrap();
    assert_eq!(
        sm.current_covenant().activation_height,
        removal_height,
        "The boundary must be the removal height {removal_height}, although the surviving member activated at {initial_activation_height}"
    );
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([retained_operator]),
        "After removing operator {removed_operator}, only operator {retained_operator} must remain active"
    );
}

#[test]
fn initialization_sorts_updates_stably_and_roundtrips() {
    let activation_height = 20;
    let later_activation_height = 30;
    let initialization_height = activation_height - 1;
    let retained_operator = 0;
    let removed_operator = 1;
    let added_operator = 2;

    let updates = vec![
        update(activation_height, &[added_operator], &[]),
        update(activation_height, &[], &[removed_operator]),
    ];
    let later = update(later_activation_height, &[], &[retained_operator]);
    let supplied = vec![updates[0].clone(), later.clone(), updates[1].clone()];
    let sm = OperatorSetSM::new(initialization_height, schedule(), supplied).unwrap();
    let mut expected = updates;
    expected.push(later);
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([retained_operator, removed_operator]),
        "Updates at height {activation_height} must not affect membership initialized at height {initialization_height}"
    );
    assert_eq!(
        sm.pending_updates(),
        expected,
        "Initialization must sort by height while preserving the supplied order of equal-height updates"
    );
    let bytes = postcard::to_allocvec(&sm).unwrap();
    let restored: OperatorSetSM = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(
        restored, sm,
        "Serialization must preserve the complete membership state and pending schedule"
    );
    assert_eq!(
        restored.current_operator_table().unwrap(),
        sm.current_operator_table().unwrap(),
        "Restoring membership state must reconstruct the same public operator table"
    );
}

#[test]
fn initialization_rejects_empty_membership_and_invalid_schedule() {
    assert_eq!(
        OperatorSetSM::new(9, schedule(), vec![]),
        Err(OperatorSetError::EmptyMembership),
        "Initialization before the first activation must reject empty membership"
    );
    let mut update = update(10, &[2], &[]);
    assert_eq!(
        OperatorSetSM::new(10, schedule(), vec![update.clone()]),
        Err(OperatorSetError::InvalidSchedule(10)),
        "Pending updates must activate strictly after the initialization height"
    );
    update.activation_height = 20;
    update.additions = BTreeSet::from([99]);
    assert_eq!(
        OperatorSetSM::new(10, schedule(), vec![update]),
        Err(OperatorSetError::UnknownOperator(99)),
        "Pending additions must reference an existing registration"
    );
}

fn exit(operator_idx: u32, tx_index: u32) -> ConfirmedExit {
    ConfirmedExit {
        operator_idx,
        tx_index,
        txid: Txid::from_byte_array([tx_index as u8; 32]),
        kind: ExitKind::UnstakingIntent,
    }
}

fn three_members() -> OperatorSetSchedule {
    OperatorSetSchedule::new((0..3).map(|idx| operator(idx, 10, None)).collect()).unwrap()
}

#[test]
fn automatic_exits_retain_admin_height_and_transaction_position_history() {
    let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
    assert!(
        sm.apply_block(
            11,
            &[
                exit(1, 2),
                ConfirmedExit {
                    kind: ExitKind::Slash,
                    ..exit(2, 5)
                }
            ]
        )
        .unwrap()
    );
    assert_eq!(
        sm.current_covenant().activation_height,
        10,
        "Automatic exits must retain the prior admin boundary instead of using the exit height"
    );
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([0]),
        "Both exited indices must be absent from the final membership"
    );
    assert_eq!(
        sm.membership_history()
            .iter()
            .map(|snapshot| snapshot.members.clone())
            .collect::<Vec<_>>(),
        vec![
            BTreeSet::from([0, 1, 2]),
            BTreeSet::from([0, 2]),
            BTreeSet::from([0])
        ],
        "History must retain the initial view and each intermediate view in transaction order"
    );
    assert!(sm.transition_at(11));
    assert!(!sm.transition_at(12));
    assert_eq!(
        sm.registrations().len(),
        3,
        "Automatic exits must preserve the complete registration history"
    );
}

#[test]
fn duplicate_exits_and_block_replay_do_not_create_successors() {
    let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
    sm.apply_block(11, &[exit(1, 0), exit(1, 1)]).unwrap();
    let history = sm.membership_history().to_vec();
    let covenant = sm.current_covenant();
    assert!(!sm.apply_block(12, &[exit(1, 0)]).unwrap());
    assert_eq!(
        sm.membership_history(),
        history,
        "An exit for an already-removed index must not append another membership snapshot"
    );
    assert_eq!(
        sm.current_covenant(),
        covenant,
        "A duplicate exit must not create a successor covenant"
    );
    let before = sm.clone();
    assert!(sm.apply_block(12, &[]).is_err());
    assert_eq!(
        sm, before,
        "Rejecting a replayed block must leave the entire state unchanged"
    );
}

#[test]
fn exits_precede_admin_changes_without_resurrecting_exited_members() {
    let activation_height = 20;
    let initialization_height = activation_height - 1;
    let stale_update_height = activation_height + 1;
    let retained_operator = 0;
    let exited_operator = 1;
    let added_operator = 2;

    let mut sm = OperatorSetSM::new(
        initialization_height,
        schedule(),
        vec![update(
            activation_height,
            &[exited_operator, added_operator],
            &[],
        )],
    )
    .unwrap();
    assert!(
        sm.apply_block(activation_height, &[exit(exited_operator, 0)])
            .unwrap()
    );
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([retained_operator, added_operator]),
        "The exit must take effect before admin additions, preventing operator {exited_operator} from rejoining"
    );
    assert_eq!(
        sm.current_covenant().activation_height,
        activation_height,
        "The effective addition must advance the admin boundary to height {activation_height}"
    );
    assert!(sm.pending_updates().is_empty());
    let mut restored: OperatorSetSM =
        postcard::from_bytes(&postcard::to_allocvec(&sm).unwrap()).unwrap();
    restored
        .update_operator_table(
            schedule(),
            vec![update(stale_update_height, &[exited_operator], &[])],
        )
        .unwrap();
    assert!(
        !restored
            .apply_block(stale_update_height, &[exit(exited_operator, 0)])
            .unwrap()
    );
    assert_eq!(
        restored.current_covenant(),
        sm.current_covenant(),
        "A stale addition and duplicate exit after restoration must preserve the covenant"
    );
    assert_eq!(
        restored.exited_operators(),
        &BTreeSet::from([exited_operator]),
        "Restoration and stale schedules must preserve the exited-registration set"
    );
}

#[test]
fn intermediate_empty_membership_rejects_the_whole_block() {
    let registrations =
        OperatorSetSchedule::new(vec![operator(0, 10, Some(20)), operator(1, 20, None)]).unwrap();
    for (updates, exits) in [
        (vec![update(20, &[1], &[])], vec![exit(0, 0)]),
        (vec![update(20, &[], &[0]), update(20, &[1], &[])], vec![]),
    ] {
        let mut sm = OperatorSetSM::new(19, registrations.clone(), updates).unwrap();
        let before = sm.clone();
        assert_eq!(
            sm.apply_block(20, &exits),
            Err(OperatorSetError::EmptyMembership),
            "A later addition must not rescue an earlier exit or removal that empties membership"
        );
        assert_eq!(
            sm, before,
            "Rejecting an intermediate empty set must roll back every change from the block"
        );
    }
    let mut sm = OperatorSetSM::new(
        19,
        registrations,
        vec![update(20, &[1], &[]), update(20, &[], &[0])],
    )
    .unwrap();
    assert!(sm.apply_block(20, &[]).unwrap());
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([1]),
        "Adding the replacement before removing the last old member must succeed"
    );
}

#[test]
fn effective_admin_roundtrip_marks_transition_even_with_unchanged_final_keys() {
    let mut sm = OperatorSetSM::new(
        19,
        schedule(),
        vec![update(20, &[2], &[]), update(20, &[], &[2])],
    )
    .unwrap();
    let keys = sm.current_covenant().aggregate_pubkey;
    assert!(sm.apply_block(20, &[]).unwrap());
    assert_eq!(
        sm.current_covenant().aggregate_pubkey,
        keys,
        "Adding and then removing the same operator must restore the original aggregate key"
    );
    assert_eq!(
        sm.current_covenant().activation_height,
        20,
        "Effective admin operations must advance the boundary even when the final keys are unchanged"
    );
    assert!(sm.transition_at(20));
    assert_eq!(
        sm.membership_history().len(),
        3,
        "History must retain both effective admin operations as well as initialization"
    );
}

#[test]
fn old_index_exit_does_not_remove_fresh_key_reentry() {
    let activation_height = 20;
    let initialization_height = activation_height - 1;
    let replay_height = activation_height + 1;
    let retained_operator = 0;
    let old_operator = 1;
    let reentered_operator = 2;

    let mut sm = OperatorSetSM::new(
        initialization_height,
        schedule(),
        vec![update(
            activation_height,
            &[reentered_operator],
            &[old_operator],
        )],
    )
    .unwrap();
    sm.apply_block(activation_height, &[exit(old_operator, 0)])
        .unwrap();
    assert!(
        !sm.apply_block(replay_height, &[exit(old_operator, 0)])
            .unwrap()
    );
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([retained_operator, reentered_operator]),
        "A repeated exit for operator {old_operator} must not remove the fresh registration at index {reentered_operator}"
    );
}

#[test]
fn invalid_event_order_and_unknown_indices_leave_state_unchanged() {
    for exits in [vec![exit(1, 4), exit(2, 3)], vec![exit(1, 0), exit(99, 1)]] {
        let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
        let before = sm.clone();
        assert!(sm.apply_block(11, &exits).is_err());
        assert_eq!(
            sm, before,
            "An invalid exit later in the block must roll back any earlier valid exit"
        );
    }
}

#[test]
fn registration_update_inserts_earlier_activation_and_preserves_equal_height_order() {
    let initialization_height = 10;
    let earlier_activation_height = 15;
    let activation_height = 20;
    let retained_operator = 0;
    let removed_operator = 1;
    let added_operator = 2;
    let earlier_operator = 3;
    let unknown_operator = 99;

    let later_addition = update(activation_height, &[added_operator], &[]);
    let later_removal = update(activation_height, &[], &[removed_operator]);
    let mut sm = OperatorSetSM::new(
        initialization_height,
        schedule(),
        vec![later_addition.clone(), later_removal.clone()],
    )
    .unwrap();
    let mut registrations: Vec<_> = schedule().iter().cloned().collect();
    registrations.push(operator(earlier_operator, earlier_activation_height, None));
    let registrations = OperatorSetSchedule::new(registrations).unwrap();
    let earlier = update(earlier_activation_height, &[earlier_operator], &[]);
    let supplied = vec![
        later_addition.clone(),
        earlier.clone(),
        later_removal.clone(),
    ];
    assert!(
        sm.update_operator_table(registrations.clone(), supplied.clone())
            .unwrap()
    );
    assert_eq!(
        sm.pending_updates(),
        &[earlier, later_addition, later_removal],
        "An earlier activation supplied later must move ahead without reordering equal-height operations"
    );
    assert!(
        !sm.update_operator_table(registrations.clone(), supplied)
            .unwrap()
    );

    let saved = sm.clone();
    for (invalid, expected) in [
        (
            update(initialization_height - 1, &[earlier_operator], &[]),
            OperatorSetError::InvalidSchedule(initialization_height),
        ),
        (
            update(initialization_height, &[earlier_operator], &[]),
            OperatorSetError::InvalidSchedule(initialization_height),
        ),
        (
            update(earlier_activation_height, &[unknown_operator], &[]),
            OperatorSetError::UnknownOperator(unknown_operator),
        ),
    ] {
        assert_eq!(
            sm.update_operator_table(registrations.clone(), vec![invalid]),
            Err(expected),
            "Schedule replacement must reject past or current activations and unknown registration indices"
        );
        assert_eq!(
            sm, saved,
            "Rejected schedule replacement must preserve both registrations and pending updates"
        );
    }
    for height in initialization_height + 1..earlier_activation_height {
        assert!(!sm.apply_block(height, &[]).unwrap());
    }
    assert!(sm.apply_block(earlier_activation_height, &[]).unwrap());
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([retained_operator, removed_operator, earlier_operator]),
        "Height {earlier_activation_height} must activate operator {earlier_operator} before the operations at height {activation_height}"
    );
    assert_eq!(
        sm.pending_updates(),
        &[
            update(activation_height, &[added_operator], &[]),
            update(activation_height, &[], &[removed_operator])
        ],
        "Processing height {earlier_activation_height} must leave the operations at height {activation_height} pending in their original order"
    );
    for height in earlier_activation_height + 1..activation_height {
        assert!(!sm.apply_block(height, &[]).unwrap());
    }
    assert!(sm.apply_block(activation_height, &[]).unwrap());
    assert_eq!(
        sm.current_operator_table().unwrap().operator_idxs(),
        BTreeSet::from([retained_operator, added_operator, earlier_operator]),
        "Height {activation_height} must add operator {added_operator} and remove operator {removed_operator} while retaining operator {earlier_operator}"
    );
    assert_eq!(
        sm.membership_history()[2].members,
        BTreeSet::from([
            retained_operator,
            removed_operator,
            added_operator,
            earlier_operator
        ]),
        "History must retain the intermediate view after the addition and before the same-height removal"
    );
    assert!(sm.pending_updates().is_empty());
}

#[test]
fn registration_updates_preserve_membership_and_reject_historical_rewrites() {
    let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
    let extra = OperatorSetSchedule::new(
        (0..4)
            .map(|idx| operator(idx, if idx == 3 { 20 } else { 10 }, None))
            .collect(),
    )
    .unwrap();
    let before = sm.current_covenant();
    sm.update_operator_table(extra.clone(), vec![update(20, &[3], &[])])
        .unwrap();
    assert_eq!(
        sm.current_covenant(),
        before,
        "Installing a future registration must not change the current covenant"
    );
    assert_eq!(
        sm.current_operator_table().unwrap().cardinality(),
        3,
        "A future registration must remain outside current membership until activation"
    );
    let saved = sm.clone();
    assert!(sm.update_operator_table(three_members(), vec![]).is_err());
    assert_eq!(
        sm, saved,
        "Rejecting a missing stored registration must preserve the entire state"
    );
    let rewritten = OperatorSetSchedule::new(
        (0..4)
            .map(|idx| operator(idx, if idx == 3 { 21 } else { 10 }, None))
            .collect(),
    )
    .unwrap();
    assert!(sm.update_operator_table(rewritten, vec![]).is_err());
    assert_eq!(
        sm, saved,
        "Rejecting a rewritten original activation height must preserve the entire state"
    );
}

#[test]
fn rewriting_a_stored_payout_descriptor_is_rejected() {
    let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
    let saved = sm.clone();
    let unrelated_key =
        PublicKey::from_secret_key(SECP256K1, &SecretKey::from_slice(&[9; 32]).unwrap())
            .x_only_public_key()
            .0;
    let rewritten = OperatorSetSchedule::new(
        (0..3)
            .map(|idx| {
                let original = operator(idx, 10, None);
                if idx != 1 {
                    return original;
                }
                ScheduledOperator::new(
                    idx,
                    original.covenant_key(),
                    original.p2p_key().clone(),
                    Descriptor::new_p2tr(&unrelated_key.serialize()).unwrap(),
                    original.activation_height(),
                    original.deactivation_height(),
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap();

    assert_eq!(
        sm.update_operator_table(rewritten, vec![]),
        Err(OperatorSetError::RegistrationMismatch(1)),
        "Historical graphs rely on each registration's payout descriptor never changing"
    );
    assert_eq!(
        sm, saved,
        "Rejecting a rewritten payout descriptor must preserve the entire state"
    );
}

#[test]
fn block_stf_emits_only_final_covenant_members_and_no_external_duties() {
    let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
    assert_eq!(
        sm.initialization_signals().unwrap().len(),
        3,
        "Initialization must request one stake for each current covenant member"
    );
    let output = sm
        .process_event(
            (),
            OperatorSetEvent::NewBlock {
                block_height: 11,
                exits: vec![exit(1, 0), exit(2, 1)],
            },
        )
        .unwrap();
    assert!(output.did_mutate());
    assert!(output.duties.is_empty());
    assert_eq!(
        output.signals,
        vec![OperatorSetSignal::InitializeStake {
            stake_key: StakeKey::new(sm.current_covenant(), 0),
            operator_table: sm.current_operator_table().unwrap(),
        }],
        "A block with multiple exits must initialize only the final covenant, not intermediate subsets"
    );
    let ordinary = sm
        .process_event(
            (),
            OperatorSetEvent::NewBlock {
                block_height: 12,
                exits: vec![],
            },
        )
        .unwrap();
    assert!(ordinary.did_mutate());
    assert!(ordinary.signals.is_empty());
}

#[test]
fn preparation_uses_future_identity_without_advancing_membership_or_clock() {
    let mut sm = OperatorSetSM::new(10, schedule(), vec![update(20, &[2], &[1])]).unwrap();
    let future_signing_set_key = signing_set_key(&[0, 2]);
    let before = sm.clone();
    let prepared = sm.prepare_covenant(20).unwrap();
    assert_eq!(
        sm, before,
        "Preparing a future covenant must not alter membership, history, or the processing height"
    );
    assert!(!prepared.did_mutate());
    assert!(prepared.duties.is_empty());
    assert_eq!(
        prepared.signals.len(),
        2,
        "Preparation must request stakes for both the surviving and newly added future members"
    );
    for signal in &prepared.signals {
        let OperatorSetSignal::InitializeStake {
            stake_key,
            operator_table,
        } = signal;
        assert_eq!(
            stake_key.aggregate_pubkey, future_signing_set_key,
            "Prepared stake identities must use the future signing set"
        );
        assert_eq!(
            operator_table.operator_idxs(),
            BTreeSet::from([0, 2]),
            "Prepared membership must include the addition and exclude the scheduled removal"
        );
        assert!(operator_table.contains_idx(&stake_key.operator));
    }
    assert_eq!(
        sm.prepare_covenant(20).unwrap(),
        prepared,
        "Repeated preparation must produce identical initialization requests"
    );
    let no_op = sm.prepare_covenant(19).unwrap();
    assert!(!no_op.did_mutate());
    assert!(no_op.duties.is_empty());
    assert!(no_op.signals.is_empty());
    assert!(sm.prepare_covenant(10).is_err());
    for height in 11..20 {
        sm.apply_block(height, &[]).unwrap();
    }
    let activation = sm
        .process_event(
            (),
            OperatorSetEvent::NewBlock {
                block_height: 20,
                exits: vec![],
            },
        )
        .unwrap();
    assert_eq!(
        activation.signals, prepared.signals,
        "Activation without intervening membership changes must request the previously prepared stakes"
    );
}

#[test]
fn automatic_exit_changes_future_projection_and_retains_current_admin_height() {
    let initialization_height = 10;
    let activation_height = 20;
    let exit_height = initialization_height + 1;
    let exited_operator = 0;
    let removed_operator = 1;
    let added_operator = 2;
    let expected_members = BTreeSet::from([added_operator]);

    let mut sm = OperatorSetSM::new(
        initialization_height,
        schedule(),
        vec![update(
            activation_height,
            &[added_operator],
            &[removed_operator],
        )],
    )
    .unwrap();
    let before = sm.prepare_covenant(activation_height).unwrap();
    sm.process_event(
        (),
        OperatorSetEvent::NewBlock {
            block_height: exit_height,
            exits: vec![exit(exited_operator, 0)],
        },
    )
    .unwrap();
    let after = sm.prepare_covenant(activation_height).unwrap();
    assert_eq!(
        sm.current_covenant().activation_height,
        initialization_height,
        "An automatic exit must preserve the current admin boundary"
    );
    assert_ne!(before, after);
    assert_eq!(
        after.signals.len(),
        expected_members.len(),
        "Future preparation must exclude both the automatic exit and the scheduled removal"
    );
    let OperatorSetSignal::InitializeStake {
        stake_key,
        operator_table,
    } = &after.signals[0];
    assert_eq!(
        stake_key.operator, added_operator,
        "Only the future registration at index {added_operator} should need a prepared stake"
    );
    assert_eq!(
        stake_key.aggregate_pubkey,
        signing_set_key(&[added_operator]),
        "The prepared stake must belong to the projected signing set after an intervening exit"
    );
    assert_eq!(
        operator_table.operator_idxs(),
        expected_members,
        "The projected table must contain only the surviving future member"
    );
}

#[test]
fn next_preparation_targets_the_earliest_effective_pending_change() {
    let mut sm = OperatorSetSM::new(
        10,
        three_members(),
        vec![
            update(15, &[], &[]),
            update(20, &[], &[1]),
            update(30, &[], &[2]),
        ],
    )
    .unwrap();
    let before = sm.clone();
    assert_eq!(
        sm.prepare_next_covenant().unwrap(),
        sm.prepare_covenant(20).unwrap(),
        "Preparation must skip pending operations that leave membership unchanged"
    );
    assert_eq!(
        sm, before,
        "Preparing the next covenant must not alter membership, history, or the processing height"
    );

    for height in 11..=20 {
        sm.apply_block(height, &[]).unwrap();
    }
    assert_eq!(
        sm.prepare_next_covenant().unwrap(),
        sm.prepare_covenant(30).unwrap(),
        "After an activation, preparation must move on to the next pending change"
    );

    for height in 21..=30 {
        sm.apply_block(height, &[]).unwrap();
    }
    let exhausted = sm.prepare_next_covenant().unwrap();
    assert!(
        exhausted.signals.is_empty() && !exhausted.did_mutate(),
        "Without pending changes nothing must be prepared"
    );
}

#[test]
fn next_covenant_identifies_the_earliest_effective_pending_change() {
    let mut sm = OperatorSetSM::new(
        10,
        three_members(),
        vec![update(15, &[], &[]), update(20, &[], &[1])],
    )
    .unwrap();
    assert_eq!(
        sm.next_covenant().unwrap(),
        Some(expected_covenant(&sm, &[0, 2], 20)),
        "The next covenant must skip pending operations that leave membership unchanged"
    );

    sm.process_event(
        (),
        OperatorSetEvent::NewBlock {
            block_height: 11,
            exits: vec![exit(0, 0)],
        },
    )
    .unwrap();
    assert_eq!(
        sm.next_covenant().unwrap(),
        Some(expected_covenant(&sm, &[2], 20)),
        "The next covenant must exclude members that exited after it was first projected"
    );

    advance_to(&mut sm, 20);
    assert_eq!(
        sm.next_covenant().unwrap(),
        None,
        "Without pending changes there must be no next covenant"
    );
}

#[test]
fn serialization_preserves_initialization_intent_and_replay_does_not_emit_again() {
    let mut sm = OperatorSetSM::new(10, three_members(), vec![]).unwrap();
    let event = OperatorSetEvent::NewBlock {
        block_height: 11,
        exits: vec![exit(1, 0)],
    };
    let output = sm.process_event((), event.clone()).unwrap();
    let bytes = postcard::to_allocvec(&sm).unwrap();
    let mut restored: OperatorSetSM = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(
        restored.initialization_signals().unwrap(),
        output.signals,
        "Restoring membership must reproduce initialization intent for the same finalized covenant"
    );
    let encoded_signals = postcard::to_allocvec(&output.signals).unwrap();
    assert_eq!(
        postcard::from_bytes::<Vec<OperatorSetSignal>>(&encoded_signals).unwrap(),
        output.signals,
        "Signal serialization must preserve exact stake identities and covenant membership tables"
    );
    assert!(restored.process_event((), event).is_err());
    assert_eq!(
        restored, sm,
        "Rejecting a replay after restoration must leave the recovered state unchanged"
    );
}

#[test]
fn registration_update_marks_only_changed_inputs_as_mutated() {
    let mut sm = OperatorSetSM::new(10, schedule(), vec![]).unwrap();
    let event = OperatorSetEvent::UpdateOperatorTable {
        registrations: schedule(),
        pending_updates: vec![update(30, &[], &[0]), update(20, &[2], &[1])],
    };
    let covenant = sm.current_covenant();
    let output = sm.process_event((), event.clone()).unwrap();
    assert!(output.did_mutate());
    assert!(output.signals.is_empty());
    assert_eq!(
        sm.pending_updates(),
        &[update(20, &[2], &[1]), update(30, &[], &[0])],
        "The update event must normalize pending operations into activation order"
    );
    assert_eq!(
        sm.current_covenant(),
        covenant,
        "Installing pending operations must not change the currently finalized covenant"
    );

    let before = sm.clone();
    let duplicate = sm.process_event((), event).unwrap();
    assert!(!duplicate.did_mutate());
    assert!(duplicate.signals.is_empty());
    assert_eq!(
        sm, before,
        "Repeating the same schedule event must leave the complete state unchanged"
    );
}

#[test]
fn exit_validation_rejects_an_operator_outside_the_historical_signing_set() {
    let sm = OperatorSetSM::new(10, schedule(), vec![update(20, &[2], &[1])]).unwrap();
    let original_key = sm
        .current_operator_table()
        .unwrap()
        .aggregated_btc_key()
        .x_only_public_key()
        .0;
    let observation = ExitObservation {
        parsed: ParsedExit::Slash(SlashInfo::new(
            SlashTxHeaderAux::new(2),
            OutPoint::null().into(),
        )),
        txid: Txid::all_zeros(),
        tx_index: 1,
        spent_output_script: ScriptBuf::new_p2tr(SECP256K1, original_key, None),
    };
    assert!(
        sm.validate_exits(11, slice::from_ref(&observation))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        sm.validate_exits(10, slice::from_ref(&observation)),
        Err(OperatorSetError::HistoryUnavailable(10)),
    );
    let mut advanced = sm;
    for height in 11..=20 {
        advanced.apply_block(height, &[]).unwrap();
    }
    let recovered: OperatorSetSM =
        postcard::from_bytes(&postcard::to_allocvec(&advanced).unwrap()).unwrap();
    // Being active now does not authorize this registration under a configuration it never joined.
    assert!(
        recovered
            .validate_exits(21, &[observation])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn exit_validation_does_not_use_history_from_later_blocks() {
    let mut sm = OperatorSetSM::new(10, schedule(), vec![update(20, &[2], &[1])]).unwrap();
    for height in 11..=20 {
        sm.apply_block(height, &[]).unwrap();
    }
    let key = sm
        .current_operator_table()
        .unwrap()
        .aggregated_btc_key()
        .x_only_public_key()
        .0;
    let observation = ExitObservation {
        parsed: ParsedExit::Slash(SlashInfo::new(
            SlashTxHeaderAux::new(0),
            OutPoint::null().into(),
        )),
        txid: Txid::all_zeros(),
        tx_index: 1,
        spent_output_script: ScriptBuf::new_p2tr(SECP256K1, key, None),
    };
    let recovered: OperatorSetSM =
        postcard::from_bytes(&postcard::to_allocvec(&sm).unwrap()).unwrap();
    assert!(
        recovered
            .validate_exits(11, slice::from_ref(&observation))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        recovered.validate_exits(9, slice::from_ref(&observation)),
        Err(OperatorSetError::HistoryUnavailable(9))
    );
    assert_eq!(
        recovered.validate_exits(21, &[observation.clone(), observation]),
        Err(OperatorSetError::UnorderedExits)
    );
}

fn expected_covenant(sm: &OperatorSetSM, members: &[u32], activation_height: u64) -> BlockCovenant {
    let operator_table =
        OperatorSetSM::table_for(sm.registrations(), &members.iter().copied().collect()).unwrap();
    BlockCovenant {
        covenant: CovenantId::from_operator_table(&operator_table, activation_height).unwrap(),
        operator_table,
    }
}

fn advance_to(sm: &mut OperatorSetSM, height: u64) {
    for block_height in sm.last_block_height() + 1..=height {
        sm.apply_block(block_height, &[]).unwrap();
    }
}

#[test]
fn covenant_lookup_returns_block_final_covenants_across_admin_activations() {
    let initialization_height = 100;
    let first_activation = 101;
    let second_activation = 201;
    let frontier = 205;

    let registrations = OperatorSetSchedule::new(vec![
        operator(0, initialization_height, None),
        operator(1, initialization_height, Some(second_activation)),
        operator(2, first_activation, None),
        operator(3, second_activation, None),
    ])
    .unwrap();
    let mut sm = OperatorSetSM::new(
        initialization_height,
        registrations,
        vec![
            update(first_activation, &[2], &[]),
            update(second_activation, &[3], &[1]),
        ],
    )
    .unwrap();
    advance_to(&mut sm, frontier);

    let initial = expected_covenant(&sm, &[0, 1], initialization_height);
    let first = expected_covenant(&sm, &[0, 1, 2], first_activation);
    let second = expected_covenant(&sm, &[0, 2, 3], second_activation);
    let cases = [
        (initialization_height, &initial),
        (first_activation, &first),
        (150, &first),
        (second_activation - 1, &first),
        (second_activation, &second),
        (frontier, &second),
    ];

    let restored: OperatorSetSM =
        postcard::from_bytes(&postcard::to_allocvec(&sm).unwrap()).unwrap();
    for state in [&sm, &restored] {
        for (height, expected) in cases {
            assert_eq!(
                state.covenant_at(height).as_ref(),
                Ok(expected),
                "Height {height} must resolve to the covenant finalized for that block, \
                 including after serialization and later blocks"
            );
        }
    }
    assert_eq!(
        sm.covenant_at(frontier).unwrap().covenant,
        sm.current_covenant(),
        "The processed frontier must resolve to the current covenant"
    );
}

#[test]
fn covenant_lookup_rejects_heights_outside_retained_history() {
    let initialization_height = 15;
    let frontier = 17;

    let mut sm = OperatorSetSM::new(initialization_height, three_members(), vec![]).unwrap();
    advance_to(&mut sm, frontier);

    assert_eq!(
        sm.covenant_at(initialization_height - 1),
        Err(OperatorSetError::HistoryUnavailable(
            initialization_height - 1
        )),
        "Heights before initialization must not fall back to the initial covenant"
    );
    assert_eq!(
        sm.covenant_at(frontier + 1),
        Err(OperatorSetError::UnprocessedBlock {
            processed: frontier,
            requested: frontier + 1,
        }),
        "Heights beyond the processed frontier must not fall back to the current covenant"
    );
}

#[test]
fn covenant_lookup_retains_admin_boundary_across_automatic_exits() {
    let registration_height = 10;
    let initialization_height = 15;
    let exit_height = 16;
    let exited_operator = 1;

    let mut sm = OperatorSetSM::new(initialization_height, three_members(), vec![]).unwrap();
    sm.apply_block(exit_height, &[exit(exited_operator, 3)])
        .unwrap();
    advance_to(&mut sm, exit_height + 2);

    assert_eq!(
        sm.covenant_at(initialization_height),
        Ok(expected_covenant(&sm, &[0, 1, 2], registration_height)),
        "Initialization must use the registration boundary, not the initialization height"
    );
    let successor = expected_covenant(&sm, &[0, 2], registration_height);
    for height in exit_height..=exit_height + 2 {
        assert_eq!(
            sm.covenant_at(height).as_ref(),
            Ok(&successor),
            "An automatic exit must retain the admin boundary {registration_height} at height {height}"
        );
    }
}

#[test]
fn covenant_lookup_selects_membership_after_every_block_operation() {
    let initialization_height = 19;
    let change_height = 20;
    let exited_operator = 1;

    let registrations = OperatorSetSchedule::new(vec![
        operator(0, 10, None),
        operator(1, 10, None),
        operator(2, 10, None),
        operator(3, change_height, None),
    ])
    .unwrap();
    let mut sm = OperatorSetSM::new(
        initialization_height,
        registrations,
        vec![
            update(change_height, &[3], &[]),
            update(change_height, &[], &[2]),
        ],
    )
    .unwrap();
    sm.apply_block(change_height, &[exit(exited_operator, 2)])
        .unwrap();

    assert_eq!(
        sm.membership_history().len(),
        4,
        "The block must retain its exit and both admin operations as intermediate history"
    );
    assert_eq!(
        sm.covenant_at(change_height),
        Ok(expected_covenant(&sm, &[0, 3], change_height)),
        "Lookup must select membership after the exit and every ordered admin operation"
    );
}

#[test]
fn covenant_lookup_distinguishes_repeated_signing_sets_by_effective_admin_boundary() {
    let initialization_height = 10;
    let roundtrip_height = 11;
    let noop_height = 12;
    let transient_operator = 3;

    let registrations = OperatorSetSchedule::new(
        (0..3)
            .map(|idx| operator(idx, initialization_height, None))
            .chain([operator(transient_operator, roundtrip_height, None)])
            .collect(),
    )
    .unwrap();
    let mut sm = OperatorSetSM::new(
        initialization_height,
        registrations,
        vec![
            update(roundtrip_height, &[transient_operator], &[]),
            update(roundtrip_height, &[], &[transient_operator]),
            update(noop_height, &[], &[transient_operator]),
        ],
    )
    .unwrap();
    advance_to(&mut sm, noop_height);

    let original = sm.covenant_at(initialization_height).unwrap();
    let roundtrip = sm.covenant_at(roundtrip_height).unwrap();
    assert_eq!(
        roundtrip,
        expected_covenant(&sm, &[0, 1, 2], roundtrip_height),
        "An effective same-block round trip must establish its own admin boundary"
    );
    assert_ne!(
        original.covenant, roundtrip.covenant,
        "Identical signing sets at different admin boundaries must have distinct covenants"
    );
    assert_eq!(
        sm.covenant_at(noop_height),
        Ok(roundtrip),
        "A no-op removal must not establish an admin boundary"
    );
}

#[test]
fn projection_covers_keys_of_operators_not_yet_active() {
    let initialization_height = 10;
    let activation_height = 20;
    let future_operator = 2;
    let pending = vec![update(activation_height, &[future_operator], &[1])];

    let rekeyed = {
        let secret = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let key = PublicKey::from_secret_key(SECP256K1, &secret)
            .x_only_public_key()
            .0;
        let original = operator(future_operator, activation_height, None);
        ScheduledOperator::new(
            future_operator,
            key,
            original.p2p_key().clone(),
            Descriptor::new_p2tr(&key.serialize()).unwrap(),
            activation_height,
            None,
        )
        .unwrap()
    };
    let other = OperatorSetSchedule::new(vec![
        operator(0, initialization_height, None),
        operator(1, initialization_height, Some(activation_height)),
        rekeyed,
    ])
    .unwrap();

    let sm = OperatorSetSM::new(initialization_height, schedule(), pending.clone()).unwrap();
    let other_sm = OperatorSetSM::new(initialization_height, other, pending).unwrap();
    let encode = |sm: &OperatorSetSM| {
        postcard::to_allocvec(&sm.protocol_projection()).expect("projection must serialize")
    };

    assert_eq!(
        sm.current_covenant, other_sm.current_covenant,
        "Both states must share the covenant in force at height {initialization_height}"
    );
    assert_ne!(
        encode(&sm),
        encode(&other_sm),
        "A different key for operator {future_operator}, active from height {activation_height}, must change the projection"
    );
}

#[test]
fn projection_covers_exits_that_bar_a_pending_addition() {
    let initialization_height = 10;
    let activation_height = 20;
    let exited_operator = 2;
    let pending = vec![update(activation_height, &[exited_operator], &[])];

    let sm = OperatorSetSM::new(initialization_height, schedule(), pending).unwrap();
    let mut other_sm = sm.clone();
    other_sm.exited_operators.insert(exited_operator);
    let encode = |sm: &OperatorSetSM| {
        postcard::to_allocvec(&sm.protocol_projection()).expect("projection must serialize")
    };

    assert_ne!(
        encode(&sm),
        encode(&other_sm),
        "An exit of operator {exited_operator} decides whether its addition at height {activation_height} applies, so it must change the projection"
    );
}
