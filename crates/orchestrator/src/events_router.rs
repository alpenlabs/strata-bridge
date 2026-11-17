//! This component is responsible for routing messages emitted from [`EventsMux`] to the appropriate
//! state machines in the [`SMRegistry`] for processing.
//!
//! [`EventsMux`]: crate::events_mux::EventsMux

use strata_bridge_p2p_types::{
    MuSig2Nonce, MuSig2Partial, NagRequestPayload, UnsignedGossipsubMsg,
};
use strata_bridge_sm::deposit::state::DepositState;
use strata_mosaic_client_api::MosaicEvent;
use tracing::{debug, warn};

use crate::{events_mux::UnifiedEvent, sm_registry::SMRegistry, sm_types::SMId};

/// Routes all self-contained events to a target state machine based on message content and context.
/// This is the single entrypoint for the `events_router` component.
///
/// A self-contained event is an event that carries all the necessary information on it for routing
/// it to a specific state machine (for example, assignments, p2p messages, etc.).
pub fn route(event: &UnifiedEvent, registry: &SMRegistry) -> Vec<SMId> {
    match event {
        // handled outside this component as it falls under the domain knowledge of the state
        // machines
        UnifiedEvent::Block(_block_event) => Vec::new(),
        // handled outside this component as this is not state machine specific, it's a signal to
        // the orchestrator to shutdown, so we don't route it to any state machine
        UnifiedEvent::Shutdown => Vec::new(),
        // handled directly by the pipeline/registry (the latch), not deposit-scoped, so it is not
        // routed to any state machine
        UnifiedEvent::SafeHarbour(_) => Vec::new(),
        // handled by the pipeline, which asks the sidecar hook after every committed batch
        UnifiedEvent::SidecarHookDecision => Vec::new(),
        // Membership has no peer retry or nag duties.
        UnifiedEvent::NagTick | UnifiedEvent::RetryTick => registry
            .get_all_ids()
            .into_iter()
            .filter(|id| *id != SMId::OperatorSet)
            .collect(),

        // Each assignment targets the DepositSM and all GraphSMs (one per operator) of a tracked
        // deposit. ASM assigns withdrawals of every deposit, so an assignment of a deposit this
        // node never took part in is routed nowhere.
        UnifiedEvent::Assignment(entries) => entries
            .iter()
            .map(|entry| entry.deposit_idx())
            .filter(|deposit_idx| registry.contains_id(&SMId::Deposit(*deposit_idx)))
            .flat_map(|deposit_idx| {
                let graph_ids = registry
                    .get_graph_ids()
                    .into_iter()
                    .filter(move |gidx| gidx.deposit == deposit_idx)
                    .map(SMId::Graph);

                [SMId::Deposit(deposit_idx)].into_iter().chain(graph_ids)
            })
            .collect(),

        UnifiedEvent::MosaicEvent(evt) => route_mosaic_event(registry, evt),

        UnifiedEvent::OuroborosMessage(msg) => route_gossipsub_msg(registry, &msg.publish),
        UnifiedEvent::GossipMessage(gossipsub_msg) => {
            route_gossipsub_msg(registry, &gossipsub_msg.unsigned)
        }
    }
}

fn route_gossipsub_msg(
    registry: &SMRegistry,
    unsigned_gossip_msg: &UnsignedGossipsubMsg,
) -> Vec<SMId> {
    let sm_id = match unsigned_gossip_msg {
        UnsignedGossipsubMsg::GraphDataExchange { graph_idx, .. } => SMId::Graph(*graph_idx),
        UnsignedGossipsubMsg::PayoutDescriptorExchange { deposit_idx, .. } => {
            SMId::Deposit(*deposit_idx)
        }
        UnsignedGossipsubMsg::UnstakingDataExchange { stake_key, .. } => {
            debug!(%stake_key, "routing UnstakingDataExchange to stake SM");
            SMId::Stake(*stake_key)
        }
        UnsignedGossipsubMsg::Musig2NoncesExchange(musig2_nonce) => match musig2_nonce {
            MuSig2Nonce::Deposit { deposit_idx, .. } => SMId::Deposit(*deposit_idx),
            MuSig2Nonce::Payout { deposit_idx, .. } => SMId::Deposit(*deposit_idx),
            MuSig2Nonce::Sweep { deposit_idx, .. } => SMId::Deposit(*deposit_idx),
            MuSig2Nonce::Graph { graph_idx, .. } => SMId::Graph(*graph_idx),
            MuSig2Nonce::Unstake { stake_key, .. } => {
                debug!(%stake_key, "routing MuSig2Nonce::Unstake to stake SM");
                SMId::Stake(*stake_key)
            }
        },
        UnsignedGossipsubMsg::Musig2SignaturesExchange(musig2_partial) => match musig2_partial {
            MuSig2Partial::Deposit { deposit_idx, .. } => SMId::Deposit(*deposit_idx),
            MuSig2Partial::Payout { deposit_idx, .. } => SMId::Deposit(*deposit_idx),
            MuSig2Partial::Sweep { deposit_idx, .. } => SMId::Deposit(*deposit_idx),
            MuSig2Partial::Graph { graph_idx, .. } => SMId::Graph(*graph_idx),
            MuSig2Partial::Unstake { stake_key, .. } => {
                debug!(%stake_key, "routing MuSig2Partial::Unstake to stake SM");
                SMId::Stake(*stake_key)
            }
        },
        UnsignedGossipsubMsg::NagRequestExchange(nag_request) => match &nag_request.payload {
            NagRequestPayload::DepositNonce { deposit_idx }
            | NagRequestPayload::DepositPartial { deposit_idx }
            | NagRequestPayload::PayoutNonce { deposit_idx }
            | NagRequestPayload::PayoutPartial { deposit_idx }
            | NagRequestPayload::SweepNonce { deposit_idx }
            | NagRequestPayload::SweepPartial { deposit_idx } => SMId::Deposit(*deposit_idx),
            NagRequestPayload::GraphData { graph_idx }
            | NagRequestPayload::GraphNonces { graph_idx }
            | NagRequestPayload::GraphPartials { graph_idx } => SMId::Graph(*graph_idx),
            NagRequestPayload::UnstakingData { stake_key }
            | NagRequestPayload::UnstakingNonces { stake_key }
            | NagRequestPayload::UnstakingPartials { stake_key } => {
                debug!(%stake_key, payload = ?nag_request.payload, "routing unstaking nag request to stake SM");
                SMId::Stake(*stake_key)
            }
        },
    };

    if registry.contains_id(&sm_id) {
        vec![sm_id]
    } else {
        if let UnsignedGossipsubMsg::NagRequestExchange(nag_request) = unsigned_gossip_msg {
            if is_graph_of_held_or_declined_deposit(registry, &sm_id) {
                // Peers keep nagging for the graphs of a deposit this node is holding or declined
                // to take part in; it has none, by its own choice.
                debug!(
                    target_sm = %sm_id,
                    payload = ?nag_request.payload,
                    "dropping nag request in router: this node is not taking part in the deposit"
                );
            } else {
                warn!(
                    target_sm = %sm_id,
                    recipient = ?nag_request.recipient,
                    payload = ?nag_request.payload,
                    "dropping nag request in router: target state machine not found"
                );
            }
        }
        vec![]
    }
}

/// Whether `sm_id` is a graph of a deposit held for a local participation decision or declined
/// by it. Such a deposit has no graphs on this node.
fn is_graph_of_held_or_declined_deposit(registry: &SMRegistry, sm_id: &SMId) -> bool {
    let SMId::Graph(graph_idx) = sm_id else {
        return false;
    };
    registry
        .get_deposit(&graph_idx.deposit)
        .is_some_and(|deposit| {
            matches!(
                deposit.state(),
                DepositState::ParticipationPending { .. } | DepositState::ParticipationDeclined
            )
        })
}

fn route_mosaic_event(registry: &SMRegistry, evt: &MosaicEvent) -> Vec<SMId> {
    let MosaicEvent::AdaptorsVerified(graph_idx) = evt;
    let sm_id = SMId::Graph(*graph_idx);
    if registry.contains_id(&sm_id) {
        debug!(%graph_idx, "routing mosaic AdaptorsVerified event to graph SM");
        vec![sm_id]
    } else {
        warn!(
            target_sm = %sm_id,
            "dropping mosaic adaptors verified event in router: target state machine not found"
        );

        vec![]
    }
}

#[cfg(test)]
mod tests {
    use strata_asm_proto_bridge::AssignmentEntry;
    use strata_bridge_p2p_types::{
        NagRequest, NagRequestPayload, PartialSignature, PayoutDescriptor, PubNonce,
    };
    use strata_bridge_primitives::types::{GraphIdx, P2POperatorPubKey};
    use strata_bridge_test_utils::{
        arbitrary_generator::ArbitraryGenerator,
        musig2::{generate_partial_signature, generate_pubnonce},
    };

    use super::*;
    use crate::testing::{
        N_TEST_OPERATORS, insert_deposit_with_graphs, test_empty_registry, test_populated_registry,
    };

    // ===== Helpers =====

    fn make_deposit_nonce(deposit_idx: u32) -> UnsignedGossipsubMsg {
        let nonce: PubNonce = generate_pubnonce().into();
        UnsignedGossipsubMsg::Musig2NoncesExchange(MuSig2Nonce::Deposit { deposit_idx, nonce })
    }

    fn make_graph_nonce(deposit: u32, operator: u32) -> UnsignedGossipsubMsg {
        let nonce: PubNonce = generate_pubnonce().into();
        UnsignedGossipsubMsg::Musig2NoncesExchange(MuSig2Nonce::Graph {
            graph_idx: GraphIdx { deposit, operator },
            nonces: vec![nonce],
        })
    }

    fn make_sweep_nonce(deposit_idx: u32) -> UnsignedGossipsubMsg {
        let nonce: PubNonce = generate_pubnonce().into();
        UnsignedGossipsubMsg::Musig2NoncesExchange(MuSig2Nonce::Sweep { deposit_idx, nonce })
    }

    fn make_sweep_partial(deposit_idx: u32) -> UnsignedGossipsubMsg {
        let partial: PartialSignature = generate_partial_signature().into();
        UnsignedGossipsubMsg::Musig2SignaturesExchange(MuSig2Partial::Sweep {
            deposit_idx,
            partial,
        })
    }

    fn make_payout_descriptor(deposit_idx: u32) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::PayoutDescriptorExchange {
            deposit_idx,
            operator_idx: 0,
            operator_desc: PayoutDescriptor::new(vec![0xDE, 0xAD]),
        }
    }

    fn make_deposit_nag(deposit_idx: u32) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
            recipient: P2POperatorPubKey::from(vec![0u8; 32]),
            payload: NagRequestPayload::DepositNonce { deposit_idx },
        })
    }

    fn make_graph_nag(deposit: u32, operator: u32) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
            recipient: P2POperatorPubKey::from(vec![0u8; 32]),
            payload: NagRequestPayload::GraphNonces {
                graph_idx: GraphIdx { deposit, operator },
            },
        })
    }

    fn make_sweep_nag(deposit_idx: u32) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
            recipient: P2POperatorPubKey::from(vec![0u8; 32]),
            payload: NagRequestPayload::SweepNonce { deposit_idx },
        })
    }

    // ===== route() tests for non-gossip events =====

    #[test]
    fn route_nag_tick_returns_all_ids() {
        let registry = test_populated_registry(2);
        let all_ids = registry.get_all_ids();

        let routed = route(&UnifiedEvent::NagTick, &registry);
        assert_eq!(routed, all_ids);
    }

    #[test]
    fn route_retry_tick_returns_all_ids() {
        let registry = test_populated_registry(2);
        let all_ids = registry.get_all_ids();

        let routed = route(&UnifiedEvent::RetryTick, &registry);
        assert_eq!(routed, all_ids);
    }

    #[test]
    fn route_tick_empty_registry() {
        let registry = test_empty_registry();

        let routed = route(&UnifiedEvent::NagTick, &registry);
        assert!(routed.is_empty());
    }

    // ===== route_gossipsub_msg() tests =====

    #[test]
    fn route_gossip_deposit_nonce_known() {
        let registry = test_populated_registry(1);
        let msg = make_deposit_nonce(0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(routed, vec![SMId::Deposit(0)]);
    }

    #[test]
    fn route_gossip_deposit_nonce_unknown() {
        let registry = test_populated_registry(1);
        let msg = make_deposit_nonce(99);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert!(routed.is_empty());
    }

    #[test]
    fn route_gossip_sweep_nonce_known() {
        let registry = test_populated_registry(1);
        let msg = make_sweep_nonce(0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(routed, vec![SMId::Deposit(0)]);
    }

    #[test]
    fn route_gossip_sweep_nonce_unknown() {
        let registry = test_populated_registry(1);
        let msg = make_sweep_nonce(99);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert!(routed.is_empty());
    }

    #[test]
    fn route_gossip_sweep_partial_known() {
        let registry = test_populated_registry(1);
        let msg = make_sweep_partial(0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(routed, vec![SMId::Deposit(0)]);
    }

    #[test]
    fn route_gossip_graph_nonce() {
        let registry = test_populated_registry(1);
        let msg = make_graph_nonce(0, 1);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(
            routed,
            vec![SMId::Graph(GraphIdx {
                deposit: 0,
                operator: 1
            })]
        );
    }

    #[test]
    fn route_gossip_graph_nonce_unknown() {
        let registry = test_populated_registry(1);
        let msg = make_graph_nonce(99, 0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert!(routed.is_empty());
    }

    #[test]
    fn route_gossip_payout_descriptor() {
        let registry = test_populated_registry(1);
        let msg = make_payout_descriptor(0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(routed, vec![SMId::Deposit(0)]);
    }

    #[test]
    fn route_gossip_deposit_nag_known() {
        let registry = test_populated_registry(1);
        let msg = make_deposit_nag(0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(routed, vec![SMId::Deposit(0)]);
    }

    #[test]
    fn route_gossip_sweep_nag_known() {
        let registry = test_populated_registry(1);
        let msg = make_sweep_nag(0);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(routed, vec![SMId::Deposit(0)]);
    }

    #[test]
    fn route_gossip_graph_nag_known() {
        let registry = test_populated_registry(1);
        let msg = make_graph_nag(0, 1);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert_eq!(
            routed,
            vec![SMId::Graph(GraphIdx {
                deposit: 0,
                operator: 1,
            })]
        );
    }

    #[test]
    fn route_gossip_graph_nag_unknown() {
        let registry = test_populated_registry(1);
        let msg = make_graph_nag(99, 1);

        let routed = route_gossipsub_msg(&registry, &msg);
        assert!(routed.is_empty());
    }

    // ===== Assignment routing tests =====

    #[test]
    fn route_assignment_deposit_and_graphs() {
        // Construct an AssignmentEntry using arbitrary, observe its deposit_idx,
        // then build the registry around it.
        let mut arb = ArbitraryGenerator::new();
        let entry: AssignmentEntry = arb.generate();
        let dep_idx = entry.deposit_idx();

        let mut registry = test_empty_registry();
        insert_deposit_with_graphs(&mut registry, dep_idx);

        let event = UnifiedEvent::Assignment(vec![entry]);
        let routed = route(&event, &registry);

        // Should include the deposit SM + N_TEST_OPERATORS graph SMs
        assert!(routed.contains(&SMId::Deposit(dep_idx)));
        for op in 0..N_TEST_OPERATORS as u32 {
            assert!(routed.contains(&SMId::Graph(GraphIdx {
                deposit: dep_idx,
                operator: op,
            })));
        }
        assert_eq!(routed.len(), 1 + N_TEST_OPERATORS);
    }

    #[test]
    fn route_assignment_multiple_entries() {
        let mut registry = test_empty_registry();
        let mut arb = ArbitraryGenerator::new();

        let entry1: AssignmentEntry = arb.generate();
        let dep1 = entry1.deposit_idx();
        insert_deposit_with_graphs(&mut registry, dep1);

        let entry2: AssignmentEntry = arb.generate();
        let dep2 = entry2.deposit_idx();
        if dep2 != dep1 {
            insert_deposit_with_graphs(&mut registry, dep2);
        }
        let event = UnifiedEvent::Assignment(vec![entry1, entry2]);
        let routed = route(&event, &registry);

        // At minimum, each entry produces deposit + graphs
        assert!(routed.contains(&SMId::Deposit(dep1)));
        assert!(routed.contains(&SMId::Deposit(dep2)));
    }

    #[test]
    fn route_assignment_skips_untracked_deposits() {
        // ASM assigns withdrawals of every deposit, including those of covenants this node never
        // belonged to.
        let mut arb = ArbitraryGenerator::new();
        let tracked: AssignmentEntry = arb.generate();
        let tracked_idx = tracked.deposit_idx();
        let untracked = loop {
            let entry: AssignmentEntry = arb.generate();
            if entry.deposit_idx() != tracked_idx {
                break entry;
            }
        };
        let untracked_idx = untracked.deposit_idx();

        let mut registry = test_empty_registry();
        insert_deposit_with_graphs(&mut registry, tracked_idx);

        let event = UnifiedEvent::Assignment(vec![tracked, untracked]);
        let routed = route(&event, &registry);

        assert!(
            !routed.contains(&SMId::Deposit(untracked_idx)),
            "an assignment of an untracked deposit must not be routed: {routed:?}"
        );
        assert!(
            routed.contains(&SMId::Deposit(tracked_idx)),
            "an assignment of a tracked deposit must still reach its deposit SM: {routed:?}"
        );
        assert_eq!(
            routed.len(),
            1 + N_TEST_OPERATORS,
            "only the tracked deposit and its graphs must be routed: {routed:?}"
        );
    }

    #[test]
    fn graph_nags_of_a_held_or_declined_deposit_are_expected_drops() {
        use crate::testing::insert_deposit_activated_at;

        let graph = SMId::Graph(GraphIdx {
            deposit: 0,
            operator: 1,
        });
        let mut registry = test_empty_registry();
        assert!(
            !is_graph_of_held_or_declined_deposit(&registry, &graph),
            "a graph of an unknown deposit is unexpected"
        );

        insert_deposit_activated_at(&mut registry, 0, 100);
        assert!(!is_graph_of_held_or_declined_deposit(&registry, &graph));

        let deposit = registry.get_deposit_mut(&0).unwrap();
        *deposit = deposit.clone().into_participation_pending(vec![]);
        assert!(is_graph_of_held_or_declined_deposit(&registry, &graph));
        assert!(
            !is_graph_of_held_or_declined_deposit(&registry, &SMId::Deposit(0)),
            "the deposit itself exists and is routed as usual"
        );
        assert!(
            route_gossipsub_msg(
                &registry,
                &UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
                    recipient: P2POperatorPubKey::from(vec![0u8; 32]),
                    payload: NagRequestPayload::GraphData {
                        graph_idx: GraphIdx {
                            deposit: 0,
                            operator: 1,
                        },
                    },
                }),
            )
            .is_empty()
        );

        assert!(
            registry
                .get_deposit_mut(&0)
                .unwrap()
                .decline_participation()
        );
        assert!(is_graph_of_held_or_declined_deposit(&registry, &graph));
    }
}

#[cfg(test)]
mod covenant_wire_tests {
    use bitcoin::{
        OutPoint,
        hashes::{Hash, sha256},
    };
    use strata_bridge_p2p_types::{NagRequest, PayoutDescriptor, UnstakingInput};
    use strata_bridge_primitives::covenant::{CovenantId, StakeKey};
    use strata_bridge_sm::stake::{context::StakeSMCtx, duties::StakeDuty, machine::StakeSM};

    use super::*;
    use crate::{
        events_classifier::offchain::classify_unsigned_gossip,
        sm_registry::ProcessOutcome,
        sm_types::{OperatorKey, UnifiedDuty},
        testing::{
            N_TEST_OPERATORS, TEST_NONPOV, TEST_POV_IDX, test_empty_registry,
            test_extended_operator_table, test_operator_table, test_stake_sm_cfg,
        },
    };

    #[test]
    fn unstaking_signatures_route_to_the_named_stake() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let mut registry = test_empty_registry();
        let mut keys = Vec::new();
        for members in [table.clone(), test_extended_operator_table(TEST_POV_IDX)] {
            let (stake, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, members),
                100,
            );
            keys.push(stake.context().stake_key());
            registry.insert_stake(stake).unwrap();
        }

        for key in &keys {
            let nonces = UnsignedGossipsubMsg::Musig2NoncesExchange(MuSig2Nonce::Unstake {
                stake_key: *key,
                nonces: vec![],
            });
            let partials = UnsignedGossipsubMsg::Musig2SignaturesExchange(MuSig2Partial::Unstake {
                stake_key: *key,
                partials: vec![],
            });
            assert_eq!(
                route_gossipsub_msg(&registry, &nonces),
                vec![SMId::Stake(*key)],
                "unstaking nonces must reach only the stake of the signing set they name"
            );
            assert_eq!(
                route_gossipsub_msg(&registry, &partials),
                vec![SMId::Stake(*key)],
                "unstaking partials must reach only the stake of the signing set they name"
            );
        }
    }

    #[test]
    fn unstaking_data_routes_to_the_named_stake() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let mut registry = test_empty_registry();
        let mut keys = Vec::new();
        for members in [table.clone(), test_extended_operator_table(TEST_POV_IDX)] {
            let (stake, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, members),
                100,
            );
            keys.push(stake.context().stake_key());
            registry.insert_stake(stake).unwrap();
        }

        for key in &keys {
            let msg = UnsignedGossipsubMsg::UnstakingDataExchange {
                stake_key: *key,
                unstaking_input: UnstakingInput {
                    stake_funds: OutPoint::null(),
                    unstaking_image: sha256::Hash::all_zeros(),
                    unstaking_operator_desc: PayoutDescriptor::from(vec![]),
                },
            };
            assert_eq!(
                route_gossipsub_msg(&registry, &msg),
                vec![SMId::Stake(*key)],
                "stake data must reach only the stake of the signing set it names"
            );
        }
    }

    #[test]
    fn stake_nags_route_to_the_named_stake() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let mut registry = test_empty_registry();
        let mut keys = Vec::new();
        for members in [table.clone(), test_extended_operator_table(TEST_POV_IDX)] {
            let (stake, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, members),
                100,
            );
            keys.push(stake.context().stake_key());
            registry.insert_stake(stake).unwrap();
        }
        let nag = |stake_key| {
            UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
                recipient: table.pov_p2p_key().clone(),
                payload: NagRequestPayload::UnstakingData { stake_key },
            })
        };

        for key in &keys {
            assert_eq!(
                route_gossipsub_msg(&registry, &nag(*key)),
                vec![SMId::Stake(*key)],
                "a stake nag must reach only the stake of the signing set it names"
            );
        }
        let unknown = StakeKey::new(
            CovenantId::from_operator_table(
                &test_operator_table(N_TEST_OPERATORS + 2, TEST_POV_IDX),
                300,
            )
            .unwrap(),
            keys[0].operator,
        );
        assert!(
            route_gossipsub_msg(&registry, &nag(unknown)).is_empty(),
            "a stake nag for an untracked signing set must not reach another signing set's stake"
        );
    }

    #[test]
    fn answering_a_stake_nag_publishes_data_only_for_the_named_stake() {
        let table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
        let mut registry = test_empty_registry();
        let mut keys = Vec::new();
        for members in [table.clone(), test_extended_operator_table(TEST_POV_IDX)] {
            let (stake, _) = StakeSM::new(
                test_stake_sm_cfg(),
                StakeSMCtx::new(TEST_POV_IDX, members),
                100,
            );
            keys.push(stake.context().stake_key());
            registry.insert_stake(stake).unwrap();
        }
        let nagger = table.idx_to_p2p_key(&TEST_NONPOV).unwrap().clone();

        for key in keys {
            let msg = UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
                recipient: table.pov_p2p_key().clone(),
                payload: NagRequestPayload::UnstakingData { stake_key: key },
            });
            let [target] = route_gossipsub_msg(&registry, &msg)[..] else {
                panic!("a stake nag must route to exactly one stake");
            };
            let [event] = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&nagger), &msg)
                .try_into()
                .expect("a stake nag addressed to the owner must classify to one event");
            let ProcessOutcome::Applied(output) = registry.process_event(&target, event).unwrap()
            else {
                panic!("the owner must answer a stake data nag");
            };

            assert!(
                matches!(
                    output.duties.as_slice(),
                    [UnifiedDuty::Stake {
                        stake_key,
                        duty: StakeDuty::PublishStakeData { .. },
                    }] if *stake_key == key
                ),
                "a nag for one covenant's stake must only republish that stake's data: {:?}",
                output.duties
            );
        }
    }
}
