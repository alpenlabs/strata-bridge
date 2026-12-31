//! Classification of off-chain events (P2P gossip, requests, assignments) into state-machine-
//! specific events.

use bitcoin_bosd::Descriptor;
use musig2::{PartialSignature, PubNonce};
use strata_asm_proto_bridge::AssignmentEntry;
use strata_bridge_exec::sidecar_hook::{ParticipationAnswer, ParticipationDecision};
use strata_bridge_p2p_types::{
    MuSig2Nonce, MuSig2Partial, NagRequestPayload, UnsignedGossipsubMsg,
};
use strata_bridge_primitives::{
    covenant::StakeKey,
    types::{OperatorIdx, P2POperatorPubKey},
};
use strata_bridge_sm::{
    deposit::events::{
        self as DepositEvents, DepositEvent, FulfillmentDecidedEvent, RetryTickEvent,
    },
    graph::events::{self as GraphEvents, AdaptorsVerifiedEvent, GraphEvent},
    stake::events::{self as StakeEvents, StakeEvent},
};
use strata_bridge_tx_graph::musig_functor::StakeFunctor;
use strata_mosaic_client_api::MosaicEvent;
use tracing::{debug, error, info, warn};

use crate::{
    events_mux::UnifiedEvent,
    sm_registry::SMRegistry,
    sm_types::{OperatorKey, SMEvent, SMId},
};

/// Result of attempting to classify an event for a routed state machine.
#[derive(Debug)]
pub(crate) enum ClassificationOutcome {
    Classified(SMEvent),
    /// The event was intentionally ignored before state-machine classification.
    ExpectedDrop,
    /// The event could not be converted into a state-machine event.
    Unclassified,
}

/// Classifies a unified event into the typed event for a specific state machine.
///
/// Returns `None` if the event is not applicable to the given SM (e.g., wrong SM type, or the
/// event doesn't carry data for this SM's deposit/graph index).
pub(crate) fn classify(
    sm_id: &SMId,
    event: &UnifiedEvent,
    sm_registry: &SMRegistry,
) -> Option<SMEvent> {
    match event {
        UnifiedEvent::OuroborosMessage(msg) => {
            classify_unsigned_gossip(sm_registry, &OperatorKey::Pov, &msg.publish)
                .into_iter()
                .next()
        }

        UnifiedEvent::GossipMessage(gossipsub_msg) => classify_unsigned_gossip(
            sm_registry,
            &OperatorKey::Peer(&gossipsub_msg.key),
            &gossipsub_msg.unsigned,
        )
        .into_iter()
        .next(),

        // technically an on-chain event but classified here since it's emitted by the ASM and
        // consumed by the SMs without any direct on-chain interaction
        UnifiedEvent::Assignment(entries) => classify_assignment(sm_id, entries),

        UnifiedEvent::MosaicEvent(MosaicEvent::AdaptorsVerified { .. }) => {
            classify_mosaic_event(sm_id, sm_registry)
        }

        UnifiedEvent::ParticipationDecided(answer) => classify_participation_decided(sm_id, answer),

        UnifiedEvent::FulfillmentDecided(decision) => {
            classify_fulfillment_decided(sm_id, *decision)
        }

        // Safe harbour is not deposit-scoped; it is handled by the pipeline/registry directly and
        // never routed to an SM, so there is nothing to classify.
        UnifiedEvent::Block(_) | UnifiedEvent::Shutdown | UnifiedEvent::SafeHarbour(_) => None,

        UnifiedEvent::NagTick => classify_nag_tick(sm_id, sm_registry),
        UnifiedEvent::RetryTick => classify_retry_tick(sm_id, sm_registry),
    }
}

/// Classifies this node's participation decision for the deposit it was asked about.
fn classify_participation_decided(sm_id: &SMId, answer: &ParticipationAnswer) -> Option<SMEvent> {
    if *sm_id != SMId::Deposit(answer.deposit_idx) {
        return None;
    }
    let event = DepositEvents::ParticipationDecidedEvent {
        participate: match answer.decision {
            ParticipationDecision::Participate => true,
            ParticipationDecision::Decline => false,
        },
    };
    Some(DepositEvent::ParticipationDecided(event).into())
}

/// Classifies the decision on paying a withdrawal for the deposit it is about.
fn classify_fulfillment_decided(
    sm_id: &SMId,
    decision: FulfillmentDecidedEvent,
) -> Option<SMEvent> {
    if *sm_id != SMId::Deposit(decision.deposit_idx()) {
        return None;
    }
    Some(DepositEvent::FulfillmentDecided(decision).into())
}

/// Classifies a routed event while preserving intentional recipient filtering as a separate
/// outcome for pipeline observability.
pub(crate) fn classify_routed(
    sm_id: &SMId,
    event: &UnifiedEvent,
    sm_registry: &SMRegistry,
) -> ClassificationOutcome {
    if let Some(sm_event) = classify(sm_id, event, sm_registry) {
        return ClassificationOutcome::Classified(sm_event);
    }

    let gossip = match event {
        UnifiedEvent::OuroborosMessage(message) => Some(&message.publish),
        UnifiedEvent::GossipMessage(message) => Some(&message.unsigned),
        _ => None,
    };

    if let Some(UnsignedGossipsubMsg::NagRequestExchange(nag_request)) = gossip {
        let target_sm_id = nag_target_sm_id(&nag_request.payload);
        if let Some(pov_p2p_key) = pov_p2p_key_for_sm(sm_registry, &target_sm_id)
            && nag_request.recipient != pov_p2p_key
        {
            return ClassificationOutcome::ExpectedDrop;
        }
    }

    ClassificationOutcome::Unclassified
}

/// Classifies an [`UnsignedGossipsubMsg`] into state-machine-specific events.
///
/// Both the ouroboros (self-published) and gossip (peer-received) paths use this function,
/// differing only in how the operator is identified via [`OperatorKey`].
pub(crate) fn classify_unsigned_gossip(
    sm_registry: &SMRegistry,
    key: &OperatorKey<'_>,
    msg: &UnsignedGossipsubMsg,
) -> Vec<SMEvent> {
    match msg {
        UnsignedGossipsubMsg::GraphDataExchange {
            graph_idx,
            graph_data,
        } => {
            let Some(sender_idx) = sm_registry.lookup_operator(&SMId::Graph(*graph_idx), key)
            else {
                warn!(
                    %graph_idx,
                    "Received graph data from unknown sender, ignoring"
                );
                return vec![];
            };

            if sender_idx != graph_idx.operator {
                warn!(
                    %graph_idx, %sender_idx,
                    "Received graph data with sender/operator mismatch, ignoring"
                );
                return vec![];
            }

            let adaptor_pubkeys: Result<Vec<_>, _> = graph_data
                .adaptor_pubkeys
                .iter()
                .copied()
                .map(|k| k.try_into())
                .collect();
            let adaptor_pubkeys = match adaptor_pubkeys {
                Ok(pks) => pks,
                Err(err) => {
                    warn!(
                        %graph_idx, %err,
                        "Received graph data with invalid adaptor pubkey, ignoring"
                    );
                    return vec![];
                }
            };
            let fault_pubkeys: Result<Vec<_>, _> = graph_data
                .fault_pubkeys
                .iter()
                .copied()
                .map(|k| k.try_into())
                .collect();
            let fault_pubkeys = match fault_pubkeys {
                Ok(pks) => pks,
                Err(err) => {
                    warn!(
                        %graph_idx, %err,
                        "Received graph data with invalid fault pubkey, ignoring"
                    );
                    return vec![];
                }
            };

            vec![
                GraphEvent::GraphDataProduced(GraphEvents::GraphDataGeneratedEvent {
                    graph_idx: *graph_idx,
                    claim_funds: graph_data.funding_outpoint,
                    adaptor_pubkeys,
                    fault_pubkeys,
                })
                .into(),
            ]
        }
        UnsignedGossipsubMsg::PayoutDescriptorExchange {
            operator_desc,
            operator_idx,
            deposit_idx,
        } => {
            let sm_id = SMId::Deposit(*deposit_idx);
            let Some(sender_idx) = sm_registry.lookup_operator(&sm_id, key) else {
                warn!(
                    %deposit_idx, %operator_idx,
                    "Received payout descriptor from unknown sender, ignoring"
                );
                return vec![];
            };

            if sender_idx != *operator_idx {
                warn!(
                    %deposit_idx, claimed_operator_idx=%operator_idx, resolved_operator_idx=%sender_idx,
                    "Received payout descriptor with sender/operator mismatch, ignoring"
                );
                return vec![];
            }

            if let Ok(descriptor) = Descriptor::try_from(operator_desc.clone()) {
                vec![
                    DepositEvent::PayoutDescriptorReceived(
                        DepositEvents::PayoutDescriptorReceivedEvent {
                            operator_idx: *operator_idx,
                            operator_desc: descriptor,
                        },
                    )
                    .into(),
                ]
            } else {
                warn!(
                    %operator_desc, %operator_idx, %deposit_idx,
                    "Received invalid payout descriptor, ignoring"
                );
                vec![]
            }
        }
        UnsignedGossipsubMsg::UnstakingDataExchange {
            stake_key,
            unstaking_input,
        } => {
            let Some(sender_idx) =
                stake_message_sender(sm_registry, stake_key, key, "unstaking data")
            else {
                return vec![];
            };

            if sender_idx != stake_key.operator {
                warn!(
                    %stake_key, resolved_operator_idx=%sender_idx,
                    "Received unstaking data with sender/operator mismatch, ignoring"
                );
                return vec![];
            }

            let Ok(unstaking_output_desc) =
                Descriptor::try_from(unstaking_input.unstaking_operator_desc.clone())
            else {
                warn!(
                    %stake_key,
                    "Received unstaking data with invalid operator descriptor, ignoring"
                );
                return vec![];
            };

            info!(
                %stake_key,
                stake_funds = %unstaking_input.stake_funds,
                unstaking_image = %unstaking_input.unstaking_image,
                "classified UnstakingDataExchange as StakeEvent::StakeDataReceived"
            );
            vec![
                StakeEvent::StakeDataReceived(StakeEvents::StakeDataReceivedEvent {
                    stake_funds: unstaking_input.stake_funds,
                    unstaking_image: unstaking_input.unstaking_image,
                    unstaking_output_desc,
                })
                .into(),
            ]
        }
        UnsignedGossipsubMsg::Musig2NoncesExchange(musig2_nonce) => match musig2_nonce {
            MuSig2Nonce::Deposit { deposit_idx, nonce } => sm_registry
                .lookup_operator(&SMId::Deposit(*deposit_idx), key)
                .into_iter()
                .filter_map(|op_idx| {
                    PubNonce::try_from(*nonce)
                        .inspect_err(|_| {
                            warn!(
                                %deposit_idx, %op_idx,
                                "Received invalid deposit nonce, discarding message"
                            )
                        })
                        .ok()
                        .map(|pubnonce| {
                            DepositEvent::NonceReceived(DepositEvents::NonceReceivedEvent {
                                nonce: pubnonce,
                                operator_idx: op_idx,
                            })
                            .into()
                        })
                })
                .collect(),

            MuSig2Nonce::Payout { deposit_idx, nonce } => sm_registry
                .lookup_operator(&SMId::Deposit(*deposit_idx), key)
                .into_iter()
                .filter_map(|op_idx| {
                    PubNonce::try_from(*nonce)
                        .inspect_err(|_| {
                            warn!(
                                %deposit_idx, %op_idx,
                                "Received invalid payout nonce, discarding message"
                            )
                        })
                        .ok()
                        .map(|pubnonce| {
                            DepositEvent::PayoutNonceReceived(
                                DepositEvents::PayoutNonceReceivedEvent {
                                    payout_nonce: pubnonce,
                                    operator_idx: op_idx,
                                },
                            )
                            .into()
                        })
                })
                .collect(),

            MuSig2Nonce::Graph { graph_idx, nonces } => sm_registry
                .lookup_operator(&(*graph_idx).into(), key)
                .into_iter()
                .filter_map(|op_idx| {
                    nonces
                        .iter()
                        .map(|n| PubNonce::try_from(*n))
                        .collect::<Result<Vec<_>, _>>()
                        .inspect_err(|_| {
                            warn!(
                                %graph_idx, %op_idx,
                                "Received invalid pubnonce for graph, discarding message"
                            )
                        })
                        .ok()
                        .map(|pubnonces| {
                            GraphEvent::NoncesReceived(GraphEvents::GraphNoncesReceivedEvent {
                                pubnonces,
                                operator_idx: op_idx,
                            })
                            .into()
                        })
                })
                .collect(),

            MuSig2Nonce::Unstake {
                stake_key,
                nonces,
            } => stake_message_sender(sm_registry, stake_key, key, "unstaking nonces")
                .into_iter()
                .filter_map(|sender_idx| {
                    let parsed: Result<Vec<_>, _> =
                        nonces.iter().map(|n| PubNonce::try_from(*n)).collect();
                    let Ok(pubnonces) = parsed else {
                        warn!(
                            %stake_key, %sender_idx,
                            "Received invalid pubnonce for stake, discarding message"
                        );
                        return None;
                    };
                    let Some(pub_nonces) = StakeFunctor::unpack(pubnonces) else {
                        warn!(
                            %stake_key, %sender_idx,
                            got = nonces.len(),
                            "Received wrong number of pubnonces for stake, discarding message"
                        );
                        return None;
                    };
                    info!(
                        %stake_key,
                        sender = %sender_idx,
                        "classified MuSig2Nonce::Unstake as StakeEvent::UnstakingNoncesReceived"
                    );
                    Some(
                        StakeEvent::UnstakingNoncesReceived(
                            StakeEvents::UnstakingNoncesReceivedEvent {
                                operator_idx: sender_idx,
                                pub_nonces: pub_nonces.boxed(),
                            },
                        )
                        .into(),
                    )
                })
                .collect(),

            MuSig2Nonce::Sweep { deposit_idx, nonce } => sm_registry
                .lookup_operator(&SMId::Deposit(*deposit_idx), key)
                .into_iter()
                .filter_map(|op_idx| {
                    PubNonce::try_from(*nonce)
                        .inspect_err(|_| {
                            warn!(
                                %deposit_idx, %op_idx,
                                "Received invalid sweep nonce, discarding message"
                            )
                        })
                        .ok()
                        .map(|pubnonce| {
                            DepositEvent::SweepNonceReceived(
                                DepositEvents::SweepNonceReceivedEvent {
                                    sweep_nonce: pubnonce,
                                    operator_idx: op_idx,
                                },
                            )
                            .into()
                        })
                })
                .collect(),
        },
        UnsignedGossipsubMsg::Musig2SignaturesExchange(musig2_partial) => {
            match musig2_partial {
                MuSig2Partial::Deposit {
                    deposit_idx,
                    partial,
                } => sm_registry
                    .lookup_operator(&SMId::Deposit(*deposit_idx), key)
                    .into_iter()
                    .filter_map(|op_idx| {
                        PartialSignature::try_from(*partial)
                            .inspect_err(|_| {
                                warn!(
                                    %deposit_idx, %op_idx,
                                    "Received invalid deposit partial signature, discarding message"
                                )
                            })
                            .ok()
                            .map(|partial_sig| {
                                DepositEvent::PartialReceived(DepositEvents::PartialReceivedEvent {
                                    partial_sig,
                                    operator_idx: op_idx,
                                })
                                .into()
                            })
                    })
                    .collect(),

                MuSig2Partial::Payout {
                    deposit_idx,
                    partial,
                } => sm_registry
                    .lookup_operator(&SMId::Deposit(*deposit_idx), key)
                    .into_iter()
                    .filter_map(|op_idx| {
                        PartialSignature::try_from(*partial)
                            .inspect_err(|_| {
                                warn!(
                                    %deposit_idx, %op_idx,
                                    "Received invalid payout partial signature, discarding message"
                                )
                            })
                            .ok()
                            .map(|partial_sig| {
                                DepositEvent::PayoutPartialReceived(
                                    DepositEvents::PayoutPartialReceivedEvent {
                                        partial_signature: partial_sig,
                                        operator_idx: op_idx,
                                    },
                                )
                                .into()
                            })
                    })
                    .collect(),

                MuSig2Partial::Graph {
                    graph_idx,
                    partials,
                } => sm_registry
                    .lookup_operator(&(*graph_idx).into(), key)
                    .into_iter()
                    .filter_map(|op_idx| {
                        partials.iter()
                        .map(|p| PartialSignature::try_from(*p))
                        .collect::<Result<Vec<_>, _>>()
                        .inspect_err(|_| warn!(
                            %graph_idx, %op_idx,
                            "Received invalid partial signature for graph, discarding message"
                        ))
                        .ok()
                        .map(|partial_signatures| GraphEvent::PartialsReceived(
                            GraphEvents::GraphPartialsReceivedEvent {
                                partial_signatures,
                                operator_idx: op_idx,
                            },
                        ).into())
                    })
                    .collect(),

                MuSig2Partial::Unstake {
                    stake_key,
                    partials,
                } => stake_message_sender(sm_registry, stake_key, key, "unstaking partials")
                    .into_iter()
                    .filter_map(|sender_idx| {
                        let parsed: Result<Vec<_>, _> = partials
                            .iter()
                            .map(|p| PartialSignature::try_from(*p))
                            .collect();
                        let Ok(partial_sigs) = parsed else {
                            warn!(
                                %stake_key, %sender_idx,
                                "Received invalid partial signature for stake, discarding message"
                            );
                            return None;
                        };
                        let Some(partial_signatures) = StakeFunctor::unpack(partial_sigs) else {
                            warn!(
                                %stake_key, %sender_idx,
                                got = partials.len(),
                                "Received wrong number of partial signatures for stake, discarding message"
                            );
                            return None;
                        };
                        info!(
                            %stake_key,
                            sender = %sender_idx,
                            "classified MuSig2Partial::Unstake as StakeEvent::UnstakingPartialsReceived"
                        );
                        Some(
                            StakeEvent::UnstakingPartialsReceived(
                                StakeEvents::UnstakingPartialsReceivedEvent {
                                    operator_idx: sender_idx,
                                    partial_signatures,
                                },
                            )
                            .into(),
                        )
                    })
                    .collect(),

                MuSig2Partial::Sweep {
                    deposit_idx,
                    partial,
                } => sm_registry
                    .lookup_operator(&SMId::Deposit(*deposit_idx), key)
                    .into_iter()
                    .filter_map(|op_idx| {
                        PartialSignature::try_from(*partial)
                            .inspect_err(|_| {
                                warn!(
                                    %deposit_idx, %op_idx,
                                    "Received invalid sweep partial signature, discarding message"
                                )
                            })
                            .ok()
                            .map(|partial_sig| {
                                DepositEvent::SweepPartialReceived(
                                    DepositEvents::SweepPartialReceivedEvent {
                                        partial_signature: partial_sig,
                                        operator_idx: op_idx,
                                    },
                                )
                                .into()
                            })
                    })
                    .collect(),
            }
        }

        UnsignedGossipsubMsg::NagRequestExchange(nag_request) => {
            let sm_id = nag_target_sm_id(&nag_request.payload);

            info!(
                target_sm = %sm_id,
                sender = ?key,
                recipient = ?nag_request.recipient,
                payload = ?nag_request.payload,
                "classifying incoming nag request"
            );

            // Router guarantees target SM exists for routed events.
            let missing_sm_message = match &sm_id {
                SMId::OperatorSet => return vec![],
                SMId::Deposit(_) => "router should route nags only to existing deposit SMs",
                SMId::Graph(_) => "router should route nags only to existing graph SMs",
                SMId::Stake(_) => "router should route nags only to existing stake SMs",
            };
            let pov_p2p_key =
                pov_p2p_key_for_sm(sm_registry, &sm_id).expect(missing_sm_message);

            // Check recipient matches POV
            if nag_request.recipient != pov_p2p_key {
                debug!(
                    target_sm = %sm_id,
                    recipient = ?nag_request.recipient,
                    pov = ?pov_p2p_key,
                    payload = ?nag_request.payload,
                    "dropping nag: recipient does not match POV operator"
                );
                return vec![];
            }

            // Resolve sender to operator_idx
            let Some(sender_operator_idx) = sm_registry.lookup_operator(&sm_id, key) else {
                warn!(
                    target_sm = %sm_id,
                    sender = ?key,
                    payload = ?nag_request.payload,
                    "dropping nag: sender is not in operator table for target state machine"
                );
                return vec![];
            };

            info!(
                target_sm = %sm_id,
                sender_operator_idx,
                payload = ?nag_request.payload,
                "accepted nag request and mapping to state machine event"
            );

            let event = match &nag_request.payload {
                NagRequestPayload::DepositNonce { .. }
                | NagRequestPayload::DepositPartial { .. }
                | NagRequestPayload::PayoutNonce { .. }
                | NagRequestPayload::PayoutPartial { .. }
                | NagRequestPayload::SweepNonce { .. }
                | NagRequestPayload::SweepPartial { .. } => {
                    DepositEvent::NagReceived(DepositEvents::NagReceivedEvent {
                        payload: nag_request.payload.clone(),
                        sender_operator_idx,
                    })
                    .into()
                }
                NagRequestPayload::GraphData { .. }
                | NagRequestPayload::GraphNonces { .. }
                | NagRequestPayload::GraphPartials { .. } => {
                    GraphEvent::NagReceived(GraphEvents::NagReceivedEvent {
                        payload: nag_request.payload.clone(),
                        sender_operator_idx,
                    })
                    .into()
                }
                NagRequestPayload::UnstakingData { .. }
                | NagRequestPayload::UnstakingNonces { .. }
                | NagRequestPayload::UnstakingPartials { .. } => {
                    StakeEvent::NagReceived(StakeEvents::NagReceivedEvent {
                        payload: nag_request.payload.clone(),
                        sender_operator_idx,
                    })
                    .into()
                }
            };

            vec![event]
        }
    }
}

/// Resolves the sender of a stake message within the exact stake it names.
///
/// Logs and returns `None` if the stake is not tracked or the sender is not a member of its
/// covenant.
fn stake_message_sender(
    sm_registry: &SMRegistry,
    stake_key: &StakeKey,
    key: &OperatorKey<'_>,
    message: &'static str,
) -> Option<OperatorIdx> {
    let sender = sm_registry.lookup_operator(&SMId::Stake(*stake_key), key);
    if sender.is_none() {
        warn!(
            %stake_key, sender = ?key, message,
            "dropping stake message: the stake is not tracked or the sender is not a member of its covenant"
        );
    }
    sender
}

const fn nag_target_sm_id(payload: &NagRequestPayload) -> SMId {
    match payload {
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
        | NagRequestPayload::UnstakingPartials { stake_key } => SMId::Stake(*stake_key),
    }
}

fn pov_p2p_key_for_sm(sm_registry: &SMRegistry, sm_id: &SMId) -> Option<P2POperatorPubKey> {
    match sm_id {
        SMId::OperatorSet => None,
        SMId::Deposit(deposit_idx) => sm_registry
            .get_deposit(deposit_idx)
            .map(|sm| sm.context().operator_table().pov_p2p_key().clone()),
        SMId::Graph(graph_idx) => sm_registry
            .get_graph(graph_idx)
            .map(|sm| sm.context().operator_table().pov_p2p_key().clone()),
        SMId::Stake(operator_idx) => sm_registry
            .get_stake(operator_idx)
            .map(|sm| sm.context().operator_table().pov_p2p_key().clone()),
    }
}

/// Classifies an assignment entry into the typed event for a specific SM.
///
/// Each assignment is relevant to both the deposit and graph SMs, but this function returns only
/// the event matching `sm_id`'s type, paired with the entry whose `deposit_idx` matches.
fn classify_assignment(sm_id: &SMId, entries: &[AssignmentEntry]) -> Option<SMEvent> {
    match sm_id {
        SMId::OperatorSet => None,
        SMId::Deposit(deposit_idx) => entries.iter().find_map(|entry| {
            (entry.deposit_idx() == *deposit_idx).then(|| {
                DepositEvent::WithdrawalAssigned(DepositEvents::WithdrawalAssignedEvent {
                    assignee: entry.current_assignee(),
                    deadline: entry.fulfillment_deadline().into(),
                    recipient_desc: entry.withdrawal_output().destination().clone(),
                })
                .into()
            })
        }),
        SMId::Graph(graph_idx) => entries.iter().find_map(|entry| {
            (entry.deposit_idx() == graph_idx.deposit).then(|| {
                GraphEvent::WithdrawalAssigned(GraphEvents::WithdrawalAssignedEvent {
                    assignee: entry.current_assignee(),
                    deadline: entry.fulfillment_deadline().into(),
                    recipient_desc: entry.withdrawal_output().destination().clone(),
                })
                .into()
            })
        }),
        // Assignments are deposit-scoped; they do not apply to operator-scoped stake SMs.
        SMId::Stake(_) => None,
    }
}

// TODO: <https://alpenlabs.atlassian.net/browse/STR-4599>
// Nag and retry ticks reach every tracked stake, including stakes of a future covenant target
// that was invalidated before activation. Abandon their preparation instead of driving it. This
// is unlikely in practice: it only happens under rapid covenant changes, where a target is
// invalidated while its unstaking graph is still being signed.
fn classify_nag_tick(sm_id: &SMId, sm_registry: &SMRegistry) -> Option<SMEvent> {
    match sm_id {
        SMId::OperatorSet => None,
        SMId::Deposit(deposit_idx) => sm_registry
            .get_deposit(deposit_idx)
            .map(|_| DepositEvent::NagTick(DepositEvents::NagTickEvent).into()),
        SMId::Graph(graph_idx) => sm_registry
            .get_graph(graph_idx)
            .map(|_| GraphEvent::NagTick(GraphEvents::NagTickEvent).into()),
        SMId::Stake(operator_idx) => sm_registry
            .get_stake(operator_idx)
            .map(|_| StakeEvent::NagTick(StakeEvents::NagTickEvent).into()),
    }
}

fn classify_retry_tick(sm_id: &SMId, sm_registry: &SMRegistry) -> Option<SMEvent> {
    match sm_id {
        SMId::OperatorSet => None,
        SMId::Deposit(deposit_idx) => sm_registry
            .get_deposit(deposit_idx)
            .map(|_| DepositEvent::RetryTick(RetryTickEvent).into()),
        SMId::Graph(graph_idx) => sm_registry
            .get_graph(graph_idx)
            .map(|_| GraphEvent::RetryTick(GraphEvents::RetryTickEvent).into()),
        SMId::Stake(operator_idx) => sm_registry
            .get_stake(operator_idx)
            .map(|_| StakeEvent::RetryTick(StakeEvents::RetryTickEvent).into()),
    }
}

fn classify_mosaic_event(sm_id: &SMId, sm_registry: &SMRegistry) -> Option<SMEvent> {
    match sm_id {
        SMId::OperatorSet => None,
        SMId::Stake(_) => {
            error!("got unexpected SMId::Stake for mosaic event");
            None
        }
        SMId::Deposit(_) => {
            error!("got unexpected SMId::Deposit for mosaic event");
            None
        }
        SMId::Graph(graph_idx) => sm_registry.get_graph(graph_idx).map(|_| {
            debug!(%graph_idx, "classifying mosaic AdaptorsVerified into graph event");
            GraphEvent::AdaptorsVerified(AdaptorsVerifiedEvent {}).into()
        }),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{OutPoint, Txid, hashes::Hash};
    use strata_bridge_p2p_service::message_handler::OuroborosMessage;
    use strata_bridge_p2p_types::{
        GossipsubMsg, GraphData, PayoutDescriptor, UnsignedGossipsubMsg, XOnlyPubKey,
    };
    use strata_bridge_primitives::types::{
        BitcoinBlockHeight, DepositIdx, GraphIdx, OperatorIdx, P2POperatorPubKey,
    };
    use strata_bridge_test_utils::{
        bitcoin::generate_xonly_pubkey,
        musig2::{generate_partial_signature, generate_pubnonce},
    };

    use super::*;
    use crate::testing::{
        TEST_POV_IDX, insert_deposit_with_graphs, random_p2tr_desc, test_empty_registry,
        test_populated_registry,
    };

    // ===== classify_assignment tests =====

    /// Helper: generate an `AssignmentEntry` using the arbitrary crate and return it alongside its
    /// observed `deposit_idx`.
    fn arb_entry() -> (AssignmentEntry, u32) {
        let mut arb = strata_bridge_test_utils::arbitrary_generator::ArbitraryGenerator::new();
        let entry: AssignmentEntry = arb.generate();
        let idx = entry.deposit_idx();
        (entry, idx)
    }

    fn payout_descriptor_msg(
        deposit_idx: DepositIdx,
        operator_idx: OperatorIdx,
    ) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::PayoutDescriptorExchange {
            deposit_idx,
            operator_idx,
            operator_desc: PayoutDescriptor::from(random_p2tr_desc()),
        }
    }

    #[test]
    fn classify_participation_decided_carries_the_decision_to_its_deposit() {
        let registry = test_populated_registry(2);
        for (decision, expected) in [
            (ParticipationDecision::Participate, true),
            (ParticipationDecision::Decline, false),
        ] {
            let event = UnifiedEvent::ParticipationDecided(ParticipationAnswer {
                deposit_idx: 0,
                decision,
            });
            let Some(SMEvent::Deposit(classified)) = classify(&SMId::Deposit(0), &event, &registry)
            else {
                panic!("expected a deposit event");
            };
            assert!(matches!(
                *classified,
                DepositEvent::ParticipationDecided(ref decided) if decided.participate == expected
            ));
            assert!(classify(&SMId::Deposit(1), &event, &registry).is_none());
        }
    }

    #[test]
    fn classify_fulfillment_decided_reaches_only_its_deposit() {
        let registry = test_populated_registry(2);
        for decision in [
            FulfillmentDecidedEvent::Approved {
                deposit_idx: 0,
                assignee: 2,
            },
            FulfillmentDecidedEvent::Declined {
                deposit_idx: 0,
                assignee: 2,
            },
        ] {
            let event = UnifiedEvent::FulfillmentDecided(decision);
            let Some(SMEvent::Deposit(classified)) = classify(&SMId::Deposit(0), &event, &registry)
            else {
                panic!("expected a deposit event");
            };
            assert_eq!(*classified, DepositEvent::FulfillmentDecided(decision));
            assert!(classify(&SMId::Deposit(1), &event, &registry).is_none());
        }
    }

    #[test]
    fn classify_assignment_deposit_matching() {
        let (entry, dep_idx) = arb_entry();
        let sm_id = SMId::Deposit(dep_idx);

        let result = classify_assignment(&sm_id, &[entry]);
        assert!(result.is_some());
        assert!(matches!(result.unwrap(), SMEvent::Deposit(_)));
    }

    #[test]
    fn classify_assignment_deposit_no_match() {
        let (entry, dep_idx) = arb_entry();
        // Use a different deposit index that won't match
        let sm_id = SMId::Deposit(dep_idx.wrapping_add(1));

        let result = classify_assignment(&sm_id, &[entry]);
        assert!(result.is_none());
    }

    #[test]
    fn classify_assignment_graph_matching() {
        let (entry, dep_idx) = arb_entry();
        let sm_id = SMId::Graph(GraphIdx {
            deposit: dep_idx,
            operator: 0,
        });

        let result = classify_assignment(&sm_id, &[entry]);
        assert!(result.is_some());
        assert!(matches!(result.unwrap(), SMEvent::Graph(_)));
    }

    #[test]
    fn classify_assignment_graph_no_match() {
        let (entry, dep_idx) = arb_entry();
        let sm_id = SMId::Graph(GraphIdx {
            deposit: dep_idx.wrapping_add(1),
            operator: 0,
        });

        let result = classify_assignment(&sm_id, &[entry]);
        assert!(result.is_none());
    }

    #[test]
    fn classify_assignment_correct_fields() {
        let (entry, dep_idx) = arb_entry();
        let expected_assignee = entry.current_assignee();
        let expected_deadline: BitcoinBlockHeight = entry.fulfillment_deadline().into();
        let expected_desc = entry.withdrawal_output().destination().clone();

        let sm_id = SMId::Deposit(dep_idx);
        let result = classify_assignment(&sm_id, &[entry]).unwrap();

        match result {
            SMEvent::Deposit(boxed) => match *boxed {
                DepositEvent::WithdrawalAssigned(ref evt) => {
                    assert_eq!(evt.assignee, expected_assignee);
                    assert_eq!(evt.deadline, expected_deadline);
                    assert_eq!(evt.recipient_desc, expected_desc);
                }
                other => panic!("expected WithdrawalAssigned, got {other}"),
            },
            _ => panic!("expected Deposit event"),
        }
    }

    // ===== classify() top-level routing tests =====

    #[test]
    fn classify_block_returns_none() {
        use bitcoin::hashes::Hash;

        let registry = test_empty_registry();
        let block_event = btc_tracker::event::BlockEvent {
            block: bitcoin::Block {
                header: bitcoin::block::Header {
                    version: bitcoin::block::Version::ONE,
                    prev_blockhash: bitcoin::BlockHash::all_zeros(),
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: bitcoin::CompactTarget::from_consensus(0),
                    nonce: 0,
                },
                txdata: vec![],
            },
            status: btc_tracker::event::BlockStatus::Buried,
        };
        let event = UnifiedEvent::Block(block_event);
        let sm_id = SMId::Deposit(0);

        let result = classify(&sm_id, &event, &registry);
        assert!(result.is_none());
    }

    #[test]
    fn classify_shutdown_returns_none() {
        let registry = test_empty_registry();
        let event = UnifiedEvent::Shutdown;
        let sm_id = SMId::Deposit(0);

        let result = classify(&sm_id, &event, &registry);
        assert!(result.is_none());
    }

    #[test]
    fn classify_nag_tick_existing_deposit_returns_nag_tick_event() {
        let mut registry = test_empty_registry();
        let deposit_idx = 42;
        insert_deposit_with_graphs(&mut registry, deposit_idx);

        let sm_id = SMId::Deposit(deposit_idx);
        let event = UnifiedEvent::NagTick;

        let result = classify(&sm_id, &event, &registry);
        match result {
            Some(SMEvent::Deposit(event)) => assert!(matches!(*event, DepositEvent::NagTick(_))),
            other => panic!("expected Deposit::NagTick, got {other:?}"),
        }
    }

    #[test]
    fn classify_nag_tick_missing_deposit_returns_none() {
        let registry = test_empty_registry();
        let sm_id = SMId::Deposit(999);
        let event = UnifiedEvent::NagTick;

        let result = classify(&sm_id, &event, &registry);
        assert!(result.is_none());
    }

    #[test]
    fn classify_nag_tick_existing_graph_returns_nag_tick_event() {
        let mut registry = test_empty_registry();
        let deposit_idx = 42;
        insert_deposit_with_graphs(&mut registry, deposit_idx);

        let sm_id = SMId::Graph(GraphIdx {
            deposit: deposit_idx,
            operator: 0,
        });
        let event = UnifiedEvent::NagTick;

        let result = classify(&sm_id, &event, &registry);
        match result {
            Some(SMEvent::Graph(event)) => assert!(matches!(*event, GraphEvent::NagTick(_))),
            other => panic!("expected Deposit::NagTick, got {other:?}"),
        }
    }

    #[test]
    fn classify_nag_tick_missing_graph_returns_none() {
        let mut registry = test_empty_registry();
        const DEPOSIT_IDX: DepositIdx = 42;
        insert_deposit_with_graphs(&mut registry, DEPOSIT_IDX);

        const MISSING_DEPOSIT_IDX: DepositIdx = 999;
        const {
            assert!(
                DEPOSIT_IDX != MISSING_DEPOSIT_IDX,
                "test setup error: missing deposit should not exist in registry"
            )
        };

        let sm_id = SMId::Graph(GraphIdx {
            deposit: MISSING_DEPOSIT_IDX,
            operator: 0,
        });
        let event = UnifiedEvent::NagTick;

        let result = classify(&sm_id, &event, &registry);
        assert!(result.is_none());
    }

    #[test]
    fn classify_retry_tick_existing_deposit_returns_retry_tick_event() {
        let mut registry = test_empty_registry();
        let deposit_idx = 42;
        insert_deposit_with_graphs(&mut registry, deposit_idx);

        let sm_id = SMId::Deposit(deposit_idx);
        let event = UnifiedEvent::RetryTick;

        let result = classify(&sm_id, &event, &registry);
        match result {
            Some(SMEvent::Deposit(event)) => {
                assert!(matches!(*event, DepositEvent::RetryTick(_)));
            }
            other => panic!("expected Deposit::RetryTick, got {other:?}"),
        }
    }

    #[test]
    fn classify_retry_tick_missing_deposit_returns_none() {
        let registry = test_empty_registry();
        let sm_id = SMId::Deposit(999);
        let event = UnifiedEvent::RetryTick;

        let result = classify(&sm_id, &event, &registry);
        assert!(result.is_none());
    }

    #[test]
    fn classify_retry_tick_existing_graph_returns_retry_tick_event() {
        let mut registry = test_empty_registry();
        let deposit_idx = 42;
        insert_deposit_with_graphs(&mut registry, deposit_idx);

        let sm_id = SMId::Graph(GraphIdx {
            deposit: deposit_idx,
            operator: 0,
        });
        let event = UnifiedEvent::RetryTick;

        let result = classify(&sm_id, &event, &registry);
        match result {
            Some(SMEvent::Graph(event)) => {
                assert!(matches!(*event, GraphEvent::RetryTick(_)));
            }
            other => panic!("expected Deposit::RetryTick, got {other:?}"),
        }
    }

    #[test]
    fn classify_retry_tick_missing_graph_returns_none() {
        let registry = test_empty_registry();
        let sm_id = SMId::Graph(GraphIdx {
            deposit: 999,
            operator: 0,
        });
        let event = UnifiedEvent::RetryTick;

        let result = classify(&sm_id, &event, &registry);
        assert!(result.is_none());
    }

    // ===== classify_unsigned_gossip() tests for PayoutDescriptorExchange =====

    #[test]
    fn classify_payout_descriptor_rejects_unknown_sender() {
        let registry = test_populated_registry(1);
        let unknown_key = P2POperatorPubKey::from(vec![0xAA; 32]);
        let msg = payout_descriptor_msg(0, 0);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&unknown_key), &msg);
        assert!(
            events.is_empty(),
            "should reject payout descriptor from unknown sender"
        );
    }

    #[test]
    fn classify_payout_descriptor_rejects_sender_idx_mismatch() {
        let registry = test_populated_registry(1);

        const OPERATOR_IN_PAYLOAD: OperatorIdx = 1;
        const SENDER_IDX_IN_MSG: OperatorIdx = 2;
        const {
            assert!(
                OPERATOR_IN_PAYLOAD != SENDER_IDX_IN_MSG,
                "test setup requires sender idx mismatch"
            )
        };

        let sender_key: P2POperatorPubKey = registry
            .get_deposit(&0)
            .expect("deposit exists")
            .context()
            .operator_table()
            .idx_to_p2p_key(&OPERATOR_IN_PAYLOAD)
            .expect("operator exists")
            .clone();
        let msg = payout_descriptor_msg(0, SENDER_IDX_IN_MSG);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_key), &msg);
        assert!(
            events.is_empty(),
            "should reject payout descriptor with sender/operator mismatch"
        );
    }

    // ===== sweep nonce/partial classification tests =====

    fn sweep_nonce_msg(deposit_idx: DepositIdx) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::Musig2NoncesExchange(MuSig2Nonce::Sweep {
            deposit_idx,
            nonce: generate_pubnonce().into(),
        })
    }

    fn sweep_partial_msg(deposit_idx: DepositIdx) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::Musig2SignaturesExchange(MuSig2Partial::Sweep {
            deposit_idx,
            partial: generate_partial_signature().into(),
        })
    }

    /// Helper: the P2P key of the given operator in the populated test registry.
    fn p2p_key_of(registry: &SMRegistry, operator_idx: OperatorIdx) -> P2POperatorPubKey {
        registry
            .get_deposit(&0)
            .expect("deposit exists")
            .context()
            .operator_table()
            .idx_to_p2p_key(&operator_idx)
            .expect("operator exists")
            .clone()
    }

    #[test]
    fn classify_sweep_nonce_accepts_known_peer() {
        let registry = test_populated_registry(1);
        const OPERATOR_IDX: OperatorIdx = 1;
        let sender_key = p2p_key_of(&registry, OPERATOR_IDX);

        let events = classify_unsigned_gossip(
            &registry,
            &OperatorKey::Peer(&sender_key),
            &sweep_nonce_msg(0),
        );
        assert!(matches!(
            events.as_slice(),
            [SMEvent::Deposit(event)]
                if matches!(**event, DepositEvent::SweepNonceReceived(ref evt)
                    if evt.operator_idx == OPERATOR_IDX)
        ));
    }

    #[test]
    fn classify_sweep_nonce_rejects_unknown_sender() {
        let registry = test_populated_registry(1);
        let unknown_key = P2POperatorPubKey::from(vec![0xAA; 32]);

        let events = classify_unsigned_gossip(
            &registry,
            &OperatorKey::Peer(&unknown_key),
            &sweep_nonce_msg(0),
        );
        assert!(
            events.is_empty(),
            "should reject sweep nonce from unknown sender"
        );
    }

    /// The symmetric sweep round hinges on self-published messages (ouroboros loopback)
    /// classifying with the POV operator index.
    #[test]
    fn classify_sweep_nonce_accepts_pov_loopback() {
        let registry = test_populated_registry(1);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Pov, &sweep_nonce_msg(0));
        assert!(matches!(
            events.as_slice(),
            [SMEvent::Deposit(event)]
                if matches!(**event, DepositEvent::SweepNonceReceived(ref evt)
                    if evt.operator_idx == TEST_POV_IDX)
        ));
    }

    #[test]
    fn classify_sweep_partial_accepts_known_peer() {
        let registry = test_populated_registry(1);
        const OPERATOR_IDX: OperatorIdx = 1;
        let sender_key = p2p_key_of(&registry, OPERATOR_IDX);

        let events = classify_unsigned_gossip(
            &registry,
            &OperatorKey::Peer(&sender_key),
            &sweep_partial_msg(0),
        );
        assert!(matches!(
            events.as_slice(),
            [SMEvent::Deposit(event)]
                if matches!(**event, DepositEvent::SweepPartialReceived(ref evt)
                    if evt.operator_idx == OPERATOR_IDX)
        ));
    }

    #[test]
    fn classify_sweep_partial_rejects_unknown_sender() {
        let registry = test_populated_registry(1);
        let unknown_key = P2POperatorPubKey::from(vec![0xAA; 32]);

        let events = classify_unsigned_gossip(
            &registry,
            &OperatorKey::Peer(&unknown_key),
            &sweep_partial_msg(0),
        );
        assert!(
            events.is_empty(),
            "should reject sweep partial from unknown sender"
        );
    }

    #[test]
    fn classify_sweep_partial_accepts_pov_loopback() {
        let registry = test_populated_registry(1);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Pov, &sweep_partial_msg(0));
        assert!(matches!(
            events.as_slice(),
            [SMEvent::Deposit(event)]
                if matches!(**event, DepositEvent::SweepPartialReceived(ref evt)
                    if evt.operator_idx == TEST_POV_IDX)
        ));
    }

    /// A sweep message for an unknown deposit produces no events.
    #[test]
    fn classify_sweep_nonce_unknown_deposit_returns_empty() {
        let registry = test_populated_registry(1);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Pov, &sweep_nonce_msg(99));
        assert!(
            events.is_empty(),
            "should drop sweep nonce for unknown deposit"
        );
    }

    #[test]
    fn classify_payout_descriptor_accepts_matching_sender_and_idx() {
        let registry = test_populated_registry(1);
        const OPERATOR_IDX: OperatorIdx = 1;
        let sender_key: P2POperatorPubKey = registry
            .get_deposit(&0)
            .expect("deposit exists")
            .context()
            .operator_table()
            .idx_to_p2p_key(&OPERATOR_IDX)
            .expect("operator exists")
            .clone();
        let unsigned = payout_descriptor_msg(0, OPERATOR_IDX);
        let event = UnifiedEvent::GossipMessage(GossipsubMsg {
            signature: vec![],
            key: sender_key,
            unsigned,
        });

        let result = classify(&SMId::Deposit(0), &event, &registry);
        assert!(matches!(
            result,
            Some(SMEvent::Deposit(event))
                if matches!(*event, DepositEvent::PayoutDescriptorReceived(_))
        ));
    }

    // ===== classify_unsigned_gossip() tests for GraphDataExchange =====

    fn graph_data_msg(graph_idx: GraphIdx) -> UnsignedGossipsubMsg {
        UnsignedGossipsubMsg::GraphDataExchange {
            graph_idx,
            graph_data: GraphData::new(
                OutPoint::new(Txid::all_zeros(), 0),
                vec![XOnlyPubKey::from(generate_xonly_pubkey())],
                vec![XOnlyPubKey::from(generate_xonly_pubkey())],
            ),
        }
    }

    #[test]
    fn classify_graph_data_rejects_unknown_sender() {
        let registry = test_populated_registry(1);
        let unknown_key = P2POperatorPubKey::from(vec![0xAA; 32]);
        let graph_idx = GraphIdx {
            deposit: 0,
            operator: 0,
        };
        let msg = graph_data_msg(graph_idx);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&unknown_key), &msg);
        assert!(
            events.is_empty(),
            "should reject graph data from unknown sender"
        );
    }

    #[test]
    fn classify_graph_data_rejects_sender_operator_mismatch() {
        let registry = test_populated_registry(1);

        // The graph claims operator 0 produced the data, but the actual sender resolves to
        // operator 1. Without the sender-identity check this would be accepted.
        const CLAIMED_OPERATOR: OperatorIdx = 0;
        const ACTUAL_SENDER: OperatorIdx = 1;
        const {
            assert!(
                CLAIMED_OPERATOR != ACTUAL_SENDER,
                "test setup requires sender/operator mismatch"
            )
        };

        let sender_key: P2POperatorPubKey = registry
            .get_deposit(&0)
            .expect("deposit exists")
            .context()
            .operator_table()
            .idx_to_p2p_key(&ACTUAL_SENDER)
            .expect("operator exists")
            .clone();

        let graph_idx = GraphIdx {
            deposit: 0,
            operator: CLAIMED_OPERATOR,
        };
        let msg = graph_data_msg(graph_idx);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_key), &msg);
        assert!(
            events.is_empty(),
            "should reject graph data with sender/operator mismatch"
        );
    }

    #[test]
    fn classify_graph_data_accepts_matching_sender() {
        let registry = test_populated_registry(1);
        const OPERATOR_IDX: OperatorIdx = 1;

        let sender_key: P2POperatorPubKey = registry
            .get_deposit(&0)
            .expect("deposit exists")
            .context()
            .operator_table()
            .idx_to_p2p_key(&OPERATOR_IDX)
            .expect("operator exists")
            .clone();

        let graph_idx = GraphIdx {
            deposit: 0,
            operator: OPERATOR_IDX,
        };
        let msg = graph_data_msg(graph_idx);

        let events = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_key), &msg);
        assert_eq!(
            events.len(),
            1,
            "should accept graph data from matching sender"
        );
        assert!(
            matches!(events[0], SMEvent::Graph(ref e) if matches!(**e, GraphEvent::GraphDataProduced(_))),
            "should produce GraphDataProduced event"
        );
    }

    // ===== classify_nag_request tests =====
    mod nag_request_tests {
        use bitcoin::hashes::sha256;
        use strata_bridge_p2p_types::{NagRequest, NagRequestPayload, UnstakingInput};
        use strata_bridge_primitives::{
            covenant::StakeKey, operator_table::OperatorTable, types::GraphIdx,
        };
        use strata_bridge_sm::stake::{context::StakeSMCtx, machine::StakeSM};

        use super::*;
        use crate::testing::{
            INITIAL_BLOCK_HEIGHT, N_TEST_OPERATORS, TEST_NONPOV, TEST_POV_IDX,
            insert_deposit_with_graphs, insert_stakes_for_all_operators, random_p2tr_desc,
            test_operator_table, test_stake_sm_cfg,
        };

        #[test]
        fn classify_nag_request_addressed_to_pov_creates_event() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            // Get the POV P2P key from the operator table
            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();

            // Get a non-POV operator's key as the sender
            let sender_idx = TEST_NONPOV; // Non-POV operator
            let sender_p2p_key = operator_table.idx_to_p2p_key(&sender_idx).unwrap().clone();

            let nag_request = NagRequest {
                recipient: pov_p2p_key,
                payload: NagRequestPayload::DepositNonce { deposit_idx },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);

            assert_eq!(result.len(), 1, "Should create exactly one event");
            match &result[0] {
                SMEvent::Deposit(boxed) => match boxed.as_ref() {
                    DepositEvent::NagReceived(evt) => {
                        assert!(matches!(
                            evt.payload,
                            NagRequestPayload::DepositNonce { .. }
                        ));
                        assert_eq!(evt.sender_operator_idx, sender_idx);
                    }
                    other => panic!("Expected NagReceived, got {other}"),
                },
                _ => panic!("Expected Deposit event"),
            }
        }

        /// Sweep nags are deposit-scoped and map to the deposit SM's NagReceived event.
        #[test]
        fn classify_sweep_nag_request_addressed_to_pov_creates_event() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();
            let sender_idx = TEST_NONPOV;
            let sender_p2p_key = operator_table.idx_to_p2p_key(&sender_idx).unwrap().clone();

            for payload in [
                NagRequestPayload::SweepNonce { deposit_idx },
                NagRequestPayload::SweepPartial { deposit_idx },
            ] {
                let nag_request = NagRequest {
                    recipient: pov_p2p_key.clone(),
                    payload: payload.clone(),
                };

                let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
                let result =
                    classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);

                assert_eq!(result.len(), 1, "Should create exactly one event");
                match &result[0] {
                    SMEvent::Deposit(boxed) => match boxed.as_ref() {
                        DepositEvent::NagReceived(evt) => {
                            assert_eq!(evt.payload, payload);
                            assert_eq!(evt.sender_operator_idx, sender_idx);
                        }
                        other => panic!("Expected NagReceived, got {other}"),
                    },
                    _ => panic!("Expected Deposit event"),
                }
            }
        }

        #[test]
        fn classify_nag_request_not_addressed_to_pov_drops() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            // Create a recipient that is NOT the POV (use a different operator's key)
            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let non_pov_idx = TEST_NONPOV;
            let non_pov_p2p_key: P2POperatorPubKey =
                operator_table.idx_to_p2p_key(&non_pov_idx).unwrap().clone();

            let sender_idx = TEST_POV_IDX;
            let sender_p2p_key = operator_table.idx_to_p2p_key(&sender_idx).unwrap().clone();

            let nag_request = NagRequest {
                recipient: non_pov_p2p_key, // Not addressed to POV
                payload: NagRequestPayload::DepositNonce { deposit_idx },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);

            assert!(result.is_empty(), "Should drop nag not addressed to us");

            let ouroboros_event = UnifiedEvent::OuroborosMessage(OuroborosMessage {
                publish: msg.clone(),
            });
            let outcome = classify_routed(&SMId::Deposit(deposit_idx), &ouroboros_event, &registry);
            assert!(matches!(outcome, ClassificationOutcome::ExpectedDrop));

            let event = UnifiedEvent::GossipMessage(GossipsubMsg {
                signature: Vec::new(),
                key: sender_p2p_key,
                unsigned: msg,
            });
            let outcome = classify_routed(&SMId::Deposit(deposit_idx), &event, &registry);
            assert!(matches!(outcome, ClassificationOutcome::ExpectedDrop));
        }

        #[test]
        fn classify_nag_request_unknown_sender_drops() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            // Get the POV P2P key
            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();

            // Create an unknown sender key (not in operator table)
            let unknown_sender_key: P2POperatorPubKey = vec![0xffu8; 32].into();

            let nag_request = NagRequest {
                recipient: pov_p2p_key,
                payload: NagRequestPayload::DepositNonce { deposit_idx },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&unknown_sender_key), &msg);

            assert!(result.is_empty(), "Should drop nag from unknown sender");

            let event = UnifiedEvent::GossipMessage(GossipsubMsg {
                signature: Vec::new(),
                key: unknown_sender_key,
                unsigned: msg,
            });
            let outcome = classify_routed(&SMId::Deposit(deposit_idx), &event, &registry);
            assert!(matches!(outcome, ClassificationOutcome::Unclassified));
        }

        #[test]
        fn classify_graph_nag_request_addressed_to_pov_creates_graph_event() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();

            let sender_idx = TEST_NONPOV;
            let sender_p2p_key = operator_table.idx_to_p2p_key(&sender_idx).unwrap().clone();
            let graph_idx = GraphIdx {
                deposit: deposit_idx,
                operator: sender_idx,
            };

            let nag_request = NagRequest {
                recipient: pov_p2p_key,
                payload: NagRequestPayload::GraphNonces { graph_idx },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);

            assert_eq!(result.len(), 1, "Should create exactly one graph event");
            match &result[0] {
                SMEvent::Graph(boxed) => match boxed.as_ref() {
                    GraphEvent::NagReceived(evt) => {
                        assert!(matches!(evt.payload, NagRequestPayload::GraphNonces { .. }));
                        assert_eq!(evt.sender_operator_idx, sender_idx);
                    }
                    other => panic!("Expected graph NagReceived, got {other}"),
                },
                other => panic!("Expected Graph event, got {other:?}"),
            }
        }

        #[test]
        fn classify_graph_nag_request_not_addressed_to_pov_drops() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let non_pov_idx = TEST_NONPOV;
            let non_pov_p2p_key: P2POperatorPubKey =
                operator_table.idx_to_p2p_key(&non_pov_idx).unwrap().clone();

            let sender_idx = TEST_POV_IDX;
            let sender_p2p_key = operator_table.idx_to_p2p_key(&sender_idx).unwrap().clone();
            let graph_idx = GraphIdx {
                deposit: deposit_idx,
                operator: non_pov_idx,
            };

            let nag_request = NagRequest {
                recipient: non_pov_p2p_key, // Not addressed to POV
                payload: NagRequestPayload::GraphNonces { graph_idx },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);

            assert!(
                result.is_empty(),
                "Should drop graph nag not addressed to POV"
            );
        }

        #[test]
        fn classify_graph_nag_request_unknown_sender_drops() {
            let mut registry = test_empty_registry();
            let deposit_idx = 42u32;
            insert_deposit_with_graphs(&mut registry, deposit_idx);

            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();
            let unknown_sender_key: P2POperatorPubKey = vec![0xffu8; 32].into();
            let graph_idx = GraphIdx {
                deposit: deposit_idx,
                operator: TEST_NONPOV,
            };

            let nag_request = NagRequest {
                recipient: pov_p2p_key,
                payload: NagRequestPayload::GraphNonces { graph_idx },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&unknown_sender_key), &msg);

            assert!(
                result.is_empty(),
                "Should drop graph nag from unknown sender"
            );
        }

        fn unstaking_data_from(stake_key: StakeKey) -> UnsignedGossipsubMsg {
            UnsignedGossipsubMsg::UnstakingDataExchange {
                stake_key,
                unstaking_input: UnstakingInput {
                    stake_funds: OutPoint::null(),
                    unstaking_image: sha256::Hash::all_zeros(),
                    unstaking_operator_desc: random_p2tr_desc().into(),
                },
            }
        }

        #[test]
        fn classify_unstaking_data_accepts_only_the_stake_owner() {
            let mut registry = test_empty_registry();
            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            insert_stakes_for_all_operators(&mut registry, &operator_table);
            let stake_key_of =
                |operator_idx| StakeSMCtx::new(operator_idx, operator_table.clone()).stake_key();
            let owner_p2p_key = operator_table.idx_to_p2p_key(&TEST_NONPOV).unwrap().clone();

            let owned = classify_unsigned_gossip(
                &registry,
                &OperatorKey::Peer(&owner_p2p_key),
                &unstaking_data_from(stake_key_of(TEST_NONPOV)),
            );
            assert!(
                matches!(
                    owned.as_slice(),
                    [SMEvent::Stake(event)] if matches!(event.as_ref(), StakeEvent::StakeDataReceived(_))
                ),
                "the stake owner's data must be classified for its stake"
            );

            let foreign = classify_unsigned_gossip(
                &registry,
                &OperatorKey::Peer(&owner_p2p_key),
                &unstaking_data_from(stake_key_of(TEST_POV_IDX)),
            );
            assert!(
                foreign.is_empty(),
                "a peer must not publish stake data for another operator's stake"
            );
        }

        fn table_without(table: &OperatorTable, removed: OperatorIdx) -> OperatorTable {
            let entries = table
                .operator_idxs()
                .into_iter()
                .filter(|idx| *idx != removed)
                .map(|idx| {
                    (
                        idx,
                        table.idx_to_p2p_key(&idx).unwrap().clone(),
                        table.idx_to_btc_key(&idx).unwrap(),
                    )
                })
                .collect();
            let pov = table.pov_idx();
            OperatorTable::new(entries, move |entry| entry.0 == pov)
                .expect("successor membership retains the pov")
        }

        #[test]
        fn removed_operator_is_heard_only_for_its_historical_covenant() {
            let historical = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let successor = table_without(&historical, TEST_NONPOV);
            let mut registry = test_empty_registry();
            let mut stake_key_in = |table: &OperatorTable| {
                let (stake, _) = StakeSM::new(
                    test_stake_sm_cfg(),
                    StakeSMCtx::new(TEST_POV_IDX, table.clone()),
                    INITIAL_BLOCK_HEIGHT,
                );
                let stake_key = stake.context().stake_key();
                registry.insert_stake(stake).unwrap();
                stake_key
            };
            let historical_key = stake_key_in(&historical);
            let successor_key = stake_key_in(&successor);
            let removed_p2p_key = historical.idx_to_p2p_key(&TEST_NONPOV).unwrap().clone();
            let nag_from_removed = |stake_key| {
                classify_unsigned_gossip(
                    &registry,
                    &OperatorKey::Peer(&removed_p2p_key),
                    &UnsignedGossipsubMsg::NagRequestExchange(NagRequest {
                        recipient: historical.pov_p2p_key().clone(),
                        payload: NagRequestPayload::UnstakingData { stake_key },
                    }),
                )
            };

            assert_eq!(
                nag_from_removed(historical_key).len(),
                1,
                "a removed operator keeps its role in the historical covenant's stake"
            );
            assert!(
                nag_from_removed(successor_key).is_empty(),
                "a removed operator must not take part in the successor covenant's stake"
            );
        }

        #[test]
        fn classify_stake_nag_request_addressed_to_pov_creates_stake_event() {
            let mut registry = test_empty_registry();
            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            insert_stakes_for_all_operators(&mut registry, &operator_table);

            let operator_idx = TEST_NONPOV;
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();
            let sender_p2p_key = operator_table
                .idx_to_p2p_key(&operator_idx)
                .unwrap()
                .clone();

            let stake_key = StakeSMCtx::new(operator_idx, operator_table.clone()).stake_key();
            let nag_request = NagRequest {
                recipient: pov_p2p_key,
                payload: NagRequestPayload::UnstakingNonces { stake_key },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let result =
                classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);

            assert_eq!(result.len(), 1, "Should create exactly one stake event");
            match &result[0] {
                SMEvent::Stake(boxed) => match boxed.as_ref() {
                    StakeEvent::NagReceived(evt) => {
                        assert!(matches!(
                            evt.payload,
                            NagRequestPayload::UnstakingNonces { .. }
                        ));
                        assert_eq!(evt.sender_operator_idx, operator_idx);
                    }
                    other => panic!("Expected stake NagReceived, got {other}"),
                },
                other => panic!("Expected Stake event, got {other:?}"),
            }
        }

        #[test]
        #[should_panic(expected = "router should route nags only to existing deposit SMs")]
        fn classify_nag_request_missing_sm_panics_unreachable_via_router() {
            let registry = test_empty_registry(); // Empty registry - violates router invariant.

            let operator_table = test_operator_table(N_TEST_OPERATORS, TEST_POV_IDX);
            let pov_p2p_key: P2POperatorPubKey = operator_table.pov_p2p_key().clone();
            let sender_p2p_key = operator_table.idx_to_p2p_key(&TEST_NONPOV).unwrap().clone();

            let nag_request = NagRequest {
                recipient: pov_p2p_key,
                payload: NagRequestPayload::DepositNonce { deposit_idx: 999 },
            };

            let msg = UnsignedGossipsubMsg::NagRequestExchange(nag_request);
            let _ = classify_unsigned_gossip(&registry, &OperatorKey::Peer(&sender_p2p_key), &msg);
        }
    }
}
