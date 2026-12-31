//! This component multiplexes multiple event streams into a single unified stream that can be
//! consumed downstream decoupling the event reception logic from the event processing logic.

use std::collections::VecDeque;

use btc_tracker::event::{BlockEvent, BlockStatus};
use futures::StreamExt;
use rkyv::rancor;
use strata_asm_bridge_types::SafeHarborAddress;
use strata_asm_proto_bridge::AssignmentEntry;
use strata_bridge_asm_events::event::AsmState;
use strata_bridge_exec::sidecar_hook::ParticipationAnswer;
use strata_bridge_p2p_service::message_handler::OuroborosMessage;
use strata_bridge_p2p_types::GossipsubMsg;
use strata_bridge_primitives::subscription::Subscription;
use strata_bridge_sm::deposit::events::FulfillmentDecidedEvent;
use strata_mosaic_client_api::MosaicEvent;
use strata_p2p::{
    events::GossipEvent,
    swarm::handle::{GossipHandle, ReqRespHandle},
};
use tracing::warn;

use crate::observability;

// NOTE: (@Rajil1213) the following use full `tokio` paths for disambiguation with `std` types.

/// All possible events that the orchestrator can receive.
#[derive(Debug)]
pub enum UnifiedEvent {
    /// Priority 0: Self-published gossip messages for consistent state.
    OuroborosMessage(OuroborosMessage),
    /// Priority 1: Graceful shutdown request.
    Shutdown,
    /// Priority 2: Buried bitcoin blocks from ZMQ.
    Block(BlockEvent),
    /// Priority 3: Assignment entries identified by the ASM runner.
    Assignment(Vec<AssignmentEntry>),
    /// Priority 3b: Per-block safe-harbour state from the ASM bridge subprotocol.
    SafeHarbour(SafeHarbourEvent),
    /// Priority 4a: Gossip messages received from peers.
    GossipMessage(GossipsubMsg),
    /// Priority 4b: Adaptor verified event from mosaic.
    MosaicEvent(MosaicEvent),
    /// Priority 4c: A decision on whether this node takes part in a deposit.
    ParticipationDecided(ParticipationAnswer),
    /// Priority 4d: A decision on whether this node pays a withdrawal assigned to it.
    FulfillmentDecided(FulfillmentDecidedEvent),
    /// Priority 5a: Periodic tick for nagging peers for missing messages.
    NagTick,
    /// Priority 5b: Periodic tick for retrying failed duties.
    RetryTick,
}

/// Per-block safe-harbour state from the ASM bridge subprotocol.
///
/// Not deposit-scoped, so it is handled by the pipeline/registry directly rather than routed
/// to specific state machines. Emitted for every buried block that carries a safe-harbour
/// snapshot; the registry latch acts only on `activated: true` and is idempotent.
#[derive(Debug, Clone)]
pub struct SafeHarbourEvent {
    /// Whether the ASM reports the safe harbour as activated.
    pub activated: bool,
    /// The frozen destination address; `Some` iff `activated`.
    pub address: Option<SafeHarborAddress>,
}

/// A wrapper for holding all the input pins of the bridge and multiplexing them into a single
/// stream of [`UnifiedEvent`]'s that can be consumed by the state machines.
#[derive(Debug)]
pub struct EventsMux {
    /// Ouroboros channel for gossip messages.
    pub ouroboros_msg_rx: tokio::sync::mpsc::UnboundedReceiver<OuroborosMessage>,

    /// Shutdown signal receiver.
    pub shutdown_rx: Option<tokio::sync::oneshot::Receiver<()>>,

    /// Bitcoin block event stream.
    pub block_sub: Subscription<BlockEvent>,

    /// ASM state stream (assignments + safe harbour) from the ASM runner.
    pub asm_state_sub: Subscription<AsmState>,

    /// P2P handle for gossipsub messages.
    pub gossip_handle: GossipHandle,

    /// P2P channel for receiving requests from peers.
    pub req_resp_handle: ReqRespHandle,

    /// Mosaic event stream.
    pub mosaic_event_sub: Subscription<MosaicEvent>,

    /// Decisions on whether this node takes part in a deposit, published as local events.
    pub participation_rx: tokio::sync::mpsc::UnboundedReceiver<ParticipationAnswer>,

    /// Decisions on whether this node pays a withdrawal assigned to it, published as local events.
    pub fulfillment_rx: tokio::sync::mpsc::UnboundedReceiver<FulfillmentDecidedEvent>,

    /// Timer for nagging peers about missing messages.
    pub nag_tick: tokio::time::Interval,

    /// Timer for retrying failed duties.
    pub retry_tick: tokio::time::Interval,

    /// Buffer for events decomposed from an `AsmState` snapshot but not yet delivered.
    /// Initialize empty.
    pub pending_asm_events: VecDeque<UnifiedEvent>,
}

impl EventsMux {
    /// Get the next available event, respecting the priority ordering.
    pub async fn next(&mut self) -> UnifiedEvent {
        // A closed gossip channel idles that branch until another branch fires, so the loop doesn't
        // spin on it.
        let mut gossip_idle = false;
        loop {
            let gossip_armed = !std::mem::take(&mut gossip_idle);
            tokio::select! {
                biased; // follow the same order as written below.

                // First, we prioritize the ouroboros channel since processing our own message is
                // necessary for having consistent state.
                Some(msg) = self.ouroboros_msg_rx.recv() => return UnifiedEvent::OuroborosMessage(msg),

                // Only now, we handle shutdown signals
                // so that we don't shutdown before our own messages and requests are processed.
                Ok(()) = async {
                    match self.shutdown_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await, // If we've already processed a shutdown, we should never receive another one, so we can just await forever.
                    }
                } => {
                    self.shutdown_rx = None; // Ensure we only process shutdown once.
                    return UnifiedEvent::Shutdown;
                }

                // Now, we handle external event streams starting with buried bitcoin blocks.
                Some(block_event) = self.block_sub.next() => {
                    observability::record_block_backlog(self.block_sub.backlog());
                    // skip unburied blocks
                    if block_event.status == BlockStatus::Buried {
                        return UnifiedEvent::Block(block_event);
                    }
                    // If the block is not buried, we ignore it and continue polling.
                }

                // Next, we drain events buffered from a previously-decomposed `AsmState` snapshot,
                // so they never preempt the branches above but still precede new ASM state.
                Some(event) = async { self.pending_asm_events.pop_front() } => return event,

                // Next, we handle ASM state (assignments + safe harbour) from the ASM runner, which
                // is also derived from bitcoin. A single snapshot decomposes into a safe-harbour
                // event (returned first, so the latch is set before assignment-driven work) and an
                // assignment event (buffered in `pending_asm_events`).
                Some(state) = self.asm_state_sub.next() => {
                    self.pending_asm_events.extend(asm_state_events(state));
                    // `asm_state_events` always yields at least the assignment event.
                    return self.pending_asm_events.pop_front().expect("asm_state_events yields >= 1 event");
                }

                // Then, we handle gossip messages received from peers.
                event = self.gossip_handle.next_event(), if gossip_armed => match event {
                    Ok(GossipEvent::ReceivedMessage(raw_msg)) => {
                        let Some(msg) = decode_gossip_message(&raw_msg) else {
                            continue;
                        };

                        observability::record_gossip_received(msg.unsigned.kind());
                        return UnifiedEvent::GossipMessage(msg);
                    }
                    // The next receive resumes at the oldest message still buffered.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        observability::record_gossip_lagged(skipped);
                        warn!(skipped, "gossip receiver lagged, oldest messages were dropped");
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        gossip_idle = true;
                        continue;
                    }
                },

                Some(evt) = self.mosaic_event_sub.next() => return UnifiedEvent::MosaicEvent(evt),

                // Next, this node's own decisions: whether it takes part in a deposit, and whether
                // it pays a withdrawal. They only gate its own actions, so they follow every
                // observation: a takeback, a reassignment or a safe-harbour update already queued
                // lands first. They precede the periodic ticks, which can be an hour apart.
                Some(answer) = self.participation_rx.recv() => return UnifiedEvent::ParticipationDecided(answer),
                Some(decision) = self.fulfillment_rx.recv() => return UnifiedEvent::FulfillmentDecided(decision),

                // Then, we handle the periodic nag tick for nagging peers about missing messages.
                // We do this toward the last because it's less urgent and prevents flooding the network
                // with requests that might be fulfilled by simply waiting some more.
                nag_instant = self.nag_tick.tick() => {
                    observability::record_tick_lateness("nag", nag_instant.elapsed());
                    return UnifiedEvent::NagTick;
                }

                // Lastly, we retry failed duties as most duties have enough timeouts and very loose
                // deadlines (in the order of days).
                retry_instant = self.retry_tick.tick() => {
                    observability::record_tick_lateness("retry", retry_instant.elapsed());
                    return UnifiedEvent::RetryTick;
                }
            }
        }
    }
}

/// Decomposes an [`AsmState`] snapshot into the ordered [`UnifiedEvent`]s it carries.
///
/// The safe-harbour event (present iff the ASM returned a safe-harbour snapshot) is ordered before
/// the assignment event so the registry latch is set before any assignment-driven work for the
/// same block. The assignment event is always emitted.
fn asm_state_events(state: AsmState) -> VecDeque<UnifiedEvent> {
    let mut events = VecDeque::with_capacity(2);
    if let Some(safe_harbour) = state.safe_harbour {
        events.push_back(UnifiedEvent::SafeHarbour(SafeHarbourEvent {
            activated: safe_harbour.is_activated(),
            address: safe_harbour.active_address().cloned(),
        }));
    }
    events.push_back(UnifiedEvent::Assignment(state.assignments));
    events
}

fn decode_gossip_message(raw_msg: &[u8]) -> Option<GossipsubMsg> {
    let Ok(msg) = rkyv::from_bytes::<GossipsubMsg, rancor::Error>(raw_msg) else {
        warn!("received invalid gossip message from peer");
        return None;
    };

    if !msg.verify() {
        warn!(peer = %msg.key, "received gossip message with invalid signature from peer");
        return None;
    }

    Some(msg)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use bitcoin::hashes::Hash;
    use libp2p_identity::ed25519::Keypair;
    use rkyv::{rancor::Error, to_bytes};
    use strata_asm_bridge_types::{SafeHarbor, SafeHarborAddress};
    use strata_bridge_exec::sidecar_hook::ParticipationDecision;
    use strata_bridge_p2p_service::{Configuration, bootstrap};
    use strata_bridge_p2p_types::{PayoutDescriptor, UnsignedGossipsubMsg};
    use strata_bridge_test_utils::bitcoin::generate_block_with_height;
    use tokio::{
        sync::mpsc,
        time::{Instant, interval_at},
    };

    use super::*;

    /// This node's decisions only gate its own actions. A takeback in a queued block, a queued
    /// reassignment or a queued safe-harbour activation is therefore handled first, and a due tick
    /// last.
    #[tokio::test]
    async fn local_decisions_follow_queued_observations_and_precede_the_ticks() {
        let p2p = bootstrap(&Configuration {
            keypair: Keypair::generate(),
            idle_connection_timeout: None,
            listening_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("valid address"),
            allowlist: Vec::new(),
            peer_addresses: BTreeMap::new(),
            signers_allowlist: Vec::new(),
            num_threads: None,
            dial_timeout: None,
            general_timeout: None,
            connection_check_interval: None,
            gossipsub_mesh_n: None,
            gossipsub_mesh_n_low: None,
            gossipsub_mesh_n_high: None,
            gossipsub_scoring_preset: None,
            gossipsub_heartbeat_initial_delay: None,
            gossipsub_publish_queue_duration: None,
            gossipsub_forward_queue_duration: None,
            peer_reconnect_interval: None,
            rate_limit_message_cost: None,
            rate_limit_mute_threshold: None,
            rate_limit_recovery_per_sec: None,
            rate_limit_mute_duration: None,
            gossip_event_buffer_size: None,
            gossip_command_buffer_size: None,
        })
        .await
        .expect("a node without peers starts");
        let (_ouroboros_tx, ouroboros_msg_rx) = mpsc::unbounded_channel();
        let (block_tx, block_rx) = mpsc::unbounded_channel();
        let (asm_tx, asm_rx) = mpsc::unbounded_channel();
        let (_mosaic_tx, mosaic_rx) = mpsc::unbounded_channel();
        let (participation_tx, participation_rx) = mpsc::unbounded_channel();
        let (fulfillment_tx, fulfillment_rx) = mpsc::unbounded_channel();
        let hour = Duration::from_secs(3600);
        let mut mux = EventsMux {
            ouroboros_msg_rx,
            shutdown_rx: None,
            block_sub: Subscription::from_receiver(block_rx),
            asm_state_sub: Subscription::from_receiver(asm_rx),
            gossip_handle: p2p.gossip_handle,
            req_resp_handle: p2p.req_resp_handle,
            mosaic_event_sub: Subscription::from_receiver(mosaic_rx),
            participation_rx,
            fulfillment_rx,
            nag_tick: interval_at(Instant::now(), hour),
            retry_tick: interval_at(Instant::now(), hour),
            pending_asm_events: VecDeque::new(),
        };

        let answer = ParticipationAnswer {
            deposit_idx: 0,
            decision: ParticipationDecision::Participate,
        };
        participation_tx.send(answer).unwrap();
        let fulfillment = FulfillmentDecidedEvent::Approved {
            deposit_idx: 1,
            assignee: 0,
        };
        fulfillment_tx.send(fulfillment).unwrap();
        let mut safe_harbour = SafeHarbor::new(safe_harbour_address());
        safe_harbour.set_activated(true);
        asm_tx
            .send(AsmState {
                block_hash: bitcoin::BlockHash::all_zeros(),
                assignments: Vec::new(),
                safe_harbour: Some(safe_harbour),
            })
            .unwrap();
        block_tx
            .send(BlockEvent {
                block: generate_block_with_height(100),
                status: BlockStatus::Buried,
            })
            .unwrap();

        assert!(matches!(mux.next().await, UnifiedEvent::Block(_)));
        assert!(matches!(mux.next().await, UnifiedEvent::SafeHarbour(_)));
        assert!(matches!(mux.next().await, UnifiedEvent::Assignment(_)));
        assert!(matches!(
            mux.next().await,
            UnifiedEvent::ParticipationDecided(decided) if decided == answer
        ));
        assert!(matches!(
            mux.next().await,
            UnifiedEvent::FulfillmentDecided(decided) if decided == fulfillment
        ));
        assert!(matches!(mux.next().await, UnifiedEvent::NagTick));
        assert!(matches!(mux.next().await, UnifiedEvent::RetryTick));

        p2p.cancel.cancel();
    }

    #[test]
    fn decode_gossip_message_rejects_invalid_inner_signature() {
        let keypair = Keypair::generate();
        let unsigned = UnsignedGossipsubMsg::PayoutDescriptorExchange {
            deposit_idx: 7,
            operator_idx: 3,
            operator_desc: PayoutDescriptor::new(vec![0xDE, 0xAD]),
        };
        let mut signed = unsigned.sign_ed25519(&keypair);
        signed.signature[0] ^= 0x01; // mess with the signature to make it invalid

        let raw_msg = to_bytes::<Error>(&signed).expect("serialize gossip message");

        assert!(
            decode_gossip_message(raw_msg.as_ref()).is_none(),
            "invalid inner signatures should be rejected before classification"
        );
    }

    fn safe_harbour_address() -> SafeHarborAddress {
        let descriptor = bitcoin_bosd::Descriptor::new_p2tr(&[2u8; 32]).expect("valid x-only key");
        SafeHarborAddress::try_from(descriptor).expect("p2tr accepted")
    }

    #[test]
    fn asm_state_events_orders_active_safe_harbour_before_assignment() {
        let address = safe_harbour_address();
        let mut safe_harbour = SafeHarbor::new(address.clone());
        safe_harbour.set_activated(true);

        let events = asm_state_events(AsmState {
            block_hash: bitcoin::BlockHash::all_zeros(),
            assignments: Vec::new(),
            safe_harbour: Some(safe_harbour),
        });

        let mut events = events.into_iter();
        assert!(matches!(
            events.next(),
            Some(UnifiedEvent::SafeHarbour(SafeHarbourEvent { activated: true, address: Some(a) })) if a == address
        ));
        assert!(matches!(events.next(), Some(UnifiedEvent::Assignment(_))));
        assert!(events.next().is_none());
    }

    #[test]
    fn asm_state_events_inactive_safe_harbour_carries_no_address() {
        let safe_harbour = SafeHarbor::new(safe_harbour_address()); // deactivated by default

        let events = asm_state_events(AsmState {
            block_hash: bitcoin::BlockHash::all_zeros(),
            assignments: Vec::new(),
            safe_harbour: Some(safe_harbour),
        });

        let mut events = events.into_iter();
        assert!(matches!(
            events.next(),
            Some(UnifiedEvent::SafeHarbour(SafeHarbourEvent {
                activated: false,
                address: None
            }))
        ));
        assert!(matches!(events.next(), Some(UnifiedEvent::Assignment(_))));
        assert!(events.next().is_none());
    }

    #[test]
    fn asm_state_events_without_safe_harbour_yields_only_assignment() {
        let events = asm_state_events(AsmState {
            block_hash: bitcoin::BlockHash::all_zeros(),
            assignments: Vec::new(),
            safe_harbour: None,
        });

        let mut events = events.into_iter();
        assert!(matches!(events.next(), Some(UnifiedEvent::Assignment(_))));
        assert!(events.next().is_none());
    }
}
