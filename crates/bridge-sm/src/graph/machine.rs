//! The Game State Machine (GSM).

use std::sync::Arc;

use bitcoin::Txid;
use musig2::secp256k1::schnorr::Signature;
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::types::BitcoinBlockHeight;
use strata_bridge_tx_graph::{
    game_graph::{DepositParams, GameConnectors, GameData, GameGraph, GameGraphError},
    musig_functor::GameFunctor,
};

use crate::{
    cross_sm_context::CrossSmContext,
    error_policy::soften_peer_event_error,
    graph::{
        config::{GraphProtocolCfg, GraphSMCfg},
        context::{GraphProtocolCtx, GraphSMCtx},
        duties::GraphDuty,
        errors::{GSMError, GSMResult},
        events::GraphEvent,
        state::GraphState,
        watchtower::watchtower_slot_for_operator,
    },
    projection::{MachineProjection, ProtocolProjection},
    signals::GraphSignal,
    state_machine::{SMOutput, StateMachine},
};

/// The State Machine that tracks the state of a deposit utxo at any given time (including the state
/// of cooperative payout process)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSM {
    /// Context associated with this Graph State Machine instance.
    pub context: GraphSMCtx,
    /// Configuration of this Graph State Machine instance.
    pub cfg: Arc<GraphSMCfg>,
    /// The current state of the Graph State Machine.
    pub state: GraphState,
}

impl ProtocolProjection for GraphSM {
    type View<'a> = MachineProjection<GraphProtocolCtx, GraphProtocolCfg<'a>>;

    fn protocol_projection(&self) -> Self::View<'_> {
        let Self {
            context,
            cfg,
            // How far the machine has progressed differs between operators.
            state: _,
        } = self;
        MachineProjection {
            context: context.protocol_projection(),
            cfg: cfg.protocol_projection(),
        }
    }
}

impl StateMachine for GraphSM {
    type Config = ();
    type Duty = GraphDuty;
    type OutgoingSignal = GraphSignal;
    type Event = GraphEvent;
    type Error = GSMError;

    fn process_event(
        &mut self,
        _cfg: Self::Config,
        event: Self::Event,
    ) -> Result<SMOutput<Self::Duty, Self::OutgoingSignal>, Self::Error> {
        let cfg = self.cfg.clone();
        match event {
            GraphEvent::GraphDataProduced(graph_data) => {
                let event = GraphEvent::GraphDataProduced(graph_data.clone());
                self.process_graph_data(cfg, graph_data)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            GraphEvent::AdaptorsVerified(adaptors) => {
                self.process_adaptors_verification(cfg, adaptors)
            }
            GraphEvent::NoncesReceived(nonces_event) => {
                let event = GraphEvent::NoncesReceived(nonces_event.clone());
                self.process_nonce_received(cfg, nonces_event)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            GraphEvent::PartialsReceived(partials_event) => {
                let event = GraphEvent::PartialsReceived(partials_event.clone());
                self.process_partial_received(cfg, partials_event)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            GraphEvent::WithdrawalAssigned(assignment) => self.process_assignment(assignment),
            GraphEvent::FulfillmentConfirmed(fulfillment) => self.process_fulfillment(fulfillment),
            GraphEvent::DepositMessage(deposit_message) => {
                self.process_deposit_signal(cfg, deposit_message)
            }
            GraphEvent::ClaimConfirmed(claim) => self.process_claim(cfg, claim),
            GraphEvent::ContestConfirmed(contest) => self.process_contest(cfg, contest),
            GraphEvent::BridgeProofConfirmed(bridge_proof) => {
                self.process_bridge_proof(cfg, bridge_proof)
            }
            GraphEvent::BridgeProofTimeoutConfirmed(timeout) => {
                self.process_bridge_proof_timeout(timeout)
            }
            GraphEvent::CounterProofConfirmed(counterproof) => {
                self.process_counterproof(cfg, counterproof)
            }
            GraphEvent::CounterProofAckConfirmed(ack) => self.process_counterproof_ack(ack),
            GraphEvent::CounterProofNackConfirmed(nack) => self.process_counterproof_nackd(nack),
            GraphEvent::StakeSpent(stake_spent) => self.process_stake_spent(stake_spent),
            GraphEvent::PayoutConfirmed(payout) => self.process_payout(payout),
            GraphEvent::PayoutConnectorSpent(connector_spent) => {
                self.process_payout_connector_spent(connector_spent)
            }
            GraphEvent::NewBlock(new_block) => self.notify_new_block(cfg, new_block),
            GraphEvent::RetryTick(_retry_tick) => self.process_retry_tick(cfg),
            GraphEvent::NagTick(_nag_tick) => self.process_nag_tick(cfg),
            GraphEvent::NagReceived(event) => {
                let sm_event = GraphEvent::NagReceived(event.clone());
                self.process_nag_received(cfg, event)
                    .map_err(|err| soften_peer_event_error(sm_event, err))
            }
        }
    }

    fn run_post_stf_hook(
        &self,
        _cfg: &Self::Config,
        cross_sm_context: &CrossSmContext,
    ) -> Vec<Self::Duty> {
        self.run_graph_post_stf_hook(&self.cfg, cross_sm_context)
    }
}

/// The output of the Graph State Machine after processing an event.
///
/// This is a type alias for [`SMOutput`] specialized to the Graph State Machine's
/// duty and signal types. This ensures that the Graph SM can only emit [`GraphDuty`]
/// duties and [`GraphSignal`] signals.
pub type GSMOutput = SMOutput<GraphDuty, GraphSignal>;

impl GraphSM {
    /// Creates a new [`GraphSM`] using the provided config, context and initial block height.
    ///
    /// The state machine starts in [`GraphState::Created`] by constructing the
    /// initial [`GraphState`] via [`GraphState::new`].
    ///
    /// The graph owner gets a [`GraphDuty::GenerateGraphData`] duty at once, unless
    /// `awaiting_participation` is set: this node has then not decided yet whether to take part in
    /// the deposit, and the duty waits for
    /// [`DepositToGraph::ParticipationAccepted`](crate::signals::DepositToGraph::ParticipationAccepted).
    pub fn new(
        cfg: Arc<GraphSMCfg>,
        context: GraphSMCtx,
        block_height: BitcoinBlockHeight,
        awaiting_participation: bool,
    ) -> (Self, Option<GraphDuty>) {
        let sm = Self {
            context,
            cfg,
            state: GraphState::new(block_height, awaiting_participation),
        };

        let duty = (sm.is_mine() && !awaiting_participation).then(|| sm.generate_graph_data_duty());

        (sm, duty)
    }

    /// Whether this node owns the graph.
    pub(crate) const fn is_mine(&self) -> bool {
        self.context().operator_table().pov_idx() == self.context().operator_idx()
    }

    /// Returns the duty with which the graph owner produces its graph data.
    pub(crate) fn generate_graph_data_duty(&self) -> GraphDuty {
        GraphDuty::GenerateGraphData {
            covenant: self.context().covenant,
            graph_idx: self.context().graph_idx(),
            deposit_outpoint: self.context().deposit_outpoint(),
            stake_outpoint: self.context().stake_outpoint(),
            unstaking_image: self.context().unstaking_image(),
            operator_table: self.context().operator_table().clone(),
            cfg: self.cfg.clone(),
        }
    }

    /// Returns a reference to the context of the Graph State Machine.
    pub const fn context(&self) -> &GraphSMCtx {
        &self.context
    }

    /// Returns a reference to the configuration of the Graph State Machine.
    pub const fn cfg(&self) -> &Arc<GraphSMCfg> {
        &self.cfg
    }

    /// Returns a reference to the current state of the Graph State Machine.
    pub const fn state(&self) -> &GraphState {
        &self.state
    }

    /// Returns a mutable reference to the current state of the Graph State Machine.
    pub const fn state_mut(&mut self) -> &mut GraphState {
        &mut self.state
    }
    /// Checks that the operator index exists, otherwise returns `GSMError::Rejected`.
    pub(super) fn check_operator_idx<E>(&self, operator_idx: u32, inner_event: &E) -> GSMResult<()>
    where
        E: Clone + Into<GraphEvent>,
    {
        if self.context().operator_table().contains_idx(&operator_idx) {
            Ok(())
        } else {
            Err(GSMError::rejected(
                self.state().clone(),
                inner_event.clone().into(),
                format!("Operator index {} not in operator table", operator_idx),
            ))
        }
    }

    /// Builds the [`GraphDuty::PublishContest`] a watchtower emits against a faulty claim, i.e.
    /// a claim confirmed without a preceding fulfillment.
    ///
    /// Must only be called when the PoV operator is not the graph owner.
    pub(super) fn publish_contest_duty(
        &self,
        cfg: &GraphSMCfg,
        graph_data: &DepositParams,
        signatures: &[Signature],
    ) -> GraphDuty {
        let (game_graph, sigs) = unpack_game(cfg, self.context(), graph_data, signatures);
        let watchtower_index = watchtower_slot_for_operator(
            self.context().operator_table(),
            self.context().operator_idx(),
            self.context().operator_table().pov_idx(),
        )
        .expect("non-owner POV must map to a watchtower slot");

        GraphDuty::PublishContest {
            contest_tx: game_graph.contest,
            n_of_n_signature: sigs.watchtowers[watchtower_index].contest[0],
            watchtower_index: watchtower_index as u32,
        }
    }

    /// Builds the [`GraphDuty::PotentialCounterProof`] a watchtower emits for an observed
    /// bridge proof.
    ///
    /// The GSM emits this for every observed proof without inspecting it: verification needs
    /// network access (ASM state, heavier-chain checks) that the GSM doesn't have, so the
    /// executor verifies the proof and decides whether a counterproof actually goes on chain.
    pub(super) fn potential_counterproof_duty(
        &self,
        cfg: &Arc<GraphSMCfg>,
        graph_data: &DepositParams,
        signatures: &[Signature],
        last_block_height: BitcoinBlockHeight,
        bridge_proof_txid: Txid,
        event: GraphEvent,
    ) -> GSMResult<GraphDuty> {
        let (game_graph, sigs) = unpack_game(cfg, self.context(), graph_data, signatures);
        let watchtower_idx = watchtower_slot_for_operator(
            self.context().operator_table(),
            self.context().operator_idx(),
            self.context().operator_table().pov_idx(),
        )
        .expect("watchtower slot must exist for non-pov operator");

        let counterproof_tx = game_graph
            .counterproofs
            .get(watchtower_idx)
            .ok_or_else(|| {
                GSMError::rejected(
                    self.state().clone(),
                    event,
                    format!("missing counterproof graph for watchtower {watchtower_idx}"),
                )
            })?
            .counterproof
            .clone();

        Ok(GraphDuty::PotentialCounterProof {
            graph_idx: self.context().graph_idx(),
            last_block_height,
            game_index: graph_data.game_index,
            counterproof_tx,
            n_of_n_signature: sigs.watchtowers[watchtower_idx].counterproof[0],
            bridge_proof_txid,
            operator_table: self.context().operator_table().clone(),
            cfg: cfg.clone(),
        })
    }
}

/// The owner's [`GraphDuty::GenerateAndPublishBridgeProof`], anchored at `anchor_height`.
pub(super) fn bridge_proof_duty(
    ctx: &GraphSMCtx,
    cfg: &GraphSMCfg,
    graph_data: &DepositParams,
    contest_txid: Txid,
    anchor_height: BitcoinBlockHeight,
) -> GraphDuty {
    let connectors = regenerate_game_connectors(cfg, ctx, graph_data);

    GraphDuty::GenerateAndPublishBridgeProof {
        graph_idx: ctx.graph_idx(),
        anchor_height,
        contest_txid,
        game_index: graph_data.game_index,
        contest_proof_connector: connectors.contest_proof,
        operator_pubkey: ctx.owner_btc_x_only_key(),
    }
}

/// Generates the [`GameGraph`] from the [`GraphSM`] config and deposit params.
///
/// # Errors
///
/// This function fails if the graph cannot be constructed from the given parameters.
pub fn generate_game_graph(
    cfg: &GraphSMCfg,
    ctx: &GraphSMCtx,
    deposit_params: &DepositParams,
) -> Result<GameGraph, GameGraphError> {
    let setup_params = ctx.generate_setup_params(cfg, deposit_params);
    let protocol_params = cfg.game_graph_params;
    let graph_data = GameData {
        protocol: protocol_params,
        setup: setup_params,
        deposit: deposit_params.clone(),
    };

    let (game_graph, _) = GameGraph::new(graph_data)?;
    Ok(game_graph)
}

/// Regenerates the [`GameGraph`] from graph data that is held in a [`GraphState`].
///
/// # Panics
///
/// This function panics if the graph cannot be constructed. The state machine only stores graph
/// data after [`generate_game_graph`] has succeeded on it for the same config and context.
pub(crate) fn regenerate_game_graph(
    cfg: &GraphSMCfg,
    ctx: &GraphSMCtx,
    graph_data: &DepositParams,
) -> GameGraph {
    generate_game_graph(cfg, ctx, graph_data).expect("stored graph data yields a valid game graph")
}

/// Regenerates the [`GameConnectors`] from graph data that is held in a [`GraphState`].
///
/// # Panics
///
/// This function panics under the same condition as [`regenerate_game_graph`].
pub(crate) fn regenerate_game_connectors(
    cfg: &GraphSMCfg,
    ctx: &GraphSMCtx,
    graph_data: &DepositParams,
) -> GameConnectors {
    let setup_params = ctx.generate_setup_params(cfg, graph_data);
    GameConnectors::new(graph_data.game_index, &cfg.game_graph_params, &setup_params)
        .expect("stored graph data yields valid game connectors")
}

/// Generates the [`GameGraph`] and unpacks the corresponding [`GameFunctor`] signatures.
///
/// This is a convenience wrapper that combines [`regenerate_game_graph`] with
/// [`GameFunctor::unpack`] to avoid repeating the same two-step pattern across
/// multiple state transition handlers.
///
/// # Panics
///
/// This function panics under the same condition as [`regenerate_game_graph`], or if the number
/// of signatures is inconsistent with the number of watchtowers.
pub(crate) fn unpack_game(
    cfg: &GraphSMCfg,
    ctx: &GraphSMCtx,
    deposit_params: &DepositParams,
    signatures: &[Signature],
) -> (GameGraph, GameFunctor<Signature>) {
    let game_graph = regenerate_game_graph(cfg, ctx, deposit_params);
    let sigs = GameFunctor::unpack(signatures.to_vec(), ctx.watchtower_pubkeys().len())
        .expect("Number of signatures is consistent with number of watchtowers");
    (game_graph, sigs)
}
