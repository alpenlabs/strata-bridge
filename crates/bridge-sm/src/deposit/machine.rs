//! The Deposit State Machine (DSM).
//!
//! Responsible for driving deposit progress by reacting to events and
//! producing the required duties and signals.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use bitcoin::{Amount, OutPoint, XOnlyPublicKey, relative};
use musig2::PartialSignature;
use serde::{Deserialize, Serialize};
use strata_bridge_connectors::{n_of_n::NOfNConnector, prelude::DepositRequestConnector};
use strata_bridge_primitives::{
    covenant::CovenantId,
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, OperatorIdx},
};
use strata_bridge_tx_graph::transactions::prelude::{DepositData, DepositTx};

use crate::{
    deposit::{
        config::{DepositProtocolCfg, DepositSMCfg},
        context::{DepositProtocolCtx, DepositSMCtx},
        duties::DepositDuty,
        errors::{DSMError, DSMResult},
        events::DepositEvent,
        state::{DepositState, SkipReason},
    },
    error_policy::soften_peer_event_error,
    projection::{MachineProjection, ProtocolProjection},
    signals::DepositSignal,
    state_machine::{SMOutput, StateMachine},
};

/// The State Machine that tracks the state of a deposit utxo at any given time (including the state
/// of cooperative payout process)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositSM {
    /// Context associated with this Deposit State Machine instance.
    pub context: DepositSMCtx,
    /// Configuration of this Deposit State Machine instance.
    pub cfg: Arc<DepositSMCfg>,
    /// The current state of the Deposit State Machine.
    pub state: DepositState,
}

impl ProtocolProjection for DepositSM {
    type View<'a> = MachineProjection<DepositProtocolCtx, DepositProtocolCfg>;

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

impl StateMachine for DepositSM {
    /// The node's current cooperative payout timeout, in blocks.
    type Config = u64;
    type Duty = DepositDuty;
    type OutgoingSignal = DepositSignal;
    type Event = DepositEvent;
    type Error = DSMError;

    fn process_event(
        &mut self,
        live_payout_timeout: Self::Config,
        event: Self::Event,
    ) -> Result<SMOutput<Self::Duty, Self::OutgoingSignal>, Self::Error> {
        let cfg = self.cfg.clone();
        match event {
            DepositEvent::UserTakeBack(takeback) => self.process_drt_takeback(takeback),
            DepositEvent::GraphMessage(graph_msg) => self.process_graph_available(graph_msg),
            DepositEvent::NonceReceived(nonce_event) => {
                let event = DepositEvent::NonceReceived(nonce_event.clone());
                self.process_nonce_received(nonce_event)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::PartialReceived(partial_event) => {
                let event = DepositEvent::PartialReceived(partial_event.clone());
                self.process_partial_received(partial_event)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::DepositConfirmed(confirmed) => self.process_deposit_confirmed(confirmed),
            DepositEvent::WithdrawalAssigned(assignment) => {
                self.process_assignment(cfg, assignment)
            }
            DepositEvent::FulfillmentConfirmed(fulfillment) => {
                self.process_fulfillment(cfg, live_payout_timeout, fulfillment)
            }
            DepositEvent::PayoutDescriptorReceived(descriptor) => {
                let event = DepositEvent::PayoutDescriptorReceived(descriptor.clone());
                self.process_payout_descriptor_received(cfg, descriptor)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::PayoutNonceReceived(payout_nonce) => {
                let event = DepositEvent::PayoutNonceReceived(payout_nonce.clone());
                self.process_payout_nonce_received(payout_nonce)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::PayoutPartialReceived(payout_partial) => {
                let event = DepositEvent::PayoutPartialReceived(payout_partial.clone());
                self.process_payout_partial_received(payout_partial)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::PayoutConfirmed(payout_confirmed) => {
                self.process_payout_confirmed(&payout_confirmed)
            }
            DepositEvent::SafeHarbourAbort(abort) => self.process_safe_harbour_abort(abort),
            DepositEvent::SweepRequested(sweep_request) => {
                self.process_sweep_request(cfg, sweep_request)
            }
            DepositEvent::SweepNonceReceived(sweep_nonce) => {
                let event = DepositEvent::SweepNonceReceived(sweep_nonce.clone());
                self.process_sweep_nonce_received(sweep_nonce)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::SweepPartialReceived(sweep_partial) => {
                let event = DepositEvent::SweepPartialReceived(sweep_partial.clone());
                self.process_sweep_partial_received(sweep_partial)
                    .map_err(|err| soften_peer_event_error(event, err))
            }
            DepositEvent::NewBlock(new_block) => {
                self.process_new_block(live_payout_timeout, new_block)
            }
            DepositEvent::RetryTick(_) => self.process_retry_tick(cfg, live_payout_timeout),
            DepositEvent::NagTick(_) => self.process_nag_tick(cfg),
            DepositEvent::NagReceived(event) => {
                let sm_event = DepositEvent::NagReceived(event.clone());
                self.process_nag_received(event)
                    .map_err(|err| soften_peer_event_error(sm_event, err))
            }
            DepositEvent::ParticipationDecided(decision) => {
                self.process_participation_decided(decision)
            }
            DepositEvent::FulfillmentDecided(decision) => {
                self.process_fulfillment_decision(cfg, decision)
            }
        }
    }
}

/// The output of the Deposit State Machine after processing an event.
///
/// This is a type alias for [`SMOutput`] specialized to the Deposit State Machine's
/// duty and signal types. This ensures that the Deposit SM can only emit [`DepositDuty`]
/// duties and [`DepositSignal`] signals.
pub type DSMOutput = SMOutput<DepositDuty, DepositSignal>;

/// Returns whether every operator other than the assignee has supplied its payout partial.
pub(crate) fn has_all_payout_partials(
    operator_idxs: &BTreeSet<OperatorIdx>,
    assignee: OperatorIdx,
    payout_partials: &BTreeMap<OperatorIdx, PartialSignature>,
) -> bool {
    operator_idxs
        .iter()
        .filter(|&&idx| idx != assignee)
        .all(|idx| payout_partials.contains_key(idx))
}

impl DepositSM {
    /// Creates a new [`DepositSM`] in [`DepositState::Registered`] using the provided configuration
    /// and deposit data. `operator_table` must be the membership of `covenant`.
    ///
    /// A node under its deposit cap then calls [`DepositSM::into_admitted`], and a node at its cap
    /// [`DepositSM::into_skipped`].
    pub fn new(
        bridge_cfg: Arc<DepositSMCfg>,
        covenant: CovenantId,
        operator_table: OperatorTable,
        deposit_data: DepositData,
        depositor_pubkey: XOnlyPublicKey,
        drt_output_amount: Amount,
        block_height: BitcoinBlockHeight,
    ) -> Self {
        let network = bridge_cfg.network();
        let deposit_amount = bridge_cfg.deposit_amount();
        let deposit_time_lock = relative::Height::from_height(bridge_cfg.recovery_delay);
        let n_of_n_pubkey = operator_table.aggregated_btc_key().x_only_public_key().0;

        let deposit_request_connetor = DepositRequestConnector::new(
            bridge_cfg.network,
            n_of_n_pubkey,
            depositor_pubkey,
            deposit_time_lock,
            drt_output_amount,
        );
        let non_connector = NOfNConnector::new(network, n_of_n_pubkey, deposit_amount);

        let deposit_idx = deposit_data.deposit_idx;
        let deposit_request_outpoint = deposit_data.deposit_request_outpoint;
        let deposit_tx = DepositTx::new(deposit_data, non_connector, deposit_request_connetor);

        let deposit_outpoint =
            OutPoint::new(deposit_tx.as_ref().compute_txid(), DepositTx::DEPOSIT_VOUT);
        let context = DepositSMCtx {
            covenant,
            deposit_idx,
            deposit_request_outpoint,
            deposit_outpoint,
            operator_table,
        };

        DepositSM {
            context,
            cfg: bridge_cfg,
            state: DepositState::new(deposit_tx, block_height),
        }
    }

    /// Admits this deposit request, which is under the node's deposit cap, and returns its initial
    /// duty, if any.
    ///
    /// If `awaiting_participation` is set, the deposit stays in [`DepositState::Registered`] until
    /// a [`DepositEvent::ParticipationDecided`] arrives, and the duty asks for that decision.
    /// Otherwise this node takes part in every deposit, and the deposit moves to
    /// [`DepositState::Accepted`] at once.
    ///
    /// Meant for a machine fresh out of [`DepositSM::new`]. A machine in any state other than
    /// [`DepositState::Registered`] is returned unchanged and without a duty.
    pub fn into_admitted(self, awaiting_participation: bool) -> (Self, Option<DepositDuty>) {
        match self.state {
            DepositState::Registered { .. } if awaiting_participation => {
                let request = self.participation_request();
                (self, Some(request))
            }
            DepositState::Registered {
                deposit_transaction,
                last_block_height,
            } => {
                let state = DepositState::accepted(deposit_transaction, last_block_height);
                (DepositSM { state, ..self }, None)
            }
            state => (DepositSM { state, ..self }, None),
        }
    }

    /// The duty that asks whether this node takes part in the deposit, for a deposit in
    /// [`DepositState::Registered`].
    pub(crate) fn participation_request(&self) -> DepositDuty {
        DepositDuty::RequestParticipation {
            deposit_idx: self.context().deposit_idx(),
            covenant: self.context().covenant(),
            deposit_request_outpoint: self.context().deposit_request_outpoint(),
            // The deposit's own configuration, which fixed its amount at registration.
            amount: self.cfg().deposit_amount(),
        }
    }

    /// Skips this deposit request because the node's deposit cap is reached.
    ///
    /// Meant for a machine fresh out of [`DepositSM::new`]: the context is kept, so the deposit
    /// index and outpoints still match every other operator's, but the state becomes
    /// [`DepositState::Skipped`]`(`[`SkipReason::CapReached`]`)` and nothing is ever signed or
    /// emitted for it.
    pub fn into_skipped(self) -> Self {
        debug_assert!(
            matches!(self.state, DepositState::Registered { .. }),
            "only a freshly created deposit request can be skipped"
        );
        DepositSM {
            state: DepositState::Skipped(SkipReason::CapReached),
            ..self
        }
    }

    /// Returns a reference to the Deposit State Machine params.
    pub const fn context(&self) -> &DepositSMCtx {
        &self.context
    }

    /// Returns a reference to the configuration of the Deposit State Machine.
    pub const fn cfg(&self) -> &Arc<DepositSMCfg> {
        &self.cfg
    }

    /// Returns a reference to the current state of the Deposit State Machine.
    pub const fn state(&self) -> &DepositState {
        &self.state
    }

    /// Returns a mutable reference to the current state of the Deposit State Machine.
    pub const fn state_mut(&mut self) -> &mut DepositState {
        &mut self.state
    }
    /// Checks that the operator index exists, otherwise returns `DSMError::Rejected`.
    pub(super) fn check_operator_idx<E>(&self, operator_idx: u32, inner_event: &E) -> DSMResult<()>
    where
        E: Clone + Into<DepositEvent>,
    {
        if self.context().operator_table().contains_idx(&operator_idx) {
            Ok(())
        } else {
            Err(DSMError::rejected(
                self.state().clone(),
                inner_event.clone().into(),
                format!("Operator index {} not in operator table", operator_idx),
            ))
        }
    }
}
