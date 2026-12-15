//! Implementation of the Stake State Machine.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{
    projection::{MachineProjection, ProtocolProjection},
    signals::Signal,
    stake::{
        config::{StakeProtocolCfg, StakeSMCfg},
        context::{StakeProtocolCtx, StakeSMCtx},
        duties::StakeDuty,
        errors::{SSMError, SSMResult},
        events::{NagTickEvent, RetryTickEvent, StakeEvent},
        state::StakeState,
    },
    state_machine::{SMOutput, StateMachine},
};

/// The Stake State Machine tracks the lifecycle of the stake of a given operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeSM {
    /// The context of the state machine.
    pub context: StakeSMCtx,
    /// Configuration of this Stake State Machine instance.
    pub cfg: Arc<StakeSMCfg>,
    /// The current state.
    pub state: StakeState,
}

impl ProtocolProjection for StakeSM {
    type View<'a> = MachineProjection<StakeProtocolCtx, StakeProtocolCfg<'a>>;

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

impl StateMachine for StakeSM {
    type Config = ();
    type Duty = StakeDuty;
    type OutgoingSignal = Signal;
    type Event = StakeEvent;
    type Error = SSMError;

    fn process_event(
        &mut self,
        _cfg: Self::Config,
        event: Self::Event,
    ) -> Result<SMOutput<Self::Duty, Self::OutgoingSignal>, Self::Error> {
        let cfg = self.cfg.clone();
        match event {
            StakeEvent::StakeDataReceived(event) => self.process_stake_data(&cfg, event),
            StakeEvent::UnstakingNoncesReceived(event) => {
                self.process_unstaking_nonces_received(&cfg, event)
            }
            StakeEvent::UnstakingPartialsReceived(event) => {
                self.process_unstaking_partials_received(&cfg, event)
            }
            StakeEvent::StakeConfirmed(event) => self.process_stake_confirmed(event),
            StakeEvent::PreimageRevealed(event) => self.process_preimage_revealed(event),
            StakeEvent::UnstakingConfirmed(event) => self.process_unstaking_confirmed(event),
            StakeEvent::SlashConfirmed(event) => self.process_slash_confirmed(event),
            StakeEvent::NewBlock(event) => self.process_new_block(cfg, event),
            StakeEvent::RetryTick(RetryTickEvent) => self.process_retry_tick(&cfg),
            StakeEvent::NagTick(NagTickEvent) => self.process_nag_tick(),
            StakeEvent::NagReceived(event) => self.process_nag_received(&cfg, event),
        }
    }
}

/// The output type of the Stake State Machine.
pub type SSMOutput = SMOutput<StakeDuty, Signal>;

impl StakeSM {
    /// Creates a new [`StakeSM`] at [`StakeState::Created`].
    ///
    /// Returns an optional initial duty. If this node tracks its own stake instance,
    /// then it should publish stake data.
    pub fn new(
        cfg: Arc<StakeSMCfg>,
        context: StakeSMCtx,
        block_height: u64,
    ) -> (Self, Option<StakeDuty>) {
        let sm = Self {
            context,
            cfg,
            state: StakeState::new(block_height),
        };

        let initial_duty = (sm.context().operator_table().pov_idx() == sm.context().operator_idx())
            .then_some(StakeDuty::PublishStakeData {
                operator_idx: sm.context().operator_idx(),
                cfg: sm.cfg.clone(),
            });

        (sm, initial_duty)
    }

    /// Returns a reference to the context of the state machine.
    pub const fn context(&self) -> &StakeSMCtx {
        &self.context
    }

    /// Returns a reference to the configuration of this state machine.
    pub const fn cfg(&self) -> &Arc<StakeSMCfg> {
        &self.cfg
    }

    /// Returns a reference to the current state.
    pub const fn state(&self) -> &StakeState {
        &self.state
    }

    /// Returns a mutable reference to the current state.
    pub const fn state_mut(&mut self) -> &mut StakeState {
        &mut self.state
    }

    /// Checks that the operator index exists, otherwise returns `SSMError::Rejected`.
    pub(super) fn check_operator_idx<E>(&self, operator_idx: u32, inner_event: &E) -> SSMResult<()>
    where
        E: Clone + Into<StakeEvent>,
    {
        if self.context().operator_table().contains_idx(&operator_idx) {
            Ok(())
        } else {
            Err(SSMError::rejected(
                self.state().clone(),
                inner_event.clone().into(),
                format!("Operator index {} not in operator table", operator_idx),
            ))
        }
    }
}
