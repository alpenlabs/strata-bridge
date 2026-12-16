//! The sidecar hook: the bridge's question before this node's own actions.
//!
//! The hook is optional: the operator turns it on with a `[sidecar]` section, and without it the
//! node acts as before. It asks before:
//!
//! - **Taking part in a deposit.** The orchestrator asks [`SidecarHook::deposit_participation`]
//!   about every deposit waiting in `Registered` after every committed batch, and applies the
//!   answer.
//!
//! Under safe harbour nothing is asked: registered deposits are aborted.

use std::{fmt, time::Duration};

use bitcoin::{Amount, OutPoint};
use bitcoin_bosd::Descriptor;
use strata_bridge_primitives::{
    covenant::CovenantId,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx},
};
use strata_bridge_sm::deposit::config::DepositSMCfg;

/// A deposit request this node is asked to take part in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositParticipationRequest {
    /// The deposit index allocated to the request.
    pub deposit_idx: DepositIdx,
    /// The covenant the deposit was registered under.
    pub covenant: CovenantId,
    /// The deposit request output.
    pub deposit_request_outpoint: OutPoint,
    /// The amount the deposit locks in the bridge.
    pub amount: Amount,
}

/// A decision on taking part in a deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParticipationDecision {
    /// Take part: build this deposit's graphs and sign.
    Participate,
    /// Do not take part: screening failed. The deposit becomes `Skipped(ScreeningFailed)`.
    Decline,
}

/// A withdrawal this node is assigned to pay.
///
/// Built from the fulfillment duty's own fields, so a changed assignment (new deadline or
/// destination) is a different request and carries no earlier approval. Together the fields
/// identify the assignment completely, so the hook can check it against ASM before it decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalFulfillmentRequest {
    /// The deposit whose withdrawal is being paid.
    pub deposit_idx: DepositIdx,
    /// The covenant the deposit was registered under.
    pub covenant: CovenantId,
    /// The block height by which this node must pay.
    pub deadline: BitcoinBlockHeight,
    /// Where the payment goes.
    pub destination: Descriptor,
    /// The deposit amount; the user receives it minus the operator fee.
    pub amount: Amount,
    /// The operator ASM assigned the withdrawal to: this node.
    pub assignee: OperatorIdx,
    /// The operator fee this node deducts from the payment, from the deposit's configuration.
    pub operator_fee: Amount,
}

impl WithdrawalFulfillmentRequest {
    /// Builds the request for a fulfillment duty from its fields. The amount and fee come from the
    /// deposit configuration frozen in the duty.
    pub const fn new(
        deposit_idx: DepositIdx,
        covenant: CovenantId,
        assignee: OperatorIdx,
        deadline: BitcoinBlockHeight,
        destination: Descriptor,
        deposit_cfg: &DepositSMCfg,
    ) -> Self {
        Self {
            deposit_idx,
            covenant,
            deadline,
            destination,
            amount: deposit_cfg.deposit_amount(),
            assignee,
            operator_fee: deposit_cfg.operator_fee(),
        }
    }
}

/// A decision on paying a withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FulfillmentDecision {
    /// Pay this exact assignment.
    Fulfill,
    /// Do not pay. ASM reassigns the withdrawal after its deadline.
    Decline,
}

/// How often a hook asks the sidecar again while the sidecar or its screening provider is
/// unreachable. The action stays held meanwhile.
pub const SIDECAR_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// The bridge-defined question to an external service before this node's own actions.
///
/// Both methods answer from memory and must not block; they return `None` while there is no
/// decision, and the action then waits. An implementation that needs I/O starts it in the
/// background and returns `None` meanwhile. Asking again for a request it is already evaluating
/// must not start a second evaluation. While the service is unreachable, it keeps returning
/// `None` and asks again every [`SIDECAR_RETRY_INTERVAL`].
///
/// A deposit answer should wake the pipeline through the channel given to the orchestrator's
/// `Pipeline::with_sidecar_hook`; the pipeline applies it after any observation already queued.
/// A deposit decision acts only on a deposit still in `Registered` and is persisted, so a late or
/// repeated answer cannot revive a deposit that was taken back or already decided.
pub trait SidecarHook: fmt::Debug + Send + Sync {
    /// Returns the decision on taking part in `request`, or `None` if there is none yet.
    fn deposit_participation(
        &self,
        request: &DepositParticipationRequest,
    ) -> Option<ParticipationDecision>;

    /// Returns the decision on paying `request`, or `None` if there is none yet.
    fn withdrawal_fulfillment(
        &self,
        request: &WithdrawalFulfillmentRequest,
    ) -> Option<FulfillmentDecision>;
}
