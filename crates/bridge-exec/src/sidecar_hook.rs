//! The sidecar hook: the bridge's question before two of this node's own actions.
//!
//! The hook is optional: the operator turns it on with a `[sidecar]` section, and without it the
//! node acts as before. It asks before:
//!
//! - **Taking part in a deposit.** The orchestrator asks [`SidecarHook::deposit_participation`]
//!   about every deposit waiting in `Registered` after every committed batch, and applies the
//!   answer.
//! - **Paying a withdrawal assigned to this node.** A payment this node already broadcast and that
//!   is still in the mempool is re-driven without asking, so its fee bumps continue. Any other
//!   attempt is checked next to the deadline check, in order: the duty must still match the
//!   deposit's assignment ([`assignment_matches`]), and it pays only on
//!   [`FulfillmentDecision::Fulfill`] for this exact assignment (`may_pay`). An attempt that has to
//!   ask waits up to [`ANSWER_WAIT`] for the answer, so it uses an approval while it is fresh:
//!   answers live seconds to minutes, while the duty may come back only on the next buried block or
//!   retry tick. Otherwise the attempt is skipped; the state machine emits the duty again on every
//!   buried block and retry tick, so the executor checks again.
//!
//! Under safe harbour nothing is asked: registered deposits are aborted and withdrawal duties are
//! suppressed before dispatch.

use std::{fmt, time::Duration};

use bitcoin::{Amount, OutPoint};
use bitcoin_bosd::Descriptor;
use strata_bridge_primitives::{
    covenant::CovenantId,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx},
};
use strata_bridge_sm::deposit::{config::DepositSMCfg, state::DepositState};
use tracing::info;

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

/// How long one fulfillment attempt waits for the hook's answer before it skips. It covers a
/// sidecar that resolves the parties and screens them within its own time limits, plus a retry.
pub const ANSWER_WAIT: Duration = Duration::from_secs(60);

/// How often a waiting fulfillment attempt looks at the hook's answer again. Looking is a memory
/// read; the hook decides when to call the sidecar.
const ANSWER_POLL: Duration = Duration::from_millis(500);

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
/// repeated answer cannot revive a deposit that was taken back or already decided. A withdrawal
/// answer needs no wake-up: the executor asks again on the next attempt.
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

/// Whether `request` still matches the deposit's assignment: the deposit, recorded under
/// `covenant` with this node as `pov_idx`, is `Assigned` to this node with the request's deadline
/// and destination. A stale duty does not match and is dropped without paying.
pub fn assignment_matches(
    state: &DepositState,
    covenant: CovenantId,
    pov_idx: OperatorIdx,
    request: &WithdrawalFulfillmentRequest,
) -> bool {
    let DepositState::Assigned {
        assignee,
        deadline,
        recipient_desc,
        ..
    } = state
    else {
        return false;
    };
    *assignee == pov_idx
        && *assignee == request.assignee
        && *deadline == request.deadline
        && *recipient_desc == request.destination
        && covenant == request.covenant
}

/// Whether this fulfillment attempt may build and sign a payment, once the duty matches its
/// assignment.
///
/// Without a hook it may, as before. With one, it may only if the hook answers
/// [`FulfillmentDecision::Fulfill`] for exactly `request`, even when funding inputs are already
/// recorded for the deposit: that record is keyed by deposit index only and outlives the payment
/// it was made for. A payment that is already live in the mempool is re-driven before this check
/// and needs no answer. The first ask lets the hook start an evaluation; the attempt then keeps
/// looking for up to `wait` and pays on a `Fulfill`, so a fresh approval is used before it
/// expires. A `Decline`, or no answer within `wait`, skips the attempt.
pub(crate) async fn may_pay(
    hook: Option<&dyn SidecarHook>,
    request: &WithdrawalFulfillmentRequest,
    wait: Duration,
) -> bool {
    let Some(hook) = hook else {
        return true;
    };
    let deposit_idx = request.deposit_idx;
    let give_up = tokio::time::Instant::now() + wait;
    loop {
        match hook.withdrawal_fulfillment(request) {
            Some(FulfillmentDecision::Fulfill) => return true,
            Some(FulfillmentDecision::Decline) => {
                info!(%deposit_idx, "sidecar hook declined this withdrawal; skipping this attempt");
                return false;
            }
            None if tokio::time::Instant::now() >= give_up => {
                info!(
                    %deposit_idx,
                    ?wait,
                    "sidecar hook has not answered for this withdrawal; skipping this attempt"
                );
                return false;
            }
            None => tokio::time::sleep(ANSWER_POLL).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use strata_bridge_primitives::operator_table::OperatorTable;
    use strata_bridge_test_utils::bridge_fixtures::{
        TEST_POV_IDX, random_p2tr_desc, test_operator_table,
    };

    use super::*;

    /// Answers withdrawals from a fixed list keyed on the full request, records every request
    /// asked, and never decides a deposit.
    #[derive(Debug, Default)]
    struct FixedHook {
        decisions: Vec<(WithdrawalFulfillmentRequest, FulfillmentDecision)>,
        asked: Mutex<Vec<WithdrawalFulfillmentRequest>>,
    }

    impl SidecarHook for FixedHook {
        fn deposit_participation(
            &self,
            _request: &DepositParticipationRequest,
        ) -> Option<ParticipationDecision> {
            None
        }

        fn withdrawal_fulfillment(
            &self,
            request: &WithdrawalFulfillmentRequest,
        ) -> Option<FulfillmentDecision> {
            self.asked.lock().unwrap().push(request.clone());
            self.decisions
                .iter()
                .find(|(known, _)| known == request)
                .map(|(_, decision)| *decision)
        }
    }

    fn covenant() -> CovenantId {
        let table: OperatorTable = test_operator_table(3, TEST_POV_IDX);
        CovenantId::from_operator_table(&table, 100).unwrap()
    }

    fn request(deadline: BitcoinBlockHeight) -> WithdrawalFulfillmentRequest {
        WithdrawalFulfillmentRequest {
            deposit_idx: 0,
            covenant: covenant(),
            deadline,
            destination: random_p2tr_desc(),
            amount: Amount::from_sat(1_000_000),
            assignee: TEST_POV_IDX,
            operator_fee: Amount::from_sat(1_000),
        }
    }

    fn assigned(request: &WithdrawalFulfillmentRequest) -> DepositState {
        DepositState::Assigned {
            last_block_height: 200,
            assignee: request.assignee,
            deadline: request.deadline,
            recipient_desc: request.destination.clone(),
        }
    }

    #[tokio::test]
    async fn without_a_hook_every_attempt_pays() {
        assert!(may_pay(None, &request(100), Duration::ZERO).await);
    }

    /// A funding row does not stand in for an approval: every attempt that builds a payment asks.
    #[tokio::test]
    async fn every_attempt_that_builds_a_payment_asks() {
        let hook = FixedHook::default();
        assert!(!may_pay(Some(&hook), &request(100), Duration::ZERO).await);
        assert_eq!(hook.asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_attempt_pays_only_on_fulfill_for_the_exact_assignment() {
        let approved = request(100);
        let hook = FixedHook {
            decisions: vec![(approved.clone(), FulfillmentDecision::Fulfill)],
            ..Default::default()
        };
        assert!(may_pay(Some(&hook), &approved, Duration::ZERO).await);

        let reassigned = WithdrawalFulfillmentRequest {
            deadline: 200,
            ..approved.clone()
        };
        assert!(
            !may_pay(Some(&hook), &reassigned, Duration::ZERO).await,
            "an approval does not carry over to a changed assignment"
        );
        assert_eq!(*hook.asked.lock().unwrap(), vec![approved, reassigned]);
    }

    #[tokio::test]
    async fn a_decline_or_no_answer_skips_the_attempt() {
        let declined = request(100);
        let hook = FixedHook {
            decisions: vec![(declined.clone(), FulfillmentDecision::Decline)],
            ..Default::default()
        };
        assert!(!may_pay(Some(&hook), &declined, Duration::ZERO).await);
        assert!(!may_pay(Some(&hook), &request(300), Duration::ZERO).await);
    }

    /// Answers `Fulfill` from the `answer_on`-th ask on, as a hook whose call finishes while the
    /// attempt waits.
    #[derive(Debug)]
    struct LateHook {
        answer_on: usize,
        answer: FulfillmentDecision,
        asks: Mutex<usize>,
    }

    impl SidecarHook for LateHook {
        fn deposit_participation(
            &self,
            _request: &DepositParticipationRequest,
        ) -> Option<ParticipationDecision> {
            None
        }

        fn withdrawal_fulfillment(
            &self,
            _request: &WithdrawalFulfillmentRequest,
        ) -> Option<FulfillmentDecision> {
            let mut asks = self.asks.lock().unwrap();
            *asks += 1;
            (*asks >= self.answer_on).then_some(self.answer)
        }
    }

    /// The attempt that asks uses the answer once it arrives, instead of leaving it to expire
    /// before the duty's next attempt.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_waits_for_the_answer_it_asked_for() {
        let hook = LateHook {
            answer_on: 4,
            answer: FulfillmentDecision::Fulfill,
            asks: Mutex::new(0),
        };
        assert!(may_pay(Some(&hook), &request(100), ANSWER_WAIT).await);
        assert_eq!(*hook.asks.lock().unwrap(), 4);

        let never = LateHook {
            answer_on: usize::MAX,
            answer: FulfillmentDecision::Fulfill,
            asks: Mutex::new(0),
        };
        let started = tokio::time::Instant::now();
        assert!(!may_pay(Some(&never), &request(100), ANSWER_WAIT).await);
        assert!(
            started.elapsed() >= ANSWER_WAIT,
            "gives up only after the wait"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_decline_ends_the_wait_at_once() {
        let hook = LateHook {
            answer_on: 2,
            answer: FulfillmentDecision::Decline,
            asks: Mutex::new(0),
        };
        let started = tokio::time::Instant::now();
        assert!(!may_pay(Some(&hook), &request(100), ANSWER_WAIT).await);
        assert!(started.elapsed() < ANSWER_WAIT);
        assert_eq!(*hook.asks.lock().unwrap(), 2);
    }

    #[test]
    fn a_duty_matches_only_its_current_assignment_to_this_node() {
        let duty = request(1_000);
        let state = assigned(&duty);
        assert!(assignment_matches(&state, covenant(), TEST_POV_IDX, &duty));

        let moved_deadline = assigned(&request(1_001));
        assert!(!assignment_matches(
            &moved_deadline,
            covenant(),
            TEST_POV_IDX,
            &duty
        ));

        let moved_destination = assigned(&WithdrawalFulfillmentRequest {
            destination: random_p2tr_desc(),
            ..duty.clone()
        });
        assert!(!assignment_matches(
            &moved_destination,
            covenant(),
            TEST_POV_IDX,
            &duty
        ));

        let reassigned = assigned(&WithdrawalFulfillmentRequest {
            assignee: TEST_POV_IDX + 1,
            ..duty.clone()
        });
        assert!(!assignment_matches(
            &reassigned,
            covenant(),
            TEST_POV_IDX,
            &duty
        ));

        assert!(
            !assignment_matches(&state, covenant(), TEST_POV_IDX + 1, &duty),
            "a duty for another node does not match"
        );
        assert!(
            !assignment_matches(&DepositState::Aborted, covenant(), TEST_POV_IDX, &duty),
            "a deposit that left Assigned does not match"
        );
    }
}
