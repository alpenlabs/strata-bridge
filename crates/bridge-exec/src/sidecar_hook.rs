//! The sidecar hook: the bridge's question before this node's own actions.
//!
//! The hook is optional: the operator turns it on with a `[sidecar]` section, and without it the
//! node acts as before. It asks before:
//!
//! - **Taking part in a deposit.** The deposit state machine emits a duty for a deposit waiting in
//!   `Registered`. The executor of that duty asks [`SidecarHook::deposit_participation`], waits up
//!   to [`ANSWER_WAIT`], and publishes the decision as a local event ([`ParticipationAnswer`]). The
//!   state machine does not depend on who produced that event. Without an answer nothing is
//!   published, and the state machine emits the duty again on the next new block.
//! - **Paying a withdrawal assigned to this node.** The deposit state machine emits a duty while it
//!   is `Assigned` to this node. The executor of that duty asks
//!   [`SidecarHook::withdrawal_fulfillment`] in the same way, and publishes the decision as a local
//!   event ([`FulfillmentDecidedEvent`]). The state machine decides whether to pay. After a
//!   decline, or without an answer, it emits the duty again on the next assignment update or retry
//!   tick.

use std::{
    collections::BTreeSet,
    fmt,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use bitcoin::{Amount, OutPoint};
use bitcoin_bosd::Descriptor;
use strata_bridge_primitives::{
    covenant::CovenantId,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx},
};
use strata_bridge_sm::deposit::{config::DepositSMCfg, events::FulfillmentDecidedEvent};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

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

/// A decision on one deposit, published as a local event. The deposit's state machine does not
/// depend on who produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParticipationAnswer {
    /// The deposit that was asked about.
    pub deposit_idx: DepositIdx,
    /// The decision on it.
    pub decision: ParticipationDecision,
}

/// A withdrawal this node is assigned to pay.
///
/// Built from the fields of the duty that asks, so a changed assignment (new assignee or
/// deadline) is a different request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalFulfillmentRequest {
    /// The deposit whose withdrawal is being paid.
    pub deposit_idx: DepositIdx,
    /// The block height by which this node must pay.
    pub deadline: BitcoinBlockHeight,
    /// Where the payment goes.
    pub recipient_desc: Descriptor,
    /// The deposit amount; the user receives it minus the operator fee.
    pub amount: Amount,
    /// The operator assigned to serve the withdrawal: this node.
    pub assignee: OperatorIdx,
    /// The operator fee this node deducts from the payment, from the deposit's configuration.
    pub operator_fee: Amount,
}

impl WithdrawalFulfillmentRequest {
    /// Builds the request from the fields of the duty that asks. The amount and fee come from the
    /// deposit configuration frozen in the duty.
    pub const fn new(
        deposit_idx: DepositIdx,
        assignee: OperatorIdx,
        deadline: BitcoinBlockHeight,
        recipient_desc: Descriptor,
        deposit_cfg: &DepositSMCfg,
    ) -> Self {
        Self {
            deposit_idx,
            deadline,
            recipient_desc,
            amount: deposit_cfg.deposit_amount(),
            assignee,
            operator_fee: deposit_cfg.operator_fee(),
        }
    }
}

/// How often a hook asks the sidecar again while the sidecar or its screening provider is
/// unreachable. The action stays held meanwhile.
pub const SIDECAR_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// How long one duty waits for the hook's answer before it gives up. It covers a sidecar that
/// resolves the parties and screens them within its own time limits, plus a retry.
pub const ANSWER_WAIT: Duration = Duration::from_secs(60);

/// How often a waiting duty looks at the hook's answer again. Looking is a memory read; the hook
/// decides when to call the sidecar.
const ANSWER_POLL: Duration = Duration::from_millis(500);

/// The bridge-defined question to an external service before this node's own actions.
///
/// Both methods answer from memory and must not block; they return `None` while there is no
/// decision, and the action then waits. An implementation that needs I/O starts it in the
/// background and returns `None` meanwhile. Asking again for a request it is already evaluating
/// must not start a second evaluation. While the service is unreachable, it keeps returning
/// `None` and asks again every [`SIDECAR_RETRY_INTERVAL`].
///
/// A deposit decision acts only on a deposit still in `Registered` and is persisted, so a late or
/// repeated answer cannot revive a deposit that was taken back or already decided. A withdrawal
/// decision acts only while the deposit is assigned to the operator it names, and is not persisted.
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
    ) -> Option<FulfillmentDecidedEvent>;
}

/// Calls `ask` until it returns an answer, for up to `wait`.
///
/// The first call lets the hook start an evaluation. It is always made, even if `wait` is zero.
async fn wait_for_answer<T>(wait: Duration, ask: impl Fn() -> Option<T>) -> Option<T> {
    let give_up = tokio::time::Instant::now() + wait;
    loop {
        if let Some(answer) = ask() {
            return Some(answer);
        }
        if tokio::time::Instant::now() >= give_up {
            return None;
        }
        tokio::time::sleep(ANSWER_POLL).await;
    }
}

/// Asks about deposits and publishes each decision as a local event, which the event loop routes to
/// the deposit's state machine.
///
/// The state machine emits the duty again while the deposit is still `Registered`, so requests for
/// one deposit can overlap. Only the first one waits for the answer; the others return at once.
#[derive(Debug)]
pub struct ParticipationRequests {
    answers: mpsc::UnboundedSender<ParticipationAnswer>,
    /// The deposits a duty is waiting on right now.
    waiting: WaitingSet<DepositIdx>,
}

impl ParticipationRequests {
    /// Creates the request side and the channel that carries the decisions.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<ParticipationAnswer>) {
        let (answers, answers_rx) = mpsc::unbounded_channel();
        let requests = Self {
            answers,
            waiting: WaitingSet::default(),
        };
        (requests, answers_rx)
    }

    /// Asks `hook` about `request`, waits up to `wait` for the decision, and publishes it.
    ///
    /// Without a hook this node takes part in every deposit, so the answer is
    /// [`ParticipationDecision::Participate`]. Without a decision nothing is published.
    pub async fn ask(
        &self,
        hook: Option<&dyn SidecarHook>,
        request: &DepositParticipationRequest,
        wait: Duration,
    ) {
        let deposit_idx = request.deposit_idx;
        let decision = match hook {
            None => Some(ParticipationDecision::Participate),
            Some(hook) => {
                let Some(_waiting) = self.waiting.start(deposit_idx) else {
                    debug!(%deposit_idx, "already waiting for a decision on this deposit");
                    return;
                };
                wait_for_answer(wait, || hook.deposit_participation(request)).await
            }
        };
        let Some(decision) = decision else {
            info!(
                %deposit_idx,
                ?wait,
                "sidecar hook has not answered for this deposit; it stays registered"
            );
            return;
        };
        let answer = ParticipationAnswer {
            deposit_idx,
            decision,
        };
        if self.answers.send(answer).is_err() {
            debug!(%deposit_idx, "the event loop has stopped; dropping the decision");
            return;
        }
        info!(%deposit_idx, ?decision, "published participation decision");
    }
}

/// Asks about withdrawals assigned to this node and publishes each decision as a local event, which
/// the event loop routes to the deposit's state machine.
///
/// The state machine emits the duty again while the withdrawal is assigned to this node, so
/// requests for one assignment can overlap. Only the first one waits for the answer; the others
/// return at once.
#[derive(Debug)]
pub struct FulfillmentRequests {
    decisions: mpsc::UnboundedSender<FulfillmentDecidedEvent>,
    /// The assignments a duty is waiting on right now. The deadline tells the assignments of one
    /// deposit apart, so a wait on an old assignment does not hold back the request for a new one.
    waiting: WaitingSet<(DepositIdx, BitcoinBlockHeight)>,
}

impl FulfillmentRequests {
    /// Creates the request side and the channel that carries the decisions.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<FulfillmentDecidedEvent>) {
        let (decisions, decisions_rx) = mpsc::unbounded_channel();
        let requests = Self {
            decisions,
            waiting: WaitingSet::default(),
        };
        (requests, decisions_rx)
    }

    /// Asks `hook` about `request`, waits up to `wait` for the decision, and publishes it.
    ///
    /// Without a hook this node pays every withdrawal assigned to it, so the answer is
    /// [`FulfillmentDecidedEvent::Approved`]. Without a decision nothing is published.
    pub async fn ask(
        &self,
        hook: Option<&dyn SidecarHook>,
        request: &WithdrawalFulfillmentRequest,
        wait: Duration,
    ) {
        let (deposit_idx, deadline) = (request.deposit_idx, request.deadline);
        let decision = match hook {
            None => Some(FulfillmentDecidedEvent::Approved {
                deposit_idx,
                assignee: request.assignee,
            }),
            Some(hook) => {
                let Some(_waiting) = self.waiting.start((deposit_idx, deadline)) else {
                    debug!(%deposit_idx, %deadline, "already waiting for a decision on this withdrawal");
                    return;
                };
                wait_for_answer(wait, || hook.withdrawal_fulfillment(request)).await
            }
        };
        let Some(decision) = decision else {
            warn!(
                %deposit_idx,
                %deadline,
                ?wait,
                "sidecar hook has not answered for this withdrawal; not paying it now"
            );
            return;
        };
        if self.decisions.send(decision).is_err() {
            debug!(%deposit_idx, "the event loop has stopped; dropping the decision");
            return;
        }
        info!(%deposit_idx, %deadline, ?decision, "published withdrawal fulfillment decision");
    }
}

/// The requests that wait for an answer right now.
#[derive(Debug)]
struct WaitingSet<K>(Mutex<BTreeSet<K>>);

impl<K> Default for WaitingSet<K> {
    fn default() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }
}

impl<K: Ord + Copy> WaitingSet<K> {
    /// Marks `key` as waited on until the guard drops, or returns `None` if it already is.
    fn start(&self, key: K) -> Option<WaitingGuard<'_, K>> {
        let is_first = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
        // Built only for the first request: dropping a guard ends the wait it stands for.
        is_first.then(|| WaitingGuard { waiting: self, key })
    }
}

/// Ends one wait when dropped, so that a panicking duty does not block later ones.
struct WaitingGuard<'a, K: Ord + Copy> {
    waiting: &'a WaitingSet<K>,
    key: K,
}

impl<K: Ord + Copy> Drop for WaitingGuard<'_, K> {
    fn drop(&mut self) {
        self.waiting
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        panic::AssertUnwindSafe,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use futures::FutureExt;
    use strata_bridge_test_utils::bridge_fixtures::{TEST_POV_IDX, test_operator_table};

    use super::*;

    /// Answers deposits from the `answer_on`-th ask on, as a hook whose call finishes while the
    /// duty waits. Panics on every ask if `answer` is `None`.
    #[derive(Debug)]
    struct LateHook {
        answer_on: usize,
        answer: Option<ParticipationDecision>,
        asks: AtomicUsize,
    }

    impl LateHook {
        fn new(answer_on: usize, answer: ParticipationDecision) -> Self {
            Self {
                answer_on,
                answer: Some(answer),
                asks: AtomicUsize::new(0),
            }
        }

        fn asks(&self) -> usize {
            self.asks.load(Ordering::SeqCst)
        }
    }

    impl SidecarHook for LateHook {
        fn deposit_participation(
            &self,
            _request: &DepositParticipationRequest,
        ) -> Option<ParticipationDecision> {
            let asks = self.asks.fetch_add(1, Ordering::SeqCst) + 1;
            let answer = self.answer.expect("this hook panics");
            (asks >= self.answer_on).then_some(answer)
        }

        fn withdrawal_fulfillment(
            &self,
            _request: &WithdrawalFulfillmentRequest,
        ) -> Option<FulfillmentDecidedEvent> {
            None
        }
    }

    fn request(deposit_idx: DepositIdx) -> DepositParticipationRequest {
        let table = test_operator_table(3, TEST_POV_IDX);
        DepositParticipationRequest {
            deposit_idx,
            covenant: CovenantId::from_operator_table(&table, 100).unwrap(),
            deposit_request_outpoint: OutPoint::default(),
            amount: Amount::from_sat(1_000_000),
        }
    }

    #[tokio::test]
    async fn without_a_hook_this_node_takes_part_at_once() {
        let (requests, mut answers) = ParticipationRequests::new();
        requests.ask(None, &request(7), Duration::ZERO).await;
        assert_eq!(
            answers.try_recv(),
            Ok(ParticipationAnswer {
                deposit_idx: 7,
                decision: ParticipationDecision::Participate,
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_decision_is_sent_once_it_arrives() {
        for decision in [
            ParticipationDecision::Participate,
            ParticipationDecision::Decline,
        ] {
            let hook = LateHook::new(4, decision);
            let (requests, mut answers) = ParticipationRequests::new();
            requests.ask(Some(&hook), &request(7), ANSWER_WAIT).await;
            assert_eq!(
                answers.try_recv(),
                Ok(ParticipationAnswer {
                    deposit_idx: 7,
                    decision,
                })
            );
            assert_eq!(hook.asks(), 4, "the answer ends the wait");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_sends_nothing_and_a_later_duty_asks_again() {
        let hook = LateHook::new(usize::MAX, ParticipationDecision::Participate);
        let (requests, mut answers) = ParticipationRequests::new();
        let started = tokio::time::Instant::now();
        requests.ask(Some(&hook), &request(7), ANSWER_WAIT).await;
        assert!(started.elapsed() >= ANSWER_WAIT);
        assert!(answers.try_recv().is_err());

        let asks = hook.asks();
        requests.ask(Some(&hook), &request(7), Duration::ZERO).await;
        assert_eq!(hook.asks(), asks + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_for_one_deposit_wait_and_answer_once() {
        let hook = LateHook::new(4, ParticipationDecision::Participate);
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request(7);
        tokio::join!(
            requests.ask(Some(&hook), &deposit, ANSWER_WAIT),
            requests.ask(Some(&hook), &deposit, ANSWER_WAIT),
            requests.ask(Some(&hook), &deposit, ANSWER_WAIT),
        );
        assert_eq!(hook.asks(), 4, "only the first request asks the hook");
        assert!(answers.try_recv().is_ok());
        assert!(answers.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn deposits_do_not_wait_for_each_other() {
        let hook = LateHook::new(1, ParticipationDecision::Participate);
        let silent = LateHook::new(usize::MAX, ParticipationDecision::Participate);
        let (requests, mut answers) = ParticipationRequests::new();
        let (held, other) = (request(7), request(8));
        tokio::join!(
            requests.ask(Some(&silent), &held, ANSWER_WAIT),
            requests.ask(Some(&hook), &other, ANSWER_WAIT),
        );
        assert_eq!(answers.try_recv().map(|answer| answer.deposit_idx), Ok(8));
        assert!(answers.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_panicking_hook_does_not_block_the_next_request() {
        let panicking = LateHook {
            answer: None,
            ..LateHook::new(1, ParticipationDecision::Participate)
        };
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request(7);
        let outcome = AssertUnwindSafe(requests.ask(Some(&panicking), &deposit, Duration::ZERO))
            .catch_unwind()
            .await;
        assert!(outcome.is_err());

        let hook = LateHook::new(1, ParticipationDecision::Participate);
        requests.ask(Some(&hook), &deposit, Duration::ZERO).await;
        assert!(answers.try_recv().is_ok());
    }

    /// Answers a withdrawal request with the first entry of `answers` that has its deadline, from
    /// the `answer_on`-th ask on. Without an entry it stays silent.
    #[derive(Debug)]
    struct WithdrawalHook {
        answer_on: usize,
        answers: Vec<(BitcoinBlockHeight, FulfillmentDecidedEvent)>,
        asked: Mutex<Vec<WithdrawalFulfillmentRequest>>,
    }

    impl WithdrawalHook {
        fn new(
            answer_on: usize,
            answers: impl Into<Vec<(BitcoinBlockHeight, FulfillmentDecidedEvent)>>,
        ) -> Self {
            Self {
                answer_on,
                answers: answers.into(),
                asked: Mutex::default(),
            }
        }

        fn asks(&self) -> usize {
            self.asked.lock().unwrap().len()
        }
    }

    impl SidecarHook for WithdrawalHook {
        fn deposit_participation(
            &self,
            _request: &DepositParticipationRequest,
        ) -> Option<ParticipationDecision> {
            None
        }

        fn withdrawal_fulfillment(
            &self,
            request: &WithdrawalFulfillmentRequest,
        ) -> Option<FulfillmentDecidedEvent> {
            let mut asked = self.asked.lock().unwrap();
            asked.push(request.clone());
            let (_, decision) = self
                .answers
                .iter()
                .find(|(deadline, _)| *deadline == request.deadline)?;
            (asked.len() >= self.answer_on).then_some(*decision)
        }
    }

    const DEADLINE: BitcoinBlockHeight = 500;

    fn withdrawal(deadline: BitcoinBlockHeight) -> WithdrawalFulfillmentRequest {
        WithdrawalFulfillmentRequest {
            deposit_idx: 7,
            deadline,
            recipient_desc: Descriptor::new_op_return(&[7; 20]).unwrap(),
            amount: Amount::from_sat(1_000_000),
            assignee: TEST_POV_IDX,
            operator_fee: Amount::from_sat(1_000),
        }
    }

    const APPROVED: FulfillmentDecidedEvent = FulfillmentDecidedEvent::Approved {
        deposit_idx: 7,
        assignee: TEST_POV_IDX,
    };
    const DECLINED: FulfillmentDecidedEvent = FulfillmentDecidedEvent::Declined {
        deposit_idx: 7,
        assignee: TEST_POV_IDX,
    };

    #[tokio::test]
    async fn without_a_hook_a_withdrawal_is_approved_at_once() {
        let (requests, mut decisions) = FulfillmentRequests::new();
        requests
            .ask(None, &withdrawal(DEADLINE), Duration::ZERO)
            .await;
        assert_eq!(decisions.try_recv(), Ok(APPROVED));
    }

    /// The executor passes on whatever the hook decided; the state machine acts on it.
    #[tokio::test(start_paused = true)]
    async fn an_approval_and_a_decline_are_both_published() {
        for decision in [APPROVED, DECLINED] {
            let hook = WithdrawalHook::new(4, [(DEADLINE, decision)]);
            let (requests, mut decisions) = FulfillmentRequests::new();
            let request = withdrawal(DEADLINE);
            requests.ask(Some(&hook), &request, ANSWER_WAIT).await;
            assert_eq!(decisions.try_recv(), Ok(decision));
            assert!(decisions.try_recv().is_err());
            assert_eq!(*hook.asked.lock().unwrap(), vec![request; 4]);
        }
    }

    /// No answer is remembered: a later duty asks again after a decline, and after silence, which
    /// publishes nothing.
    #[tokio::test(start_paused = true)]
    async fn a_later_duty_asks_again_after_a_decline_or_silence() {
        for (answers, published) in [(vec![(DEADLINE, DECLINED)], Some(DECLINED)), (vec![], None)] {
            let hook = WithdrawalHook::new(1, answers);
            let (requests, mut decisions) = FulfillmentRequests::new();
            let request = withdrawal(DEADLINE);
            requests.ask(Some(&hook), &request, ANSWER_WAIT).await;
            assert_eq!(decisions.try_recv().ok(), published);

            let approving = WithdrawalHook::new(1, [(DEADLINE, APPROVED)]);
            requests
                .ask(Some(&approving), &request, Duration::ZERO)
                .await;
            assert_eq!(approving.asks(), 1);
            assert_eq!(decisions.try_recv(), Ok(APPROVED));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_for_one_assignment_wait_and_answer_once() {
        let hook = WithdrawalHook::new(4, [(DEADLINE, APPROVED)]);
        let (requests, mut decisions) = FulfillmentRequests::new();
        let request = withdrawal(DEADLINE);
        tokio::join!(
            requests.ask(Some(&hook), &request, ANSWER_WAIT),
            requests.ask(Some(&hook), &request, ANSWER_WAIT),
        );
        assert_eq!(hook.asks(), 4, "only the first request asks the hook");
        assert!(decisions.try_recv().is_ok());
        assert!(decisions.try_recv().is_err());
    }

    /// The hook is still silent on the old assignment when a new one of the same deposit is asked
    /// about.
    #[tokio::test(start_paused = true)]
    async fn a_wait_on_an_old_assignment_does_not_hold_back_the_new_one() {
        let hook = WithdrawalHook::new(1, [(DEADLINE + 1, APPROVED)]);
        let (requests, mut decisions) = FulfillmentRequests::new();
        let (old, new) = (withdrawal(DEADLINE), withdrawal(DEADLINE + 1));
        tokio::join!(
            requests.ask(Some(&hook), &old, ANSWER_WAIT),
            requests.ask(Some(&hook), &new, ANSWER_WAIT),
        );
        assert_eq!(decisions.try_recv(), Ok(APPROVED));
        assert!(decisions.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_stopped_event_loop_is_not_an_error() {
        let (requests, answers) = ParticipationRequests::new();
        drop(answers);
        requests.ask(None, &request(7), Duration::ZERO).await;
    }
}
