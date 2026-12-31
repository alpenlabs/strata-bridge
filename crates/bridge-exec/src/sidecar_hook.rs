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
//!
//! The questions and the answer are types of the screening API: [`DepositRequest`],
//! [`WithdrawalRequest`] and [`Decision`]. A hook does not know the state machine: the executor
//! turns its answer into the event.

use std::{
    collections::BTreeSet,
    fmt,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use strata_bridge_primitives::types::{BitcoinBlockHeight, DepositIdx};
use strata_bridge_screening_api::{Decision, DepositRequest, WithdrawalRequest};
use strata_bridge_sm::deposit::events::FulfillmentDecidedEvent;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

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
/// Both methods answer from memory and must not block; they return [`Decision::Defer`] while there
/// is no decision, and the action then waits. An implementation that needs I/O starts it in the
/// background and defers meanwhile. Asking again for a request it is already evaluating must not
/// start a second evaluation. While the service is unreachable, it keeps deferring and asks again
/// every [`SIDECAR_RETRY_INTERVAL`].
///
/// A deposit decision acts only on a deposit still in `Registered` and is persisted, so a late or
/// repeated answer cannot revive a deposit that was taken back or already decided. A withdrawal
/// decision acts only while the deposit is assigned to the operator it names, and is not persisted.
pub trait SidecarHook: fmt::Debug + Send + Sync {
    /// Decides whether this node takes part in `request`.
    fn deposit_participation(&self, request: &DepositRequest) -> Decision;

    /// Decides whether this node pays `request`.
    fn withdrawal_fulfillment(&self, request: &WithdrawalRequest) -> Decision;
}

/// Calls `ask` until it decides, for up to `wait`, and returns [`Decision::Defer`] if it never
/// does.
///
/// The first call lets the hook start an evaluation. It is always made, even if `wait` is zero.
async fn wait_for_decision(wait: Duration, ask: impl Fn() -> Decision) -> Decision {
    let give_up = tokio::time::Instant::now() + wait;
    loop {
        let decision = ask();
        if decision != Decision::Defer || tokio::time::Instant::now() >= give_up {
            return decision;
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

    /// Asks `hook` about `request`, waits up to `wait` for the decision, and publishes it for
    /// `deposit_idx`, the index this node allocated to the request.
    ///
    /// Without a hook this node takes part in every deposit, so the answer is
    /// [`ParticipationDecision::Participate`]. Without a decision nothing is published.
    pub async fn ask(
        &self,
        hook: Option<&dyn SidecarHook>,
        deposit_idx: DepositIdx,
        request: &DepositRequest,
        wait: Duration,
    ) {
        let decision = match hook {
            None => Decision::Proceed,
            Some(hook) => {
                let Some(_waiting) = self.waiting.start(deposit_idx) else {
                    debug!(%deposit_idx, "already waiting for a decision on this deposit");
                    return;
                };
                wait_for_decision(wait, || hook.deposit_participation(request)).await
            }
        };
        let decision = match decision {
            Decision::Proceed => ParticipationDecision::Participate,
            Decision::Decline => ParticipationDecision::Decline,
            Decision::Defer => {
                info!(
                    %deposit_idx,
                    ?wait,
                    "sidecar hook has not decided on this deposit; it stays registered"
                );
                return;
            }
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
        request: &WithdrawalRequest,
        wait: Duration,
    ) {
        let WithdrawalRequest {
            deposit_idx,
            assignee,
            deadline,
            ..
        } = *request;
        let decision = match hook {
            None => Decision::Proceed,
            Some(hook) => {
                let Some(_waiting) = self.waiting.start((deposit_idx, deadline)) else {
                    debug!(%deposit_idx, %deadline, "already waiting for a decision on this withdrawal");
                    return;
                };
                wait_for_decision(wait, || hook.withdrawal_fulfillment(request)).await
            }
        };
        let decision = match decision {
            Decision::Proceed => FulfillmentDecidedEvent::Approved {
                deposit_idx,
                assignee,
            },
            Decision::Decline => FulfillmentDecidedEvent::Declined {
                deposit_idx,
                assignee,
            },
            Decision::Defer => {
                warn!(
                    %deposit_idx,
                    %deadline,
                    ?wait,
                    "sidecar hook has not decided on this withdrawal; not paying it now"
                );
                return;
            }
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

    use bitcoin::{Amount, OutPoint};
    use bitcoin_bosd::Descriptor;
    use futures::FutureExt;
    use strata_bridge_test_utils::bridge_fixtures::TEST_POV_IDX;

    use super::*;

    /// Answers deposits from the `answer_on`-th ask on, as a hook whose call finishes while the
    /// duty waits. Panics on every ask if `answer` is `None`.
    #[derive(Debug)]
    struct LateHook {
        answer_on: usize,
        answer: Option<Decision>,
        asks: AtomicUsize,
    }

    impl LateHook {
        fn new(answer_on: usize, answer: Decision) -> Self {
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
        fn deposit_participation(&self, _request: &DepositRequest) -> Decision {
            let asks = self.asks.fetch_add(1, Ordering::SeqCst) + 1;
            let answer = self.answer.expect("this hook panics");
            if asks >= self.answer_on {
                answer
            } else {
                Decision::Defer
            }
        }

        fn withdrawal_fulfillment(&self, _request: &WithdrawalRequest) -> Decision {
            Decision::Defer
        }
    }

    fn request() -> DepositRequest {
        let OutPoint { txid, vout } = OutPoint::default();
        DepositRequest {
            drt_txid: txid,
            drt_vout: vout,
            amount: Amount::from_sat(1_000_000),
        }
    }

    #[tokio::test]
    async fn without_a_hook_this_node_takes_part_at_once() {
        let (requests, mut answers) = ParticipationRequests::new();
        requests.ask(None, 7, &request(), Duration::ZERO).await;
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
        for (answer, decision) in [
            (Decision::Proceed, ParticipationDecision::Participate),
            (Decision::Decline, ParticipationDecision::Decline),
        ] {
            let hook = LateHook::new(4, answer);
            let (requests, mut answers) = ParticipationRequests::new();
            requests.ask(Some(&hook), 7, &request(), ANSWER_WAIT).await;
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
        let hook = LateHook::new(usize::MAX, Decision::Proceed);
        let (requests, mut answers) = ParticipationRequests::new();
        let started = tokio::time::Instant::now();
        requests.ask(Some(&hook), 7, &request(), ANSWER_WAIT).await;
        assert!(started.elapsed() >= ANSWER_WAIT);
        assert!(answers.try_recv().is_err());

        let asks = hook.asks();
        requests
            .ask(Some(&hook), 7, &request(), Duration::ZERO)
            .await;
        assert_eq!(hook.asks(), asks + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_for_one_deposit_wait_and_answer_once() {
        let hook = LateHook::new(4, Decision::Proceed);
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request();
        tokio::join!(
            requests.ask(Some(&hook), 7, &deposit, ANSWER_WAIT),
            requests.ask(Some(&hook), 7, &deposit, ANSWER_WAIT),
            requests.ask(Some(&hook), 7, &deposit, ANSWER_WAIT),
        );
        assert_eq!(hook.asks(), 4, "only the first request asks the hook");
        assert!(answers.try_recv().is_ok());
        assert!(answers.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn deposits_do_not_wait_for_each_other() {
        let hook = LateHook::new(1, Decision::Proceed);
        let silent = LateHook::new(usize::MAX, Decision::Proceed);
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request();
        tokio::join!(
            requests.ask(Some(&silent), 7, &deposit, ANSWER_WAIT),
            requests.ask(Some(&hook), 8, &deposit, ANSWER_WAIT),
        );
        assert_eq!(answers.try_recv().map(|answer| answer.deposit_idx), Ok(8));
        assert!(answers.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_panicking_hook_does_not_block_the_next_request() {
        let panicking = LateHook {
            answer: None,
            ..LateHook::new(1, Decision::Proceed)
        };
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request();
        let outcome = AssertUnwindSafe(requests.ask(Some(&panicking), 7, &deposit, Duration::ZERO))
            .catch_unwind()
            .await;
        assert!(outcome.is_err());

        let hook = LateHook::new(1, Decision::Proceed);
        requests.ask(Some(&hook), 7, &deposit, Duration::ZERO).await;
        assert!(answers.try_recv().is_ok());
    }

    /// Answers a withdrawal request with the first entry of `answers` that has its deadline, from
    /// the `answer_on`-th ask on. Without an entry it stays silent.
    #[derive(Debug)]
    struct WithdrawalHook {
        answer_on: usize,
        answers: Vec<(BitcoinBlockHeight, Decision)>,
        asked: Mutex<Vec<WithdrawalRequest>>,
    }

    impl WithdrawalHook {
        fn new(answer_on: usize, answers: impl Into<Vec<(BitcoinBlockHeight, Decision)>>) -> Self {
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
        fn deposit_participation(&self, _request: &DepositRequest) -> Decision {
            Decision::Defer
        }

        fn withdrawal_fulfillment(&self, request: &WithdrawalRequest) -> Decision {
            let mut asked = self.asked.lock().unwrap();
            asked.push(request.clone());
            self.answers
                .iter()
                .find(|(deadline, _)| *deadline == request.deadline)
                .filter(|_| asked.len() >= self.answer_on)
                .map_or(Decision::Defer, |(_, decision)| *decision)
        }
    }

    const DEADLINE: BitcoinBlockHeight = 500;

    fn withdrawal(deadline: BitcoinBlockHeight) -> WithdrawalRequest {
        WithdrawalRequest {
            deposit_idx: 7,
            assignee: TEST_POV_IDX,
            deadline,
            amount: Amount::from_sat(1_000_000),
            operator_fee: Amount::from_sat(1_000),
            destination: Descriptor::new_op_return(&[7; 20]).unwrap(),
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
        for (answer, decision) in [(Decision::Proceed, APPROVED), (Decision::Decline, DECLINED)] {
            let hook = WithdrawalHook::new(4, [(DEADLINE, answer)]);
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
        for (answers, published) in [
            (vec![(DEADLINE, Decision::Decline)], Some(DECLINED)),
            (vec![], None),
        ] {
            let hook = WithdrawalHook::new(1, answers);
            let (requests, mut decisions) = FulfillmentRequests::new();
            let request = withdrawal(DEADLINE);
            requests.ask(Some(&hook), &request, ANSWER_WAIT).await;
            assert_eq!(decisions.try_recv().ok(), published);

            let approving = WithdrawalHook::new(1, [(DEADLINE, Decision::Proceed)]);
            requests
                .ask(Some(&approving), &request, Duration::ZERO)
                .await;
            assert_eq!(approving.asks(), 1);
            assert_eq!(decisions.try_recv(), Ok(APPROVED));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_for_one_assignment_wait_and_answer_once() {
        let hook = WithdrawalHook::new(4, [(DEADLINE, Decision::Proceed)]);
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
        let hook = WithdrawalHook::new(1, [(DEADLINE + 1, Decision::Proceed)]);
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
        requests.ask(None, 7, &request(), Duration::ZERO).await;
    }
}
