//! The sidecar hook: the bridge's question before this node's own actions.
//!
//! The hook is optional: the operator turns it on with a `[screening_sidecar]` section, and
//! without it the node takes both actions unasked. It asks before:
//!
//! - **Taking part in a deposit.** The deposit state machine emits a duty for a deposit waiting in
//!   `Registered`. The executor of that duty awaits [`SidecarHook::deposit_participation`] and
//!   publishes the decision as a local event ([`ParticipationAnswer`]). The state machine does not
//!   depend on who produced that event. Without a decision nothing is published, and the state
//!   machine emits the duty again on the next new block.
//! - **Paying a withdrawal assigned to this node.** The deposit state machine emits a duty while it
//!   is `Assigned` to this node. The executor of that duty awaits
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
};

use async_trait::async_trait;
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

/// The bridge-defined question to an external service before this node's own actions.
///
/// An implementation retries while the service is unreachable or undecided. It returns
/// [`Decision::Defer`] once it gives up, and the action then waits for its next duty.
///
/// A deposit decision acts only on a deposit still in `Registered` and is persisted, so a late or
/// repeated answer cannot revive a deposit that was taken back or already decided. A withdrawal
/// decision acts only while the deposit is assigned to the operator it names, and is not persisted.
#[async_trait]
pub trait SidecarHook: fmt::Debug + Send + Sync {
    /// Decides whether this node takes part in `request`.
    async fn deposit_participation(&self, request: &DepositRequest) -> Decision;

    /// Decides whether this node pays `request`.
    async fn withdrawal_fulfillment(&self, request: &WithdrawalRequest) -> Decision;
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

    /// Asks `hook` about `request` and publishes its decision for `deposit_idx`, the index this
    /// node allocated to the request.
    ///
    /// Without a hook this node takes part in every deposit, so the answer is
    /// [`ParticipationDecision::Participate`]. Without a decision nothing is published.
    pub async fn ask(
        &self,
        hook: Option<&dyn SidecarHook>,
        deposit_idx: DepositIdx,
        request: &DepositRequest,
    ) {
        let decision = match hook {
            None => Decision::Proceed,
            Some(hook) => {
                let Some(_waiting) = self.waiting.start(deposit_idx) else {
                    debug!(%deposit_idx, "already waiting for a decision on this deposit");
                    return;
                };
                hook.deposit_participation(request).await
            }
        };
        let decision = match decision {
            Decision::Proceed => ParticipationDecision::Participate,
            Decision::Decline => ParticipationDecision::Decline,
            Decision::Defer => {
                info!(
                    %deposit_idx,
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

    /// Asks `hook` about `request` and publishes its decision.
    ///
    /// Without a hook this node pays every withdrawal assigned to it, so the answer is
    /// [`FulfillmentDecidedEvent::Approved`]. Without a decision nothing is published.
    pub async fn ask(&self, hook: Option<&dyn SidecarHook>, request: &WithdrawalRequest) {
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
                hook.withdrawal_fulfillment(request).await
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
        time::Duration,
    };

    use bitcoin::{Amount, OutPoint};
    use bitcoin_bosd::Descriptor;
    use futures::FutureExt;
    use strata_bridge_test_utils::bridge_fixtures::TEST_POV_IDX;

    use super::*;

    /// Long enough for overlapping requests to meet.
    const ANSWER_DELAY: Duration = Duration::from_secs(1);

    /// Answers every deposit with `answer` after [`ANSWER_DELAY`], or panics if it is `None`.
    #[derive(Debug)]
    struct DepositHook {
        answer: Option<Decision>,
        asks: AtomicUsize,
    }

    impl DepositHook {
        fn new(answer: impl Into<Option<Decision>>) -> Self {
            Self {
                answer: answer.into(),
                asks: AtomicUsize::new(0),
            }
        }

        fn asks(&self) -> usize {
            self.asks.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl SidecarHook for DepositHook {
        async fn deposit_participation(&self, _request: &DepositRequest) -> Decision {
            self.asks.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(ANSWER_DELAY).await;
            self.answer.expect("this hook panics")
        }

        async fn withdrawal_fulfillment(&self, _request: &WithdrawalRequest) -> Decision {
            unreachable!("only deposits are asked about")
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
        requests.ask(None, 7, &request()).await;
        assert_eq!(
            answers.try_recv(),
            Ok(ParticipationAnswer {
                deposit_idx: 7,
                decision: ParticipationDecision::Participate,
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_decision_is_sent_and_silence_is_not() {
        for (answer, decision) in [
            (Decision::Proceed, Some(ParticipationDecision::Participate)),
            (Decision::Decline, Some(ParticipationDecision::Decline)),
            (Decision::Defer, None),
        ] {
            let (requests, mut answers) = ParticipationRequests::new();
            let hook = DepositHook::new(answer);
            requests.ask(Some(&hook), 7, &request()).await;
            let sent = answers.try_recv().ok();
            assert_eq!(
                sent,
                decision.map(|decision| ParticipationAnswer {
                    deposit_idx: 7,
                    decision,
                })
            );

            requests.ask(Some(&hook), 7, &request()).await;
            assert_eq!(hook.asks(), 2, "a later duty asks again");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_for_one_deposit_ask_and_answer_once() {
        let hook = DepositHook::new(Decision::Proceed);
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request();
        tokio::join!(
            requests.ask(Some(&hook), 7, &deposit),
            requests.ask(Some(&hook), 7, &deposit),
            requests.ask(Some(&hook), 8, &deposit),
        );
        assert_eq!(hook.asks(), 2, "one ask for each deposit");
        let mut answered: Vec<_> = std::iter::from_fn(|| answers.try_recv().ok())
            .map(|answer| answer.deposit_idx)
            .collect();
        answered.sort_unstable();
        assert_eq!(answered, [7, 8]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_hook_does_not_block_the_next_request() {
        let (requests, mut answers) = ParticipationRequests::new();
        let deposit = request();
        let outcome = AssertUnwindSafe(requests.ask(Some(&DepositHook::new(None)), 7, &deposit))
            .catch_unwind()
            .await;
        assert!(outcome.is_err());

        let hook = DepositHook::new(Decision::Proceed);
        requests.ask(Some(&hook), 7, &deposit).await;
        assert!(answers.try_recv().is_ok());
    }

    /// Answers a withdrawal request with the first entry of `answers` that has its deadline, after
    /// [`ANSWER_DELAY`]. Without an entry it does not decide.
    #[derive(Debug)]
    struct WithdrawalHook {
        answers: Vec<(BitcoinBlockHeight, Decision)>,
        asked: Mutex<Vec<WithdrawalRequest>>,
    }

    impl WithdrawalHook {
        fn new(answers: impl Into<Vec<(BitcoinBlockHeight, Decision)>>) -> Self {
            Self {
                answers: answers.into(),
                asked: Mutex::default(),
            }
        }

        fn asked(&self) -> Vec<WithdrawalRequest> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl SidecarHook for WithdrawalHook {
        async fn deposit_participation(&self, _request: &DepositRequest) -> Decision {
            unreachable!("only withdrawals are asked about")
        }

        async fn withdrawal_fulfillment(&self, request: &WithdrawalRequest) -> Decision {
            self.asked.lock().unwrap().push(request.clone());
            tokio::time::sleep(ANSWER_DELAY).await;
            self.answers
                .iter()
                .find(|(deadline, _)| *deadline == request.deadline)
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
        requests.ask(None, &withdrawal(DEADLINE)).await;
        assert_eq!(decisions.try_recv(), Ok(APPROVED));
    }

    /// The executor passes on whatever the hook decided; the state machine acts on it. No answer is
    /// remembered, so a later duty asks again.
    #[tokio::test(start_paused = true)]
    async fn an_approval_and_a_decline_are_both_published_and_silence_is_not() {
        for (answer, decision) in [
            (Decision::Proceed, Some(APPROVED)),
            (Decision::Decline, Some(DECLINED)),
            (Decision::Defer, None),
        ] {
            let hook = WithdrawalHook::new([(DEADLINE, answer)]);
            let (requests, mut decisions) = FulfillmentRequests::new();
            let request = withdrawal(DEADLINE);
            for _ in 0..2 {
                requests.ask(Some(&hook), &request).await;
                assert_eq!(decisions.try_recv().ok(), decision);
            }
            assert_eq!(hook.asked(), vec![request; 2]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_requests_for_one_assignment_ask_and_answer_once() {
        let hook = WithdrawalHook::new([(DEADLINE, Decision::Proceed)]);
        let (requests, mut decisions) = FulfillmentRequests::new();
        let request = withdrawal(DEADLINE);
        tokio::join!(
            requests.ask(Some(&hook), &request),
            requests.ask(Some(&hook), &request),
        );
        assert_eq!(hook.asked().len(), 1);
        assert!(decisions.try_recv().is_ok());
        assert!(decisions.try_recv().is_err());
    }

    /// The hook has not answered on the old assignment when a new one of the same deposit is asked
    /// about.
    #[tokio::test(start_paused = true)]
    async fn a_wait_on_an_old_assignment_does_not_hold_back_the_new_one() {
        let hook = WithdrawalHook::new([(DEADLINE + 1, Decision::Proceed)]);
        let (requests, mut decisions) = FulfillmentRequests::new();
        let (old, new) = (withdrawal(DEADLINE), withdrawal(DEADLINE + 1));
        tokio::join!(
            requests.ask(Some(&hook), &old),
            requests.ask(Some(&hook), &new),
        );
        assert_eq!(decisions.try_recv(), Ok(APPROVED));
        assert!(decisions.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_stopped_event_loop_is_not_an_error() {
        let (requests, answers) = ParticipationRequests::new();
        drop(answers);
        requests.ask(None, 7, &request()).await;
    }
}
