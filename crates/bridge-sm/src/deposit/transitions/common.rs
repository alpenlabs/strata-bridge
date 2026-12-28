use strata_bridge_primitives::types::GraphIdx;

use crate::{
    deposit::{
        errors::{DSMError, DSMResult},
        events::NewBlockEvent,
        machine::{DSMOutput, DepositSM, has_all_payout_partials},
        state::DepositState,
    },
    signals::{DepositSignal, DepositToGraph},
    state_machine::{SMOutput, StateMutation},
};

impl DepositSM {
    /// Processes information about new blocks and applies any updates related to block height
    /// timeouts
    pub(crate) fn process_new_block(
        &mut self,
        live_payout_timeout: u64,
        new_block: NewBlockEvent,
    ) -> DSMResult<DSMOutput> {
        let last_processed_block_height = self.state().last_processed_block_height();
        if last_processed_block_height.is_some_and(|height| *height >= new_block.block_height) {
            return Err(DSMError::duplicate(self.state().clone(), new_block.into()));
        }

        let operator_idxs = self.context().operator_table().operator_idxs();
        let stored_payout_timeout = self.cfg.cooperative_payout_timeout_blocks();
        match self.state_mut() {
            // Each new block is the only retry of the participation request: the retry tick does
            // not repeat it.
            DepositState::Registered {
                last_block_height, ..
            } => {
                *last_block_height = new_block.block_height;

                Ok(DSMOutput::with_duties(vec![self.participation_request()]))
            }

            DepositState::Accepted {
                last_block_height, ..
            }
            | DepositState::GraphGenerated {
                last_block_height, ..
            }
            | DepositState::DepositNoncesCollected {
                last_block_height, ..
            }
            | DepositState::DepositPartialsCollected {
                last_block_height, ..
            }
            | DepositState::Deposited {
                last_block_height, ..
            }
            | DepositState::CooperativePathFailed {
                last_block_height, ..
            }
            | DepositState::SweepNoncesPending {
                last_block_height, ..
            }
            | DepositState::SweepNoncesCollected {
                last_block_height, ..
            } => {
                *last_block_height = new_block.block_height;

                Ok(SMOutput {
                    duties: vec![],
                    signals: vec![],
                    state_mutation: StateMutation::Mutated,
                })
            }

            DepositState::Assigned {
                last_block_height,
                deadline,
                ..
            } => {
                // If deadline has elapsed, revert to Deposited state
                if new_block.block_height >= *deadline {
                    self.state = DepositState::Deposited {
                        last_block_height: new_block.block_height,
                    };
                } else {
                    *last_block_height = new_block.block_height;
                }

                Ok(SMOutput {
                    duties: vec![],
                    signals: vec![],
                    state_mutation: StateMutation::Mutated,
                })
            }

            // The assignee can finalize the cooperative payout, so the deadline no longer applies.
            DepositState::PayoutNoncesCollected {
                last_block_height,
                assignee,
                payout_partial_signatures,
                ..
            } if has_all_payout_partials(&operator_idxs, *assignee, payout_partial_signatures) => {
                *last_block_height = new_block.block_height;

                Ok(SMOutput {
                    duties: vec![],
                    signals: vec![],
                    state_mutation: StateMutation::Mutated,
                })
            }

            DepositState::Fulfilled {
                last_block_height,
                assignee,
                cooperative_payout_deadline: cooperative_payment_deadline,
                fulfillment_txid,
                ..
            }
            | DepositState::PayoutDescriptorReceived {
                last_block_height,
                assignee,
                cooperative_payment_deadline,
                fulfillment_txid,
                ..
            }
            | DepositState::PayoutNoncesCollected {
                last_block_height,
                assignee,
                cooperative_payment_deadline,
                fulfillment_txid,
                ..
            } => {
                let assignee = *assignee; // reassign to get past the borrow-checker

                // Check for `>=` instead of just `>` to allow disabling cooperative payout by
                // setting this param to zero. This will come into effect after a 1-block delay
                // (when the next block is observed).
                // The stored deadline was built as fulfillment height + stored timeout, then
                // carried into later payout states. Apply the live timeout for this check
                // without changing the persisted deposit.
                let effective_deadline = cooperative_payment_deadline
                    .saturating_sub(stored_payout_timeout)
                    .saturating_add(live_payout_timeout);
                let has_cooperative_payout_timed_out = new_block.block_height >= effective_deadline;

                if has_cooperative_payout_timed_out {
                    // Transition to CooperativePathFailed state
                    self.state = DepositState::CooperativePathFailed {
                        last_block_height: new_block.block_height,
                        assignee,
                        fulfillment_txid: *fulfillment_txid,
                    };

                    // activate the graph if the cooperative payout path has failed
                    return Ok(SMOutput {
                        duties: vec![],
                        signals: vec![DepositSignal::ToGraph(
                            DepositToGraph::CooperativePayoutFailed {
                                assignee,
                                graph_idx: GraphIdx {
                                    deposit: self.context().deposit_idx(),
                                    operator: assignee,
                                },
                            },
                        )],
                        state_mutation: StateMutation::Mutated,
                    });
                }

                *last_block_height = new_block.block_height;

                Ok(SMOutput {
                    duties: vec![],
                    signals: vec![],
                    state_mutation: StateMutation::Mutated,
                })
            }

            DepositState::Spent { .. } | DepositState::Aborted | DepositState::Skipped(_) => {
                Err(DSMError::rejected(
                    self.state().clone(),
                    new_block.into(),
                    "New blocks irrelevant in terminal state",
                ))
            }
        }
    }
}
