use std::sync::Arc;

use crate::deposit::{
    config::DepositSMCfg,
    duties::DepositDuty,
    errors::DSMResult,
    machine::{DSMOutput, DepositSM, has_all_payout_partials},
    state::DepositState,
};

impl DepositSM {
    /// Emits retriable duties for the current state.
    pub(crate) fn process_retry_tick(
        &self,
        cfg: Arc<DepositSMCfg>,
        live_payout_timeout: u64,
    ) -> DSMResult<DSMOutput> {
        let operator_table_cardinality = self.context().operator_table().cardinality();
        let duties = match self.state() {
            DepositState::DepositPartialsCollected {
                deposit_transaction,
                ..
            } => vec![DepositDuty::PublishDeposit {
                signed_deposit_transaction: deposit_transaction.clone(),
            }],
            DepositState::Assigned {
                assignee,
                deadline,
                recipient_desc,
                ..
            } if self.context().operator_table().pov_idx() == *assignee => {
                vec![DepositDuty::FulfillWithdrawalRequest {
                    deposit_idx: self.context().deposit_idx(),
                    covenant: self.context().covenant(),
                    assignee: *assignee,
                    watchtowers: self.context().watchtower_idxs(*assignee),
                    deadline: *deadline,
                    recipient_desc: recipient_desc.clone(),
                    cfg: cfg.clone(),
                }]
            }
            DepositState::Fulfilled { assignee, .. }
                if self.context().operator_table().pov_idx() == *assignee
                    // A zero timeout disables the cooperative payout path.
                    && live_payout_timeout > 0 =>
            {
                vec![DepositDuty::RequestPayoutNonces {
                    deposit_idx: self.context().deposit_idx(),
                    pov_operator_idx: self.context().operator_table().pov_idx(),
                    payout_descriptor: None,
                }]
            }
            // Another node might not have received the broadcasted payout descriptor, so we need to
            // re-broadcast it. It can also be the case that the other node rejects the descriptor
            // because it sees the fulfillment late.
            DepositState::PayoutDescriptorReceived {
                payout_nonces,
                cooperative_payout_tx,
                assignee,
                ..
            } if live_payout_timeout > 0
                && payout_nonces.len() != operator_table_cardinality
                && self.context().operator_table().pov_idx() == *assignee =>
            {
                vec![DepositDuty::RequestPayoutNonces {
                    deposit_idx: self.context().deposit_idx(),
                    pov_operator_idx: self.context().operator_table().pov_idx(),
                    payout_descriptor: Some(cooperative_payout_tx.payout_descriptor(cfg.network())),
                }]
            }
            DepositState::PayoutNoncesCollected {
                assignee,
                cooperative_payout_tx,
                payout_aggregated_nonce,
                payout_partial_signatures,
                ..
            } if self.context().operator_table().pov_idx() == *assignee
                && has_all_payout_partials(
                    &self.context().operator_table().operator_idxs(),
                    *assignee,
                    payout_partial_signatures,
                ) =>
            {
                let ordered_pubkeys = self
                    .context()
                    .operator_table()
                    .btc_keys()
                    .into_iter()
                    .map(|pk| pk.x_only_public_key().0)
                    .collect();

                vec![DepositDuty::PublishPayout {
                    deposit_outpoint: self.context().deposit_outpoint(),
                    agg_nonce: payout_aggregated_nonce.clone(),
                    collected_partials: payout_partial_signatures.clone(),
                    payout_coop_tx: Box::new(cooperative_payout_tx.clone()),
                    ordered_pubkeys,
                    pov_operator_idx: self.context().operator_table().pov_idx(),
                }]
            }
            // Re-broadcast the sweep until the spend is observed on chain. Every operator
            // retries: the transaction is deterministic, so duplicates are harmless.
            DepositState::SweepNoncesCollected {
                sweep_tx,
                sweep_agg_nonce,
                sweep_partials,
                ..
            } if operator_table_cardinality == sweep_partials.len() => {
                let ordered_pubkeys = self
                    .context()
                    .operator_table()
                    .btc_keys()
                    .into_iter()
                    .map(|pk| pk.x_only_public_key().0)
                    .collect();

                vec![DepositDuty::PublishSweep {
                    deposit_outpoint: self.context().deposit_outpoint(),
                    agg_nonce: sweep_agg_nonce.clone(),
                    collected_partials: sweep_partials.clone(),
                    sweep_tx: Box::new(sweep_tx.clone()),
                    ordered_pubkeys,
                }]
            }
            _ => Vec::new(),
        };

        Ok(DSMOutput::with_duties(duties).mark_unchanged())
    }
}
