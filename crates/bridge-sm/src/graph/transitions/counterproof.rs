use std::{collections::BTreeMap, sync::Arc};

use bitcoin::Transaction;
use strata_bridge_tx_graph::{
    game_graph::{DepositParams, GameConnectors, GameGraphSummary},
    transactions::prelude::{CounterproofNackData, CounterproofNackTx},
};
use strata_mosaic_client_api::types::{COUNTERPROOF_N_DATA, CompletedSignatures, Signature};

use super::common::check_bridge_proof_attempt;
use crate::graph::{
    config::GraphSMCfg,
    duties::GraphDuty,
    errors::{GSMError, GSMResult},
    events::CounterProofConfirmedEvent,
    machine::{GSMOutput, GraphSM},
    state::{CounterproofData, GraphState},
};

impl GraphSM {
    /// Processes the event where a counterproof transaction has been confirmed on-chain.
    pub(crate) fn process_counterproof(
        &mut self,
        cfg: Arc<GraphSMCfg>,
        event: CounterProofConfirmedEvent,
    ) -> GSMResult<GSMOutput> {
        self.check_operator_idx(event.counterprover_idx, &event)?;

        match self.state.clone() {
            GraphState::Contested {
                graph_data,
                graph_summary,
                signatures,
                fulfillment_txid,
                contest_block_height,
                mut last_bridge_proof_attempt_height,
                stake_spent,
                payout_connector_spent,
                ..
            } => {
                let (mut duties, completed_signatures) =
                    self.validate_counterproof_and_nack(&cfg, &event, &graph_data, &graph_summary)?;

                // `notify_new_block` skips the block this transition absorbs, so attempt it here.
                if let Some(duty) = check_bridge_proof_attempt(
                    &cfg,
                    self.context(),
                    event.counterproof_block_height,
                    contest_block_height,
                    last_bridge_proof_attempt_height,
                    &graph_data,
                    graph_summary.contest,
                ) {
                    last_bridge_proof_attempt_height = Some(event.counterproof_block_height);
                    duties.push(duty);
                }

                let mut counterproofs_and_confs = BTreeMap::new();
                counterproofs_and_confs.insert(
                    event.counterprover_idx,
                    CounterproofData {
                        txid: event.tx.compute_txid(),
                        conf_height: event.counterproof_block_height,
                        completed_signatures,
                    },
                );

                self.state = GraphState::CounterProofPosted {
                    last_block_height: event.counterproof_block_height,
                    graph_data,
                    graph_summary,
                    signatures,
                    fulfillment_txid,
                    contest_block_height,
                    refuted_bridge_proof: None,
                    counterproofs_and_confs,
                    counterproof_nacks: BTreeMap::new(),
                    last_bridge_proof_attempt_height,
                    stake_spent,
                    payout_connector_spent,
                    payout_block_data: self.state.payout_block_data(),
                };

                Ok(GSMOutput::with_duties(duties))
            }
            GraphState::BridgeProofPosted {
                last_block_height,
                graph_data,
                graph_summary,
                signatures,
                fulfillment_txid,
                contest_block_height,
                bridge_proof_tx,
                proof,
                stake_spent,
                payout_connector_spent,
                ..
            } => {
                let (nack_duties, completed_signatures) =
                    self.validate_counterproof_and_nack(&cfg, &event, &graph_data, &graph_summary)?;

                let mut counterproofs_and_confs = BTreeMap::new();
                counterproofs_and_confs.insert(
                    event.counterprover_idx,
                    CounterproofData {
                        txid: event.tx.compute_txid(),
                        conf_height: event.counterproof_block_height,
                        completed_signatures,
                    },
                );

                self.state = GraphState::CounterProofPosted {
                    last_block_height,
                    graph_data,
                    graph_summary,
                    signatures,
                    fulfillment_txid,
                    contest_block_height,
                    refuted_bridge_proof: Some((bridge_proof_tx, proof)),
                    counterproofs_and_confs,
                    counterproof_nacks: BTreeMap::new(),
                    last_bridge_proof_attempt_height: None,
                    stake_spent,
                    payout_connector_spent,
                    payout_block_data: self.state.payout_block_data(),
                };

                Ok(GSMOutput::with_duties(nack_duties))
            }
            GraphState::CounterProofPosted {
                mut counterproofs_and_confs,
                graph_data,
                graph_summary,
                signatures,
                fulfillment_txid,
                contest_block_height,
                refuted_bridge_proof,
                counterproof_nacks,
                mut last_bridge_proof_attempt_height,
                stake_spent,
                payout_connector_spent,
                ..
            } => {
                if counterproofs_and_confs.contains_key(&event.counterprover_idx) {
                    return Err(GSMError::duplicate(self.state.clone(), event.into()));
                }

                let (mut duties, completed_signatures) =
                    self.validate_counterproof_and_nack(&cfg, &event, &graph_data, &graph_summary)?;

                if refuted_bridge_proof.is_none()
                    && let Some(duty) = check_bridge_proof_attempt(
                        &cfg,
                        self.context(),
                        event.counterproof_block_height,
                        contest_block_height,
                        last_bridge_proof_attempt_height,
                        &graph_data,
                        graph_summary.contest,
                    )
                {
                    last_bridge_proof_attempt_height = Some(event.counterproof_block_height);
                    duties.push(duty);
                }

                counterproofs_and_confs.insert(
                    event.counterprover_idx,
                    CounterproofData {
                        txid: event.tx.compute_txid(),
                        conf_height: event.counterproof_block_height,
                        completed_signatures,
                    },
                );

                self.state = GraphState::CounterProofPosted {
                    last_block_height: event.counterproof_block_height,
                    graph_data,
                    graph_summary,
                    signatures,
                    fulfillment_txid,
                    contest_block_height,
                    refuted_bridge_proof,
                    counterproofs_and_confs,
                    counterproof_nacks,
                    last_bridge_proof_attempt_height,
                    stake_spent,
                    payout_connector_spent,
                    payout_block_data: self.state.payout_block_data(),
                };

                Ok(GSMOutput::with_duties(duties))
            }
            state => Err(GSMError::invalid_event(state, event.into(), None)),
        }
    }

    /// Validates the counterproof txid, decodes the per-byte operator signatures from its
    /// witness, and builds a [`GraphDuty::PublishCounterProofNack`] duty if the current operator
    /// is the POV. Returns the duties alongside the decoded signatures so the caller can persist
    /// them on [`CounterproofData`].
    fn validate_counterproof_and_nack(
        &self,
        cfg: &GraphSMCfg,
        event: &CounterProofConfirmedEvent,
        graph_data: &DepositParams,
        graph_summary: &GameGraphSummary,
    ) -> GSMResult<(Vec<GraphDuty>, CompletedSignatures)> {
        let counterproof_txid = event.tx.compute_txid();

        // Resolve the watchtower slot associated with the given counterproof transaction.
        let (watchtower_slot, _) = graph_summary
            .counterproofs
            .iter()
            .enumerate()
            .find(|(_slot, summary)| summary.counterproof == counterproof_txid)
            .ok_or_else(|| {
                GSMError::rejected(
                    self.state.clone(),
                    event.clone().into(),
                    "Invalid counterproof transaction",
                )
            })?;

        let completed_signatures = self.decode_completed_sigs(&event.tx, event)?;

        let pov_idx = self.context().operator_table().pov_idx();
        let duties = if self.context().operator_idx() == pov_idx {
            let setup_params = self.context().generate_setup_params(cfg, graph_data);
            let connectors =
                GameConnectors::new(graph_data.game_index, &cfg.game_graph_params, &setup_params);

            let counterproof_connector =
                connectors
                    .counterproof
                    .get(watchtower_slot)
                    .ok_or_else(|| {
                        GSMError::rejected(
                            self.state.clone(),
                            event.clone().into(),
                            format!(
                                "missing counterproof connector for watchtower slot \
                                 {watchtower_slot}"
                            ),
                        )
                    })?;

            let nack_data = CounterproofNackData { counterproof_txid };
            let counterproof_nack_tx = CounterproofNackTx::new(nack_data, *counterproof_connector);

            vec![GraphDuty::PublishCounterProofNack {
                deposit_idx: self.context().deposit_idx(),
                counterprover_idx: event.counterprover_idx,
                completed_signatures,
                counterproof_nack_tx,
            }]
        } else {
            Vec::new()
        };

        Ok((duties, completed_signatures))
    }

    /// Decodes the per-byte operator signatures from an on-chain Counterproof tx, in byte order.
    fn decode_completed_sigs(
        &self,
        counterproof_tx: &Transaction,
        event: &CounterProofConfirmedEvent,
    ) -> GSMResult<CompletedSignatures> {
        // `+ 3` accounts for the trailing n-of-n signature, leaf script, and control block
        // that follow the per-byte operator signatures in the counterproof witness.
        const WANT: usize = COUNTERPROOF_N_DATA + 3;

        let witness_len = counterproof_tx.input[0].witness.len();
        if witness_len != WANT {
            return Err(GSMError::rejected(
                self.state.clone(),
                event.clone().into(),
                format!("counterproof witness has {witness_len} elements, expected {WANT}"),
            ));
        }

        // Witness layout is `[sig_{N-1}, .., sig_0, n-of-n sig, leaf script, control block]` —
        // operator signatures pushed `.rev()`, then 3 trailing items. Reverse + skip(3) recovers
        // `[sig_0, .., sig_{N-1}]`.
        let mut items = counterproof_tx.input[0].witness.to_vec();
        items.reverse();
        let sigs: Vec<Signature> = items
            .into_iter()
            .skip(3)
            .enumerate()
            .map(|(idx, w)| {
                Signature::from_slice(&w).map_err(|_| {
                    GSMError::rejected(
                        self.state.clone(),
                        event.clone().into(),
                        format!("counterproof witness signature {idx} is malformed"),
                    )
                })
            })
            .collect::<GSMResult<Vec<_>>>()?;

        sigs.try_into().map_err(|_| {
            GSMError::rejected(
                self.state.clone(),
                event.clone().into(),
                "counterproof witness has an invalid signature count",
            )
        })
    }
}
