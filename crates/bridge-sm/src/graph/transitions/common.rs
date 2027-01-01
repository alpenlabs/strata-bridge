use std::sync::Arc;

use bitcoin::Txid;
use musig2::secp256k1::schnorr::Signature;
use strata_bridge_connectors::{Connector, ParentTx, prelude::MultiAnchor};
use strata_bridge_primitives::types::BitcoinBlockHeight;
use strata_bridge_tx_graph::game_graph::DepositParams;

use crate::graph::{
    config::GraphSMCfg,
    context::GraphSMCtx,
    duties::{GraphDuty, MultiAnchorSpend},
    errors::{GSMError, GSMResult},
    events::NewBlockEvent,
    machine::{GSMOutput, GraphSM, bridge_proof_duty, unpack_game},
    state::GraphState,
    watchtower::{multi_anchor_spend_for_pov, watchtower_slot_for_operator},
};

impl GraphSM {
    /// Processes information about new blocks and applies any updates related to block height
    /// timeouts
    pub(crate) fn notify_new_block(
        &mut self,
        cfg: Arc<GraphSMCfg>,
        new_block_event: NewBlockEvent,
    ) -> GSMResult<GSMOutput> {
        let last_processed_block_height = self.state().last_processed_block_height();
        if last_processed_block_height.is_some_and(|height| *height >= new_block_event.block_height)
        {
            return Err(GSMError::rejected(
                self.state().clone(),
                new_block_event.into(),
                "Rejecting already processed block".to_string(),
            ));
        }

        let graph_ctx = self.context().clone();

        match self.state_mut() {
            GraphState::Created {
                last_block_height, ..
            }
            | GraphState::GraphGenerated {
                last_block_height, ..
            }
            | GraphState::AdaptorsVerified {
                last_block_height, ..
            }
            | GraphState::NoncesCollected {
                last_block_height, ..
            }
            | GraphState::GraphSigned {
                last_block_height, ..
            }
            | GraphState::Fulfilled {
                last_block_height, ..
            } => {
                *last_block_height = new_block_event.block_height;
                Ok(GSMOutput::new())
            }

            GraphState::Assigned {
                last_block_height,
                graph_data,
                graph_summary,
                signatures,
                deadline,
                stake_spent,
                ..
            } => {
                // If deadline has elapsed, revert to GraphSigned state
                if new_block_event.block_height >= *deadline {
                    self.state = GraphState::GraphSigned {
                        last_block_height: new_block_event.block_height,
                        graph_data: graph_data.clone(),
                        graph_summary: graph_summary.clone(),
                        agg_nonces: None,
                        signatures: signatures.clone(),
                        stake_spent: *stake_spent,
                    };
                } else {
                    *last_block_height = new_block_event.block_height;
                }

                Ok(GSMOutput::new())
            }

            GraphState::Claimed {
                last_block_height,
                graph_data,
                claim_block_height,
                signatures,
                ..
            } => {
                // Extract context values before the match to avoid borrow conflicts
                let claim_height = *claim_block_height;
                *last_block_height = new_block_event.block_height;

                let contest_timeout = u64::from(cfg.game_graph_params.contest_timelock.value());
                let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();

                if is_own_graph && new_block_event.block_height > claim_height + contest_timeout {
                    let (game_graph, sigs) = unpack_game(&cfg, &graph_ctx, graph_data, signatures);
                    let signed_uncontested_payout_tx = game_graph
                        .uncontested_payout
                        .finalize(sigs.uncontested_payout);

                    return Ok(GSMOutput::with_duties(vec![
                        GraphDuty::PublishUncontestedPayout {
                            signed_uncontested_payout_tx,
                        },
                    ]));
                }

                Ok(GSMOutput::new())
            }

            GraphState::Contested {
                last_block_height,
                contest_block_height,
                fulfillment_txid,
                graph_data,
                graph_summary,
                signatures,
                last_bridge_proof_attempt_height,
                ..
            } => {
                *last_block_height = new_block_event.block_height;
                let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());

                if let Some(slash_duty) = check_slash_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    *fulfillment_txid,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![slash_duty]));
                }

                // `proof_timelock` is smaller than the `payout_timelock` so check this second for
                // narrowing.
                //
                // The owner never publishes its own timeout: it conflicts with the owner's bridge
                // proof, which can still confirm after the timelock.
                let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();
                if !is_own_graph
                    && new_block_event.block_height > *contest_block_height + proof_timelock
                {
                    let (game_graph, sigs) = unpack_game(&cfg, &graph_ctx, graph_data, signatures);
                    let cpfp_anchor =
                        timeout_anchor_for_pov(&game_graph.bridge_proof_timeout, &graph_ctx);
                    let signed_timeout_tx = game_graph
                        .bridge_proof_timeout
                        .finalize(sigs.bridge_proof_timeout);

                    return Ok(GSMOutput::with_duties(vec![
                        GraphDuty::PublishBridgeProofTimeout {
                            signed_timeout_tx,
                            cpfp_anchor,
                        },
                    ]));
                }

                if let Some(duty) = check_bridge_proof_attempt(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    *last_bridge_proof_attempt_height,
                    graph_data,
                    graph_summary.contest,
                ) {
                    *last_bridge_proof_attempt_height = Some(new_block_event.block_height);
                    return Ok(GSMOutput::with_duties(vec![duty]));
                }

                Ok(GSMOutput::new())
            }

            GraphState::BridgeProofPosted {
                last_block_height,
                contest_block_height,
                fulfillment_txid,
                graph_data,
                signatures,
                ..
            } => {
                *last_block_height = new_block_event.block_height;

                if let Some(slash_duty) = check_slash_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    *fulfillment_txid,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![slash_duty]));
                }

                if let Some(contested_payout_duty) = check_contested_payout_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![contested_payout_duty]));
                }

                Ok(GSMOutput::new())
            }

            GraphState::BridgeProofTimedout {
                last_block_height,
                contest_block_height,
                fulfillment_txid,
                graph_data,
                signatures,
                ..
            } => {
                *last_block_height = new_block_event.block_height;

                if let Some(slash_duty) = check_slash_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    *fulfillment_txid,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![slash_duty]));
                }

                Ok(GSMOutput::new())
            }

            GraphState::CounterProofPosted {
                last_block_height,
                graph_data,
                graph_summary,
                signatures,
                fulfillment_txid,
                contest_block_height,
                refuted_bridge_proof_txid,
                counterproofs_and_confs,
                last_bridge_proof_attempt_height,
                ..
            } => {
                *last_block_height = new_block_event.block_height;

                if let Some(slash_duty) = check_slash_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    *fulfillment_txid,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![slash_duty]));
                }

                if let Some(contested_payout_duty) = check_contested_payout_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![contested_payout_duty]));
                }

                let nack_timelock = u64::from(cfg.game_graph_params.nack_timelock.value());
                let proof_timelock = u64::from(cfg.game_graph_params.proof_timelock.value());
                let pov_idx = graph_ctx.operator_table().pov_idx();

                // If proof is missing, then we use the absence of a valid fulfillment txid as a
                // proxy for determining whether a claim is valid.
                let invalid_claim =
                    refuted_bridge_proof_txid.is_none() && fulfillment_txid.is_none();

                let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();
                if !is_own_graph
                    && invalid_claim
                    && new_block_event.block_height > *contest_block_height + proof_timelock
                {
                    let (game_graph, sigs) = unpack_game(&cfg, &graph_ctx, graph_data, signatures);
                    let cpfp_anchor =
                        timeout_anchor_for_pov(&game_graph.bridge_proof_timeout, &graph_ctx);
                    let signed_timeout_tx = game_graph
                        .bridge_proof_timeout
                        .finalize(sigs.bridge_proof_timeout);

                    return Ok(GSMOutput::with_duties(vec![
                        GraphDuty::PublishBridgeProofTimeout {
                            signed_timeout_tx,
                            cpfp_anchor,
                        },
                    ]));
                }

                // A counterproof can confirm before the owner's bridge proof, which is still owed.
                if refuted_bridge_proof_txid.is_none()
                    && let Some(duty) = check_bridge_proof_attempt(
                        &cfg,
                        &graph_ctx,
                        new_block_event.block_height,
                        *contest_block_height,
                        *last_bridge_proof_attempt_height,
                        graph_data,
                        graph_summary.contest,
                    )
                {
                    *last_bridge_proof_attempt_height = Some(new_block_event.block_height);
                    return Ok(GSMOutput::with_duties(vec![duty]));
                }

                // If the pov operator has NOT submitted a counterproof, return early with no
                // duties since ACK by pov operator is only possible if they have submitted the
                // counterproof.
                let Some(pov_counterproof) = counterproofs_and_confs.get(&pov_idx) else {
                    return Ok(GSMOutput::new());
                };

                // There is no-op for non-graph owners until the NACK timelock has expired as ACK
                // can only be posted after the NACK timelock has expired.
                // Graph owner should publish counterproof nack but this duty is handled in the
                // process_counterproof_confirmed and retry. Hence, return with no duties.
                if new_block_event.block_height <= pov_counterproof.conf_height + nack_timelock {
                    return Ok(GSMOutput::new());
                }

                // NACK window has elapsed, so the counterprover can now publish ACK.
                let graph_idx = graph_ctx.graph_idx();
                let graph_owner_idx = graph_ctx.operator_idx();
                let watchtower_slot = watchtower_slot_for_operator(graph_ctx.operator_table(), graph_owner_idx, pov_idx)
                    .unwrap_or_else(|| {
                        panic!(
                            "recorded POV counterproof but missing watchtower slot \
                             (graph_idx={graph_idx:?}, graph_owner_idx={graph_owner_idx}, pov_idx={pov_idx},
                             block_height={})",
                            new_block_event.block_height,
                        )
                    });

                let (game_graph, sigs) = unpack_game(&cfg, &graph_ctx, graph_data, signatures);
                let counterproof_graph =
                    game_graph
                        .counterproofs
                        .get(watchtower_slot)
                        .unwrap_or_else(|| {
                            panic!(
                                "missing counterproof graph for computed watchtower slot (graph_idx={graph_idx:?}, \
                                    graph_owner_idx={graph_owner_idx}, pov_idx={pov_idx}, block_height={}, slot={watchtower_slot})",
                                new_block_event.block_height,
                            )
                        });

                let watchtower_sigs = sigs.watchtowers.get(watchtower_slot).unwrap_or_else(|| {
                    panic!(
                        "missing watchtower signatures for computed watchtower slot \
                         (graph_idx={graph_idx:?}, graph_owner_idx={graph_owner_idx}, pov_idx={pov_idx}, block_height={}, slot={watchtower_slot})",
                        new_block_event.block_height,
                    )
                });

                // The anchor key comes from the connector that built the anchor output.
                let anchor_key = counterproof_graph
                    .counterproof_ack
                    .cpfp_connector()
                    .internal_key();
                let signed_counter_proof_ack_tx = counterproof_graph
                    .counterproof_ack
                    .clone()
                    .finalize(watchtower_sigs.counterproof_ack);

                Ok(GSMOutput::with_duties(vec![
                    GraphDuty::PublishCounterProofAck {
                        signed_counter_proof_ack_tx,
                        anchor_key,
                    },
                ]))
            }

            GraphState::AllNackd {
                last_block_height,
                graph_data,
                signatures,
                contest_block_height,
                ..
            } => {
                *last_block_height = new_block_event.block_height;

                if let Some(contested_payout_duty) = check_contested_payout_timeout(
                    &cfg,
                    &graph_ctx,
                    new_block_event.block_height,
                    *contest_block_height,
                    graph_data.clone(),
                    signatures,
                ) {
                    return Ok(GSMOutput::with_duties(vec![contested_payout_duty]));
                }

                Ok(GSMOutput::new())
            }

            GraphState::Acked {
                last_block_height,
                graph_data,
                signatures,
                contest_block_height,
                ..
            } => {
                *last_block_height = new_block_event.block_height;
                let payout_timelock =
                    u64::from(cfg.game_graph_params.contested_payout_timelock.value());
                let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();

                // Non-graph owners publish slash once the payout timelock has expired.
                if !is_own_graph
                    && new_block_event.block_height > *contest_block_height + payout_timelock
                {
                    let (game_graph, sigs) = unpack_game(&cfg, &graph_ctx, graph_data, signatures);
                    let signed_slash_tx = game_graph.slash.finalize(sigs.slash);

                    return Ok(GSMOutput::with_duties(vec![GraphDuty::PublishSlash {
                        signed_slash_tx,
                    }]));
                }

                Ok(GSMOutput::new())
            }

            // Terminal states do not process new blocks
            GraphState::Withdrawn { .. }
            | GraphState::Slashed { .. }
            | GraphState::Aborted { .. } => Err(GSMError::rejected(
                self.state().clone(),
                new_block_event.into(),
                "New blocks irrelevant in terminal state",
            )),
        }
    }
}

/// If the POV operator owns the graph, the delay past the contest has elapsed and the last attempt
/// is at least the retry interval old, returns a [`GraphDuty::GenerateAndPublishBridgeProof`].
///
/// Every attempt asks for a proof that covers `contest_block_height + proof_delay_blocks`, so a
/// retry asks for the same height as the first attempt. With a delay of `0` this fires on, and asks
/// for, the contest block.
pub(super) fn check_bridge_proof_attempt(
    cfg: &GraphSMCfg,
    graph_ctx: &GraphSMCtx,
    block_height: BitcoinBlockHeight,
    contest_block_height: BitcoinBlockHeight,
    last_attempt_height: Option<BitcoinBlockHeight>,
    graph_data: &DepositParams,
    contest_txid: Txid,
) -> Option<GraphDuty> {
    let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();
    let anchor_height = contest_block_height + u64::from(cfg.proof_delay_blocks);
    let delay_elapsed = block_height >= anchor_height;
    let retry_due = last_attempt_height
        .is_none_or(|last| block_height >= last + u64::from(cfg.proof_retry_blocks.get()));

    (is_own_graph && delay_elapsed && retry_due)
        .then(|| bridge_proof_duty(graph_ctx, cfg, graph_data, contest_txid, anchor_height))
}

/// If the payout timelock has expired, the POV operator does not own the graph and the claim has
/// no valid fulfillment, returns a [`GraphDuty::PublishSlash`] duty. Otherwise, returns `None`.
fn check_slash_timeout(
    cfg: &GraphSMCfg,
    graph_ctx: &GraphSMCtx,
    block_height: BitcoinBlockHeight,
    contest_block_height: BitcoinBlockHeight,
    fulfillment_txid: Option<Txid>,
    graph_data: DepositParams,
    signatures: &[Signature],
) -> Option<GraphDuty> {
    let payout_timelock = u64::from(cfg.game_graph_params.contested_payout_timelock.value());
    let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();
    let faulty_claim = fulfillment_txid.is_none();

    if !is_own_graph && faulty_claim && block_height > contest_block_height + payout_timelock {
        let (game_graph, sigs) = unpack_game(cfg, graph_ctx, &graph_data, signatures);
        let signed_slash_tx = game_graph.slash.finalize(sigs.slash);

        return Some(GraphDuty::PublishSlash { signed_slash_tx });
    }

    None
}

/// If the ack timelock has expired and the POV operator owns the graph,
/// returns a [`GraphDuty::PublishContestedPayout`] duty. Otherwise, returns `None`.
fn check_contested_payout_timeout(
    cfg: &GraphSMCfg,
    graph_ctx: &GraphSMCtx,
    block_height: BitcoinBlockHeight,
    contest_block_height: BitcoinBlockHeight,
    graph_data: DepositParams,
    signatures: &[Signature],
) -> Option<GraphDuty> {
    let ack_timelock = u64::from(cfg.game_graph_params.ack_timelock.value());
    let is_own_graph = graph_ctx.operator_idx() == graph_ctx.operator_table().pov_idx();

    if is_own_graph && block_height > contest_block_height + ack_timelock {
        let (game_graph, sigs) = unpack_game(cfg, graph_ctx, &graph_data, signatures);
        let signed_contested_payout_tx =
            game_graph.contested_payout.finalize(sigs.contested_payout);

        return Some(GraphDuty::PublishContestedPayout {
            signed_contested_payout_tx,
        });
    }

    None
}

/// The watchtower leaf of the point-of-view operator on the `MultiAnchor` of `timeout`, the bridge
/// proof timeout.
///
/// # Panics
///
/// Panics when the point-of-view operator owns the graph, because the owner holds no leaf.
fn timeout_anchor_for_pov<T>(timeout: &T, graph_ctx: &GraphSMCtx) -> MultiAnchorSpend
where
    T: ParentTx<CpfpConnector = MultiAnchor>,
{
    multi_anchor_spend_for_pov(
        timeout,
        graph_ctx.operator_table(),
        graph_ctx.operator_idx(),
        graph_ctx.operator_table().pov_idx(),
    )
    .expect("non-owner POV must map to a watchtower slot")
}
