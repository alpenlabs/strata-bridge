//! This module contains the executors for performing duties emitted in the Graph State Machine
//! transitions.

mod asm_fetch;
mod bridge_proof;
mod common;
mod contested;
mod counterproof;
mod counterproof_nack;
mod proving;
mod uncontested;
mod unstaking_burn;

use std::sync::Arc;

use strata_bridge_p2p_types::{NagRequest, NagRequestPayload};
use strata_bridge_primitives::types::GameIndex;
use strata_bridge_sm::graph::{context::GraphSMCtx, duties::GraphDuty};
use tracing::info;

use crate::{
    config::ExecutionConfig,
    errors::ExecutorError,
    graph::{
        bridge_proof::generate_and_publish_bridge_proof,
        common::{publish_claim, publish_graph_nonces, publish_graph_partials, verify_adaptors},
        contested::{
            publish_bridge_proof_timeout, publish_contest, publish_contested_payout,
            publish_counterproof_ack, publish_slash,
        },
        counterproof::evaluate_and_publish_counterproof,
        counterproof_nack::publish_counterproof_nack,
        uncontested::publish_uncontested_payout,
        unstaking_burn::publish_unstaking_burn,
    },
    output_handles::OutputHandles,
};

/// Executes the given graph duty.
pub async fn execute_graph_duty(
    cfg: Arc<ExecutionConfig>,
    output_handles: Arc<OutputHandles>,
    duty: &GraphDuty,
) -> Result<(), ExecutorError> {
    match duty {
        GraphDuty::GenerateGraphData {
            covenant,
            graph_idx,
            deposit_outpoint,
            stake_outpoint,
            unstaking_image,
            operator_table,
            cfg: graph_cfg,
        } => {
            common::generate_graph_data(
                &cfg,
                graph_cfg,
                &output_handles,
                &GraphSMCtx {
                    covenant: *covenant,
                    graph_idx: *graph_idx,
                    deposit_outpoint: *deposit_outpoint,
                    stake_outpoint: *stake_outpoint,
                    unstaking_image: *unstaking_image,
                    operator_table: operator_table.clone(),
                },
            )
            .await
        }
        GraphDuty::VerifyAdaptors {
            graph_idx,
            watchtower_idx,
            sighashes,
            adaptor_pubkey,
            fault_pubkey,
        } => {
            let game_index = GameIndex::try_from(graph_idx.deposit)
                .expect("deposit index does not overflow when mapped to game index");
            verify_adaptors(
                &output_handles,
                *graph_idx,
                game_index,
                *watchtower_idx,
                sighashes,
                *adaptor_pubkey,
                *fault_pubkey,
            )
            .await
        }
        GraphDuty::PublishGraphNonces {
            graph_idx,
            graph_inpoints,
            graph_tweaks,
            sighashes,
            ordered_pubkeys,
        } => {
            publish_graph_nonces(
                &output_handles,
                *graph_idx,
                graph_inpoints,
                graph_tweaks,
                sighashes,
                ordered_pubkeys,
            )
            .await
        }
        GraphDuty::PublishGraphPartials {
            graph_idx,
            agg_nonces,
            sighashes,
            graph_inpoints,
            graph_tweaks,
            claim_txid,
            stake_outpoint,
            ordered_pubkeys,
        } => {
            publish_graph_partials(
                &output_handles,
                *graph_idx,
                agg_nonces,
                sighashes,
                graph_inpoints,
                graph_tweaks,
                *claim_txid,
                *stake_outpoint,
                ordered_pubkeys,
            )
            .await
        }
        GraphDuty::PublishClaim {
            graph_idx,
            watchtowers,
            claim_tx,
        } => publish_claim(&output_handles, *graph_idx, watchtowers, claim_tx).await,
        GraphDuty::PublishUncontestedPayout {
            signed_uncontested_payout_tx,
        } => publish_uncontested_payout(&output_handles, signed_uncontested_payout_tx).await,
        GraphDuty::PublishUnstakingBurn {
            graph_idx,
            unstaking_burn_tx,
            unstaking_preimage,
        } => {
            publish_unstaking_burn(
                &cfg,
                &output_handles,
                *graph_idx,
                unstaking_burn_tx.clone(),
                *unstaking_preimage,
            )
            .await
        }
        GraphDuty::PublishContest {
            contest_tx,
            n_of_n_signature,
            watchtower_index,
        } => {
            publish_contest(
                &output_handles,
                contest_tx.clone(),
                n_of_n_signature,
                *watchtower_index,
            )
            .await
        }
        GraphDuty::GenerateAndPublishBridgeProof {
            graph_idx,
            anchor_height,
            contest_txid,
            game_index,
            contest_proof_connector,
            operator_pubkey,
        } => {
            generate_and_publish_bridge_proof(
                &cfg,
                &output_handles,
                graph_idx.deposit,
                graph_idx.operator,
                *anchor_height,
                *contest_txid,
                *game_index,
                *contest_proof_connector,
                *operator_pubkey,
            )
            .await
        }
        GraphDuty::PublishBridgeProofTimeout {
            signed_timeout_tx,
            cpfp_anchor,
        } => publish_bridge_proof_timeout(&output_handles, signed_timeout_tx, cpfp_anchor).await,
        GraphDuty::PotentialCounterProof {
            graph_idx,
            last_block_height,
            game_index,
            counterproof_tx,
            n_of_n_signature,
            proof,
            bridge_proof_tx,
            operator_table,
            cfg: graph_cfg,
        } => {
            evaluate_and_publish_counterproof(
                graph_cfg,
                &cfg,
                &output_handles,
                counterproof_tx.clone(),
                graph_idx.operator,
                graph_idx.deposit,
                *game_index,
                *last_block_height,
                *n_of_n_signature,
                proof.clone(),
                bridge_proof_tx.clone(),
                operator_table,
            )
            .await
        }
        GraphDuty::PublishCounterProofAck {
            signed_counter_proof_ack_tx,
            anchor_key,
        } => {
            publish_counterproof_ack(&output_handles, signed_counter_proof_ack_tx, *anchor_key)
                .await
        }
        GraphDuty::PublishCounterProofNack {
            deposit_idx,
            counterprover_idx,
            completed_signatures,
            counterproof_nack_tx,
        } => {
            let game_index = GameIndex::try_from(*deposit_idx)
                .expect("deposit index does not overflow when mapped to game index");
            publish_counterproof_nack(
                &output_handles,
                *deposit_idx,
                game_index,
                *counterprover_idx,
                *completed_signatures,
                counterproof_nack_tx.clone(),
            )
            .await
        }
        GraphDuty::PublishSlash { signed_slash_tx } => {
            publish_slash(&output_handles, signed_slash_tx).await
        }
        GraphDuty::PublishContestedPayout {
            signed_contested_payout_tx,
        } => publish_contested_payout(&output_handles, signed_contested_payout_tx).await,
        GraphDuty::Nag { duty } => {
            let (graph_idx, operator_idx, nag_request) = match duty {
                strata_bridge_sm::graph::duties::NagDuty::NagGraphData {
                    graph_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *graph_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::GraphData {
                            graph_idx: *graph_idx,
                        },
                    },
                ),
                strata_bridge_sm::graph::duties::NagDuty::NagGraphNonces {
                    graph_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *graph_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::GraphNonces {
                            graph_idx: *graph_idx,
                        },
                    },
                ),
                strata_bridge_sm::graph::duties::NagDuty::NagGraphPartials {
                    graph_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *graph_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::GraphPartials {
                            graph_idx: *graph_idx,
                        },
                    },
                ),
            };

            info!(%graph_idx, %operator_idx, payload = ?nag_request.payload, "executing nag duty to request missing graph peer data");

            output_handles
                .msg_handler
                .write()
                .await
                .send_nag_request(nag_request, None)
                .await?;

            info!(%graph_idx, %operator_idx, "published graph nag request");
            Ok(())
        }
    }
}
