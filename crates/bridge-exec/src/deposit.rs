//! This module contains the executors for performing duties related to deposits.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use bitcoin::{
    Amount, OutPoint, Transaction, TxOut, Txid,
    secp256k1::{Message, PublicKey, XOnlyPublicKey, schnorr},
};
use bitcoin_bosd::Descriptor;
use bitcoind_async_client::traits::Reader;
use btc_tracker::cpfp::DeadlineClass;
use musig2::{AggNonce, PartialSignature, PubNonce, aggregate_partial_signatures};
use operator_wallet::{GeneralUtxoPolicy, LeaseOwner};
use secret_service_proto::v2::traits::{Musig2Params, Musig2Signer, SecretService};
use strata_bridge_connectors::{ParentTx, SigningInfo};
use strata_bridge_db::{traits::BridgeDb, types::FundingAssignment};
use strata_bridge_p2p_types::{NagRequest, NagRequestPayload, PayoutDescriptor};
use strata_bridge_primitives::{
    covenant::CovenantId,
    key_agg::create_agg_ctx,
    scripts::taproot::TaprootTweak,
    types::{BitcoinBlockHeight, DepositIdx, GraphIdx, OperatorIdx},
};
use strata_bridge_screening_api::{DepositRequest, WithdrawalRequest};
use strata_bridge_sm::deposit::{
    config::DepositSMCfg,
    duties::{DepositDuty, NagDuty},
};
use strata_bridge_tx_graph::transactions::prelude::{
    CooperativePayoutTx, SweepTx, WithdrawalFulfillmentData, WithdrawalFulfillmentTx,
};
use tracing::{error, info, warn};

use crate::{
    chain::{self, CpfpKind, is_outpoint_unspent, is_txid_onchain, publish_signed_transaction},
    config::ExecutionConfig,
    cpfp::adapters::multi_anchor_spend_material,
    errors::ExecutorError,
    fees::funding_fee_rate,
    mosaic_setup::ensure_evaluator_setups,
    output_handles::OutputHandles,
    sidecar_hook,
};

/// Executes the given deposit duty.
pub async fn execute_deposit_duty(
    cfg: Arc<ExecutionConfig>,
    output_handles: Arc<OutputHandles>,
    duty: &DepositDuty,
) -> Result<(), ExecutorError> {
    match duty {
        DepositDuty::RequestParticipation {
            deposit_idx,
            deposit_request_outpoint,
            amount,
        } => {
            request_participation(
                &output_handles,
                *deposit_idx,
                *deposit_request_outpoint,
                *amount,
            )
            .await
        }
        DepositDuty::PublishDepositNonce {
            deposit_idx,
            drt_outpoint,
            claim_txids,
            ordered_pubkeys,
            drt_tweak,
            sighash,
        } => {
            publish_deposit_nonce(
                &output_handles,
                *deposit_idx,
                *drt_outpoint,
                claim_txids,
                ordered_pubkeys,
                *drt_tweak,
                *sighash,
            )
            .await
        }
        DepositDuty::PublishDepositPartial {
            deposit_idx,
            drt_outpoint,
            claim_txids,
            signing_info,
            deposit_agg_nonce,
            ordered_pubkeys,
        } => {
            publish_deposit_partial(
                &output_handles,
                *deposit_idx,
                *drt_outpoint,
                claim_txids,
                *signing_info,
                deposit_agg_nonce.clone(),
                ordered_pubkeys,
            )
            .await
        }
        DepositDuty::PublishDeposit {
            signed_deposit_transaction,
        } => publish_deposit(&output_handles, signed_deposit_transaction.clone()).await,
        DepositDuty::RequestFulfillmentDecision {
            deposit_idx,
            assignee,
            deadline,
            recipient_desc,
            cfg: deposit_cfg,
        } => {
            request_fulfillment_decision(
                &cfg,
                deposit_cfg,
                &output_handles,
                recipient_desc.clone(),
                *deposit_idx,
                *assignee,
                *deadline,
            )
            .await
        }
        DepositDuty::FulfillWithdrawalRequest {
            deposit_idx,
            covenant,
            assignee,
            watchtowers,
            deadline,
            recipient_desc,
            cfg: deposit_cfg,
        } => {
            fulfill_withdrawal(
                &cfg,
                &output_handles,
                *deposit_idx,
                *covenant,
                *assignee,
                watchtowers,
                *deadline,
                recipient_desc.clone(),
                deposit_cfg,
            )
            .await
        }
        DepositDuty::RequestPayoutNonces {
            deposit_idx,
            pov_operator_idx,
            payout_descriptor,
        } => {
            request_payout_nonces(
                &output_handles,
                *deposit_idx,
                *pov_operator_idx,
                payout_descriptor.clone(),
            )
            .await
        }
        DepositDuty::PublishPayoutNonce {
            deposit_idx,
            deposit_outpoint,
            ordered_pubkeys,
            tweak,
            payout_sighash,
        } => {
            publish_payout_nonce(
                &output_handles,
                *deposit_idx,
                *deposit_outpoint,
                ordered_pubkeys,
                *tweak,
                *payout_sighash,
            )
            .await
        }
        DepositDuty::PublishPayoutPartial {
            deposit_idx,
            deposit_outpoint,
            payout_sighash,
            agg_nonce,
            ordered_pubkeys,
        } => {
            publish_payout_partial(
                &output_handles,
                *deposit_idx,
                *deposit_outpoint,
                *payout_sighash,
                agg_nonce.clone(),
                ordered_pubkeys,
            )
            .await
        }
        DepositDuty::PublishPayout {
            deposit_outpoint,
            agg_nonce,
            collected_partials,
            payout_coop_tx,
            ordered_pubkeys,
            pov_operator_idx,
        } => {
            publish_payout(
                &output_handles,
                *deposit_outpoint,
                agg_nonce.clone(),
                collected_partials.clone(),
                payout_coop_tx.clone(),
                ordered_pubkeys,
                *pov_operator_idx,
            )
            .await
        }
        DepositDuty::PublishSweepNonce {
            deposit_idx,
            deposit_outpoint,
            ordered_pubkeys,
            tweak,
            sweep_sighash,
        } => {
            publish_sweep_nonce(
                &output_handles,
                *deposit_idx,
                *deposit_outpoint,
                ordered_pubkeys,
                *tweak,
                *sweep_sighash,
            )
            .await
        }
        DepositDuty::PublishSweepPartial {
            deposit_idx,
            deposit_outpoint,
            sweep_sighash,
            agg_nonce,
            ordered_pubkeys,
        } => {
            publish_sweep_partial(
                &output_handles,
                *deposit_idx,
                *deposit_outpoint,
                *sweep_sighash,
                agg_nonce.clone(),
                ordered_pubkeys,
            )
            .await
        }
        DepositDuty::PublishSweep {
            deposit_outpoint,
            agg_nonce,
            collected_partials,
            sweep_tx,
            ordered_pubkeys,
        } => {
            publish_sweep(
                &output_handles,
                *deposit_outpoint,
                agg_nonce.clone(),
                collected_partials.clone(),
                sweep_tx.clone(),
                ordered_pubkeys,
            )
            .await
        }
        DepositDuty::Nag { duty } => {
            let (deposit_idx, operator_idx, nag_request) = match duty {
                NagDuty::NagDepositNonce {
                    deposit_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *deposit_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::DepositNonce {
                            deposit_idx: *deposit_idx,
                        },
                    },
                ),
                NagDuty::NagDepositPartial {
                    deposit_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *deposit_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::DepositPartial {
                            deposit_idx: *deposit_idx,
                        },
                    },
                ),
                NagDuty::NagPayoutNonce {
                    deposit_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *deposit_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::PayoutNonce {
                            deposit_idx: *deposit_idx,
                        },
                    },
                ),
                NagDuty::NagPayoutPartial {
                    deposit_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *deposit_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::PayoutPartial {
                            deposit_idx: *deposit_idx,
                        },
                    },
                ),
                NagDuty::NagSweepNonce {
                    deposit_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *deposit_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::SweepNonce {
                            deposit_idx: *deposit_idx,
                        },
                    },
                ),
                NagDuty::NagSweepPartial {
                    deposit_idx,
                    operator_idx,
                    operator_pubkey,
                } => (
                    *deposit_idx,
                    *operator_idx,
                    NagRequest {
                        recipient: operator_pubkey.clone(),
                        payload: NagRequestPayload::SweepPartial {
                            deposit_idx: *deposit_idx,
                        },
                    },
                ),
            };

            info!(%deposit_idx, %operator_idx, payload = ?nag_request.payload, "nagging peer for missing data");

            output_handles
                .msg_handler
                .write()
                .await
                .send_nag_request(nag_request, None)
                .await?;

            info!(%deposit_idx, %operator_idx, "published nag request");
            Ok(())
        }
    }
}

/// Asks whether this node takes part in the deposit, and publishes the decision as a local event.
/// Without an answer it publishes nothing.
async fn request_participation(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    deposit_request_outpoint: OutPoint,
    amount: Amount,
) -> Result<(), ExecutorError> {
    info!(%deposit_idx, %deposit_request_outpoint, %amount, "requesting participation decision");

    let request = DepositRequest {
        drt_txid: deposit_request_outpoint.txid,
        drt_vout: deposit_request_outpoint.vout,
        amount,
    };
    output_handles
        .participation_requests
        .ask(
            output_handles.sidecar_hook.as_deref(),
            deposit_idx,
            &request,
            sidecar_hook::ANSWER_WAIT,
        )
        .await;
    Ok(())
}

/// Publishes the operator's nonce for the deposit transaction signing session.
async fn publish_deposit_nonce(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    drt_outpoint: OutPoint,
    claim_txids: &[Txid],
    ordered_pubkeys: &[XOnlyPublicKey],
    drt_tweak: TaprootTweak,
    sighash: Message,
) -> Result<(), ExecutorError> {
    info!(%drt_outpoint, "checking pre-conditions before generating deposit nonce");
    info!(
        %deposit_idx,
        num_claim_txids = claim_txids.len(),
        "ensuring claim txids are not on chain before signing deposit transaction"
    );
    for claim_txid in claim_txids.iter().copied().collect::<BTreeSet<_>>() {
        if is_txid_onchain(&output_handles.bitcoind_rpc_client, &claim_txid)
            .await
            .map_err(ExecutorError::BitcoinRpcErr)?
        {
            warn!(
                %deposit_idx,
                %claim_txid,
                "claim tx already on chain, aborting deposit signing"
            );
            return Err(ExecutorError::ClaimTxAlreadyOnChain(claim_txid));
        }
    }

    // Create Musig2Params for key-path spend (n-of-n)
    // The tweak is the merkle root of the DRT's take-back script
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak: drt_tweak,
        sighash: *sighash.as_ref(),
    };

    // Generate nonce via secret service
    let nonce: PubNonce = output_handles
        .s2_client
        .musig2_signer()
        .get_pub_nonce(params)
        .await?
        .map_err(|_| ExecutorError::OurPubKeyNotInParams)?;

    // Broadcast via MessageHandler
    output_handles
        .msg_handler
        .write()
        .await
        .send_deposit_nonce(deposit_idx, nonce, None)
        .await?;

    info!(%drt_outpoint, %deposit_idx, "published deposit nonce");
    Ok(())
}

/// Publishes the operator's partial signature for the deposit transaction signing session.
async fn publish_deposit_partial(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    drt_outpoint: OutPoint,
    claim_txids: &[Txid],
    signing_info: SigningInfo,
    deposit_agg_nonce: AggNonce,
    ordered_pubkeys: &[XOnlyPublicKey],
) -> Result<(), ExecutorError> {
    info!(%drt_outpoint, "checking pre-condition before generating deposit partials");
    info!(
        %deposit_idx,
        num_claim_txids = claim_txids.len(),
        "ensuring claim txids are not on chain before signing deposit transaction"
    );
    for claim_txid in claim_txids.iter().copied().collect::<BTreeSet<_>>() {
        if is_txid_onchain(&output_handles.bitcoind_rpc_client, &claim_txid)
            .await
            .map_err(ExecutorError::BitcoinRpcErr)?
        {
            warn!(
                %deposit_idx,
                %claim_txid,
                "claim tx already on chain, aborting deposit signing"
            );
            return Err(ExecutorError::ClaimTxAlreadyOnChain(claim_txid));
        }
    }

    // Create Musig2Params for key-path spend (n-of-n)
    // Must use same params as nonce generation for deterministic nonce recovery
    // The tweak is the merkle root of the DRT's take-back script
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak: signing_info.tweak,
        sighash: *signing_info.sighash.as_ref(),
    };

    // Generate partial signature via secret service
    let partial_sig: PartialSignature = output_handles
        .s2_client
        .musig2_signer()
        .get_our_partial_sig(params, deposit_agg_nonce)
        .await?
        .map_err(|e| match e.to_enum() {
            terrors::E2::A(_) => ExecutorError::OurPubKeyNotInParams,
            terrors::E2::B(_) => ExecutorError::SelfVerifyFailed,
        })?;

    // Broadcast via MessageHandler
    output_handles
        .msg_handler
        .write()
        .await
        .send_deposit_partial(deposit_idx, partial_sig, None)
        .await?;

    info!(%drt_outpoint, %deposit_idx, "published deposit partial");
    Ok(())
}

/// Publishes the deposit transaction to the Bitcoin network.
async fn publish_deposit(
    output_handles: &OutputHandles,
    signed_deposit_transaction: Transaction,
) -> Result<(), ExecutorError> {
    let txid = signed_deposit_transaction.compute_txid();
    let drt_txid = signed_deposit_transaction.input[0].previous_output.txid;
    info!(%txid, %drt_txid, "publishing deposit transaction");

    // The deposit tx has no operator-owned output: the SPS-50 header output is value-zero
    // OP_RETURN and the deposit connector is n_of_n. It also has no keyed anchor — fee is
    // baked into the DRT surcharge (`DepositTx::drt_required`). CPFP isn't possible here;
    // if it gets evicted, the eviction arm re-broadcasts the bare tx at its baked-in rate.
    publish_signed_transaction(
        output_handles,
        &signed_deposit_transaction,
        "deposit",
        CpfpKind::None,
    )
    .await
}

/// Asks whether this node pays the withdrawal, and publishes the decision as a local event. Without
/// an answer it publishes nothing.
///
/// A payment that is already in the mempool is driven without asking: it is public, and no answer
/// can take it back. After a restart only this duty is emitted again, so without this step a
/// decline would leave the live payment without its fee bumps. A closed fulfillment window also
/// ends here, since no answer can lead to a payment.
async fn request_fulfillment_decision(
    cfg: &ExecutionConfig,
    deposit_cfg: &DepositSMCfg,
    output_handles: &OutputHandles,
    recipient_desc: Descriptor,
    deposit_idx: DepositIdx,
    assignee: OperatorIdx,
    deadline: BitcoinBlockHeight,
) -> Result<(), ExecutorError> {
    let unfunded_tx = unfunded_fulfillment_tx(deposit_idx, recipient_desc.clone(), deposit_cfg);
    if redrive_live_fulfillment(output_handles, deposit_idx, &unfunded_tx.output).await? {
        return Ok(());
    }

    if fulfillment_window_closed_at_tip(cfg, output_handles, deposit_idx, deadline).await? {
        return Ok(());
    }

    info!(%deposit_idx, %deadline, dest=%recipient_desc, "requesting withdrawal fulfillment decision");
    let request = WithdrawalRequest {
        deposit_idx,
        assignee,
        deadline,
        amount: deposit_cfg.deposit_amount(),
        operator_fee: deposit_cfg.operator_fee(),
        destination: recipient_desc,
    };
    output_handles
        .fulfillment_requests
        .ask(
            output_handles.sidecar_hook.as_deref(),
            &request,
            sidecar_hook::ANSWER_WAIT,
        )
        .await;
    Ok(())
}

/// Fulfills a user's withdrawal request by fronting funds to the user.
///
/// Only the assignee executes this duty, and only once its evaluator setup with each of
/// `watchtowers` has completed, so that it can defend the claim that reimburses it, and only while
/// the claim-funding output of the assignee's graph is unspent, since that claim cannot be
/// published without it.
#[expect(
    clippy::too_many_arguments,
    reason = "the duty's fields are passed through individually"
)]
async fn fulfill_withdrawal(
    cfg: &ExecutionConfig,
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    covenant: CovenantId,
    assignee: OperatorIdx,
    watchtowers: &BTreeSet<OperatorIdx>,
    deadline: BitcoinBlockHeight,
    recipient_desc: Descriptor,
    deposit_cfg: &DepositSMCfg,
) -> Result<(), ExecutorError> {
    info!(%deposit_idx, %deadline, dest=%recipient_desc, "checking withdrawal fulfillment conditions");

    let unfunded_tx = unfunded_fulfillment_tx(deposit_idx, recipient_desc, deposit_cfg);

    // This runs before the fulfillment window and the fee read: a re-drive builds and prices
    // nothing, so neither may keep a live fulfillment from its bumps, least of all near the
    // deadline.
    if redrive_live_fulfillment(output_handles, deposit_idx, &unfunded_tx.output).await? {
        return Ok(());
    }

    if fulfillment_window_closed_at_tip(cfg, output_handles, deposit_idx, deadline).await? {
        return Ok(());
    }

    ensure_evaluator_setups(output_handles.mosaic_client.as_ref(), watchtowers)
        .await
        .inspect_err(|e| warn!(%deposit_idx, %e, "withholding withdrawal fulfillment"))?;

    let claim_graph = GraphIdx {
        deposit: deposit_idx,
        operator: assignee,
    };
    let claim_funding = output_handles
        .db
        .get_claim_funding_reservation(covenant, claim_graph)
        .await?
        .ok_or(ExecutorError::ClaimFundingReservationMissing(claim_graph))
        .inspect_err(|e| warn!(%deposit_idx, %e, "withholding withdrawal fulfillment"))?
        .outpoint;
    if !is_outpoint_unspent(&output_handles.bitcoind_rpc_client, &claim_funding).await? {
        let e = ExecutorError::ClaimFundingOutPointMissing(claim_funding);
        warn!(%deposit_idx, %e, "withholding withdrawal fulfillment");
        return Err(e);
    }

    info!(%deposit_idx, "pre-conditions satisfied, attempting to fulfill withdrawal request");

    // The following approach trades off maximal liveness for maximal safety:
    // It is not safe to broadcast at a lower fee rate when the network fee rate is high as there is
    // a chance that the fulfillment transaction will be settled after a reassignment, causing an
    // operator to lose funds. The safest approach is to abort.
    let fee_rate = funding_fee_rate(&cfg.fee_quotes, cfg.maximum_fee_rate).await?;
    info!(%fee_rate, "fee rate for withdrawal fulfillment");

    // Fund the transaction via wallet (adds inputs and change). The DB funding assignment
    // happens inside the wallet lock and before signing so duplicate duties cannot assign
    // different UTXOs to the same deposit.
    let wft_psbt = {
        let mut wallet = output_handles.wallet.write().await;

        info!(%deposit_idx, "syncing wallet before funding withdrawal fulfillment tx");
        if let Err(e) = wallet.sync().await {
            warn!(%deposit_idx, ?e, "could not sync wallet, continuing anyway");
        }

        let persisted_funding_outpoints = output_handles
            .db
            .get_withdrawal_funding_outpoints(deposit_idx)
            .await?;

        // Every path that ends with a funded PSBT commits its lease. The database row keeps
        // the funding outpoints of a deposit across duties and across restarts, and the
        // transaction that spends them is signed and published after this block releases the
        // wallet guard.
        //
        // A commit here is not redundant with the row. A lease keeps the outpoints from a second
        // duty while the fulfillment transaction is unconfirmed, and through an eviction, while
        // the row only names them. `commit` is idempotent: a retry whose outpoints are already
        // held adds no second record.
        let funding_result = match persisted_funding_outpoints.as_deref() {
            Some(outpoints) => {
                info!(%deposit_idx, "reusing persisted funding outpoints");
                wallet
                    .fund_v3_transaction_with_inputs(
                        unfunded_tx.output,
                        outpoints,
                        fee_rate,
                        LeaseOwner::WithdrawalFulfillment,
                    )
                    .map(|funded| {
                        let (psbt, lease) = funded.into_parts();
                        lease.commit();
                        psbt
                    })
            }
            None => {
                info!(%deposit_idx, "selecting new funding outpoints");
                // Confirmed inputs only: the withdrawal fulfillment is v3, and TRUC rejects a v3
                // transaction with an unconfirmed non-v3 ancestor.
                let candidate = wallet.fund_v3_transaction(
                    unfunded_tx.output.clone(),
                    fee_rate,
                    GeneralUtxoPolicy::ConfirmedOnly,
                    LeaseOwner::WithdrawalFulfillment,
                );
                match candidate {
                    Ok(candidate) => {
                        let candidate_outpoints = candidate.lease().outpoints().to_vec();
                        let assignment = output_handles
                            .db
                            .get_or_set_withdrawal_funding_outpoints(
                                deposit_idx,
                                candidate_outpoints,
                            )
                            .await;

                        match assignment {
                            Ok(FundingAssignment::Created(outpoints)) => {
                                info!(%deposit_idx, ?outpoints, "persisted withdrawal funding outpoints");
                                let (psbt, lease) = candidate.into_parts();
                                lease.commit();
                                Ok(psbt)
                            }
                            Ok(FundingAssignment::Existing(outpoints)) => {
                                info!(
                                    %deposit_idx,
                                    "using existing withdrawal funding outpoints saved by another duty"
                                );
                                // The candidate's inputs return to the pool; the row names the
                                // inputs to spend.
                                drop(candidate);
                                wallet
                                    .fund_v3_transaction_with_inputs(
                                        unfunded_tx.output,
                                        &outpoints,
                                        fee_rate,
                                        LeaseOwner::WithdrawalFulfillment,
                                    )
                                    .map(|funded| {
                                        let (psbt, lease) = funded.into_parts();
                                        lease.commit();
                                        psbt
                                    })
                            }
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Err(err) => Err(err),
                }
            }
        };

        match funding_result {
            Ok(psbt) => psbt,
            Err(err) => {
                error!(%deposit_idx, %err, "could not fund withdrawal");
                return Ok(());
            }
        }
    };

    let txid = wft_psbt.unsigned_tx.compute_txid();
    info!(%deposit_idx, %txid, "signing withdrawal fulfillment transaction");

    let signed_tx = match chain::sign_general_inputs(
        output_handles,
        &wft_psbt.unsigned_tx,
        &(0..wft_psbt.unsigned_tx.input.len()).collect::<Vec<_>>(),
        &chain::psbt_prevouts(&wft_psbt),
    )
    .await
    {
        Ok(tx) => tx,
        Err(e) => {
            error!(%deposit_idx, ?e, "failed to sign withdrawal fulfillment transaction");
            return Err(e);
        }
    };

    // The wallet sync and the signing above can outlast the window that the first check found
    // open.
    if fulfillment_window_closed_at_tip(cfg, output_handles, deposit_idx, deadline).await? {
        // NOTE: (@Rajil1213) This is rare in practice. Garbage collection of the inputs that
        // stay reserved here is a future concern.
        let inputs = wft_psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect::<Vec<_>>();
        error!(
            %deposit_idx,
            %txid,
            ?inputs,
            "withdrawal fulfillment withheld after funding; its inputs have not been released and \
             will not be available for future use"
        );
        return Ok(());
    }

    info!(%deposit_idx, %txid, "submitting withdrawal fulfillment transaction");
    // wft is wallet-funded: the caller chose the rate, not the protocol floor. `Psbt::fee()` gives
    // the exact value (`witness_utxo` is populated on every input, so the difference
    // sum_inputs − sum_outputs resolves cleanly).
    let wft_fee = wft_psbt
        .fee()
        .map_err(|e| ExecutorError::WalletErr(format!("wft psbt fee: {e:?}")))?;
    // The wallet adds a change output to the operator's general wallet at
    // `WithdrawalFulfillmentTx::OPTIONAL_CHANGE_VOUT = 2`. A fresh selection always leaves one. A
    // replayed row at a higher rate can leave none when the stored inputs no longer exceed
    // (user_amount + fee) by dust. `InferGeneralPayout` scans for that change output and uses it
    // as the CPFP payout; without change, the publish path finds no output and we broadcast
    // without CPFP. The fulfillment races the assignment deadline.
    publish_signed_transaction(
        output_handles,
        &signed_tx,
        "withdrawal fulfillment",
        CpfpKind::InferGeneralPayout {
            parent_fee: chain::ParentFee::Exact(wft_fee),
            deadline: DeadlineClass::Deadline,
        },
    )
    .await?;

    info!(%deposit_idx, %txid, "withdrawal fulfillment confirmed");

    Ok(())
}

/// Builds the fulfillment transaction of a withdrawal with its outputs only, before it is funded.
fn unfunded_fulfillment_tx(
    deposit_idx: DepositIdx,
    recipient_desc: Descriptor,
    deposit_cfg: &DepositSMCfg,
) -> Transaction {
    // Calculate the amount to send to user (deposit_amount - operator_fee)
    let amount = deposit_cfg
        .deposit_amount()
        .checked_sub(deposit_cfg.operator_fee())
        .expect("deposit amount must be greater than operator fee");

    let wft_data = WithdrawalFulfillmentData {
        deposit_idx,
        user_amount: amount,
        magic_bytes: deposit_cfg.magic_bytes(),
    };
    WithdrawalFulfillmentTx::new(wft_data, recipient_desc).into_unsigned_tx()
}

/// Drives the fulfillment of `deposit_idx` that is live in the mempool, if there is one paying
/// `payment`, and returns whether there was.
///
/// A fulfillment that an earlier process broadcast can sit in the mempool with no driver record.
/// It spends the row's inputs, so a rebuild cannot fund, and only a re-drive of that transaction
/// keeps its bump path. A row whose inputs a block spends drives nothing here and builds nothing
/// later either; the state machine ends the duty once it sees that fulfillment.
async fn redrive_live_fulfillment(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    payment: &[TxOut],
) -> Result<bool, ExecutorError> {
    let Some(outpoints) = output_handles
        .db
        .get_withdrawal_funding_outpoints(deposit_idx)
        .await?
    else {
        return Ok(false);
    };
    let Some(live) =
        chain::mempool_spender_paying(&output_handles.bitcoind_rpc_client, &outpoints, payment)
            .await?
    else {
        return Ok(false);
    };

    info!(%deposit_idx, txid = %live.compute_txid(), "driving the fulfillment in the mempool");
    publish_signed_transaction(
        output_handles,
        &live,
        "withdrawal fulfillment",
        CpfpKind::InferGeneralPayout {
            parent_fee: chain::ParentFee::FromPrevouts,
            deadline: DeadlineClass::Deadline,
        },
    )
    .await?;
    Ok(true)
}

/// Returns whether the chain tip leaves fewer than the configured fulfillment window of blocks
/// before `deadline`.
async fn fulfillment_window_closed_at_tip(
    cfg: &ExecutionConfig,
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    deadline: BitcoinBlockHeight,
) -> Result<bool, ExecutorError> {
    let fulfillment_window = cfg.min_withdrawal_fulfillment_window;
    let cur_height = output_handles
        .bitcoind_rpc_client
        .get_blockchain_info()
        .await?
        .blocks;

    let closed = u64::from(cur_height) >= deadline.saturating_sub(fulfillment_window);
    if closed {
        warn!(
            %deposit_idx,
            %cur_height,
            %deadline,
            %fulfillment_window,
            "current height exceeds deadline minus fulfillment window, skipping"
        );
    }

    Ok(closed)
}

/// Initiates the cooperative payout flow by publishing the assignee's payout descriptor.
///
/// Only the assignee executes this duty. The descriptor tells other operators
/// where the assignee wants to receive their payout funds.
async fn request_payout_nonces(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    operator_idx: OperatorIdx,
    payout_descriptor: Option<Descriptor>,
) -> Result<(), ExecutorError> {
    let payout_descriptor = match payout_descriptor {
        Some(descriptor) => {
            info!(%deposit_idx, "reusing descriptor to request payout nonces");
            PayoutDescriptor::from(descriptor)
        }
        None => {
            info!(%deposit_idx, "creating descriptor to request payout nonces");

            output_handles
                .wallet
                .read()
                .await
                .descriptor()
                .map(PayoutDescriptor::from)
                .map_err(|e| {
                    ExecutorError::WalletErr(format!("failed to create descriptor: {e}"))
                })?
        }
    };

    // Broadcast to all operators
    output_handles
        .msg_handler
        .write()
        .await
        .send_payout_descriptor(deposit_idx, operator_idx, payout_descriptor.clone(), None)
        .await?;

    info!(%deposit_idx, %operator_idx, ?payout_descriptor, "published payout descriptor");
    Ok(())
}

/// Publishes the operator's nonce for the cooperative payout signing session.
async fn publish_payout_nonce(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    deposit_outpoint: OutPoint,
    ordered_pubkeys: &[XOnlyPublicKey],
    tweak: TaprootTweak,
    payout_sighash: Message,
) -> Result<(), ExecutorError> {
    info!(%deposit_outpoint, "generating payout nonce");

    // Create Musig2Params for key-path spend (n-of-n)
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak,
        sighash: *payout_sighash.as_ref(),
    };

    // Generate nonce via secret service
    let nonce: PubNonce = output_handles
        .s2_client
        .musig2_signer()
        .get_pub_nonce(params)
        .await?
        .map_err(|_| ExecutorError::OurPubKeyNotInParams)?;

    info!(%deposit_outpoint, %deposit_idx, "publishing payout nonce");

    // Broadcast via MessageHandler
    output_handles
        .msg_handler
        .write()
        .await
        .send_payout_nonce(deposit_idx, nonce, None)
        .await?;

    info!(%deposit_outpoint, %deposit_idx, "published payout nonce");
    Ok(())
}

/// Publishes the operator's partial signature for the cooperative payout signing session.
///
/// Only non-assignees execute this duty - the assignee never publishes their partial signature;
/// they use it locally when aggregating the final signature to prevent payout-tx hostage attacks.
async fn publish_payout_partial(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    deposit_outpoint: OutPoint,
    payout_sighash: Message,
    payout_agg_nonce: AggNonce,
    ordered_pubkeys: &[XOnlyPublicKey],
) -> Result<(), ExecutorError> {
    info!(%deposit_outpoint, "generating payout partial");

    // Create Musig2Params for key-path spend (n-of-n)
    // Same params as nonce generation for deterministic nonce recovery
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak: TaprootTweak::Key { tweak: None },
        sighash: *payout_sighash.as_ref(),
    };

    // Generate partial signature via secret service
    let partial_sig: PartialSignature = output_handles
        .s2_client
        .musig2_signer()
        .get_our_partial_sig(params, payout_agg_nonce)
        .await?
        .map_err(|e| match e.to_enum() {
            terrors::E2::A(_) => ExecutorError::OurPubKeyNotInParams,
            terrors::E2::B(_) => ExecutorError::SelfVerifyFailed,
        })?;

    info!(%deposit_outpoint, %deposit_idx, "publishing payout partial");

    // Broadcast via MessageHandler
    output_handles
        .msg_handler
        .write()
        .await
        .send_payout_partial(deposit_idx, partial_sig, None)
        .await?;

    info!(%deposit_outpoint, %deposit_idx, "published payout partial");
    Ok(())
}

/// Publishes the cooperative payout transaction to the Bitcoin network.
///
/// This is the final step in the cooperative payout flow, executed only by the assignee.
/// The assignee:
/// 1. Generates their own partial signature (withheld until now for security)
/// 2. Aggregates all n partial signatures into the final Schnorr signature
/// 3. Finalizes and broadcasts the transaction
///
/// Security: The assignee never publishes their partial signature; they use it locally
/// when aggregating the final signature.
async fn publish_payout(
    output_handles: &OutputHandles,
    deposit_outpoint: OutPoint,
    payout_agg_nonce: AggNonce,
    collected_partials: BTreeMap<OperatorIdx, PartialSignature>,
    payout_coop_tx: Box<CooperativePayoutTx>,
    ordered_pubkeys: &[XOnlyPublicKey],
    pov_operator_idx: OperatorIdx,
) -> Result<(), ExecutorError> {
    let txid = (*payout_coop_tx).as_ref().compute_txid();
    info!(%deposit_outpoint, %txid, "signing cooperative payout");

    // Derive the sighash from the cooperative payout transaction
    let payout_sighash = payout_coop_tx
        .signing_info()
        .first()
        .expect("cooperative payout transaction must have signing info")
        .sighash;

    // Create Musig2Params for key-path spend (n-of-n)
    // Must use same params as nonce generation for deterministic nonce recovery
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak: TaprootTweak::Key { tweak: None },
        sighash: *payout_sighash.as_ref(),
    };

    // Generate assignee's partial signature
    let assignee_partial: PartialSignature = output_handles
        .s2_client
        .musig2_signer()
        .get_our_partial_sig(params, payout_agg_nonce.clone())
        .await?
        .map_err(|e| match e.to_enum() {
            terrors::E2::A(_) => ExecutorError::OurPubKeyNotInParams,
            terrors::E2::B(_) => ExecutorError::SelfVerifyFailed,
        })?;

    // Collect all n partial signatures (ours + collected from others)
    // Order them by operator index for deterministic aggregation
    let mut all_partials: BTreeMap<OperatorIdx, PartialSignature> = collected_partials;
    all_partials.insert(pov_operator_idx, assignee_partial);

    // Extract partials in operator index order
    let ordered_partials: Vec<PartialSignature> = all_partials.into_values().collect();

    // Create key aggregation context with taproot tweak
    let btc_keys: Vec<PublicKey> = ordered_pubkeys
        .iter()
        .map(|xonly| xonly.public_key(bitcoin::secp256k1::Parity::Even))
        .collect();
    let key_agg_ctx = create_agg_ctx(btc_keys, &TaprootTweak::Key { tweak: None })
        .map_err(|e| ExecutorError::SignatureAggregationFailed(format!("key agg failed: {e}")))?;

    // Aggregate all partial signatures into final Schnorr signature
    let agg_signature: schnorr::Signature = aggregate_partial_signatures(
        &key_agg_ctx,
        &payout_agg_nonce,
        ordered_partials,
        payout_sighash.as_ref(),
    )
    .map_err(|e| ExecutorError::SignatureAggregationFailed(format!("{e}")))?;

    // Finalize the transaction using CooperativePayoutTx.finalize()
    let finalized_tx = (*payout_coop_tx).finalize(agg_signature);

    info!(%txid, "broadcasting payout transaction");

    // This tx has no keyed anchor, so the child spends the operator's payout and adds wallet
    // funding.
    publish_signed_transaction(
        output_handles,
        &finalized_tx,
        "cooperative payout",
        CpfpKind::PayoutCombined {
            payout_vout: CooperativePayoutTx::PAYOUT_VOUT,
            parent_fee: chain::ParentFee::FromPrevouts,
            deadline: DeadlineClass::NoDeadline,
        },
    )
    .await?;

    info!(%txid, "cooperative payout transaction confirmed");
    Ok(())
}

/// Publishes the operator's nonce for the safe-harbour sweep signing session.
async fn publish_sweep_nonce(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    deposit_outpoint: OutPoint,
    ordered_pubkeys: &[XOnlyPublicKey],
    tweak: TaprootTweak,
    sweep_sighash: Message,
) -> Result<(), ExecutorError> {
    info!(%deposit_outpoint, "generating sweep nonce");

    // Create Musig2Params for key-path spend (n-of-n)
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak,
        sighash: *sweep_sighash.as_ref(),
    };

    // Generate nonce via secret service
    let nonce: PubNonce = output_handles
        .s2_client
        .musig2_signer()
        .get_pub_nonce(params)
        .await?
        .map_err(|_| ExecutorError::OurPubKeyNotInParams)?;

    info!(%deposit_outpoint, %deposit_idx, "publishing sweep nonce");

    // Broadcast via MessageHandler
    output_handles
        .msg_handler
        .write()
        .await
        .send_sweep_nonce(deposit_idx, nonce, None)
        .await?;

    info!(%deposit_outpoint, %deposit_idx, "published sweep nonce");
    Ok(())
}

/// Publishes the operator's partial signature for the safe-harbour sweep signing session.
///
/// Unlike the cooperative payout, every operator executes this duty: the sweep round is
/// symmetric, so no partial is withheld.
async fn publish_sweep_partial(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    deposit_outpoint: OutPoint,
    sweep_sighash: Message,
    sweep_agg_nonce: AggNonce,
    ordered_pubkeys: &[XOnlyPublicKey],
) -> Result<(), ExecutorError> {
    info!(%deposit_outpoint, "generating sweep partial");

    // Create Musig2Params for key-path spend (n-of-n)
    // Same params as nonce generation for deterministic nonce recovery
    let params = Musig2Params {
        ordered_pubkeys: ordered_pubkeys.to_vec(),
        tweak: TaprootTweak::Key { tweak: None },
        sighash: *sweep_sighash.as_ref(),
    };

    // Generate partial signature via secret service
    let partial_sig: PartialSignature = output_handles
        .s2_client
        .musig2_signer()
        .get_our_partial_sig(params, sweep_agg_nonce)
        .await?
        .map_err(|e| match e.to_enum() {
            terrors::E2::A(_) => ExecutorError::OurPubKeyNotInParams,
            terrors::E2::B(_) => ExecutorError::SelfVerifyFailed,
        })?;

    info!(%deposit_outpoint, %deposit_idx, "publishing sweep partial");

    // Broadcast via MessageHandler
    output_handles
        .msg_handler
        .write()
        .await
        .send_sweep_partial(deposit_idx, partial_sig, None)
        .await?;

    info!(%deposit_outpoint, %deposit_idx, "published sweep partial");
    Ok(())
}

/// Finalizes and broadcasts the safe-harbour sweep transaction to the Bitcoin network.
///
/// Every operator executes this duty with the full set of gossiped partials, so no further
/// signing is needed: each operator aggregates and broadcasts the identical deterministic
/// transaction, and duplicates are rejected as already-known by the network.
async fn publish_sweep(
    output_handles: &OutputHandles,
    deposit_outpoint: OutPoint,
    sweep_agg_nonce: AggNonce,
    collected_partials: BTreeMap<OperatorIdx, PartialSignature>,
    sweep_tx: Box<SweepTx>,
    ordered_pubkeys: &[XOnlyPublicKey],
) -> Result<(), ExecutorError> {
    let txid = (*sweep_tx).as_ref().compute_txid();
    info!(%deposit_outpoint, %txid, "signing sweep");

    // Derive the sighash from the sweep transaction
    let sweep_sighash = sweep_tx
        .signing_info()
        .first()
        .expect("sweep transaction must have signing info")
        .sighash;

    // Extract partials in operator index order for deterministic aggregation
    let ordered_partials: Vec<PartialSignature> = collected_partials.into_values().collect();

    // Create key aggregation context with taproot tweak
    let btc_keys: Vec<PublicKey> = ordered_pubkeys
        .iter()
        .map(|xonly| xonly.public_key(bitcoin::secp256k1::Parity::Even))
        .collect();
    let key_agg_ctx = create_agg_ctx(btc_keys, &TaprootTweak::Key { tweak: None })
        .map_err(|e| ExecutorError::SignatureAggregationFailed(format!("key agg failed: {e}")))?;

    // Aggregate all partial signatures into final Schnorr signature
    let agg_signature: schnorr::Signature = aggregate_partial_signatures(
        &key_agg_ctx,
        &sweep_agg_nonce,
        ordered_partials,
        sweep_sighash.as_ref(),
    )
    .map_err(|e| ExecutorError::SignatureAggregationFailed(format!("{e}")))?;

    let cpfp = sweep_cpfp(
        &sweep_tx,
        ordered_pubkeys,
        output_handles.operator_musig2_pubkey,
    );

    // Finalize the transaction using SweepTx.finalize()
    let finalized_tx = (*sweep_tx).finalize(agg_signature);

    info!(%txid, "broadcasting sweep transaction");

    publish_signed_transaction(output_handles, &finalized_tx, "sweep", cpfp).await?;

    info!(%txid, "sweep transaction confirmed");
    Ok(())
}

/// Resolves the CPFP path of a sweep for the operator that holds `own_key`.
///
/// The sweep anchor has one leaf per operator, in the order of `ordered_pubkeys`, because the state
/// machine builds [`SweepTx`] from the same list. The leaf at the position of `own_key` is the one
/// that this operator can satisfy. A key outside the list holds no leaf, so the sweep publishes
/// without CPFP.
fn sweep_cpfp(
    sweep_tx: &SweepTx,
    ordered_pubkeys: &[XOnlyPublicKey],
    own_key: XOnlyPublicKey,
) -> CpfpKind {
    let spend_material = ordered_pubkeys
        .iter()
        .position(|key| *key == own_key)
        .and_then(|leaf_index| multi_anchor_spend_material(sweep_tx.cpfp_connector(), leaf_index));
    match spend_material {
        Some((leaf_script, control_block)) => CpfpKind::MultiAnchor {
            anchor_vout: sweep_tx.cpfp_outpoint().vout,
            leaf_script,
            control_block,
            parent_fee: chain::ParentFee::FromPrevouts,
            deadline: DeadlineClass::NoDeadline,
        },
        None => {
            warn!(%own_key, "no sweep anchor leaf for this operator; publishing without CPFP");
            CpfpKind::None
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{Address, Amount, FeeRate, Network, hashes::Hash};
    use strata_bridge_connectors::{Connector, prelude::NOfNConnector};
    use strata_bridge_tx_graph::transactions::prelude::SweepData;

    use super::*;

    fn outpoint(seed: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([seed; 32]),
            vout: 0,
        }
    }

    fn xonly(seed: u8) -> XOnlyPublicKey {
        bitcoin::secp256k1::Keypair::from_seckey_slice(bitcoin::secp256k1::SECP256K1, &[seed; 32])
            .expect("valid secret key")
            .x_only_public_key()
            .0
    }

    fn sweep(ordered_pubkeys: Vec<XOnlyPublicKey>) -> SweepTx {
        let deposit_connector =
            NOfNConnector::new(Network::Regtest, xonly(9), Amount::from_sat(10_000_000));
        let safe_harbour = Address::p2tr(
            bitcoin::secp256k1::SECP256K1,
            xonly(8),
            None,
            Network::Regtest,
        );
        SweepTx::new(
            SweepData {
                deposit_outpoint: outpoint(7),
            },
            deposit_connector,
            Descriptor::try_from(safe_harbour).expect("standard address"),
            ordered_pubkeys,
            FeeRate::from_sat_per_vb(2).expect("valid rate"),
        )
    }

    #[test]
    fn a_sweep_child_spends_the_leaf_at_the_position_of_the_operator_key() {
        let ordered_pubkeys = vec![xonly(1), xonly(2), xonly(3)];
        let sweep_tx = sweep(ordered_pubkeys.clone());

        for (position, key) in ordered_pubkeys.iter().enumerate() {
            let cpfp = sweep_cpfp(&sweep_tx, &ordered_pubkeys, *key);
            let CpfpKind::MultiAnchor {
                anchor_vout,
                leaf_script,
                control_block,
                parent_fee,
                deadline,
            } = cpfp
            else {
                panic!("expected a MultiAnchor child, got {cpfp:?}");
            };

            assert_eq!(anchor_vout, SweepTx::CPFP_VOUT);
            assert_eq!(
                leaf_script,
                sweep_tx.cpfp_connector().leaf_scripts()[position]
            );
            assert!(
                control_block.verify_taproot_commitment(
                    bitcoin::secp256k1::SECP256K1,
                    sweep_tx
                        .cpfp_connector()
                        .spend_info()
                        .output_key()
                        .to_x_only_public_key(),
                    &leaf_script,
                ),
                "the control block must prove the leaf of operator {position}"
            );
            assert!(matches!(parent_fee, chain::ParentFee::FromPrevouts));
            assert_eq!(deadline, DeadlineClass::NoDeadline);
        }
    }

    #[test]
    fn a_key_outside_the_list_publishes_the_sweep_without_a_child() {
        let ordered_pubkeys = vec![xonly(1), xonly(2)];
        let sweep_tx = sweep(ordered_pubkeys.clone());

        assert!(matches!(
            sweep_cpfp(&sweep_tx, &ordered_pubkeys, xonly(3)),
            CpfpKind::None
        ));
    }
}
