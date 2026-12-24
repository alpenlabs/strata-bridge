use std::collections::BTreeMap;

use bitcoin::OutPoint;
use musig2::{AggNonce, aggregate_partial_signatures, secp256k1::schnorr, verify_partial};
use strata_bridge_primitives::key_agg::create_agg_ctx;
use strata_bridge_tx_graph::transactions::PresignedTx;
use tracing::{info, warn};

use crate::{
    deposit::{
        duties::DepositDuty,
        errors::{DSMError, DSMResult},
        events::{
            DepositConfirmedEvent, DepositEvent, NonceReceivedEvent, PartialReceivedEvent,
            ParticipationDecidedEvent, UserTakeBackEvent,
        },
        machine::{DSMOutput, DepositSM},
        state::{DepositState, SkipReason},
    },
    signals::{DepositSignal, DepositToGraph, GraphToDeposit},
    state_machine::{SMOutput, StateMutation},
};

impl DepositSM {
    /// Processes the event where the user takes back the deposit request output.
    ///
    /// This can happen if any of the operators are not operational for the entire duration of the
    /// take back period.
    pub(crate) fn process_drt_takeback(
        &mut self,
        takeback: UserTakeBackEvent,
    ) -> Result<SMOutput<DepositDuty, DepositSignal>, DSMError> {
        if matches!(
            self.state(),
            DepositState::Aborted | DepositState::Skipped(_)
        ) {
            return Err(DSMError::duplicate(self.state().clone(), takeback.into()));
        }

        let Some(deposit_request_outpoint) = self.spendable_deposit_request_outpoint() else {
            return Err(DSMError::invalid_event(
                self.state().clone(),
                takeback.into(),
                Some("Takeback no longer possible: deposit already finalized on chain".to_string()),
            ));
        };

        let spends_deposit_request = takeback
            .tx
            .input
            .iter()
            .any(|input| input.previous_output == deposit_request_outpoint);

        let is_different_tx = takeback.tx.compute_txid() != self.context().deposit_outpoint().txid;

        if spends_deposit_request && is_different_tx {
            let takeback_txid = takeback.tx.compute_txid();
            self.state = DepositState::Aborted;

            return Ok(SMOutput {
                duties: vec![],
                signals: vec![DepositSignal::ToGraph(
                    DepositToGraph::DepositRequestTakenBack {
                        deposit_idx: self.context().deposit_idx,
                        takeback_txid,
                    },
                )],
                state_mutation: StateMutation::Mutated,
            });
        }

        let txid = takeback.tx.compute_txid();
        Err(DSMError::rejected(
            self.state().clone(),
            takeback.into(),
            format!(
                "Transaction {} is not a take back transaction for the deposit request outpoint {}",
                txid, deposit_request_outpoint
            ),
        ))
    }

    /// Processes this node's participation decision on a deposit in [`DepositState::Registered`].
    ///
    /// Taking part moves it to [`DepositState::Accepted`] and signals
    /// [`DepositToGraph::ParticipationAccepted`] to its graphs, which stop waiting: from there the
    /// deposit works as before. Declining moves it to the terminal
    /// [`DepositState::Skipped`]`(`[`SkipReason::ScreeningFailed`]`)`: the deposit index stays
    /// allocated, its graphs keep waiting, and nothing is ever signed for it.
    ///
    /// In any other state the deposit is already decided, taken back or aborted, and a late or
    /// repeated decision cannot revive it. It is reported as a duplicate, because the question can
    /// be asked several times and every answer after the first is expected to change nothing.
    pub(crate) fn process_participation_decided(
        &mut self,
        decision: ParticipationDecidedEvent,
    ) -> DSMResult<DSMOutput> {
        if !matches!(self.state, DepositState::Registered { .. }) {
            return Err(DSMError::duplicate(self.state.clone(), decision.into()));
        }
        // Move the registered fields out; the placeholder is overwritten below.
        let DepositState::Registered {
            deposit_transaction,
            last_block_height,
            ..
        } = std::mem::replace(&mut self.state, DepositState::Aborted)
        else {
            unreachable!("checked above that the deposit is registered");
        };
        let deposit_idx = self.context().deposit_idx();
        if !decision.participate {
            let reason = SkipReason::ScreeningFailed;
            info!(%deposit_idx, %reason, "not taking part in the deposit");
            self.state = DepositState::Skipped(reason);
            return Ok(DSMOutput::new());
        }
        info!(%deposit_idx, "taking part in the deposit");
        self.state = DepositState::accepted(deposit_transaction, last_block_height);
        Ok(DSMOutput::with_signals(vec![DepositSignal::ToGraph(
            DepositToGraph::ParticipationAccepted { deposit_idx },
        )]))
    }

    /// Processes the event where an operator's graph becomes available.
    ///
    /// This tracks operators that have successfully generated and linked their spending graphs
    /// for this deposit. When all operators have linked their graphs, transitions to the
    /// [`DepositState::GraphGenerated`] state.
    pub(crate) fn process_graph_available(
        &mut self,
        graph_msg: GraphToDeposit,
    ) -> DSMResult<DSMOutput> {
        let operator_table_cardinality = self.context().operator_table().cardinality();
        let deposit_outpoint = self.context().deposit_outpoint();

        match graph_msg {
            GraphToDeposit::GraphAvailable {
                claim_txid,
                operator_idx,
                deposit_idx,
                ..
            } => {
                // Validate operator_idx is in the operator table
                self.check_operator_idx(operator_idx, &graph_msg)?;
                if self.context().deposit_idx != deposit_idx {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        graph_msg.clone().into(),
                        format!(
                            "Graph message for deposit idx {} does not match context deposit idx {}",
                            deposit_idx,
                            self.context().deposit_idx
                        ),
                    ));
                }

                match self.state_mut() {
                    DepositState::Accepted {
                        deposit_transaction,
                        last_block_height,
                        claim_txids,
                    } => {
                        // Check for duplicate graph submission
                        if claim_txids.contains_key(&operator_idx) {
                            return Err(DSMError::duplicate(
                                self.state().clone(),
                                graph_msg.clone().into(),
                            ));
                        }

                        claim_txids.insert(operator_idx, claim_txid);

                        if claim_txids.len() == operator_table_cardinality {
                            let claim_txids = claim_txids.clone();
                            let claim_txids_list = claim_txids.values().copied().collect();

                            // Get the signing info (tweak + sighash) from the deposit tx
                            let drt_signing_info = *deposit_transaction
                                .signing_info()
                                .first()
                                .expect("deposit transaction must have signing info");

                            // All operators have linked their graphs, transition to GraphGenerated
                            // state
                            let new_state = DepositState::GraphGenerated {
                                deposit_transaction: deposit_transaction.clone(),
                                last_block_height: *last_block_height,
                                claim_txids,
                                pubnonces: BTreeMap::new(),
                            };
                            self.state = new_state;

                            // Get ordered pubkeys for MuSig2 signing
                            let ordered_pubkeys = self
                                .context()
                                .operator_table()
                                .btc_keys()
                                .into_iter()
                                .map(|pk| pk.x_only_public_key().0)
                                .collect();

                            // Create the duty to publish deposit nonce
                            let duty = DepositDuty::PublishDepositNonce {
                                deposit_idx: self.context().deposit_idx,
                                drt_outpoint: deposit_outpoint,
                                claim_txids: claim_txids_list,
                                ordered_pubkeys,
                                drt_tweak: drt_signing_info.tweak,
                                sighash: drt_signing_info.sighash,
                            };

                            return Ok(DSMOutput::with_duties(vec![duty]));
                        }

                        Ok(DSMOutput::new())
                    }

                    // An abort can preempt graph generation, and a skipped or pending
                    // deposit never starts it; drop late links rather than escalate
                    // (GraphMessage is not softened).
                    DepositState::Aborted
                    | DepositState::Skipped(_)
                    | DepositState::Registered { .. } => Err(DSMError::rejected(
                        self.state().clone(),
                        DepositEvent::GraphMessage(graph_msg),
                        "deposit has no graphs in this state; graph links are not collected",
                    )),

                    // The full graph set was collected on leaving `Accepted`, so a late
                    // GraphAvailable here is a replayed signal.
                    DepositState::GraphGenerated { .. }
                    | DepositState::DepositNoncesCollected { .. }
                    | DepositState::DepositPartialsCollected { .. }
                    | DepositState::Deposited { .. }
                    | DepositState::Assigned { .. }
                    | DepositState::Fulfilled { .. }
                    | DepositState::PayoutDescriptorReceived { .. }
                    | DepositState::PayoutNoncesCollected { .. }
                    | DepositState::CooperativePathFailed { .. }
                    | DepositState::SweepNoncesPending { .. }
                    | DepositState::SweepNoncesCollected { .. }
                    | DepositState::Spent { .. } => Err(DSMError::duplicate(
                        self.state().clone(),
                        DepositEvent::GraphMessage(graph_msg),
                    )),
                }
            }
        }
    }

    /// Processes the event where an operator's nonce is received for the deposit transaction.
    ///
    /// This collects public nonces from operators required for the multisig signing process.
    /// When all operators have provided their nonces, transitions to the
    /// [`DepositState::DepositNoncesCollected`] state and emits a
    /// [`DepositDuty::PublishDepositPartial`] duty.
    pub(crate) fn process_nonce_received(
        &mut self,
        nonce_event: NonceReceivedEvent,
    ) -> DSMResult<DSMOutput> {
        // Validate operator_idx is in the operator table
        self.check_operator_idx(nonce_event.operator_idx, &nonce_event)?;

        let operator_table_cardinality = self.context().operator_table().cardinality();

        match self.state_mut() {
            DepositState::GraphGenerated {
                deposit_transaction,
                last_block_height,
                claim_txids,
                pubnonces,
            } => {
                // Check for duplicate nonce submission
                if pubnonces.contains_key(&nonce_event.operator_idx) {
                    return Err(DSMError::duplicate(
                        self.state().clone(),
                        nonce_event.into(),
                    ));
                }

                // Insert the new nonce into the map
                pubnonces.insert(nonce_event.operator_idx, nonce_event.nonce);

                // Check if we have collected all nonces
                if pubnonces.len() == operator_table_cardinality {
                    let claim_txids_list = claim_txids.values().copied().collect();

                    // All nonces collected, compute the aggregated nonce
                    let agg_nonce = AggNonce::sum(pubnonces.values().cloned());

                    // Get signing info containing sighash and tweak for the deposit transaction
                    let signing_info = deposit_transaction
                        .signing_info()
                        .first()
                        .copied()
                        .expect("deposit transaction must have signing info");

                    // Transition to DepositNoncesCollected state
                    let new_state = DepositState::DepositNoncesCollected {
                        deposit_transaction: deposit_transaction.clone(),
                        last_block_height: *last_block_height,
                        claim_txids: claim_txids.clone(),
                        agg_nonce: agg_nonce.clone(),
                        pubnonces: pubnonces.clone(),
                        partial_signatures: BTreeMap::new(),
                    };
                    self.state = new_state;

                    // Get ordered pubkeys for MuSig2 signing
                    let ordered_pubkeys = self
                        .context()
                        .operator_table()
                        .btc_keys()
                        .into_iter()
                        .map(|pk| pk.x_only_public_key().0)
                        .collect();

                    // Create the duty to publish deposit partials
                    let duty = DepositDuty::PublishDepositPartial {
                        deposit_idx: self.context().deposit_idx,
                        drt_outpoint: self.context().deposit_outpoint(),
                        claim_txids: claim_txids_list,
                        signing_info,
                        deposit_agg_nonce: agg_nonce,
                        ordered_pubkeys,
                    };

                    Ok(DSMOutput::with_duties(vec![duty]))
                } else {
                    // Not all nonces collected yet, stay in current state
                    Ok(DSMOutput::new())
                }
            }
            DepositState::Registered { .. } => Err(DSMError::rejected(
                self.state().clone(),
                nonce_event.into(),
                "deposit registered; no participation decision yet",
            )),
            _ => Err(DSMError::invalid_event(
                self.state().clone(),
                nonce_event.into(),
                None,
            )),
        }
    }

    /// Processes the event where an operator's partial signature is received for the deposit
    /// transaction.
    ///
    /// This collects partial signatures from operators required for the multisig signing process.
    /// When all operators have provided their partial signatures, transitions to the
    /// [`DepositState::DepositPartialsCollected`] state and emits a [`DepositDuty::PublishDeposit`]
    /// duty.
    pub(crate) fn process_partial_received(
        &mut self,
        partial_event: PartialReceivedEvent,
    ) -> DSMResult<DSMOutput> {
        // Validate operator_idx is in the operator table
        self.check_operator_idx(partial_event.operator_idx, &partial_event)?;

        let operator_table_cardinality = self.context().operator_table().cardinality();
        let btc_keys: Vec<_> = self
            .context()
            .operator_table()
            .btc_keys()
            .into_iter()
            .collect();

        // Get the operator pubkey (safe after validation)
        let operator_pubkey = self
            .context()
            .operator_table
            .idx_to_btc_key(&partial_event.operator_idx)
            .expect("validated above");

        match self.state_mut() {
            DepositState::DepositNoncesCollected {
                deposit_transaction,
                last_block_height,
                agg_nonce,
                pubnonces,
                partial_signatures,
                ..
            } => {
                // Extract Copy types immediately using dereference pattern to bypass borrow checker
                let blk_height = *last_block_height;

                // Check for duplicate partial signature submission
                if partial_signatures.contains_key(&partial_event.operator_idx) {
                    return Err(DSMError::duplicate(
                        self.state().clone(),
                        partial_event.into(),
                    ));
                }

                // Extract signing info once - used for both verification and aggregation
                let signing_info = deposit_transaction
                    .signing_info()
                    .first()
                    .copied()
                    .expect("deposit transaction must have signing info");
                let sighash = signing_info.sighash;

                // Create key aggregation context once - reused for verification and aggregation
                let key_agg_ctx = create_agg_ctx(btc_keys, &signing_info.tweak)
                    .expect("must be able to create key aggregation context");

                // Verify the partial signature
                let operator_pubnonce = pubnonces
                    .get(&partial_event.operator_idx)
                    .expect("operator must have submitted nonce")
                    .clone();
                if verify_partial(
                    &key_agg_ctx,
                    partial_event.partial_sig,
                    agg_nonce,
                    operator_pubkey,
                    &operator_pubnonce,
                    sighash.as_ref(),
                )
                .is_err()
                {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        partial_event.into(),
                        "Invalid partial signature",
                    ));
                }

                // Insert the new partial signature into the map
                partial_signatures.insert(partial_event.operator_idx, partial_event.partial_sig);

                // Check if we have collected all partial signatures
                if partial_signatures.len() == operator_table_cardinality {
                    // Clone deposit transaction for state transition
                    let deposit_tx = deposit_transaction.clone();

                    // Aggregate all partial signatures using the same key_agg_ctx
                    let agg_signature: schnorr::Signature = aggregate_partial_signatures(
                        &key_agg_ctx,
                        agg_nonce,
                        partial_signatures.values().cloned(),
                        sighash.as_ref(),
                    )
                    .expect("partial signatures must be valid");

                    // Build deposit transaction with sigs
                    let signed_deposit_transaction = deposit_tx.finalize(agg_signature);

                    // Transition to DepositPartialsCollected state
                    self.state = DepositState::DepositPartialsCollected {
                        deposit_transaction: signed_deposit_transaction.clone(),
                        last_block_height: blk_height,
                    };

                    // Create the duty to publish the deposit transaction
                    let duty = DepositDuty::PublishDeposit {
                        signed_deposit_transaction,
                    };

                    Ok(DSMOutput::with_duties(vec![duty]))
                } else {
                    Ok(DSMOutput::new())
                }
            }
            DepositState::Registered { .. } => Err(DSMError::rejected(
                self.state().clone(),
                partial_event.into(),
                "deposit registered; no participation decision yet",
            )),
            _ => Err(DSMError::invalid_event(
                self.state().clone(),
                partial_event.into(),
                None,
            )),
        }
    }

    /// Processes the event where the deposit transaction is confirmed on-chain.
    ///
    /// Verifies that the confirmed transaction matches the expected deposit
    /// transaction and transitions the state machine to [`DepositState::Deposited`].
    ///
    /// This event may be accepted from either [`DepositState::DepositPartialsCollected`]
    /// or [`DepositState::DepositNoncesCollected`] (in case an operator broadcasts
    /// the transaction early).
    pub(crate) fn process_deposit_confirmed(
        &mut self,
        confirmed: DepositConfirmedEvent,
    ) -> DSMResult<DSMOutput> {
        match self.state() {
            DepositState::DepositPartialsCollected {
                last_block_height,
                deposit_transaction,
                ..
            } => {
                let expected_txid = deposit_transaction.compute_txid();

                // Ensure that the deposit transaction confirmed on-chain is the one we were
                // expecting.
                if confirmed.deposit_transaction.compute_txid() != expected_txid {
                    warn!(
                        "Deposit transaction confirmed on chain does not match expected deposit transaction. Expected txid: {}, confirmed txid: {}",
                        expected_txid,
                        confirmed.deposit_transaction.compute_txid()
                    );

                    return Err(DSMError::rejected(
                        self.state().clone(),
                        confirmed.into(),
                        "Transaction confirmed on chain does not match expected deposit transaction",
                    ));
                }

                info!(
                    txid=%expected_txid,
                    "Deposit transaction confirmed on chain",
                );
                // Transition to the Deposited State
                self.state = DepositState::Deposited {
                    last_block_height: *last_block_height,
                };
                // No duties or signals required
                Ok(DSMOutput::new())
            }

            // This can happen if one of the operators withholds their own partial signature
            // while aggregating it with the rest of the collected partials and broadcasts it
            // unilaterally.
            DepositState::DepositNoncesCollected {
                last_block_height,
                deposit_transaction,
                ..
            } => {
                let expected_txid = deposit_transaction.as_ref().compute_txid();

                // Ensure that the deposit transaction confirmed on-chain is the one we were
                // expecting.
                if confirmed.deposit_transaction.compute_txid() != expected_txid {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        confirmed.into(),
                        "Transaction confirmed on chain does not match expected deposit transaction",
                    ));
                }

                info!(
                    txid=%expected_txid,
                    "Deposit transaction confirmed on chain",
                );
                // Transition to the Deposited State
                self.state = DepositState::Deposited {
                    last_block_height: *last_block_height,
                };
                // No duties or signals required
                Ok(DSMOutput::new())
            }

            DepositState::Registered { .. } => Err(DSMError::rejected(
                self.state.clone(),
                confirmed.into(),
                "deposit registered; no participation decision yet",
            )),

            _ => Err(DSMError::invalid_event(
                self.state.clone(),
                confirmed.into(),
                None,
            )),
        }
    }

    /// Returns the `OutPoint` of the DRT from the current state
    ///
    /// Returns `None` if the deposit UTXO has been confirmed spent on-chain.
    pub fn spendable_deposit_request_outpoint(&self) -> Option<OutPoint> {
        match self.state() {
            DepositState::Registered {
                deposit_transaction,
                ..
            }
            | DepositState::Accepted {
                deposit_transaction,
                ..
            }
            | DepositState::GraphGenerated {
                deposit_transaction,
                ..
            }
            | DepositState::DepositNoncesCollected {
                deposit_transaction,
                ..
            } => Some(
                deposit_transaction
                    .as_ref()
                    .input
                    .first()
                    .expect("Deposit transaction must have at least one input point")
                    .previous_output,
            ),
            DepositState::DepositPartialsCollected {
                deposit_transaction,
                ..
            } => Some(
                deposit_transaction
                    .input
                    .first()
                    .expect("Deposit transaction must have at least one input point")
                    .previous_output,
            ),
            _ => None,
        }
    }
}
