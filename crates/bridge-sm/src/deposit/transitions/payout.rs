use std::{collections::BTreeMap, sync::Arc};

use bitcoin::Txid;
use musig2::{AggNonce, verify_partial};
use strata_bridge_connectors::n_of_n::NOfNConnector;
use strata_bridge_primitives::{key_agg::create_agg_ctx, scripts::taproot::TaprootTweak};
use strata_bridge_tx_graph::transactions::prelude::{CooperativePayoutData, CooperativePayoutTx};
use tracing::{info, warn};

use crate::{
    deposit::{
        config::DepositSMCfg,
        duties::DepositDuty,
        errors::{DSMError, DSMResult},
        events::{
            FulfillmentConfirmedEvent, FulfillmentDecidedEvent, PayoutConfirmedEvent,
            PayoutDescriptorReceivedEvent, PayoutNonceReceivedEvent, PayoutPartialReceivedEvent,
            WithdrawalAssignedEvent,
        },
        machine::{DSMOutput, DepositSM, has_all_payout_partials},
        state::DepositState,
    },
    state_machine::{SMOutput, StateMutation},
};

impl DepositSM {
    /// Processes the event assigning an operator to fulfill the withdrawal request.
    ///
    /// Transitions to [`DepositState::Assigned`] and emits a
    /// [`DepositDuty::FulfillWithdrawalRequest`] duty if the local operator is the assignee.
    pub(crate) fn process_assignment(
        &mut self,
        cfg: Arc<DepositSMCfg>,
        assignment: WithdrawalAssignedEvent,
    ) -> DSMResult<DSMOutput> {
        let last_block_height = match self.state() {
            DepositState::Deposited { last_block_height } => *last_block_height,
            DepositState::Assigned {
                last_block_height,
                deadline,
                recipient_desc,
                ..
            } => {
                // Recipient descriptor cannot be changed once assigned.
                if *recipient_desc != assignment.recipient_desc {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        assignment.into(),
                        "recipient descriptor cannot be changed for an existing assignment",
                    ));
                }

                // Assignment deadline must not be smaller than the existing deadline.
                if assignment.deadline < *deadline {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        assignment.into(),
                        "assignment deadline must not be smaller than the existing deadline",
                    ));
                }

                *last_block_height
            }

            // Post-assignment states: the deposit has already progressed past assignment,
            // so this is a duplicate assignment event re-delivered by the ASM client.
            DepositState::Fulfilled { .. }
            | DepositState::PayoutDescriptorReceived { .. }
            | DepositState::PayoutNoncesCollected { .. }
            | DepositState::CooperativePathFailed { .. }
            | DepositState::Spent { .. } => {
                return Err(DSMError::duplicate(self.state.clone(), assignment.into()));
            }

            // ASM does not gate assignment on safe harbour.
            DepositState::SweepNoncesPending { .. } | DepositState::SweepNoncesCollected { .. } => {
                return Err(DSMError::rejected(
                    self.state.clone(),
                    assignment.into(),
                    "reject assignment after safe harbour is activated",
                ));
            }

            // No deposit transaction was signed here, so an assignment can only come from a
            // foreign or stale feed; reject it rather than halt the node.
            DepositState::Skipped(_) => {
                return Err(DSMError::rejected(
                    self.state.clone(),
                    assignment.into(),
                    "deposit request skipped",
                ));
            }

            // Nothing is signed before this node takes part, so an assignment can only come
            // from a foreign or stale feed; reject it rather than halt the node.
            DepositState::Registered { .. } => {
                return Err(DSMError::rejected(
                    self.state().clone(),
                    assignment.into(),
                    "deposit registered; no participation decision yet",
                ));
            }

            // Exhaustive so a new state must be classified rather than inherit the fatal arm.
            DepositState::Accepted { .. }
            | DepositState::GraphGenerated { .. }
            | DepositState::DepositNoncesCollected { .. }
            | DepositState::DepositPartialsCollected { .. }
            | DepositState::Aborted => {
                return Err(DSMError::invalid_event(
                    self.state.clone(),
                    assignment.into(),
                    None,
                ));
            }
        };

        self.state = DepositState::Assigned {
            last_block_height,
            assignee: assignment.assignee,
            deadline: assignment.deadline,
            recipient_desc: assignment.recipient_desc.clone(),
        };
        // Dispatch the duty to fulfill the assignment if the assignee is the pov operator,
        // otherwise no duties or signals need to be dispatched.
        if self.context.operator_table().pov_idx() == assignment.assignee {
            Ok(DSMOutput::with_duties(vec![
                DepositDuty::FulfillWithdrawalRequest {
                    deposit_idx: self.context.deposit_idx(),
                    covenant: self.context.covenant(),
                    assignee: assignment.assignee,
                    watchtowers: self.context.watchtower_idxs(assignment.assignee),
                    deadline: assignment.deadline,
                    recipient_desc: assignment.recipient_desc,
                    cfg,
                },
            ]))
        } else {
            Ok(DSMOutput::new())
        }
    }

    /// Processes the decision on paying the withdrawal assigned to this node.
    ///
    /// If the deposit is still [`DepositState::Assigned`] to this node, an approval emits a
    /// [`DepositDuty::FulfillWithdrawalRequest`] duty for the current assignment, and a decline
    /// emits nothing. Neither is recorded, so the state does not change and a later decision is
    /// processed in the same way.
    ///
    /// A decision for another assignee is stale and is rejected, and so is one for a deposit with
    /// no withdrawal to pay. One that arrives after the payment is a duplicate.
    pub(crate) fn process_fulfillment_decision(
        &self,
        cfg: Arc<DepositSMCfg>,
        decision: FulfillmentDecidedEvent,
    ) -> DSMResult<DSMOutput> {
        let (assignee, deadline, recipient_desc) = match self.state() {
            DepositState::Assigned {
                assignee,
                deadline,
                recipient_desc,
                ..
            } => (*assignee, *deadline, recipient_desc),

            // The withdrawal is already paid, so the decision is late or repeated.
            DepositState::Fulfilled { .. }
            | DepositState::PayoutDescriptorReceived { .. }
            | DepositState::PayoutNoncesCollected { .. }
            | DepositState::CooperativePathFailed { .. }
            | DepositState::Spent { .. } => {
                return Err(DSMError::duplicate(self.state().clone(), decision.into()));
            }

            // Exhaustive so that a new state must be classified. No withdrawal can be paid here:
            // none is assigned, or the deposit is being swept.
            DepositState::Registered { .. }
            | DepositState::Accepted { .. }
            | DepositState::GraphGenerated { .. }
            | DepositState::DepositNoncesCollected { .. }
            | DepositState::DepositPartialsCollected { .. }
            | DepositState::Deposited { .. }
            | DepositState::SweepNoncesPending { .. }
            | DepositState::SweepNoncesCollected { .. }
            | DepositState::Aborted
            | DepositState::Skipped(_) => {
                return Err(DSMError::rejected(
                    self.state().clone(),
                    decision.into(),
                    "no withdrawal to pay in this state",
                ));
            }
        };

        let deposit_idx = self.context().deposit_idx();
        let is_current = decision.deposit_idx() == deposit_idx && decision.assignee() == assignee;
        if !is_current || self.context().operator_table().pov_idx() != assignee {
            return Err(DSMError::rejected(
                self.state().clone(),
                decision.into(),
                "the decision is not for a withdrawal assigned to this node",
            ));
        }

        let duties = match decision {
            FulfillmentDecidedEvent::Approved { .. } => {
                info!(%deposit_idx, %deadline, "withdrawal fulfillment approved");
                vec![DepositDuty::FulfillWithdrawalRequest {
                    deposit_idx,
                    covenant: self.context().covenant(),
                    assignee,
                    watchtowers: self.context().watchtower_idxs(assignee),
                    deadline,
                    recipient_desc: recipient_desc.clone(),
                    cfg,
                }]
            }
            FulfillmentDecidedEvent::Declined { .. } => {
                warn!(%deposit_idx, %deadline, "withdrawal fulfillment declined; not paying it now");
                Vec::new()
            }
        };
        Ok(DSMOutput::with_duties(duties).mark_unchanged())
    }

    /// Processes the event where the withdrawal fulfillment transaction is published.
    ///
    /// Records the fulfillment transaction and transitions to [`DepositState::Fulfilled`].
    /// Emits a [`DepositDuty::RequestPayoutNonces`] duty if the local operator is the assignee.
    pub(crate) fn process_fulfillment(
        &mut self,
        cfg: Arc<DepositSMCfg>,
        live_payout_timeout: u64,
        fulfillment: FulfillmentConfirmedEvent,
    ) -> DSMResult<DSMOutput> {
        match self.state() {
            DepositState::Assigned {
                last_block_height,
                assignee,
                deadline,
                ..
            } => {
                let fulfillment_height = fulfillment.fulfillment_height;

                // Reject fulfillment if the block height exceeds the deadline
                // This prevents the node from making a faulty claim and thereby being slashed if
                // the fulfillment transaction does not settle on chain in time.
                if fulfillment_height > *deadline {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        fulfillment.into(),
                        format!(
                            "Fulfillment block height {} exceeds deadline {}",
                            fulfillment_height, deadline
                        ),
                    ));
                }

                let assignee = *assignee;
                let timeout = cfg.cooperative_payout_timeout_blocks();

                // Compute the txid of the fulfillment transaction
                let fulfillment_txid: Txid = fulfillment.fulfillment_transaction.compute_txid();

                // Compute the cooperative payout deadline.
                let cooperative_payment_deadline = fulfillment.fulfillment_height + timeout;

                // Transition to the Fulfilled state
                self.state = DepositState::Fulfilled {
                    last_block_height: *last_block_height,
                    assignee,
                    fulfillment_txid,
                    fulfillment_height: fulfillment.fulfillment_height,
                    cooperative_payout_deadline: cooperative_payment_deadline,
                };
                // Dispatch the duty to request the payout nonces if:
                // 1. The assignee is the pov operator, AND
                // 2. The cooperative payout timeout is non-zero (otherwise skip the cooperative
                //    path)
                let pov_operator_idx = self.context.operator_table().pov_idx();
                if pov_operator_idx == assignee && live_payout_timeout > 0 {
                    Ok(DSMOutput::with_duties(vec![
                        DepositDuty::RequestPayoutNonces {
                            deposit_idx: self.context.deposit_idx(),
                            pov_operator_idx,
                            payout_descriptor: None,
                        },
                    ]))
                } else {
                    Ok(DSMOutput::new())
                }
            }

            DepositState::Registered { .. } => Err(DSMError::rejected(
                self.state().clone(),
                fulfillment.into(),
                "deposit registered; no participation decision yet",
            )),

            _ => Err(DSMError::invalid_event(
                self.state().clone(),
                fulfillment.into(),
                None,
            )),
        }
    }

    /// Processes the event where the assignee's payout descriptor is received.
    ///
    /// Transitions to [`DepositState::PayoutDescriptorReceived`] and emits a
    /// [`DepositDuty::PublishPayoutNonce`] duty.
    pub(crate) fn process_payout_descriptor_received(
        &mut self,
        cfg: Arc<DepositSMCfg>,
        descriptor: PayoutDescriptorReceivedEvent,
    ) -> DSMResult<DSMOutput> {
        // Extract values before the match to avoid borrow conflicts
        let n_of_n_pubkey = self.context.operator_table().aggregated_btc_key().into();
        let deposit_outpoint = self.context.deposit_outpoint();
        let deposit_idx = self.context.deposit_idx();

        match self.state() {
            DepositState::Fulfilled {
                last_block_height,
                assignee,
                cooperative_payout_deadline,
                fulfillment_txid,
                ..
            } => {
                let sender_idx = descriptor.operator_idx;
                if sender_idx != *assignee {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        descriptor.into(),
                        format!(
                            "received payout descriptor from operator {}, expected assignee {}",
                            sender_idx, assignee
                        ),
                    ));
                }

                // Build the cooperative payout transaction
                let deposit_connector =
                    NOfNConnector::new(cfg.network(), n_of_n_pubkey, cfg.deposit_amount());
                let coop_payout_data = CooperativePayoutData { deposit_outpoint };
                let cooperative_payout_tx = CooperativePayoutTx::new(
                    coop_payout_data,
                    deposit_connector,
                    descriptor.operator_desc,
                );

                let payout_sighash = cooperative_payout_tx
                    .signing_info()
                    .first()
                    .expect("cooperative payout transaction must have signing info")
                    .sighash;

                // Transition to the PayoutDescriptorReceived state
                self.state = DepositState::PayoutDescriptorReceived {
                    last_block_height: *last_block_height,
                    assignee: *assignee,
                    fulfillment_txid: *fulfillment_txid,
                    cooperative_payment_deadline: *cooperative_payout_deadline,
                    cooperative_payout_tx,
                    payout_nonces: BTreeMap::new(),
                };
                // Get ordered pubkeys for MuSig2 signing
                let ordered_pubkeys = self
                    .context
                    .operator_table()
                    .btc_keys()
                    .into_iter()
                    .map(|pk| pk.x_only_public_key().0)
                    .collect();

                // Dispatch the duty to publish the payout nonce
                Ok(DSMOutput::with_duties(vec![
                    DepositDuty::PublishPayoutNonce {
                        deposit_idx,
                        deposit_outpoint,
                        ordered_pubkeys,
                        // NOfNConnector uses key-path spend with no script tree
                        tweak: TaprootTweak::Key { tweak: None },
                        payout_sighash,
                    },
                ]))
            }

            state => {
                if matches!(
                    state,
                    DepositState::Registered { .. }
                        | DepositState::Accepted { .. }
                        | DepositState::GraphGenerated { .. }
                        | DepositState::DepositNoncesCollected { .. }
                        | DepositState::DepositPartialsCollected { .. }
                ) {
                    Err(DSMError::rejected(
                        self.state().clone(),
                        descriptor.into(),
                        "Inapplicable PayoutDescriptor event in pre-deposit state; expected state(s): Fulfilled",
                    ))
                } else {
                    Err(DSMError::invalid_event(
                        self.state().clone(),
                        descriptor.into(),
                        None,
                    ))
                }
            }
        }
    }

    /// Processes the event where an operator's payout nonce is received.
    ///
    /// Collects payout nonces required for cooperative payout signing. Once all nonces
    /// are collected, transitions to [`DepositState::PayoutNoncesCollected`] and emits a
    /// [`DepositDuty::PublishPayoutPartial`] duty for non-assignee operators.
    pub(crate) fn process_payout_nonce_received(
        &mut self,
        payout_nonce: PayoutNonceReceivedEvent,
    ) -> DSMResult<DSMOutput> {
        // Validate operator_idx is in the operator table
        self.check_operator_idx(payout_nonce.operator_idx, &payout_nonce)?;

        let operator_table_cardinality = self.context.operator_table().cardinality();
        let pov_operator_idx = self.context.operator_table().pov_idx();

        match self.state_mut() {
            DepositState::PayoutDescriptorReceived {
                last_block_height,
                assignee,
                fulfillment_txid,
                cooperative_payment_deadline,
                cooperative_payout_tx,
                payout_nonces,
                ..
            } => {
                let assignee = *assignee;

                // Check for duplicate nonce submission. If an entry from the same operator exists,
                // return with an error.
                if payout_nonces.contains_key(&payout_nonce.operator_idx) {
                    return Err(DSMError::duplicate(
                        self.state().clone(),
                        payout_nonce.into(),
                    ));
                }
                // Update the payout nonces with the new nonce just received.
                payout_nonces.insert(payout_nonce.operator_idx, payout_nonce.payout_nonce);

                // Transition to the PayoutNoncesCollected State if *all* the nonces have been
                // received. Dispatch duty to publish the cooperative payout partial signatures
                // unless the pov operator is the assignee.
                if operator_table_cardinality == payout_nonces.len() {
                    // Compute the aggregated nonce from the collected nonces.
                    let agg_nonce = AggNonce::sum(payout_nonces.values());

                    // Derive the sighash of the cooperative payout transaction.
                    let payout_sighash = cooperative_payout_tx
                        .signing_info()
                        .first()
                        .expect("cooperative payout transaction must have signing info")
                        .sighash;

                    // Transition to the PayoutNoncesCollected State.
                    self.state = DepositState::PayoutNoncesCollected {
                        last_block_height: *last_block_height,
                        assignee,
                        fulfillment_txid: *fulfillment_txid,
                        cooperative_payout_tx: cooperative_payout_tx.clone(),
                        cooperative_payment_deadline: *cooperative_payment_deadline,
                        payout_nonces: payout_nonces.clone(),
                        payout_aggregated_nonce: agg_nonce.clone(),
                        payout_partial_signatures: BTreeMap::new(),
                    };

                    // Dispatch the duty to publish payout partial signature if the pov operator is
                    // NOT the assignee.
                    // The assignee should *NOT* publish their partial signature to prevent payout
                    // hostage attack. If the assignee published their partial, a malicious
                    // coordinator/operator could withhold their own partial and force the
                    // assignee to fall back to posting a claim. If a cooperative payout is later
                    // broadcast, the assignee is unable to spend the contested or uncontested path,
                    // and can be slashed after the timelock expires. By withholding their
                    // partial, only the assignee can finalize and broadcast
                    if pov_operator_idx != assignee {
                        // Get ordered pubkeys for MuSig2 signing
                        let ordered_pubkeys = self
                            .context
                            .operator_table()
                            .btc_keys()
                            .into_iter()
                            .map(|pk| pk.x_only_public_key().0)
                            .collect();

                        Ok(DSMOutput::with_duties(vec![
                            DepositDuty::PublishPayoutPartial {
                                deposit_idx: self.context.deposit_idx(),
                                deposit_outpoint: self.context.deposit_outpoint(),
                                payout_sighash,
                                agg_nonce,
                                ordered_pubkeys,
                            },
                        ]))
                    } else {
                        Ok(DSMOutput::new())
                    }
                }
                // If all nonces are not yet collected, stay in the PayoutDescriptorReceived State
                // and dispatch no duties or signals.
                else {
                    Ok(DSMOutput::new())
                }
            }

            state => {
                if matches!(
                    state,
                    DepositState::Registered { .. }
                        | DepositState::Accepted { .. }
                        | DepositState::GraphGenerated { .. }
                        | DepositState::DepositNoncesCollected { .. }
                        | DepositState::DepositPartialsCollected { .. }
                ) {
                    Err(DSMError::rejected(
                        self.state().clone(),
                        payout_nonce.into(),
                        "Inapplicable PayoutNonce event in pre-deposit state; expected state(s): PayoutDescriptorReceived | PayoutNoncesCollected",
                    ))
                } else {
                    Err(DSMError::invalid_event(
                        self.state().clone(),
                        payout_nonce.into(),
                        None,
                    ))
                }
            }
        }
    }

    /// Processes the event where an operator's payout partial signature is received.
    ///
    /// Verifies and collects payout partial signatures. Once enough partials are collected
    /// (all except the assignee), emits a [`DepositDuty::PublishPayout`] duty if the local
    /// operator is the assignee.
    pub(crate) fn process_payout_partial_received(
        &mut self,
        payout_partial: PayoutPartialReceivedEvent,
    ) -> DSMResult<DSMOutput> {
        // Validate operator_idx is in the operator table
        self.check_operator_idx(payout_partial.operator_idx, &payout_partial)?;

        // Extract context values before the match to avoid borrow conflicts
        let operator_idxs = self.context.operator_table().operator_idxs();
        let pov_operator_idx = self.context.operator_table().pov_idx();
        let deposit_outpoint = self.context.deposit_outpoint();
        // Get ordered pubkeys for MuSig2 signing
        let ordered_pubkeys: Vec<_> = self
            .context
            .operator_table()
            .btc_keys()
            .into_iter()
            .map(|pk| pk.x_only_public_key().0)
            .collect();
        // Generate the key_agg_ctx using the operator table.
        // NOfNConnector uses key-path spend with no script tree, so we use
        // TaprootTweak::Key which applies with_unspendable_taproot_tweak()
        let key_agg_ctx = create_agg_ctx(
            self.context.operator_table().btc_keys(),
            &TaprootTweak::Key { tweak: None },
        )
        .expect("must be able to create key aggregation context");
        let operator_pubkey = self
            .context
            .operator_table
            .idx_to_btc_key(&payout_partial.operator_idx)
            .expect("operator must be in table");

        match self.state_mut() {
            DepositState::PayoutNoncesCollected {
                assignee,
                cooperative_payout_tx,
                payout_nonces,
                payout_aggregated_nonce,
                payout_partial_signatures,
                ..
            } => {
                let assignee = *assignee;

                // Check for duplicate Partial Signature submission. If an entry from the same
                // operator exists, return with an error.
                if payout_partial_signatures.contains_key(&payout_partial.operator_idx) {
                    return Err(DSMError::duplicate(
                        self.state().clone(),
                        payout_partial.into(),
                    ));
                }

                // Get the sighash from the stored cooperative payout transaction
                let message = cooperative_payout_tx
                    .signing_info()
                    .first()
                    .expect("cooperative payout transaction must have signing info")
                    .sighash;

                // Get the operator's pubnonce for verification.
                let operator_pubnonce = payout_nonces
                    .get(&payout_partial.operator_idx)
                    .expect("operator must have submitted nonce");

                // Verify the partial signature.
                if verify_partial(
                    &key_agg_ctx,
                    payout_partial.partial_signature,
                    payout_aggregated_nonce,
                    operator_pubkey,
                    operator_pubnonce,
                    message.as_ref(),
                )
                .is_err()
                {
                    return Err(DSMError::rejected(
                        self.state().clone(),
                        payout_partial.into(),
                        "Partial Signature Verification Failed",
                    ));
                }

                // If the partial signature verification passes, add it to state
                payout_partial_signatures.insert(
                    payout_partial.operator_idx,
                    payout_partial.partial_signature,
                );

                if has_all_payout_partials(&operator_idxs, assignee, payout_partial_signatures) {
                    // Dispatch the duty to publish payout tx if the pov operator is the assignee.
                    if pov_operator_idx == assignee {
                        Ok(DSMOutput::with_duties(vec![DepositDuty::PublishPayout {
                            deposit_outpoint,
                            agg_nonce: payout_aggregated_nonce.clone(),
                            collected_partials: payout_partial_signatures.clone(),
                            payout_coop_tx: Box::new(cooperative_payout_tx.clone()),
                            ordered_pubkeys,
                            pov_operator_idx,
                        }]))
                    } else {
                        Ok(DSMOutput::new())
                    }
                } else {
                    // If there are remaining partial signatures (except the assignee),
                    // stay in same state.
                    Ok(DSMOutput::new())
                }
            }

            state => {
                if matches!(
                    state,
                    DepositState::Registered { .. }
                        | DepositState::Accepted { .. }
                        | DepositState::GraphGenerated { .. }
                        | DepositState::DepositNoncesCollected { .. }
                        | DepositState::DepositPartialsCollected { .. }
                ) {
                    Err(DSMError::rejected(
                        self.state().clone(),
                        payout_partial.into(),
                        "Inapplicable PayoutPartial event in pre-deposit state; expected state(s): PayoutNoncesCollected",
                    ))
                } else {
                    Err(DSMError::invalid_event(
                        self.state.clone(),
                        payout_partial.into(),
                        None,
                    ))
                }
            }
        }
    }

    /// Processes the confirmation of a transaction that spends the deposit outpoint being tracked
    /// by this state machine.
    ///
    /// This outpoint can be spent via the following transactions:
    ///
    /// - A cooperative payout transaction, if the cooperative path was successful.
    /// - An uncontested payout transaction, if the assignee published a claim that went
    ///   uncontested.
    /// - A contested payout transaction, if the assignee published a claim that was contested but
    ///   not successfully.
    /// - A sweep transaction under safe harbour.
    ///
    /// The spend is terminal from every state holding a live deposit UTXO, regardless of which
    /// of these transactions won; assignee/fulfillment info is preserved where the source state
    /// carries it, for monitoring only.
    pub(crate) fn process_payout_confirmed(
        &mut self,
        payout_confirmed: &PayoutConfirmedEvent,
    ) -> DSMResult<DSMOutput> {
        let (fulfillment_txid, assignee) = match self.state() {
            // It must be the sweep transaction in case of a hard upgrade. The sweep states
            // observe either their own sweep transaction or a racing payout confirming.
            DepositState::Deposited { .. }
            | DepositState::SweepNoncesPending { .. }
            | DepositState::SweepNoncesCollected { .. } => (None, None),
            // No fulfillment has happened yet; only a sweep (or a rogue pre-signed payout)
            // can have spent the outpoint here.
            DepositState::Assigned { assignee, .. } => (None, Some(*assignee)),
            // The user has been fronted; a sweep or a racing payout spent the outpoint.
            DepositState::Fulfilled {
                fulfillment_txid,
                assignee,
                ..
            }
            | DepositState::PayoutDescriptorReceived {
                fulfillment_txid,
                assignee,
                ..
            }
            // It must be a cooperative payout transaction.
            // The assignee withholds their own partial and broadcasts the payout tx themselves,
            // In this case, we still want other nodes' state machines to transition from
            // `PayoutNoncesCollected` to `Spent`. This can also happen if there are network delays.
            | DepositState::PayoutNoncesCollected {
                fulfillment_txid,
                assignee,
                ..
            }
            // It can be a contested/uncontested payout transaction
            // It can also be a cooperative payout transaction due to delayed settlement of the
            // transaction on-chain or because each operator has a different configuration for how
            // long to wait till the cooperative payout path is considered failed.
            | DepositState::CooperativePathFailed {
                fulfillment_txid,
                assignee,
                ..
            } => (Some(*fulfillment_txid), Some(*assignee)),
            DepositState::Spent { .. } => {
                return Err(DSMError::duplicate(
                    self.state().clone(),
                    payout_confirmed.clone().into(),
                ));
            }
            DepositState::Registered { .. } => {
                return Err(DSMError::rejected(
                    self.state().clone(),
                    payout_confirmed.clone().into(),
                    "deposit registered; no participation decision yet",
                ));
            }

            DepositState::Accepted { .. }
            | DepositState::GraphGenerated { .. }
            | DepositState::DepositNoncesCollected { .. }
            | DepositState::DepositPartialsCollected { .. }
            | DepositState::Aborted
            | DepositState::Skipped(_)
            => {
                return Err(DSMError::invalid_event(
                    self.state().clone(),
                    payout_confirmed.clone().into(),
                    None,
                ));
            }
        };

        payout_confirmed
            .tx
            .input
            .iter()
            .any(|input| input.previous_output == self.context().deposit_outpoint)
            .ok_or_else(|| {
                DSMError::rejected(
                    self.state().clone(),
                    payout_confirmed.clone().into(),
                    format!(
                        "Transaction {} does not spend from the expected deposit outpoint {}",
                        payout_confirmed.tx.compute_txid(),
                        self.context().deposit_outpoint
                    ),
                )
            })?;

        // Transition to Spent state
        self.state = DepositState::Spent {
            fulfillment_txid,
            assignee,
        };

        // This is a terminal state
        Ok(SMOutput {
            duties: vec![],
            signals: vec![],
            state_mutation: StateMutation::Mutated,
        })
    }
}
