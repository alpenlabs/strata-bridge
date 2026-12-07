use algebra::retry::retry_with;
use mosaic_rpc_api::MosaicRpcClient;
use mosaic_rpc_types::{
    DepositStatus, EvaluatorDepositConfig, EvaluatorWithdrawalConfig, GarblerDepositConfig,
    RpcTablesetStatus,
};
use strata_bridge_primitives::{subscription::Subscription, types::GameIndex};
use strata_mosaic_client_api::{
    MosaicClientApi, MosaicError, MosaicEvent, MosaicSetupError, types::*,
};
use tokio::sync::mpsc;
use tracing::{debug, error, info, instrument, warn};

use crate::{MosaicClient, MosaicIdResolver, RpcDepositIdExt, util::make_setup_config};

#[async_trait::async_trait]
impl<R: MosaicRpcClient + Send + Sync + 'static, P: MosaicIdResolver> MosaicClientApi
    for MosaicClient<R, P>
{
    #[instrument(skip_all, fields(%operator_idx, %role))]
    async fn ensure_mosaic_setup(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<(), MosaicSetupError> {
        let peer_id = self
            .provider
            .resolve_peer_id(operator_idx)
            .await
            .map_err(MosaicSetupError::rpc_error)?;
        // setup_inputs must be the evaluator's pubkey so both sides agree.
        let evaluator_idx = match role {
            Role::Garbler => operator_idx,   // other operator is the evaluator
            Role::Evaluator => self.pov_idx, // we are the evaluator
        };
        let evaluator_pubkey = self
            .provider
            .resolve_operator_pubkey(evaluator_idx)
            .await
            .map_err(MosaicSetupError::rpc_error)?;
        let setup_inputs: SetupInputs = evaluator_pubkey;

        // Initialize tableset setup for a given peer_id and role.
        // This call is a no-op in mosaic if the setup already exists.
        let rpc = self.rpc.clone();
        let tableset_id = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.setup_tableset(make_setup_config(peer_id, role, setup_inputs))
                    .await
                    .map_err(MosaicSetupError::rpc_error)
            }
        })
        .await?;

        // Wait until setup is complete
        loop {
            let rpc = self.rpc.clone();
            let status = retry_with(self.default_retry_strategy(), move || {
                let rpc = rpc.clone();
                async move {
                    rpc.get_tableset_status(tableset_id)
                        .await
                        .map_err(MosaicSetupError::rpc_error)
                        .and_then(|maybe_status| {
                            maybe_status
                                .ok_or_else(|| MosaicSetupError::SetupMissing(operator_idx, role))
                        })
                }
            })
            .await?;

            match status {
                RpcTablesetStatus::Incomplete { details } => {
                    // setup is incomplete, keep retrying
                    debug!(%details, retry_after = ?self.retry_delay, "setup incomplete, retrying");
                    tokio::time::sleep(self.retry_delay).await;
                    continue;
                }
                RpcTablesetStatus::Aborted { reason } => {
                    // Mosaic setup has aborted due to a protocol violation.
                    // This setup cannot be used again, needs manual intervention to resolve and
                    // retry.
                    error!(%reason, "setup aborted due to a protocol violation, manual intervention required");
                    return Err(MosaicSetupError::Aborted(reason));
                }
                RpcTablesetStatus::SetupComplete
                | RpcTablesetStatus::Contest { .. }
                | RpcTablesetStatus::Consumed { .. } => {
                    info!("setup complete");

                    self.tablesets
                        .write()
                        .await
                        .insert((role, operator_idx), tableset_id);

                    return Ok(());
                }
            }
        }
    }

    #[instrument(skip_all, fields(%operator_idx, %role))]
    async fn get_fault_pubkey(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<Option<PubKey>, MosaicError> {
        let tableset_id = self.get_tableset_id(role, operator_idx).await?;
        let rpc = self.rpc.clone();
        let pubkey = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_fault_secret_pubkey(tableset_id)
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?;

        Ok(pubkey)
    }

    #[instrument(skip_all, fields(%operator_idx, %game_index))]
    async fn get_adaptor_pubkey(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
    ) -> Result<Option<PubKey>, MosaicError> {
        let tableset_id = self.get_tableset_id(Role::Evaluator, operator_idx).await?;
        let game_id = self.provider.resolve_game_id(game_index);
        let rpc_game_id = game_id.into();
        let rpc = self.rpc.clone();
        let pubkey = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.evaluator_get_adaptor_pubkey(tableset_id, rpc_game_id)
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?;

        Ok(pubkey)
    }

    #[instrument(skip_all, fields(%operator_idx, %game_index))]
    async fn init_evaluator_deposit(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        sighashes: DepositSighashes,
    ) -> Result<(), MosaicError> {
        let tableset_id = self.get_tableset_id(Role::Evaluator, operator_idx).await?;
        let game_id = self.provider.resolve_game_id(game_index);
        let deposit_inputs: DepositInputs = game_index.get().to_le_bytes();
        let rpc_game_id = game_id.into();

        // If the deposit is already initialized (e.g. after a bridge restart), mosaic rejects a
        // second init with `DuplicateDeposit`. Skip the init RPC in that case but still fall
        // through to the post-init status check, so we can detect an already-aborted or
        // already-consumed deposit instead of silently treating it as a successful setup.
        // Retry on transient RPC errors to match the resilience of the init and post-init
        // calls below.
        let rpc = self.rpc.clone();
        let preexisting_status = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_deposit_status(tableset_id, rpc_game_id)
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?;

        // Must be a new deposit to attempt init
        if preexisting_status.is_none() {
            let rpc = self.rpc.clone();
            let deposit_config = EvaluatorDepositConfig {
                deposit_inputs: deposit_inputs.into(),
                sighashes: sighashes.into(),
            };
            retry_with(self.default_retry_strategy(), move || {
                let rpc = rpc.clone();
                let deposit_config = deposit_config.clone();
                async move {
                    rpc.init_evaluator_deposit(tableset_id, rpc_game_id, deposit_config)
                        .await
                        .map_err(MosaicError::rpc_error)
                }
            })
            .await?;
        }

        // Wait for any status to be received to ensure that the deposit was accepted by mosaic.
        // If this fails to get any status after exhausting all retries, the deposit init failed or
        // there was a connectivity issue.
        let rpc = self.rpc.clone();
        let status = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_deposit_status(tableset_id, rpc_game_id)
                    .await
                    .map_err(MosaicError::rpc_error)
                    .and_then(|maybe_status| {
                        maybe_status.ok_or_else(|| {
                            MosaicError::DepositMissing(operator_idx, Role::Evaluator, game_index)
                        })
                    })
            }
        })
        .await?;

        // Reject any status that means this tableset can no longer participate. `Incomplete` and
        // `Ready` are both fine — the evaluator does not wait for adaptor verification here;
        // that is the garbler's responsibility and signaled separately via
        // [`MosaicEvent::AdaptorsVerified`].
        match status {
            DepositStatus::Aborted { reason } => {
                error!(%game_index, %reason, "evaluator deposit aborted on mosaic");
                Err(MosaicError::DepositAborted(game_index))
            }
            DepositStatus::UncontestedWithdrawal | DepositStatus::Consumed { .. } => {
                error!(%game_index, "evaluator deposit is already withdrawn");
                Err(MosaicError::DepositWithdrawn(game_index))
            }
            DepositStatus::Incomplete { .. } | DepositStatus::Ready => Ok(()),
        }
    }

    #[instrument(skip_all, fields(%operator_idx, %game_index))]
    async fn init_garbler_deposit(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        sighashes: DepositSighashes,
        adaptor_pubkey: PubKey,
    ) -> Result<(), MosaicError> {
        let tableset_id = self.get_tableset_id(Role::Garbler, operator_idx).await?;
        let game_id = self.provider.resolve_game_id(game_index);
        let deposit_inputs: DepositInputs = game_index.get().to_le_bytes();
        let rpc_game_id = game_id.into();

        // If the deposit is already initialized (e.g. after a bridge restart), mosaic rejects a
        // second init with `DuplicateDeposit`. Skip the init RPC in that case and fall through to
        // the post-init status check so we can still re-subscribe / re-emit the event. Retry on
        // transient RPC errors to match the resilience of the init and post-init calls below.
        let rpc = self.rpc.clone();
        let preexisting_status = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_deposit_status(tableset_id, rpc_game_id)
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?;

        // Must be a new deposit to attempt init
        if preexisting_status.is_none() {
            let rpc = self.rpc.clone();
            let deposit_config = GarblerDepositConfig {
                deposit_inputs: deposit_inputs.into(),
                sighashes: sighashes.into(),
                adaptor_pk: adaptor_pubkey,
            };
            retry_with(self.default_retry_strategy(), move || {
                let rpc = rpc.clone();
                let deposit_config = deposit_config.clone();
                async move {
                    rpc.init_garbler_deposit(tableset_id, rpc_game_id, deposit_config)
                        .await
                        .map_err(MosaicError::rpc_error)
                }
            })
            .await?;
        }

        // Wait for some status to be received
        // If this fails to get any status after exhausting all retries, it indicates that the
        // deposit init failed.
        let rpc = self.rpc.clone();
        let status = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.get_deposit_status(tableset_id, rpc_game_id)
                    .await
                    .map_err(MosaicError::rpc_error)
                    .and_then(|maybe_status| {
                        maybe_status.ok_or_else(|| {
                            MosaicError::DepositMissing(operator_idx, Role::Garbler, game_index)
                        })
                    })
            }
        })
        .await?;

        match status {
            DepositStatus::Aborted { reason } => {
                error!(%game_index, %reason, "deposit aborted on mosaic");
                return Err(MosaicError::DepositAborted(game_index));
            }
            DepositStatus::UncontestedWithdrawal | DepositStatus::Consumed { .. } => {
                error!(%game_index, "deposit is already withdrawn");
                return Err(MosaicError::DepositWithdrawn(game_index));
            }
            DepositStatus::Incomplete { details } => {
                // The slow path: we know the deposit exists, but mosaic is not ready yet.
                // Register it with the background poller, which is responsible for noticing the
                // later `Ready` transition and emitting `AdaptorsVerified`.
                debug!(%details, "deposit process pending");
                self.watched_deposits
                    .lock()
                    .await
                    .insert((tableset_id, operator_idx, game_index), 0);
            }
            DepositStatus::Ready => {
                // The fast path: init already observed `Ready`, so emit immediately rather than
                // waiting for the next poll interval. Reuse the poller helper so both paths clear
                // any stale watch entry before emitting and therefore cannot double-emit later.
                self.emit_adaptors_verified(tableset_id, operator_idx, game_index)
                    .await;
            }
        }

        Ok(())
    }

    // ---- Withdrawal ----

    #[instrument(skip_all, fields(%operator_idx, %role, %game_index))]
    async fn mark_deposit_withdrawn(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
        game_index: GameIndex,
    ) -> Result<(), MosaicError> {
        let tableset_id = self.get_tableset_id(role, operator_idx).await?;
        let game_id = self.provider.resolve_game_id(game_index);

        let rpc = self.rpc.clone();
        let rpc_game_id = game_id.into();
        retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.mark_deposit_withdrawn(tableset_id, rpc_game_id)
                    .await
                    .map_err(MosaicError::rpc_error)
            }
        })
        .await?;

        Ok(())
    }

    #[instrument(skip_all, fields(%operator_idx, %role))]
    async fn is_setup_complete(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<bool, MosaicError> {
        let tableset_id = self.get_tableset_id(role, operator_idx).await?;
        let status = self
            .read_tableset_status(tableset_id, operator_idx, role)
            .await?;
        setup_completed(status)
    }

    #[instrument(skip_all, fields(%operator_idx, %role, %game_index))]
    async fn is_setup_available(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
        game_index: GameIndex,
    ) -> Result<bool, MosaicError> {
        let tableset_id = self.get_tableset_id(role, operator_idx).await?;

        let status = self
            .read_tableset_status(tableset_id, operator_idx, role)
            .await?;

        match status {
            RpcTablesetStatus::SetupComplete => Ok(true),
            RpcTablesetStatus::Contest { deposit } => {
                let actual_game_index = deposit.into_game_index();
                warn!(
                    expected_game_index = %game_index,
                    actual_game_index = %actual_game_index,
                    "mosaic setup is already in contest processing"
                );
                Ok(false)
            }
            RpcTablesetStatus::Consumed { deposit, .. } => {
                let actual_game_index = deposit.into_game_index();
                if actual_game_index == game_index {
                    info!(
                        %game_index,
                        "mosaic setup is already consumed for this game; completed signatures can be reused"
                    );
                    Ok(true)
                } else {
                    warn!(
                        expected_game_index = %game_index,
                        actual_game_index = %actual_game_index,
                        "mosaic setup is already consumed by another game"
                    );
                    Ok(false)
                }
            }
            RpcTablesetStatus::Incomplete { details } => Err(MosaicError::UnexpectedDepositState(
                format!("mosaic setup incomplete: {details}"),
            )),
            RpcTablesetStatus::Aborted { reason } => Err(MosaicError::Aborted(reason)),
        }
    }

    #[instrument(skip_all, fields(%operator_idx, %game_index))]
    async fn complete_adaptor_sigs(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        counterproof: G16ProofRaw,
    ) -> Result<CompletedSignatures, MosaicError> {
        let tableset_id = self.get_tableset_id(Role::Garbler, operator_idx).await?;
        let game_id = self.provider.resolve_game_id(game_index);
        let rpc_game_id = game_id.into();
        let withdrawal_inputs: WithdrawalInputs = counterproof.0;

        let status = self
            .read_tableset_status(tableset_id, operator_idx, Role::Garbler)
            .await?;

        match status {
            RpcTablesetStatus::SetupComplete => {
                let rpc = self.rpc.clone();
                let rpc_withdrawal_inputs = withdrawal_inputs.into();
                retry_with(self.default_retry_strategy(), move || {
                    let rpc = rpc.clone();
                    async move {
                        rpc.complete_adaptor_sigs(tableset_id, rpc_game_id, rpc_withdrawal_inputs)
                            .await
                            .map_err(MosaicError::rpc_error)
                    }
                })
                .await?;
            }
            RpcTablesetStatus::Contest { deposit } => {
                let actual_game_index = deposit.into_game_index();
                if actual_game_index != game_index {
                    return Err(MosaicError::UnexpectedDepositContest {
                        expected: game_index.to_string(),
                        actual: actual_game_index.to_string(),
                    });
                }

                info!(
                    %game_index,
                    %operator_idx,
                    "mosaic is already completing adaptor signatures for this game"
                );
            }
            RpcTablesetStatus::Consumed { deposit, .. } => {
                let actual_game_index = deposit.into_game_index();
                if actual_game_index != game_index {
                    return Err(MosaicError::UnexpectedDepositContest {
                        expected: game_index.to_string(),
                        actual: actual_game_index.to_string(),
                    });
                }

                info!(
                    %game_index,
                    %operator_idx,
                    "reusing completed adaptor signatures from consumed mosaic setup"
                );
                return self.read_completed_adaptor_sigs(tableset_id).await;
            }
            RpcTablesetStatus::Incomplete { details } => {
                return Err(MosaicError::UnexpectedDepositState(format!(
                    "mosaic setup incomplete: {details}"
                )));
            }
            RpcTablesetStatus::Aborted { reason } => return Err(MosaicError::Aborted(reason)),
        }

        self.poll_until_consumed(tableset_id, Some(game_index), operator_idx, Role::Garbler)
            .await?;

        self.read_completed_adaptor_sigs(tableset_id).await
    }

    #[instrument(skip_all, fields(%operator_idx, %game_index))]
    async fn get_completed_adaptor_sigs(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
    ) -> Result<Option<CompletedSignatures>, MosaicError> {
        let tableset_id = self.get_tableset_id(Role::Garbler, operator_idx).await?;
        let status = self
            .read_tableset_status(tableset_id, operator_idx, Role::Garbler)
            .await?;

        match status {
            RpcTablesetStatus::Consumed { deposit, .. } => {
                let actual_game_index = deposit.into_game_index();
                if actual_game_index == game_index {
                    info!(
                        %game_index,
                        %operator_idx,
                        "reusing completed adaptor signatures from consumed mosaic setup"
                    );
                    self.read_completed_adaptor_sigs(tableset_id)
                        .await
                        .map(Some)
                } else {
                    warn!(
                        expected_game_index = %game_index,
                        actual_game_index = %actual_game_index,
                        "mosaic setup is already consumed by another game"
                    );
                    Ok(None)
                }
            }
            RpcTablesetStatus::Aborted { reason } => Err(MosaicError::Aborted(reason)),
            RpcTablesetStatus::Incomplete { .. }
            | RpcTablesetStatus::SetupComplete
            | RpcTablesetStatus::Contest { .. } => Ok(None),
        }
    }

    #[instrument(skip_all, fields(%operator_idx, %game_index))]
    async fn evaluate_and_sign(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        completed_signatures: CompletedSignatures,
        sighash: Sighash,
        tweak: Option<Tweak>,
    ) -> Result<Option<Signature>, MosaicError> {
        let tableset_id = self.get_tableset_id(Role::Evaluator, operator_idx).await?;
        let status = self
            .read_tableset_status(tableset_id, operator_idx, Role::Evaluator)
            .await?;

        let success = match fault_secret_source(status)? {
            FaultSecretSource::Evaluate => {
                let rpc_game_id = self.provider.resolve_game_id(game_index).into();

                let rpc = self.rpc.clone();
                let withdrawal_config = EvaluatorWithdrawalConfig {
                    completed_signatures: completed_signatures.into(),
                };

                let evaluated = retry_with(self.default_retry_strategy(), move || {
                    let rpc = rpc.clone();
                    let withdrawal_config = withdrawal_config.clone();
                    async move {
                        rpc.evaluate_tableset(tableset_id, rpc_game_id, withdrawal_config)
                            .await
                            .map_err(MosaicError::rpc_error)
                    }
                })
                .await;

                if let Err(e) = evaluated {
                    // An evaluation accepted earlier or for another game also rejects this call.
                    let status = self
                        .read_tableset_status(tableset_id, operator_idx, Role::Evaluator)
                        .await?;
                    if matches!(status, RpcTablesetStatus::SetupComplete) {
                        return Err(e);
                    }
                    warn!(?e, "evaluation rejected; waiting for the one in progress");
                }

                self.poll_until_consumed(tableset_id, None, operator_idx, Role::Evaluator)
                    .await?
            }
            FaultSecretSource::AwaitEvaluation => {
                info!("mosaic evaluation already in progress; waiting for it to finish");
                self.poll_until_consumed(tableset_id, None, operator_idx, Role::Evaluator)
                    .await?
            }
            FaultSecretSource::Extracted => {
                info!("reusing fault secret extracted by an earlier evaluation");
                true
            }
            FaultSecretSource::Unavailable => false,
        };

        if !success {
            error!("evaluation failed to extract fault secret");
            return Ok(None);
        }

        let rpc = self.rpc.clone();

        // evaluation successful
        let signature = retry_with(self.default_retry_strategy(), move || {
            let rpc = rpc.clone();
            async move {
                rpc.sign_with_fault_secret(tableset_id, sighash.into(), tweak.map(Into::into))
                    .await
                    .map_err(MosaicError::rpc_error)?
                    .ok_or_else(|| MosaicError::UnexpectedMissingFinalSecret(game_index))
            }
        })
        .await?;

        Ok(Some(signature))
    }

    async fn subscribe_events(&self) -> Subscription<MosaicEvent> {
        let (send, recv) = mpsc::unbounded_channel();

        self.subscribers.lock().await.push(send);

        Subscription::from_receiver(recv)
    }
}

/// Where `evaluate_and_sign` gets the evaluator's fault secret from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultSecretSource {
    Evaluate,
    AwaitEvaluation,
    Extracted,
    Unavailable,
}

fn fault_secret_source(status: RpcTablesetStatus) -> Result<FaultSecretSource, MosaicError> {
    match status {
        RpcTablesetStatus::SetupComplete => Ok(FaultSecretSource::Evaluate),
        RpcTablesetStatus::Contest { .. } => Ok(FaultSecretSource::AwaitEvaluation),
        RpcTablesetStatus::Consumed { success: true, .. } => Ok(FaultSecretSource::Extracted),
        RpcTablesetStatus::Consumed { success: false, .. } => Ok(FaultSecretSource::Unavailable),
        RpcTablesetStatus::Incomplete { details } => Err(MosaicError::UnexpectedDepositState(
            format!("mosaic setup incomplete: {details}"),
        )),
        RpcTablesetStatus::Aborted { reason } => Err(MosaicError::Aborted(reason)),
    }
}

/// Maps a tableset status to whether its setup has completed, failing on an aborted setup.
fn setup_completed(status: RpcTablesetStatus) -> Result<bool, MosaicError> {
    match status {
        RpcTablesetStatus::SetupComplete
        | RpcTablesetStatus::Contest { .. }
        | RpcTablesetStatus::Consumed { .. } => Ok(true),
        RpcTablesetStatus::Incomplete { .. } => Ok(false),
        RpcTablesetStatus::Aborted { reason } => Err(MosaicError::Aborted(reason)),
    }
}

#[cfg(test)]
mod tests {
    use mosaic_rpc_types::RpcDepositId;

    use super::*;

    #[test]
    fn setup_counts_as_complete_once_it_completes_even_after_a_contest() {
        let deposit = RpcDepositId::from([1; 32]);
        for status in [
            RpcTablesetStatus::SetupComplete,
            RpcTablesetStatus::Contest { deposit },
            RpcTablesetStatus::Consumed {
                deposit,
                success: true,
            },
            RpcTablesetStatus::Consumed {
                deposit,
                success: false,
            },
        ] {
            assert!(
                matches!(setup_completed(status.clone()), Ok(true)),
                "a setup that completed must count as complete in {status:?}"
            );
        }
    }

    #[test]
    fn fault_secret_source_follows_tableset_status() {
        let deposit = RpcDepositId::from([1; 32]);
        for (status, expected) in [
            (
                RpcTablesetStatus::SetupComplete,
                FaultSecretSource::Evaluate,
            ),
            (
                RpcTablesetStatus::Contest { deposit },
                FaultSecretSource::AwaitEvaluation,
            ),
            (
                RpcTablesetStatus::Consumed {
                    deposit,
                    success: true,
                },
                FaultSecretSource::Extracted,
            ),
            (
                RpcTablesetStatus::Consumed {
                    deposit,
                    success: false,
                },
                FaultSecretSource::Unavailable,
            ),
        ] {
            assert_eq!(
                fault_secret_source(status.clone()).unwrap(),
                expected,
                "{status:?}"
            );
        }
    }

    #[test]
    fn unusable_setup_has_no_fault_secret_source() {
        assert!(matches!(
            fault_secret_source(RpcTablesetStatus::Incomplete {
                details: "garbling".to_string()
            }),
            Err(MosaicError::UnexpectedDepositState(_))
        ));
        assert!(matches!(
            fault_secret_source(RpcTablesetStatus::Aborted {
                reason: "protocol violation".to_string()
            }),
            Err(MosaicError::Aborted(_))
        ));
    }

    #[test]
    fn incomplete_setup_is_not_complete() {
        assert!(
            matches!(
                setup_completed(RpcTablesetStatus::Incomplete {
                    details: "garbling".to_string()
                }),
                Ok(false)
            ),
            "an incomplete setup must not count as complete"
        );
    }

    #[test]
    fn aborted_setup_is_an_error() {
        assert!(
            matches!(
                setup_completed(RpcTablesetStatus::Aborted {
                    reason: "protocol violation".to_string()
                }),
                Err(MosaicError::Aborted(_))
            ),
            "an aborted setup needs a new setup and must be reported"
        );
    }
}
