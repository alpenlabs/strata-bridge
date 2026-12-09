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

        self.poll_until_consumed(tableset_id, operator_idx, Role::Garbler, Some(game_index))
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

        let success = match FaultSecretSource::try_from(status)? {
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

                self.poll_until_consumed(tableset_id, operator_idx, Role::Evaluator, None)
                    .await?
            }
            FaultSecretSource::AwaitEvaluation => {
                info!("mosaic evaluation already in progress; waiting for it to finish");
                self.poll_until_consumed(tableset_id, operator_idx, Role::Evaluator, None)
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
///
/// A tableset is evaluated at most once, so the fault secret extracted by that evaluation is
/// shared by every game that later needs a signature from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultSecretSource {
    /// The setup is complete but unused: start an evaluation and wait for it to extract the
    /// secret.
    Evaluate,

    /// An evaluation, possibly for another game, is already running: wait for it to finish
    /// instead of starting one, which mosaic would reject.
    AwaitEvaluation,

    /// An earlier evaluation already extracted the secret: sign with it right away.
    Extracted,

    /// An earlier evaluation finished without extracting the secret, so no signature can be
    /// made from this tableset.
    Unavailable,
}

impl TryFrom<RpcTablesetStatus> for FaultSecretSource {
    type Error = MosaicError;

    /// Fails when the setup never completed or was aborted, since neither can yield a secret.
    fn try_from(status: RpcTablesetStatus) -> Result<Self, Self::Error> {
        match status {
            RpcTablesetStatus::SetupComplete => Ok(Self::Evaluate),
            RpcTablesetStatus::Contest { .. } => Ok(Self::AwaitEvaluation),
            RpcTablesetStatus::Consumed { success: true, .. } => Ok(Self::Extracted),
            RpcTablesetStatus::Consumed { success: false, .. } => Ok(Self::Unavailable),
            RpcTablesetStatus::Incomplete { details } => Err(MosaicError::UnexpectedDepositState(
                format!("mosaic setup incomplete: {details}"),
            )),
            RpcTablesetStatus::Aborted { reason } => Err(MosaicError::Aborted(reason)),
        }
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
                FaultSecretSource::try_from(status.clone()).unwrap(),
                expected,
                "{status:?}"
            );
        }
    }

    #[test]
    fn unusable_setup_has_no_fault_secret_source() {
        assert!(matches!(
            FaultSecretSource::try_from(RpcTablesetStatus::Incomplete {
                details: "garbling".to_string()
            }),
            Err(MosaicError::UnexpectedDepositState(_))
        ));
        assert!(matches!(
            FaultSecretSource::try_from(RpcTablesetStatus::Aborted {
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

#[cfg(test)]
mod evaluate_and_sign_tests {
    use std::{
        collections::VecDeque,
        num::NonZero,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
    use mosaic_rpc_types::{RpcDepositId, RpcTablesetId};
    use serde_json::{Value, json};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::body_partial_json};

    use super::*;
    use crate::{GameId, PeerId, PubkeyBytes};

    const WATCHTOWER: OperatorIdx = 1;
    const STATUS: &str = "mosaic_getTablesetStatus";
    const EVALUATE: &str = "mosaic_evaluateTableset";
    const SIGN: &str = "mosaic_signWithFaultSecret";

    /// Mosaic RPC server that replays tableset statuses (repeating the last one) and checks,
    /// when dropped, that `evaluate` and `sign` were called the expected number of times.
    struct FakeMosaic {
        server: MockServer,
    }

    impl FakeMosaic {
        async fn start(statuses: impl IntoIterator<Item = RpcTablesetStatus>) -> Self {
            let server = MockServer::start().await;
            let statuses = Mutex::new(statuses.into_iter().collect::<VecDeque<_>>());
            Mock::given(rpc_method(STATUS))
                .respond_with(move |req: &Request| {
                    let mut statuses = statuses.lock().unwrap();
                    let status = if statuses.len() > 1 {
                        statuses.pop_front()
                    } else {
                        statuses.front().cloned()
                    };
                    reply(req, json!({ "result": status }))
                })
                .mount(&server)
                .await;
            Self { server }
        }

        /// Accepts (`Ok`) or rejects (`Err`) evaluation requests, expecting `calls` of them.
        async fn evaluate(self, accept: bool, calls: u64) -> Self {
            let outcome = if accept {
                json!({ "result": null })
            } else {
                json!({ "error": { "code": -32602, "message": "invalid input for state" } })
            };
            Mock::given(rpc_method(EVALUATE))
                .respond_with(move |req: &Request| reply(req, outcome.clone()))
                .expect(calls)
                .mount(&self.server)
                .await;
            self
        }

        /// Signs with the fault secret, expecting `calls` signing requests.
        async fn sign(self, calls: u64) -> Self {
            Mock::given(rpc_method(SIGN))
                .respond_with(|req: &Request| reply(req, json!({ "result": signature() })))
                .expect(calls)
                .mount(&self.server)
                .await;
            self
        }

        fn rpc(&self) -> HttpClient {
            HttpClientBuilder::default()
                .build(self.server.uri())
                .unwrap()
        }
    }

    fn rpc_method(method: &str) -> impl wiremock::Match {
        body_partial_json(json!({ "method": method }))
    }

    /// Answers a JSON-RPC request with `outcome`, a `result` or `error` member.
    fn reply(req: &Request, mut outcome: Value) -> ResponseTemplate {
        let id = req.body_json::<Value>().unwrap()["id"].clone();
        outcome["jsonrpc"] = json!("2.0");
        outcome["id"] = id;
        ResponseTemplate::new(200).set_body_json(outcome)
    }

    struct DefaultResolver;

    #[async_trait::async_trait]
    impl MosaicIdResolver for DefaultResolver {
        async fn resolve_peer_id(&self, _: OperatorIdx) -> Result<PeerId, MosaicError> {
            unimplemented!("tableset id is cached")
        }

        async fn resolve_operator_pubkey(
            &self,
            _: OperatorIdx,
        ) -> Result<PubkeyBytes, MosaicError> {
            unimplemented!("tableset id is cached")
        }
    }

    fn signature() -> Signature {
        Signature::from_slice(&[1; 64]).unwrap()
    }

    fn game(idx: u32) -> GameIndex {
        GameIndex::from_nonzero(NonZero::new(idx).unwrap())
    }

    fn deposit(idx: u32) -> RpcDepositId {
        let id: GameId = DefaultResolver.resolve_game_id(game(idx));
        id.into()
    }

    async fn evaluate_and_sign(
        mosaic: &FakeMosaic,
        idx: u32,
    ) -> Result<Option<Signature>, MosaicError> {
        let client = MosaicClient::builder(Arc::new(mosaic.rpc()), DefaultResolver, 0)
            .retry_delay(Duration::ZERO)
            .max_retries(0)
            .build();
        client
            .tablesets
            .write()
            .await
            .insert((Role::Evaluator, WATCHTOWER), RpcTablesetId::new([0; 33]));
        client
            .evaluate_and_sign(
                WATCHTOWER,
                game(idx),
                [signature(); COUNTERPROOF_N_DATA],
                [7; 32],
                None,
            )
            .await
    }

    #[tokio::test]
    async fn unused_tableset_is_evaluated_then_signs() {
        let mosaic = FakeMosaic::start([
            RpcTablesetStatus::SetupComplete,
            RpcTablesetStatus::Contest {
                deposit: deposit(1),
            },
            RpcTablesetStatus::Consumed {
                deposit: deposit(1),
                success: true,
            },
        ])
        .await
        .evaluate(true, 1)
        .await
        .sign(1)
        .await;
        assert_eq!(
            evaluate_and_sign(&mosaic, 1).await.unwrap(),
            Some(signature())
        );
    }

    #[tokio::test]
    async fn extracted_secret_signs_a_later_game_without_evaluating() {
        let mosaic = FakeMosaic::start([RpcTablesetStatus::Consumed {
            deposit: deposit(1),
            success: true,
        }])
        .await
        .evaluate(true, 0)
        .await
        .sign(2)
        .await;
        for _ in 0..2 {
            assert_eq!(
                evaluate_and_sign(&mosaic, 2).await.unwrap(),
                Some(signature())
            );
        }
    }

    #[tokio::test]
    async fn running_evaluation_of_another_game_is_awaited() {
        let mosaic = FakeMosaic::start([
            RpcTablesetStatus::Contest {
                deposit: deposit(1),
            },
            RpcTablesetStatus::Consumed {
                deposit: deposit(1),
                success: true,
            },
        ])
        .await
        .evaluate(true, 0)
        .await
        .sign(1)
        .await;
        assert_eq!(
            evaluate_and_sign(&mosaic, 2).await.unwrap(),
            Some(signature())
        );
    }

    #[tokio::test]
    async fn rejected_evaluation_awaits_the_accepted_one() {
        let mosaic = FakeMosaic::start([
            RpcTablesetStatus::SetupComplete,
            RpcTablesetStatus::Contest {
                deposit: deposit(1),
            },
            RpcTablesetStatus::Consumed {
                deposit: deposit(1),
                success: true,
            },
        ])
        .await
        .evaluate(false, 1)
        .await
        .sign(1)
        .await;
        assert_eq!(
            evaluate_and_sign(&mosaic, 2).await.unwrap(),
            Some(signature())
        );
    }

    #[tokio::test]
    async fn rejected_evaluation_of_unused_tableset_fails() {
        let mosaic = FakeMosaic::start([RpcTablesetStatus::SetupComplete])
            .await
            .evaluate(false, 1)
            .await
            .sign(0)
            .await;
        assert!(evaluate_and_sign(&mosaic, 1).await.is_err());
    }

    #[tokio::test]
    async fn tableset_consumed_without_secret_does_not_sign() {
        let mosaic = FakeMosaic::start([RpcTablesetStatus::Consumed {
            deposit: deposit(1),
            success: false,
        }])
        .await
        .evaluate(true, 0)
        .await
        .sign(0)
        .await;
        assert_eq!(evaluate_and_sign(&mosaic, 2).await.unwrap(), None);
    }
}
