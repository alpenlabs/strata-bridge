use async_trait::async_trait;
use strata_bridge_primitives::{subscription::Subscription, types::GameIndex};

use crate::{MosaicError, MosaicEvent, MosaicSetupError, types::*};

/// Mosaic client interface.
///
/// # Scoping model
///
/// Every mosaic operation is scoped either to a **tableset** or to a **deposit** inside a
/// tableset.
///
/// - A tableset is identified by `(own peer id, own role, other peer id)`.
/// - A deposit is identified by `(own peer id, own role, other peer id, deposit id)`.
///
/// The own peer id is fixed (it's always the operator's own mosaic node), so in every method the
/// `operator_idx` argument is the *other* peer's id. `role` is either provided explicitly (when
/// the same endpoint serves both roles, e.g. [`ensure_mosaic_setup`](Self::ensure_mosaic_setup))
/// or inferred from the endpoint (e.g. [`init_evaluator_deposit`](Self::init_evaluator_deposit)
/// is evaluator-only and [`init_garbler_deposit`](Self::init_garbler_deposit) is garbler-only).
///
/// # Roles
///
/// Each tableset is a two-party arrangement between own mosaic node and another operator's
/// mosaic node, with own mosaic playing either the **garbler** (watchtower) or **evaluator**
/// (operator) role and the other operator playing the opposite role.
#[async_trait]
pub trait MosaicClientApi: Send + Sync + 'static {
    // ---- Setup ----

    /// Ensures that a mosaic tableset is set up for the given operator and role.
    ///
    /// `operator_idx`: the remote operator to pair with.
    /// `role`: own role in this tableset (garbler or evaluator).
    ///
    /// If a tableset for this (operator, role) pair already exists and is complete,
    /// returns immediately. If it exists but is incomplete, waits for completion.
    /// If it does not exist, initiates setup and waits for completion.
    ///
    /// This is a long-running call that blocks until setup is done.
    /// If setup is aborted due to a protocol violation, returns an error.
    /// Deposit operations that need this tableset fail until its setup completes.
    async fn ensure_mosaic_setup(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<(), MosaicSetupError>;

    // ---- Deposit ----

    /// Returns the pubkey of fault secret for a tableset with given operator and own role.
    ///
    /// `operator_idx`: the remote operator in this setup.
    /// `role`: own role in the setup (garbler or evaluator).
    ///
    /// Returns `None` if the setup is not yet ready or missing
    /// (should not happen after `ensure_mosaic_setup`).
    async fn get_fault_pubkey(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<Option<PubKey>, MosaicError>;

    /// Returns pubkey of adaptor secret for the evaluator tableset.
    ///
    /// `operator_idx`: the remote operator in this setup.
    ///
    /// Returns `None` if the tableset is missing
    /// (should not happen after `ensure_mosaic_setup`).
    async fn get_adaptor_pubkey(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
    ) -> Result<Option<PubKey>, MosaicError>;

    /// Initializes a deposit on an evaluator tableset and returns after deposit is accepted by
    /// mosaic.
    ///
    /// `operator_idx`: the remote operator in this setup.
    async fn init_evaluator_deposit(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        sighashes: DepositSighashes,
    ) -> Result<(), MosaicError>;

    /// Initializes a deposit on a garbler tableset and returns after deposit is
    /// accepted by mosaic.
    ///
    /// `operator_idx`: the remote operator in this setup.
    ///
    /// On mosaic side, it waits for adaptor signatures from the evaluator and verifies them.
    /// If verification succeeds, [`MosaicEvent`] subscribers will receive
    /// [`MosaicEvent::AdaptorsVerified`]. If verification fails or never completes, the deposit
    /// is stuck and the operator must manually verify and resolve the issue.
    async fn init_garbler_deposit(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        sighashes: DepositSighashes,
        adaptor_pubkey: PubKey,
    ) -> Result<(), MosaicError>;

    // ---- Withdrawal ----

    /// Marks a deposit as withdrawn without contest. Informational only.
    ///
    /// `operator_idx`: the remote operator in this setup.
    /// `role`: own role in the setup (garbler or evaluator).
    async fn mark_deposit_withdrawn(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
        game_index: GameIndex,
    ) -> Result<(), MosaicError>;

    /// Returns whether the setup for the given operator and role can be used for contested
    /// withdrawal processing for this game.
    ///
    /// `true` means the setup is either fresh enough to enter contested withdrawal processing or
    /// was already consumed for this same game and its consumed result can be reused. `false`
    /// means mosaic reports the setup is in contest processing, or consumed by another game, so
    /// callers must not start fresh counterproof generation with this setup.
    async fn is_setup_available(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
        game_index: GameIndex,
    ) -> Result<bool, MosaicError>;

    /// Returns whether the tableset for the given operator and role has completed setup.
    ///
    /// `operator_idx`: the remote operator in this setup.
    /// `role`: own role in the setup (garbler or evaluator).
    ///
    /// A tableset that a contest has since used or consumed still counts as set up. Returns
    /// `false` while setup is incomplete, and an error if setup is missing or aborted.
    async fn is_setup_complete(
        &self,
        operator_idx: OperatorIdx,
        role: Role,
    ) -> Result<bool, MosaicError>;

    /// Garbler side: completes adaptor signatures for a contested withdrawal.
    ///
    /// `operator_idx`: the remote operator in this setup.
    ///
    /// This is a long-running call. The tableset is consumed after this.
    /// Idempotent: if already completed, returns the existing signatures
    /// and does not compute them again.
    async fn complete_adaptor_sigs(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        counterproof: G16ProofRaw,
    ) -> Result<CompletedSignatures, MosaicError>;

    /// Returns completed adaptor signatures from a garbler tableset that was already consumed
    /// for this game.
    ///
    /// `operator_idx`: the remote operator in this setup.
    ///
    /// Returns `Some` only when mosaic reports the garbler tableset as `Consumed` for the same
    /// `game_index`. This lets callers retry counterproof publication after a crash that happened
    /// after signature completion but before the counterproof transaction was broadcast, without
    /// recomputing the counterproof.
    ///
    /// Returns `None` when the setup is not yet consumed, or when it was consumed by a different
    /// game.
    async fn get_completed_adaptor_sigs(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
    ) -> Result<Option<CompletedSignatures>, MosaicError>;

    /// Evaluator side: evaluates the tableset to extract the fault secret
    /// and signs the given digest.
    ///
    /// `operator_idx`: the remote operator in this setup.
    ///
    /// This is a long-running call. The tableset is consumed after this.
    /// Idempotent: if evaluation is already completed, signs with the
    /// already-extracted fault secret without re-evaluating, whichever game
    /// consumed the tableset. If an evaluation is in progress, waits for it.
    /// Returns `None` if the fault secret could not be extracted.
    async fn evaluate_and_sign(
        &self,
        operator_idx: OperatorIdx,
        game_index: GameIndex,
        completed_signatures: CompletedSignatures,
        sighash: Sighash,
        tweak: Option<Tweak>,
    ) -> Result<Option<Signature>, MosaicError>;

    /// Subscribe to mosaic events.
    async fn subscribe_events(&self) -> Subscription<MosaicEvent>;
}
