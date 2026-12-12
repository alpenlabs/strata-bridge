//! Shared proving primitives reused by every per-program proof crate
//! (e.g. `strata-bridge-proof`).

use std::sync::LazyLock;

use moho_recursive_proof::MohoRecursiveOutput;
use moho_types::{
    ExportContainer, ExportState, InnerStateCommitment, MohoState, RecursiveMohoAttestation,
    RecursiveMohoProof, StateRefAttestation, StateReference,
};
use ssz::Encode;
use strata_asm_proto_bridge::OperatorClaimUnlockV1;
use strata_asm_proto_bridge_txs::BRIDGE_SUBPROTOCOL_ID;
use strata_merkle::{MerkleProofB32, Mmr, Mmr64B32, MmrState, Sha256Hasher};
use strata_predicate::PredicateKey;

#[cfg(not(target_os = "zkvm"))]
pub mod host;

#[cfg(not(target_os = "zkvm"))]
mod proving {
    use thiserror::Error;
    use tokio::task::JoinError;
    use zkaleido::{
        ProofReceipt, ZkVmError, ZkVmExecutor, ZkVmHost, ZkVmInputBuilder, ZkVmProgram,
    };

    /// Errors returned by [`prove`].
    #[derive(Debug, Error)]
    pub enum ProofError {
        /// Proving inside the zkVM (or its native adapter) failed.
        #[error("zkvm proving failed: {0}")]
        ZkVm(#[from] ZkVmError),

        /// The blocking proving task panicked or was cancelled.
        #[error("proving task join error: {0}")]
        Join(#[from] JoinError),
    }

    /// Generates a proof for `P` using `host`.
    pub async fn prove<P, H>(input: P::Input, host: H) -> Result<ProofReceipt, ProofError>
    where
        P: ZkVmProgram + 'static,
        P::Input: Send + 'static,
        P::Output: 'static,
        H: ZkVmHost + Clone + Send + Sync + 'static,
        for<'a> <H as ZkVmExecutor>::Input<'a>: ZkVmInputBuilder<'a>,
    {
        let receipt_with_meta =
            tokio::task::spawn_blocking(move || P::prove(&input, &host)).await??;
        Ok(receipt_with_meta.receipt().clone())
    }
}

#[cfg(not(target_os = "zkvm"))]
pub use proving::{ProofError, prove};

/// Attestation to the genesis Moho state for testing.
pub static MOHO_GENESIS_ATTESTATION: LazyLock<StateRefAttestation> = LazyLock::new(|| {
    let genesis_state = MohoState::new(
        InnerStateCommitment::from([0; 32]),
        PredicateKey::always_accept(),
        ExportState::new(vec![]).unwrap(),
    );
    StateRefAttestation::new(
        StateReference::new([0; 32]),
        genesis_state.compute_commitment(),
    )
});

/// Generates a Moho state that includes the given `claim_unlocks`
/// and that has the given `pow`.
///
/// The function returns three things:
/// 1. The resulting Moho state.
/// 2. A recursive Moho proof from genesis.
/// 3. For each claim unlock, a proof that it is included in the Moho state.
///
/// # See also
///
/// [`MOHO_GENESIS_ATTESTATION`].
pub fn generate_moho_state<const N: usize>(
    claim_unlocks: [OperatorClaimUnlockV1; N],
    pow: [u8; 32],
) -> (MohoState, RecursiveMohoProof, [MerkleProofB32; N]) {
    let mut container = ExportContainer::new(BRIDGE_SUBPROTOCOL_ID);
    container.extra_data = pow.into();
    let mut mmr = Mmr64B32::new_empty();
    let mut inclusion_proofs = std::array::from_fn(|_| MerkleProofB32::new_zero());

    for (i, claim) in claim_unlocks.iter().enumerate() {
        let leaf = claim.compute_hash();
        container.add_entry(leaf).unwrap();
        let raw =
            Mmr::<Sha256Hasher>::add_leaf_updating_proof_list(&mut mmr, leaf, &mut []).unwrap();
        inclusion_proofs[i] = MerkleProofB32::from_generic(&raw);
    }

    let moho_state = MohoState::new(
        InnerStateCommitment::from([1u8; 32]),
        PredicateKey::always_accept(),
        ExportState::new(vec![container]).unwrap(),
    );
    // Empty proof bytes are fine because moho_vk is set to PredicateKey::always_accept()
    let empty_proof_bytes = vec![];
    let moho_proof = RecursiveMohoProof::new(
        RecursiveMohoAttestation::new(
            *MOHO_GENESIS_ATTESTATION,
            StateRefAttestation::new(
                StateReference::new([1u8; 32]),
                moho_state.compute_commitment(),
            ),
        ),
        empty_proof_bytes,
    );

    (moho_state, moho_proof, inclusion_proofs)
}

/// Returns `proof` without its witness bytes.
///
/// Used for a proof the guest verifies as an SP1 deferred proof: SP1's recursion checks the
/// proof supplied alongside the input, so carrying its bytes in the input only costs cycles.
pub fn strip_moho_witness(proof: &RecursiveMohoProof) -> RecursiveMohoProof {
    RecursiveMohoProof::new(proof.attestation().clone(), vec![])
}

/// Asserts that `claim_unlock` is present in the bridge-v1 export-entries
/// Merkle mountain range by verifying the `inclusion_proof`.
///
/// # Panics
///
/// This function panics if the inclusion proof is invalid.
pub fn verify_claim_unlock_inclusion(
    claim_unlock: &OperatorClaimUnlockV1,
    bridge_container: &ExportContainer,
    inclusion_proof: &MerkleProofB32,
    error_message: &str,
) {
    let leaf_hash = claim_unlock.compute_hash();
    assert!(
        bridge_container
            .entries_mmr()
            .verify(inclusion_proof, &leaf_hash),
        "{error_message}",
    );
}

/// Verifies a recursive Moho proof against the supplied trusted genesis
/// attestation and verifier key.
///
/// # Panics
///
/// This function panics if the Moho proof is invalid.
pub fn verify_moho_proof(
    moho_state: &MohoState,
    moho_proof: &RecursiveMohoProof,
    moho_genesis: &StateRefAttestation,
    moho_vk: PredicateKey,
    error_message: &str,
) {
    let attestation = moho_proof.attestation();

    assert_eq!(
        attestation.genesis(),
        moho_genesis,
        "{error_message}: moho proof doesn't build on given genesis",
    );
    assert_eq!(
        attestation.proven().commitment(),
        &moho_state.compute_commitment(),
        "{error_message}: moho proof doesn't reference given moho state"
    );

    let claim = MohoRecursiveOutput::new(attestation.clone(), moho_vk.clone()).as_ssz_bytes();

    if let Err(verification_error) = moho_vk.verify_claim_witness(&claim, moho_proof.proof()) {
        panic!("{error_message}: {verification_error}")
    }
}
