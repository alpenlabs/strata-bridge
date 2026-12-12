//! Hands a recursive Moho proof to an SP1 guest as a deferred compressed proof.

use anyhow::{Context, Result};
use moho_recursive_proof::MohoRecursiveOutput;
use moho_types::RecursiveMohoProof;
use sp1_sdk::{HashableKey, SP1VerifyingKey};
use ssz::Encode;
use zkaleido::{
    AggregationInput, ProgramId, Proof, ProofMetadata, ProofReceipt, ProofReceiptWithMetadata,
    ProofType, PublicValues, VerifyingKey, ZkVm,
};

use crate::host::predicate::sp1_compressed_predicate_key;

/// Rebuilds the SP1 receipt of `proof`, a compressed proof by the Moho program with verifying
/// key `moho_vk`, as the [`AggregationInput`] an SP1 guest consumes it through.
///
/// The public values are what the Moho guest committed: the attestation together with the
/// predicate it recursed under, which for a compressed Moho chain is the predicate of
/// `moho_vk` itself.
///
/// # Errors
///
/// If `moho_vk` is not a bincode `SP1VerifyingKey`.
pub fn moho_deferred_proof(
    proof: &RecursiveMohoProof,
    moho_vk: &VerifyingKey,
) -> Result<AggregationInput> {
    let sp1_vk: SP1VerifyingKey =
        bincode::deserialize(moho_vk.as_bytes()).context("decode Moho SP1 verifying key")?;
    let predicate = sp1_compressed_predicate_key(&sp1_vk)?;
    let public_values =
        MohoRecursiveOutput::new(proof.attestation().clone(), predicate).as_ssz_bytes();

    let receipt = ProofReceiptWithMetadata::new(
        ProofReceipt::new(
            Proof::new(proof.proof().to_vec()),
            PublicValues::new(public_values),
        ),
        ProofMetadata::new(
            ZkVm::SP1,
            ProgramId(sp1_vk.bytes32_raw()),
            sp1_sdk::SP1_CIRCUIT_VERSION.to_string(),
            ProofType::Compressed,
        ),
    );
    Ok(AggregationInput::new(receipt, moho_vk.clone()))
}
