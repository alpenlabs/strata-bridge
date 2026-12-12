//! [`ZkVmProgram`] implementation for the bridge proof.

use ssz::{Decode, Encode};
use strata_bridge_proof_common::strip_moho_witness;
use zkaleido::{
    AggregationInput, DataFormatError, ProofType, PublicValues, ZkVmError, ZkVmHost,
    ZkVmInputBuilder, ZkVmInputResult, ZkVmProgram, ZkVmResult,
};

use crate::types::{BridgeProofInput, BridgeProofOutput};

/// Input to [`BridgeProofProgram`]: the guest input, and the Moho proof as an SP1 deferred
/// proof when the guest verifies it as one.
#[derive(Debug)]
pub struct BridgeProofProgramInput {
    input: BridgeProofInput,
    moho_proof: Option<AggregationInput>,
}

impl BridgeProofProgramInput {
    /// Input whose Moho proof the guest verifies from the witness bytes in `input`.
    pub const fn new(input: BridgeProofInput) -> Self {
        Self {
            input,
            moho_proof: None,
        }
    }

    /// Input whose Moho proof the guest verifies as the deferred proof `moho_proof`; the
    /// witness bytes are dropped from `input`.
    pub fn with_deferred_moho_proof(
        mut input: BridgeProofInput,
        moho_proof: AggregationInput,
    ) -> Self {
        input.moho_proof = strip_moho_witness(&input.moho_proof);
        Self {
            input,
            moho_proof: Some(moho_proof),
        }
    }
}

/// Proves that an operator's [`OperatorClaimUnlockV1`](crate::OperatorClaimUnlockV1)
/// is recorded in the ASM bridge-v1 export-entries MMR at a given Moho state
#[derive(Debug)]
pub struct BridgeProofProgram;

impl ZkVmProgram for BridgeProofProgram {
    type Input = BridgeProofProgramInput;
    type Output = BridgeProofOutput;

    fn name() -> String {
        "bridge_proof".to_string()
    }

    fn proof_type() -> ProofType {
        ProofType::Groth16
    }

    fn prepare_input<'a, B>(input: &'a Self::Input) -> ZkVmInputResult<B::Input>
    where
        B: ZkVmInputBuilder<'a>,
    {
        let mut builder = B::new();
        builder.write_buf(&input.input.as_ssz_bytes())?;
        if let Some(moho_proof) = &input.moho_proof {
            builder.write_proof(moho_proof)?;
        }
        builder.build()
    }

    fn process_output<H>(public_values: &PublicValues) -> ZkVmResult<Self::Output>
    where
        H: ZkVmHost,
    {
        BridgeProofOutput::from_ssz_bytes(public_values.as_bytes()).map_err(|e| {
            ZkVmError::OutputExtractionError {
                source: DataFormatError::Other(e.to_string()),
            }
        })
    }
}
