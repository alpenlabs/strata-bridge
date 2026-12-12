//! [`ZkVmProgram`] implementation for the bridge counterproof.

use ssz::{Decode, Encode};
use strata_bridge_proof_common::strip_moho_witness;
use zkaleido::{
    AggregationInput, DataFormatError, ProofType, PublicValues, ZkVmError, ZkVmHost,
    ZkVmInputBuilder, ZkVmInputResult, ZkVmProgram, ZkVmResult,
};

use crate::types::{CounterproofInput, CounterproofMode, CounterproofOutput};

/// Input to [`CounterproofProgram`]: the guest input, and the heavier chain's Moho proof as an
/// SP1 deferred proof when the guest verifies it as one.
#[derive(Debug)]
pub struct CounterproofProgramInput {
    input: CounterproofInput,
    moho_proof: Option<AggregationInput>,
}

impl CounterproofProgramInput {
    /// Input whose Moho proof, if any, the guest verifies from the witness bytes in `input`.
    pub const fn new(input: CounterproofInput) -> Self {
        Self {
            input,
            moho_proof: None,
        }
    }

    /// Input whose heavier-chain Moho proof the guest verifies as the deferred proof
    /// `moho_proof`; the witness bytes are dropped from `input`.
    ///
    /// # Errors
    ///
    /// If `input` is not in [`CounterproofMode::HeavierChain`] mode.
    pub fn with_deferred_moho_proof(
        mut input: CounterproofInput,
        moho_proof: AggregationInput,
    ) -> Result<Self, Box<CounterproofInput>> {
        let CounterproofMode::HeavierChain(heavier_chain) = &mut input.mode else {
            return Err(Box::new(input));
        };
        heavier_chain.moho_proof = strip_moho_witness(&heavier_chain.moho_proof);
        Ok(Self {
            input,
            moho_proof: Some(moho_proof),
        })
    }
}

/// Proves that an operator's published bridge proof is invalid.
#[derive(Debug)]
pub struct CounterproofProgram;

impl ZkVmProgram for CounterproofProgram {
    type Input = CounterproofProgramInput;
    type Output = CounterproofOutput;

    fn name() -> String {
        "bridge_counterproof".to_string()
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
        CounterproofOutput::from_ssz_bytes(public_values.as_bytes()).map_err(|e| {
            ZkVmError::OutputExtractionError {
                source: DataFormatError::Other(e.to_string()),
            }
        })
    }
}
