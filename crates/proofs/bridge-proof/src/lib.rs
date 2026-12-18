//! Bridge proof program: SSZ I/O types, [`zkaleido::ZkVmProgram`] impl, and
//! native/SP1 host construction.

pub mod statements;
pub mod types;

pub use moho_recursive_proof::MohoRecursiveOutput;
pub use types::{
    BridgeProofGenesis, BridgeProofInput, BridgeProofOutput, MerkleProofB32, MohoState,
    OperatorClaimUnlockV1, RecursiveMohoProof,
};

cfg_if::cfg_if! {
    if #[cfg(not(target_os = "zkvm"))] {
        pub mod genesis;
        pub mod host;
        pub mod program;

        pub use genesis::{ASM_GENESIS_SPEC_ID_ENV, ASM_PARAMS_PATH_ENV, ASM_VK_PATH_ENV, GenesisSource, MOHO_GENESIS_PATH_ENV, MOHO_VK_PATH_ENV, asm_genesis_spec_id_from_env, genesis_source_from_env, load_genesis_from_env, load_genesis_from_paths, load_genesis_from_source};
        pub use host::{BridgeProofHost, ProofBackendConfig, build_host};
        pub use program::BridgeProofProgram;
        pub use strata_asm_common::SpecId;
    }
}
