//! Host-side helpers for deriving [`crate::BridgeProofGenesis`] from on-disk JSON inputs.
//! Not invoked in the proving path.
//!
//! NOTE: (@abishek) No Moho prover starts anywhere but ASM genesis yet, so guests anchored at an
//! existing state accept no proof until the ASM side supports it.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use moho_types::{ExportState, MohoState, StateRefAttestation, StateReference};
use serde::Deserialize;
use ssz::Decode;
use strata_asm_common::{AnchorState, AsmSpec, SpecId};
use strata_asm_params::AsmParams;
use strata_asm_proof_impl::moho_program::program::compute_anchor_state_commitment;
use strata_asm_spec::{StrataAsmSpec, StrataAsmSpecV1, StrataAsmSpecV2};
use strata_identifiers::L1BlockCommitment;
use strata_predicate::PredicateKey;

use crate::types::BridgeProofGenesis;

/// Path to `asm-params.json`. Required by [`GenesisSource::AsmParams`].
pub const ASM_PARAMS_PATH_ENV: &str = "BRIDGE_PROOF_ASM_PARAMS_PATH";

/// Path to `asm-vk.json`. Required by [`GenesisSource::AsmParams`].
pub const ASM_VK_PATH_ENV: &str = "BRIDGE_PROOF_ASM_VK_PATH";

/// Path to `moho-vk.json`. Required by every [`GenesisSource`].
pub const MOHO_VK_PATH_ENV: &str = "BRIDGE_PROOF_MOHO_VK_PATH";

/// ASM spec the chain's genesis anchor was built under. Required by
/// [`GenesisSource::AsmParams`]: the anchor records its spec, so a wrong value bakes in a genesis
/// that no Moho proof of the real chain builds on.
pub const ASM_GENESIS_SPEC_ID_ENV: &str = "BRIDGE_PROOF_ASM_GENESIS_SPEC_ID";

/// Path to `moho-genesis.json`; when set, selects [`GenesisSource::MohoState`].
pub const MOHO_GENESIS_PATH_ENV: &str = "BRIDGE_PROOF_MOHO_GENESIS_PATH";

/// Where the genesis Moho state the bridge anchors to comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisSource {
    /// ASM's genesis anchor rebuilt from `asm-params.json`, with an empty export state.
    AsmParams {
        /// Path to `asm-params.json`.
        asm_params_path: PathBuf,
        /// Path to `asm-vk.json`, the ASM predicate carried by the genesis Moho state.
        asm_vk_path: PathBuf,
        /// ASM spec the genesis anchor was built under.
        spec_id: SpecId,
    },

    /// An existing Moho state, read from `moho-genesis.json`. The Moho prover must start its
    /// recursive chain at that state's block.
    MohoState {
        /// Path to `moho-genesis.json`.
        moho_genesis_path: PathBuf,
    },
}

/// `moho-genesis.json`: an L1 block and the Moho state committed at it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MohoGenesisFile {
    block: L1BlockCommitment,
    /// See [`parse_moho_state`].
    moho_state: serde_json::Value,
}

/// Builds a [`BridgeProofGenesis`] from ASM params file paths.
pub fn load_genesis_from_paths(
    asm_params_path: &Path,
    asm_vk_path: &Path,
    moho_vk_path: &Path,
    asm_genesis_spec_id: SpecId,
) -> BridgeProofGenesis {
    load_genesis_from_source(
        &GenesisSource::AsmParams {
            asm_params_path: asm_params_path.to_owned(),
            asm_vk_path: asm_vk_path.to_owned(),
            spec_id: asm_genesis_spec_id,
        },
        moho_vk_path,
    )
}

/// Builds a [`BridgeProofGenesis`] from `source`, verified by the Moho key in `moho_vk_path`.
pub fn load_genesis_from_source(source: &GenesisSource, moho_vk_path: &Path) -> BridgeProofGenesis {
    let moho_vk = parse_predicate_json(&read_or_panic("moho-vk", moho_vk_path));
    let (block, moho_state) = genesis_moho_state(source);

    BridgeProofGenesis {
        moho_vk,
        genesis_moho_state: attest(&block, &moho_state),
    }
}

/// Builds a [`BridgeProofGenesis`] from the [`GenesisSource`] picked by
/// [`genesis_source_from_env`] and the Moho key at [`MOHO_VK_PATH_ENV`].
pub fn load_genesis_from_env() -> BridgeProofGenesis {
    let moho_vk = std::env::var_os(MOHO_VK_PATH_ENV)
        .unwrap_or_else(|| panic!("{MOHO_VK_PATH_ENV} must be set"));
    load_genesis_from_source(&genesis_source_from_env(), Path::new(&moho_vk))
}

/// Reads the [`GenesisSource`] from process environment. A variable set to the empty string counts
/// as unset.
///
/// # Panics
///
/// If [`MOHO_GENESIS_PATH_ENV`] is set together with any ASM-params variable, or if it is unset
/// and any ASM-params variable is missing or invalid.
pub fn genesis_source_from_env() -> GenesisSource {
    genesis_source_from_lookup(|key| std::env::var_os(key))
}

/// Reads [`ASM_GENESIS_SPEC_ID_ENV`].
///
/// # Panics
///
/// If the variable is unset or not a spec ID.
pub fn asm_genesis_spec_id_from_env() -> SpecId {
    parse_spec_id(std::env::var_os(ASM_GENESIS_SPEC_ID_ENV))
}

/// [`genesis_source_from_env`] over `lookup`, so tests need not touch process environment.
fn genesis_source_from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> GenesisSource {
    let lookup = |key: &str| lookup(key).filter(|value| !value.is_empty());
    let Some(moho_genesis_path) = lookup(MOHO_GENESIS_PATH_ENV) else {
        let required = |key: &str| {
            PathBuf::from(lookup(key).unwrap_or_else(|| {
                panic!("{key} must be set (or set {MOHO_GENESIS_PATH_ENV} instead)")
            }))
        };
        return GenesisSource::AsmParams {
            asm_params_path: required(ASM_PARAMS_PATH_ENV),
            asm_vk_path: required(ASM_VK_PATH_ENV),
            spec_id: parse_spec_id(lookup(ASM_GENESIS_SPEC_ID_ENV)),
        };
    };

    let conflicting: Vec<&str> = [
        ASM_PARAMS_PATH_ENV,
        ASM_VK_PATH_ENV,
        ASM_GENESIS_SPEC_ID_ENV,
    ]
    .into_iter()
    .filter(|key| lookup(key).is_some())
    .collect();
    assert!(
        conflicting.is_empty(),
        "{MOHO_GENESIS_PATH_ENV} is set, so unset {}: they pick a different genesis",
        conflicting.join(", "),
    );

    GenesisSource::MohoState {
        moho_genesis_path: PathBuf::from(moho_genesis_path),
    }
}

fn parse_spec_id(value: Option<OsString>) -> SpecId {
    let value = value.unwrap_or_else(|| panic!("{ASM_GENESIS_SPEC_ID_ENV} must be set"));
    let id = value.to_string_lossy();
    id.parse()
        .unwrap_or_else(|e| panic!("{ASM_GENESIS_SPEC_ID_ENV}={id} is not a spec ID: {e}"))
}

/// Returns the anchor block and the Moho state committed at it.
fn genesis_moho_state(source: &GenesisSource) -> (L1BlockCommitment, MohoState) {
    match source {
        GenesisSource::AsmParams {
            asm_params_path,
            asm_vk_path,
            spec_id,
        } => {
            let asm_params: AsmParams =
                serde_json::from_slice(&read_or_panic("asm-params", asm_params_path))
                    .expect("asm-params.json must deserialize into AsmParams");
            let asm_vk = parse_predicate_json(&read_or_panic("asm-vk", asm_vk_path));

            let anchor_state = construct_genesis_anchor(&asm_params, *spec_id);
            let inner_state = compute_anchor_state_commitment(&anchor_state);
            let export_state =
                ExportState::new(vec![]).expect("empty export state is always valid");

            (
                asm_params.genesis.anchor.block,
                MohoState::new(inner_state, asm_vk, export_state),
            )
        }

        GenesisSource::MohoState { moho_genesis_path } => {
            let file: MohoGenesisFile =
                serde_json::from_slice(&read_or_panic("moho-genesis", moho_genesis_path))
                    .expect("moho-genesis.json must deserialize into {block, moho_state}");

            (file.block, parse_moho_state(file.moho_state))
        }
    }
}

/// Parses the object `getMohoState` returns, or the hex of the state's SSZ bytes.
fn parse_moho_state(value: serde_json::Value) -> MohoState {
    let moho_state = match value {
        serde_json::Value::String(hex_ssz) => {
            let hex_ssz = hex_ssz.trim();
            let ssz_bytes = hex::decode(hex_ssz.strip_prefix("0x").unwrap_or(hex_ssz))
                .expect("moho-genesis.json: moho_state string must be hex SSZ");
            MohoState::from_ssz_bytes(&ssz_bytes).unwrap_or_else(|e| {
                panic!("moho-genesis.json: moho_state is not a MohoState: {e:?}")
            })
        }
        value @ serde_json::Value::Object(_) => serde_json::from_value(value)
            .unwrap_or_else(|e| panic!("moho-genesis.json: moho_state is not a MohoState: {e}")),
        other => panic!(
            "moho-genesis.json: moho_state must be the getMohoState object or hex SSZ, got {other}"
        ),
    };
    // SSZ decoding skips this check, and Moho's runtime applies it to every pre-state.
    moho_state
        .validate()
        .unwrap_or_else(|e| panic!("moho-genesis.json: moho_state is invalid: {e}"));
    moho_state
}

fn attest(block: &L1BlockCommitment, moho_state: &MohoState) -> StateRefAttestation {
    StateRefAttestation::new(
        StateReference::new(*block.blkid().as_ref()),
        moho_state.compute_commitment(),
    )
}

// The anchor records the spec that built it, so the genesis commitment differs per spec.
fn construct_genesis_anchor(params: &AsmParams, spec_id: SpecId) -> AnchorState {
    match spec_id {
        StrataAsmSpec::ID => StrataAsmSpec.construct_genesis_state(&params.genesis),
        StrataAsmSpecV1::ID => StrataAsmSpecV1.construct_genesis_state(&params.genesis),
        StrataAsmSpecV2::ID => {
            let depths = params.runtime.spec_v2.as_ref();
            StrataAsmSpecV2::new(depths.map(|section| section.confirmation_depths.clone()))
                .construct_genesis_state(&params.genesis)
        }
        other => panic!("unsupported ASM genesis spec {other}"),
    }
}

fn parse_predicate_json(bytes: &[u8]) -> PredicateKey {
    serde_json::from_slice(bytes)
        .expect("failed to deserialize into PredicateKey (e.g., \"Bip340Schnorr:<hex>\")")
}

fn read_or_panic(label: &str, path: &Path) -> Vec<u8> {
    std::fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read {label} at {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use moho_types::ExportContainer;
    use ssz::Encode;
    use strata_bridge_proof_common::generate_moho_state;

    use super::*;

    const STUB_DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../guest-builder/sp1/stub"
    );

    fn stub(name: &str) -> PathBuf {
        Path::new(STUB_DIR).join(name)
    }

    fn params_source() -> GenesisSource {
        GenesisSource::AsmParams {
            asm_params_path: stub("asm-params.json"),
            asm_vk_path: stub("asm-vk.json"),
            spec_id: StrataAsmSpec::ID,
        }
    }

    fn asm_genesis_block() -> L1BlockCommitment {
        genesis_moho_state(&params_source()).0
    }

    fn load_moho_genesis(
        block: &L1BlockCommitment,
        moho_state: impl Into<serde_json::Value>,
    ) -> BridgeProofGenesis {
        let file = tempfile::NamedTempFile::new().unwrap();
        let json = serde_json::json!({ "block": block, "moho_state": moho_state.into() });
        std::fs::write(file.path(), json.to_string()).unwrap();
        load_genesis_from_source(
            &GenesisSource::MohoState {
                moho_genesis_path: file.path().to_owned(),
            },
            &stub("moho-vk.json"),
        )
    }

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let vars: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        move |key| vars.get(key).cloned()
    }

    #[test]
    fn moho_state_of_asm_genesis_matches_params_genesis() {
        let (block, state) = genesis_moho_state(&params_source());

        let from_params = load_genesis_from_source(&params_source(), &stub("moho-vk.json"));
        let from_state = load_moho_genesis(&block, hex::encode(state.as_ssz_bytes()));

        assert_eq!(
            from_state.genesis_moho_state,
            from_params.genesis_moho_state
        );
        assert_eq!(from_state.moho_vk, from_params.moho_vk);
    }

    #[test]
    fn moho_state_with_exports_anchors_at_its_block() {
        // Non-empty bridge export container, as after genesis.
        let (state, _, _) = generate_moho_state([], [7u8; 32]);
        let block = asm_genesis_block();

        let genesis = load_moho_genesis(&block, format!("0x{}", hex::encode(state.as_ssz_bytes())));

        assert_eq!(
            genesis.genesis_moho_state,
            StateRefAttestation::new(
                StateReference::new(*block.blkid().as_ref()),
                state.compute_commitment(),
            ),
        );
    }

    #[test]
    fn moho_state_object_and_hex_forms_anchor_identically() {
        let (state, _, _) = generate_moho_state([], [7u8; 32]);
        let block = asm_genesis_block();
        let rpc_object = serde_json::to_value(&state).unwrap();
        assert!(rpc_object.is_object());

        assert_eq!(
            load_moho_genesis(&block, rpc_object).genesis_moho_state,
            load_moho_genesis(&block, hex::encode(state.as_ssz_bytes())).genesis_moho_state,
        );
    }

    #[test]
    #[should_panic(expected = "moho_state is not a MohoState")]
    fn rejects_object_that_is_not_a_moho_state() {
        load_moho_genesis(
            &asm_genesis_block(),
            serde_json::json!({ "inner_state": "0x00" }),
        );
    }

    #[test]
    #[should_panic(expected = "moho_state is invalid")]
    fn rejects_moho_state_with_duplicate_export_container_ids() {
        const ID_A: u8 = 0xa7;
        const ID_B: u8 = 0xb9;
        let export_state =
            ExportState::new(vec![ExportContainer::new(ID_A), ExportContainer::new(ID_B)]).unwrap();
        let state = MohoState::new(
            [0u8; 32].into(),
            PredicateKey::always_accept(),
            export_state,
        );
        // Rewrite the second container's id to the first's; SSZ decoding accepts the result.
        let mut ssz_bytes = state.as_ssz_bytes();
        assert_eq!(ssz_bytes.iter().filter(|byte| **byte == ID_B).count(), 1);
        let at = ssz_bytes.iter().position(|byte| *byte == ID_B).unwrap();
        ssz_bytes[at] = ID_A;
        assert!(MohoState::from_ssz_bytes(&ssz_bytes).is_ok());

        load_moho_genesis(&asm_genesis_block(), hex::encode(ssz_bytes));
    }

    #[test]
    #[should_panic(expected = "moho_state is not a MohoState")]
    fn rejects_bytes_that_are_not_a_moho_state() {
        load_moho_genesis(&asm_genesis_block(), "00");
    }

    #[test]
    fn source_defaults_to_asm_params() {
        let source = genesis_source_from_lookup(lookup(&[
            (ASM_PARAMS_PATH_ENV, "params.json"),
            (ASM_VK_PATH_ENV, "asm-vk.json"),
            (ASM_GENESIS_SPEC_ID_ENV, &StrataAsmSpec::ID.to_string()),
        ]));
        assert_eq!(
            source,
            GenesisSource::AsmParams {
                asm_params_path: "params.json".into(),
                asm_vk_path: "asm-vk.json".into(),
                spec_id: StrataAsmSpec::ID,
            }
        );
    }

    #[test]
    fn source_is_moho_state_when_its_path_is_set() {
        let source = genesis_source_from_lookup(lookup(&[(MOHO_GENESIS_PATH_ENV, "g.json")]));
        assert_eq!(
            source,
            GenesisSource::MohoState {
                moho_genesis_path: "g.json".into()
            }
        );
    }

    #[test]
    fn source_treats_empty_variables_as_unset() {
        let source = genesis_source_from_lookup(lookup(&[
            (MOHO_GENESIS_PATH_ENV, ""),
            (ASM_PARAMS_PATH_ENV, "params.json"),
            (ASM_VK_PATH_ENV, "asm-vk.json"),
            (ASM_GENESIS_SPEC_ID_ENV, &StrataAsmSpec::ID.to_string()),
        ]));
        assert!(matches!(source, GenesisSource::AsmParams { .. }));

        let source = genesis_source_from_lookup(lookup(&[
            (MOHO_GENESIS_PATH_ENV, "g.json"),
            (ASM_PARAMS_PATH_ENV, ""),
            (ASM_VK_PATH_ENV, ""),
            (ASM_GENESIS_SPEC_ID_ENV, ""),
        ]));
        assert!(matches!(source, GenesisSource::MohoState { .. }));
    }

    #[test]
    #[should_panic(expected = "unset BRIDGE_PROOF_ASM_PARAMS_PATH")]
    fn source_rejects_both_kinds_of_input() {
        genesis_source_from_lookup(lookup(&[
            (MOHO_GENESIS_PATH_ENV, "g.json"),
            (ASM_PARAMS_PATH_ENV, "params.json"),
        ]));
    }
}
