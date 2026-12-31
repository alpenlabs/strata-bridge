//! Build script for the SP1 `guest-bridge-proof` and `guest-counterproof` ELFs.
//!
//! Active only in `--release` **and** with the `build-elf` feature enabled.
//! For `guest-bridge-proof`, reads `BRIDGE_PROOF_MOHO_VK_PATH` and the genesis source
//! `strata_bridge_proof::genesis_source_from_env` picks (the `stub/` ASM genesis under
//! `SKIP_PARAMS=1`, which still requires `BRIDGE_PROOF_ASM_GENESIS_SPEC_ID`). It writes the
//! SSZ-encoded `BridgeProofGenesis` to `guest-bridge-proof/build/genesis.bin`, and compiles the SP1
//! guest ELF directly into `<crate>/elfs/bridge-proof.elf` (referenced at runtime via
//! [`strata_bridge_sp1_guest_builder::BRIDGE_PROOF_ELF_PATH`]). The bridge-proof ELF's Groth16
//! verifying key is then derived and threaded into the `guest-counterproof` build as the
//! `bridge_proof_vk` trust anchor, so the counterproof can actually verify (and refute) embedded
//! bridge-proof receipts.
//!
//! In `dev` profile, or whenever `build-elf` is inactive, the script is a
//! no-op — and the heavy SP1 host stack stays out of the build-dependency
//! graph entirely. Consumers of the ELF path constants see whatever a prior
//! release build left in `elfs/` (potentially stale or missing).

fn main() {
    #[cfg(all(not(debug_assertions), feature = "build-elf"))]
    release::run();
}

#[cfg(all(not(debug_assertions), feature = "build-elf"))]
mod release {
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
    };

    use sp1_build::{build_program_with_args, BuildArgs};
    use ssz::Encode;
    use strata_bridge_counterproof::load_genesis_from_source as load_counterproof_genesis_from_source;
    use strata_bridge_proof::{
        asm_genesis_spec_id_from_env, genesis_source_from_env,
        load_genesis_from_source as load_bridge_proof_genesis_from_source, GenesisSource,
        ASM_GENESIS_SPEC_ID_ENV, ASM_PARAMS_PATH_ENV, ASM_VK_PATH_ENV, MOHO_GENESIS_PATH_ENV,
        MOHO_VK_PATH_ENV,
    };
    use strata_bridge_proof_common::host::{
        sp1_groth16_predicate_key, sp1_groth16_predicate_string_from_key, sp1_program_vkey_hash,
    };
    use strata_predicate::PredicateKey;

    const SKIP_PARAMS_ENV: &str = "SKIP_PARAMS";
    const STUB_ASM_PARAMS: &str = "stub/asm-params.json";
    const STUB_ASM_VK: &str = "stub/asm-vk.json";
    const STUB_MOHO_VK: &str = "stub/moho-vk.json";
    const BRIDGE_PROOF_GUEST_DIR: &str = "guest-bridge-proof";
    const BRIDGE_PROOF_ELF_NAME: &str = "bridge-proof.elf";
    const BRIDGE_PROOF_PREDICATE_NAME: &str = "bridge-proof.predicate";
    const BRIDGE_PROOF_VKEY_NAME: &str = "bridge-proof-vkey.bin";
    const COUNTERPROOF_GUEST_DIR: &str = "guest-counterproof";
    const COUNTERPROOF_ELF_NAME: &str = "counterproof.elf";
    const COUNTERPROOF_PREDICATE_NAME: &str = "counterproof.predicate";
    const COUNTERPROOF_VKEY_NAME: &str = "counterproof-vkey.bin";
    const ELFS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/elfs");

    pub fn run() {
        println!("cargo:rerun-if-env-changed=SP1_SKIP_PROGRAM_BUILD");
        println!("cargo:rerun-if-env-changed={SKIP_PARAMS_ENV}");
        println!("cargo:rerun-if-env-changed={ASM_PARAMS_PATH_ENV}");
        println!("cargo:rerun-if-env-changed={ASM_VK_PATH_ENV}");
        println!("cargo:rerun-if-env-changed={MOHO_VK_PATH_ENV}");
        println!("cargo:rerun-if-env-changed={ASM_GENESIS_SPEC_ID_ENV}");
        println!("cargo:rerun-if-env-changed={MOHO_GENESIS_PATH_ENV}");

        // Mirror sp1-build's own skip predicates so `SP1_SKIP_PROGRAM_BUILD=true` and
        // `cargo clippy --release` work without provisioning input JSONs.
        if sp1_build_will_skip() {
            return;
        }

        // Point cc-rs (used by secp256k1-sys etc.) at the SP1 toolchain's llvm-ar, which knows
        // how to package archives for the riscv32im-succinct-zkvm-elf target. Without this the
        // host's `ar` produces archives that fail to link in the guest.
        export_sp1_ar();

        // 1) Build the bridge-proof guest first; its Groth16 VK is an input to the counterproof's
        //    genesis.
        let (source, moho_vk_path) = resolve_genesis_inputs();
        println!("cargo:warning=bridge guests baking in genesis source {source:?}");
        write_bridge_proof_genesis(&source, &moho_vk_path);
        build_guest(BRIDGE_PROOF_GUEST_DIR, BRIDGE_PROOF_ELF_NAME);
        let bridge_proof_vk = emit_predicate(
            BRIDGE_PROOF_ELF_NAME,
            BRIDGE_PROOF_PREDICATE_NAME,
            BRIDGE_PROOF_VKEY_NAME,
        );

        // 2) Bake that VK into the counterproof guest's embedded genesis, then build. The
        //    counterproof derives its Moho anchors from the same inputs as the bridge-proof ELF it
        //    verifies, so both stay in lockstep (and SKIP_PARAMS is honored end-to-end).
        write_counterproof_genesis(bridge_proof_vk, &source, &moho_vk_path);
        build_guest(COUNTERPROOF_GUEST_DIR, COUNTERPROOF_ELF_NAME);
        let _ = emit_predicate(
            COUNTERPROOF_ELF_NAME,
            COUNTERPROOF_PREDICATE_NAME,
            COUNTERPROOF_VKEY_NAME,
        );
    }

    /// Resolves the genesis source and the Moho VK path, honoring `SKIP_PARAMS` (stub fallback),
    /// and emits a `rerun-if-changed` for each input file. Shared by both genesis writers so they
    /// bake anchors derived from identical inputs.
    fn resolve_genesis_inputs() -> (GenesisSource, PathBuf) {
        let skip = std::env::var_os(SKIP_PARAMS_ENV).is_some();
        let source = if skip {
            assert!(
                std::env::var_os(MOHO_GENESIS_PATH_ENV).is_none_or(|path| path.is_empty()),
                "{SKIP_PARAMS_ENV} builds from the ASM-genesis stubs; unset {MOHO_GENESIS_PATH_ENV}"
            );
            GenesisSource::AsmParams {
                asm_params_path: PathBuf::from(STUB_ASM_PARAMS),
                asm_vk_path: PathBuf::from(STUB_ASM_VK),
                spec_id: asm_genesis_spec_id_from_env(),
            }
        } else {
            genesis_source_from_env()
        };
        let moho_vk_path = resolve_input(MOHO_VK_PATH_ENV, STUB_MOHO_VK, skip);

        match &source {
            GenesisSource::AsmParams {
                asm_params_path,
                asm_vk_path,
                ..
            } => {
                println!("cargo:rerun-if-changed={}", asm_params_path.display());
                println!("cargo:rerun-if-changed={}", asm_vk_path.display());
            }
            GenesisSource::MohoState { moho_genesis_path } => {
                println!("cargo:rerun-if-changed={}", moho_genesis_path.display());
            }
        }
        println!("cargo:rerun-if-changed={}", moho_vk_path.display());

        (source, moho_vk_path)
    }

    fn write_bridge_proof_genesis(source: &GenesisSource, moho_vk_path: &Path) {
        let build_out_dir = Path::new(BRIDGE_PROOF_GUEST_DIR).join("build");
        let genesis_out_file = build_out_dir.join("genesis.bin");

        fs::create_dir_all(&build_out_dir)
            .unwrap_or_else(|e| panic!("create {}: {e}", build_out_dir.display()));

        let genesis = load_bridge_proof_genesis_from_source(source, moho_vk_path);
        // Surface the genesis baked into this ELF; it pins the trust anchors the guest verifies
        // against.
        println!("cargo:warning=bridge-proof ELF baking in genesis: {genesis:?}");
        fs::write(&genesis_out_file, genesis.as_ssz_bytes())
            .unwrap_or_else(|e| panic!("write {}: {e}", genesis_out_file.display()));
    }

    fn write_counterproof_genesis(
        bridge_proof_vk: PredicateKey,
        source: &GenesisSource,
        moho_vk_path: &Path,
    ) {
        let build_out_dir = Path::new(COUNTERPROOF_GUEST_DIR).join("build");
        let genesis_out_file = build_out_dir.join("genesis.bin");

        fs::create_dir_all(&build_out_dir)
            .unwrap_or_else(|e| panic!("create {}: {e}", build_out_dir.display()));

        let genesis = load_counterproof_genesis_from_source(bridge_proof_vk, source, moho_vk_path);
        println!("cargo:warning=counterproof ELF baking in genesis: {genesis:?}");
        fs::write(&genesis_out_file, genesis.as_ssz_bytes())
            .unwrap_or_else(|e| panic!("write {}: {e}", genesis_out_file.display()));
    }

    fn build_guest(guest_dir: &str, elf_name: &str) {
        let build_args = BuildArgs {
            output_directory: Some(ELFS_DIR.to_owned()),
            elf_name: Some(elf_name.to_owned()),
            #[cfg(feature = "docker-build")]
            docker: true,
            #[cfg(feature = "docker-build")]
            workspace_directory: Some("../../".to_owned()),
            ..BuildArgs::default()
        };

        build_program_with_args(guest_dir, build_args);
    }

    /// Derives the `Sp1Groth16:<hex>` predicate from the freshly built ELF, writes the
    /// raw 32-byte verifying-key digest and the predicate's string form next to the ELF,
    /// and returns the parsed key for the caller to thread into downstream genesis.
    fn emit_predicate(elf_name: &str, predicate_name: &str, vkey_name: &str) -> PredicateKey {
        let elf_path = Path::new(ELFS_DIR).join(elf_name);
        let elf = fs::read(&elf_path)
            .unwrap_or_else(|e| panic!("read built ELF {}: {e}", elf_path.display()));

        let vkey_hash = sp1_program_vkey_hash(&elf)
            .unwrap_or_else(|e| panic!("derive sp1 program vkey hash: {e}"));
        let vkey_out_file = Path::new(ELFS_DIR).join(vkey_name);
        fs::write(&vkey_out_file, vkey_hash)
            .unwrap_or_else(|e| panic!("write {}: {e}", vkey_out_file.display()));

        let predicate_key = sp1_groth16_predicate_key(vkey_hash)
            .unwrap_or_else(|e| panic!("derive sp1 groth16 predicate key: {e}"));
        let predicate_str = sp1_groth16_predicate_string_from_key(&predicate_key)
            .unwrap_or_else(|e| panic!("render sp1 groth16 predicate string: {e}"));
        let predicate_out_file = Path::new(ELFS_DIR).join(predicate_name);
        fs::write(&predicate_out_file, predicate_str)
            .unwrap_or_else(|e| panic!("write {}: {e}", predicate_out_file.display()));

        predicate_key
    }

    fn resolve_input(env_var: &str, stub_path: &str, skip: bool) -> PathBuf {
        if skip {
            PathBuf::from(stub_path)
        } else {
            std::env::var_os(env_var)
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    panic!(
                        "{env_var} must be set (or set SKIP_PARAMS=1 to use bundled stubs from stub/)"
                    )
                })
        }
    }

    /// Points cc-rs (used by secp256k1-sys and friends) at the SP1 toolchain's
    /// `llvm-ar` by exporting `SP1_AR`, `AR`, and `AR_riscv64im_unknown_none_elf`.
    /// The SP1 `llvm-ar` knows how to package archives for the
    /// `riscv32im-succinct-zkvm-elf` target; the host's default `ar` produces
    /// archives that fail to link in the guest.
    fn export_sp1_ar() {
        let sysroot = rustc_succinct(&["--print", "sysroot"]);
        let host = rustc_succinct(&["-vV"])
            .lines()
            .find_map(|l| l.strip_prefix("host: ").map(str::to_owned))
            .expect("rustc +succinct -vV must report a `host:` line");

        let sp1_ar = format!("{sysroot}/lib/rustlib/{host}/bin/llvm-ar");
        std::env::set_var("SP1_AR", &sp1_ar);
        std::env::set_var("AR", &sp1_ar);
        std::env::set_var("AR_riscv64im_unknown_none_elf", &sp1_ar);
    }

    fn rustc_succinct(args: &[&str]) -> String {
        let output = Command::new("rustc")
            .arg("+succinct")
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("invoke `rustc +succinct {}`: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "`rustc +succinct {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("rustc stdout is utf-8")
            .trim()
            .to_owned()
    }

    fn sp1_build_will_skip() -> bool {
        let skip_env = std::env::var("SP1_SKIP_PROGRAM_BUILD")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let is_clippy = std::env::var("RUSTC_WORKSPACE_WRAPPER")
            .map(|v| v.contains("clippy-driver"))
            .unwrap_or(false);
        skip_env || is_clippy
    }
}
