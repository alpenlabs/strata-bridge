//! Shared proof-host construction.
//!
//! Defines the runtime host enum and the generic constructor that turns a
//! [`ProofBackendConfig`] into a ready-to-use [`Host`], parameterized over the
//! per-proof native statement-processing function.

#[cfg(feature = "sp1")]
use std::time::Instant;

#[cfg(feature = "sp1")]
use anyhow::Context;
use anyhow::Result;
use strata_predicate::PredicateKey;
use tracing::info;
#[cfg(feature = "sp1")]
use zkaleido::{VerifyingKey, ZkVmExecutor, ZkVmVkProvider};
use zkaleido_native_adapter::{NativeHost, NativeMachine};
#[cfg(feature = "sp1")]
use zkaleido_sp1_host::SP1Host;

use crate::host::config::ProofBackendConfig;
#[cfg(feature = "sp1")]
use crate::host::predicate::sp1_groth16_predicate_key;

/// Runtime selection of the host used to generate proofs.
#[derive(Clone, Debug)]
pub enum Host {
    /// Native in-process host.
    Native(NativeHost),
    /// SP1 host loaded from a compiled guest ELF.
    #[cfg(feature = "sp1")]
    Sp1 {
        /// The guest's host.
        host: Box<SP1Host>,
        /// Full verifying key of the Moho guest, present when the guest verifies Moho proofs
        /// as SP1 compressed (deferred) proofs.
        moho_vk: Option<VerifyingKey>,
    },
}

impl Host {
    /// The verifying-key hash expected by a circuit consuming proofs from this host.
    ///
    /// Native proofs are not tied to a zkVM program and therefore use the all-zero hash. SP1
    /// proofs use the hash derived from the guest ELF loaded by `SP1Host`.
    #[cfg_attr(not(feature = "sp1"), allow(clippy::missing_const_for_fn))]
    pub fn vkey_hash(&self) -> [u8; 32] {
        match self {
            Self::Native(_) => [0; 32],
            #[cfg(feature = "sp1")]
            Self::Sp1 { host, .. } => host.program_id().0,
        }
    }

    /// The predicate derived from the loaded SP1 guest ELF; `None` for the native host or in
    /// non-`sp1` builds.
    #[cfg_attr(not(feature = "sp1"), allow(clippy::missing_const_for_fn))]
    pub fn sp1_predicate(&self) -> Result<Option<PredicateKey>> {
        #[cfg(feature = "sp1")]
        if let Host::Sp1 { host, .. } = self {
            return Ok(Some(sp1_groth16_predicate_key(host.program_id().0)?));
        }
        Ok(None)
    }

    /// The Moho guest's full verifying key, when this host proves a guest that verifies Moho
    /// proofs as SP1 compressed proofs.
    #[cfg(feature = "sp1")]
    pub const fn moho_vk(&self) -> Option<&VerifyingKey> {
        match self {
            Self::Native(_) => None,
            Self::Sp1 { moho_vk, .. } => moho_vk.as_ref(),
        }
    }
}

/// Builds a [`Host`] from operator config, binding the given native statement processor.
///
/// `proof_name` is threaded into every log field so per-proof signal is preserved
/// despite the shared body.
pub async fn build_host<F>(
    proof_name: &'static str,
    cfg: &ProofBackendConfig,
    native_processor: F,
) -> Result<Host>
where
    F: Fn(&NativeMachine) + Send + Sync + 'static,
{
    match cfg {
        #[cfg(feature = "sp1")]
        ProofBackendConfig::Sp1 {
            elf_path,
            moho_elf_path,
        } => {
            info!(proof = proof_name, elf_path = %elf_path.display(), "sp1 host: reading guest ELF");
            let read_started = Instant::now();
            let elf = std::fs::read(elf_path).with_context(|| {
                format!(
                    "failed to read {proof_name} guest ELF at {}",
                    elf_path.display()
                )
            })?;
            info!(
                proof = proof_name,
                elf_bytes = elf.len(),
                elapsed_ms = read_started.elapsed().as_millis() as u64,
                "sp1 host: ELF read complete; initializing SP1Host",
            );
            let init_started = Instant::now();
            let host = SP1Host::init(&elf).await;
            info!(
                proof = proof_name,
                elapsed_ms = init_started.elapsed().as_millis() as u64,
                "sp1 host: SP1Host::init complete",
            );
            let moho_vk = match moho_elf_path {
                Some(path) => {
                    let elf = std::fs::read(path).with_context(|| {
                        format!("failed to read Moho guest ELF at {}", path.display())
                    })?;
                    let vk = SP1Host::init(&elf).await.vk();
                    info!(proof = proof_name, moho_elf_path = %path.display(), "sp1 host: loaded Moho verifying key");
                    Some(vk)
                }
                None => None,
            };
            Ok(Host::Sp1 {
                host: Box::new(host),
                moho_vk,
            })
        }
        ProofBackendConfig::Native {
            schnorr_signing_key,
        } => {
            info!(proof = proof_name, "native host: initializing");
            Ok(Host::Native(NativeHost::new(
                schnorr_signing_key.clone(),
                native_processor,
            )))
        }
    }
}
