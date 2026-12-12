//! Executor for the counterproof transaction.

use std::num::NonZero;

use bitcoin::{Amount, Network, ScriptBuf, Transaction, XOnlyPublicKey, consensus, relative};
use bitcoind_async_client::{error::ClientError, traits::Reader};
use btc_tracker::cpfp::DeadlineClass;
use metrics::counter;
use musig2::secp256k1::schnorr::Signature;
use ssz::Decode;
use strata_asm_proto_bridge::OperatorClaimUnlockV1;
use strata_asm_proto_bridge_txs::BRIDGE_SUBPROTOCOL_ID;
use strata_asm_rpc::traits::{AsmMohoApiClient, AsmProofApiClient};
use strata_bridge_connectors::{
    Connector, ParentTx,
    prelude::{ContestCounterproofWitness, ContestProofConnector},
};
use strata_bridge_counterproof::{
    BitcoinTxOut, BridgeCounterproofHost, CounterproofInput, CounterproofMode, CounterproofProgram,
    CounterproofProgramInput, HeavierChainProof, RawBitcoinTx, statements::leq_little_endian,
};
use strata_bridge_primitives::{
    operator_table::OperatorTable,
    proof::verify_bridge_proof,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx},
};
use strata_bridge_proof::{
    BridgeProofOutput, MerkleProofB32, MohoRecursiveOutput, MohoState, RecursiveMohoProof,
};
use strata_bridge_proof_common::prove;
#[cfg(feature = "sp1")]
use strata_bridge_proof_common::{ProofError, host::moho_deferred_proof};
use strata_bridge_sm::graph::config::GraphSMCfg;
use strata_bridge_tx_graph::transactions::counterproof::CounterproofTx;
use strata_identifiers::Buf32;
use strata_mosaic_client_api::types::{G16ProofRaw, N_WITHDRAWAL_INPUT_WIRES, Role};
use tracing::{info, warn};
use zkaleido::ProofReceipt;
#[cfg(feature = "sp1")]
use zkaleido::ZkVmError;

use crate::{
    chain::{self, CpfpKind, publish_signed_transaction},
    errors::ExecutorError,
    output_handles::OutputHandles,
};

/// Handles a [`GraphDuty::PotentialCounterProof`]: verifies the observed bridge proof and publishes
/// a counterproof if there are grounds to challenge it, either because the proof is invalid or
/// because our heavier canonical chain contradicts its claim.
#[expect(clippy::too_many_arguments)]
pub(super) async fn evaluate_and_publish_counterproof(
    graph_cfg: &GraphSMCfg,
    output_handles: &OutputHandles,
    counterproof_tx: CounterproofTx,
    operator_idx: OperatorIdx,
    deposit_idx: DepositIdx,
    game_index: NonZero<u32>,
    last_block_height: BitcoinBlockHeight,
    n_of_n_signature: Signature,
    proof: ProofReceipt,
    bridge_proof_tx: Transaction,
    operator_table: &OperatorTable,
) -> Result<(), ExecutorError> {
    info!(%deposit_idx, %operator_idx, %game_index, "evaluating potential counterproof for graph");

    let operator_pubkey = Buf32(
        operator_table
            .idx_to_btc_x_only_key(&operator_idx)
            .expect("operator_idx must be present in the operator table")
            .serialize(),
    );

    let mode = 'select_mode: {
        let Ok(output) = BridgeProofOutput::from_ssz_bytes(proof.public_values().as_bytes()) else {
            info!(%deposit_idx, %operator_idx, %game_index, "bridge proof output doesn't parse; publishing counterproof");
            break 'select_mode CounterproofMode::InvalidBridgeProof;
        };

        if (output.claim_unlock.deposit_idx != game_index.get() - 1)
            || (output.claim_unlock.operator_pubkey != operator_pubkey)
        {
            info!(%deposit_idx, %operator_idx, %game_index, "bridge proof commits to a different game; publishing counterproof");
            break 'select_mode CounterproofMode::InvalidBridgeProof;
        }

        if !verify_bridge_proof(&graph_cfg.bridge_proof_predicate, &proof) {
            info!(%deposit_idx, %operator_idx, %game_index, "bridge proof failed verification; publishing counterproof");
            break 'select_mode CounterproofMode::InvalidBridgeProof;
        }

        // Give the canonical chain time to out-work the bridge proof before testing it.
        let delay = u64::from(graph_cfg.counterproof_delay_blocks);
        if delay > 0 {
            let bridge_proof_height = chain::tx_block_height(
                &output_handles.bitcoind_rpc_client,
                &bridge_proof_tx.compute_txid(),
            )
            .await?;
            if bridge_proof_height.is_none_or(|height| last_block_height < height + delay) {
                info!(%deposit_idx, %operator_idx, %game_index, "counterproof delay not elapsed; retrying later");
                return Ok(());
            }
        }

        let Some(heavier_chain_proof) = detect_heavier_chain(
            output_handles,
            deposit_idx,
            operator_idx,
            last_block_height,
            &proof,
            operator_pubkey,
        )
        .await?
        else {
            info!(
                %deposit_idx,
                %operator_idx,
                %game_index,
                "proof valid and no heavier contradicting chain; skipping counterproof",
            );
            return Ok(());
        };

        info!(%deposit_idx, %operator_idx, %game_index, "heavier contradicting chain detected; publishing counterproof");
        CounterproofMode::HeavierChain(heavier_chain_proof)
    };

    generate_and_publish_counterproof(
        graph_cfg,
        output_handles,
        counterproof_tx,
        operator_idx,
        deposit_idx,
        game_index,
        n_of_n_signature,
        bridge_proof_tx,
        operator_table,
        mode,
    )
    .await
}

/// Generates the counterproof or reuses already-completed adaptor signatures, assembles the
/// witness with the pre-computed N-of-N signature, and publishes the counterproof transaction to
/// Bitcoin.
#[expect(clippy::too_many_arguments)]
async fn generate_and_publish_counterproof(
    graph_cfg: &GraphSMCfg,
    output_handles: &OutputHandles,
    counterproof_tx: CounterproofTx,
    operator_idx: OperatorIdx,
    deposit_idx: DepositIdx,
    game_index: NonZero<u32>,
    n_of_n_signature: Signature,
    bridge_proof_tx: Transaction,
    operator_table: &OperatorTable,
    mode: CounterproofMode,
) -> Result<(), ExecutorError> {
    info!(%deposit_idx, %operator_idx, %game_index, "generating and publishing counterproof for graph");

    let completed_sigs = if let Some(completed_sigs) = output_handles
        .mosaic_client
        .get_completed_adaptor_sigs(operator_idx, game_index.into())
        .await
        .map_err(|e| {
            warn!(%deposit_idx, %game_index, %operator_idx, ?e, "failed to get completed adaptor sigs for counterproof");
            ExecutorError::MosaicErr(format!("get_completed_adaptor_sigs: {e:?}"))
        })?
    {
        info!(
            %deposit_idx,
            %game_index,
            %operator_idx,
            "reusing completed adaptor signatures for counterproof",
        );
        completed_sigs
    } else {
        let setup_available = output_handles
            .mosaic_client
            .is_setup_available(operator_idx, Role::Garbler, game_index.into())
            .await
            .map_err(|e| {
                warn!(%deposit_idx, %game_index, %operator_idx, ?e, "failed to check mosaic setup availability");
                ExecutorError::MosaicErr(format!("is_setup_available: {e:?}"))
            })?;

        if !setup_available {
            warn!(
                %deposit_idx,
                %game_index,
                %operator_idx,
                "skipping counterproof generation because mosaic setup is unavailable",
            );
            return Ok(());
        }

        let counterproof_data = generate_counterproof(
            graph_cfg,
            output_handles,
            deposit_idx,
            operator_idx,
            game_index,
            bridge_proof_tx,
            operator_table,
            mode,
        )
        .await?;

        // Complete adaptor signatures via mosaic (we are the garbler/watchtower).
        info!(%deposit_idx, %game_index, %operator_idx, "completing adaptor signatures via mosaic for graph");
        output_handles
            .mosaic_client
            .complete_adaptor_sigs(operator_idx, game_index.into(), counterproof_data)
            .await
            .map_err(|e| {
                warn!(%deposit_idx, %game_index, %operator_idx, ?e, "failed to complete adaptor sigs for counterproof");
                ExecutorError::MosaicErr(format!("complete_adaptor_sigs: {e:?}"))
            })?
    };

    // The counterproof leaf script expects one operator signature per byte of counterproof
    // data (n_data = N_DEPOSIT + N_WITHDRAWAL wires), so we need ALL completed adaptor sigs.
    let operator_signatures = completed_sigs.to_vec();

    info!(%deposit_idx, %game_index, %operator_idx, "signing and publishing counterproof tx for graph");

    let witness = ContestCounterproofWitness {
        n_of_n_signature,
        operator_signatures,
    };
    // Read the anchor key before `finalize` consumes the transaction. The key belongs to the
    // watchtower that this counterproof is for, and the publish path checks that this
    // operator can sign with it.
    let anchor_key = counterproof_tx.cpfp_connector().internal_key();
    let signed_tx = counterproof_tx.finalize(&witness);

    // The counterproof carries a keyed anchor at a fixed vout.
    publish_signed_transaction(
        output_handles,
        &signed_tx,
        "counterproof",
        CpfpKind::AnchorAt {
            anchor_vout: CounterproofTx::CPFP_VOUT,
            anchor_key,
            parent_fee: chain::ParentFee::FromPrevouts,
            deadline: DeadlineClass::Deadline,
        },
    )
    .await
}

/// Names a `g16-pipeline` binary that writes sample BLS12-381 Groth16 proofs.
#[cfg(feature = "sp1")]
const BLS_SAMPLE_BIN_ENV: &str = "BRIDGE_COUNTERPROOF_BLS_SAMPLE_BIN";

/// Selects which file of the sample set is used, `valid` unless set.
#[cfg(feature = "sp1")]
const BLS_SAMPLE_VARIANT_ENV: &str = "BRIDGE_COUNTERPROOF_BLS_SAMPLE_VARIANT";

/// Source of sample BLS12-381 Groth16 proofs for the Mosaic withdrawal inputs.
///
/// Temporary: SP1 has no BLS12-381 Groth16 prover, so the proof that reaches the circuit is a
/// sample of a stand-in relation with the public inputs of an SP1 counterproof. It does not
/// attest to the counterproof statement, and a node using it must not guard real funds.
#[cfg(feature = "sp1")]
#[derive(Debug, Clone)]
struct BlsSampleSource {
    /// Path of the `g16-pipeline` binary.
    bin: String,
    /// File stem of the sample to use.
    variant: String,
}

#[cfg(feature = "sp1")]
impl BlsSampleSource {
    /// Reads the source from [`BLS_SAMPLE_BIN_ENV`] and [`BLS_SAMPLE_VARIANT_ENV`].
    fn from_env() -> Result<Self, ProofError> {
        let bin = std::env::var(BLS_SAMPLE_BIN_ENV).map_err(|_| {
            sample_error(format!(
                "no BLS12-381 Groth16 prover is available; set {BLS_SAMPLE_BIN_ENV} to use a \
                 sample proof"
            ))
        })?;
        let variant = std::env::var(BLS_SAMPLE_VARIANT_ENV).unwrap_or_else(|_| "valid".to_owned());
        if variant.is_empty()
            || !variant
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(sample_error(format!(
                "{BLS_SAMPLE_VARIANT_ENV} must be a sample name, got {variant:?}"
            )));
        }

        Ok(Self { bin, variant })
    }

    /// Returns the sample proof whose public input is `operator_pubkey` followed by the
    /// little-endian `game_index`.
    async fn proof(
        &self,
        operator_pubkey: [u8; 32],
        game_index: NonZero<u32>,
    ) -> Result<G16ProofRaw, ProofError> {
        let pubkey_hex: String = operator_pubkey.iter().map(|b| format!("{b:02x}")).collect();
        let out_dir = tempfile::tempdir()
            .map_err(|e| sample_error(format!("create sample directory: {e}")))?;

        let output = tokio::process::Command::new(&self.bin)
            .arg("sample-sp1-bls12-381")
            .arg("--out")
            .arg(out_dir.path())
            .arg("--operator-pubkey")
            .arg(&pubkey_hex)
            .arg("--game-idx")
            .arg(game_index.to_string())
            .output()
            .await
            .map_err(|e| sample_error(format!("run {}: {e}", self.bin)))?;
        if !output.status.success() {
            return Err(sample_error(format!(
                "{} sample-sp1-bls12-381 exited with {}: {}",
                self.bin,
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }

        let path = out_dir.path().join(format!("{}.json", self.variant));
        let json = tokio::fs::read(&path)
            .await
            .map_err(|e| sample_error(format!("read {}: {e}", path.display())))?;
        let proof = parse_sample_proof(&json)
            .map_err(|e| sample_error(format!("{}: {e}", path.display())))?;
        warn!(
            %game_index,
            variant = %self.variant,
            "using sample BLS12-381 Groth16 proof; the counterproof statement is not attested",
        );

        Ok(proof)
    }
}

/// Wraps a sample-proof failure as a [`ProofError`].
#[cfg(feature = "sp1")]
const fn sample_error(msg: String) -> ProofError {
    ProofError::ZkVm(ZkVmError::Other(msg))
}

/// Extracts the `groth16_proof` bytes of a sample file.
#[cfg(feature = "sp1")]
fn parse_sample_proof(json: &[u8]) -> Result<G16ProofRaw, String> {
    let sample: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("parse sample: {e}"))?;
    let proof: Vec<u8> = serde_json::from_value(sample["groth16_proof"].clone())
        .map_err(|e| format!("groth16_proof: {e}"))?;
    let proof: [u8; N_WITHDRAWAL_INPUT_WIRES] = proof.try_into().map_err(|p: Vec<u8>| {
        format!(
            "sample proof is {} bytes, expected {N_WITHDRAWAL_INPUT_WIRES}",
            p.len()
        )
    })?;

    Ok(G16ProofRaw(proof))
}

/// Prepares the prover inputs and generates the counterproof, returning the
/// [`G16ProofRaw`].
///
/// Under the SP1 host, the counterproof is proven and a sample BLS12-381 Groth16 proof for the
/// same public input becomes the [`G16ProofRaw`]. Under the native host a zero-filled
/// [`G16ProofRaw`] is returned as a stand-in.
#[expect(clippy::too_many_arguments)]
async fn generate_counterproof(
    graph_cfg: &GraphSMCfg,
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    operator_idx: OperatorIdx,
    game_index: NonZero<u32>,
    bridge_proof_tx: Transaction,
    operator_table: &OperatorTable,
    mode: CounterproofMode,
) -> Result<G16ProofRaw, ExecutorError> {
    counter!("strata_bridge_counterproof_generation_attempts").increment(1);

    let proof_input = fetch_counterproof_input(
        graph_cfg,
        output_handles,
        deposit_idx,
        operator_idx,
        game_index,
        bridge_proof_tx,
        operator_table,
        mode,
    )
    .await?;

    info!(%deposit_idx, %game_index, %operator_idx, "generating counterproof for graph");
    let prove_start = std::time::Instant::now();
    let counterproof_data = match output_handles.counterproof_host.clone() {
        BridgeCounterproofHost::Native(host) => {
            let _receipt =
                prove::<CounterproofProgram, _>(CounterproofProgramInput::new(proof_input), host)
                    .await?;
            G16ProofRaw([0u8; N_WITHDRAWAL_INPUT_WIRES])
        }
        #[cfg(feature = "sp1")]
        BridgeCounterproofHost::Sp1 { host, moho_vk } => {
            // The Mosaic circuit verifies a Groth16 proof over BLS12-381, which SP1 does not
            // produce. The withdrawal inputs carry a sample proof for this game instead.
            let sample_source = BlsSampleSource::from_env()?;
            let program_input = match (&proof_input.mode, moho_vk) {
                (CounterproofMode::HeavierChain(heavier_chain), Some(moho_vk)) => {
                    let moho_proof = moho_deferred_proof(&heavier_chain.moho_proof, &moho_vk)
                        .map_err(|e| {
                            ProofError::ZkVm(ZkVmError::Other(format!(
                                "build deferred moho proof: {e:#}"
                            )))
                        })?;
                    CounterproofProgramInput::with_deferred_moho_proof(proof_input, moho_proof)
                        .expect("mode is heavier chain")
                }
                _ => CounterproofProgramInput::new(proof_input),
            };
            let receipt = prove::<CounterproofProgram, _>(program_input, *host).await?;
            info!(
                %deposit_idx,
                %game_index,
                %operator_idx,
                proof_len = receipt.proof().as_bytes().len(),
                "sp1 counterproof generated over BN254",
            );
            let operator_pubkey = operator_table
                .idx_to_btc_x_only_key(&operator_idx)
                .expect("operator_idx must be present in the operator table")
                .serialize();
            sample_source.proof(operator_pubkey, game_index).await?
        }
    };
    info!(
        %deposit_idx,
        %game_index,
        %operator_idx,
        elapsed = ?prove_start.elapsed(),
        "counterproof generated for graph",
    );

    Ok(counterproof_data)
}

/// Fetches the inputs needed for counterproof generation and assembles them
/// into a [`CounterproofInput`] ready to feed into the counterproof program.
#[expect(clippy::too_many_arguments)]
async fn fetch_counterproof_input(
    graph_cfg: &GraphSMCfg,
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    operator_idx: OperatorIdx,
    game_index: NonZero<u32>,
    bridge_proof_tx: Transaction,
    operator_table: &OperatorTable,
    mode: CounterproofMode,
) -> Result<CounterproofInput, ExecutorError> {
    info!(%deposit_idx, %operator_idx, %game_index, "fetching counterproof inputs for graph");

    let (operator_xonly, n_of_n_xonly) = counterproof_operator_keys(operator_table, operator_idx);

    let proof_timelock = graph_cfg.game_graph_params.proof_timelock.value();

    let mut bridge_proof_tx_prevouts = Vec::with_capacity(bridge_proof_tx.input.len());
    for txin in &bridge_proof_tx.input {
        let outpoint = txin.previous_output;
        let parent_tx = output_handles
            .bitcoind_rpc_client
            .get_raw_transaction_verbosity_zero(&outpoint.txid)
            .await?
            .0;
        let prevout = parent_tx
            .output
            .get(outpoint.vout as usize)
            .cloned()
            .ok_or_else(|| {
                ExecutorError::BitcoinRpcErr(ClientError::MalformedResponse(format!(
                    "prevout vout {} out of bounds for parent tx {}",
                    outpoint.vout, outpoint.txid,
                )))
            })?;
        let prevout = BitcoinTxOut::try_from(prevout).map_err(|e| {
            ExecutorError::InvalidTxStructure(format!(
                "prevout vout {} of parent tx {} is not a valid BitcoinTxOut: {e}",
                outpoint.vout, outpoint.txid,
            ))
        })?;
        bridge_proof_tx_prevouts.push(prevout);
    }

    let expected_spk = ScriptBuf::new_p2tr_tweaked(
        ContestProofConnector::new(
            Network::Bitcoin,
            n_of_n_xonly,
            operator_xonly,
            game_index,
            relative::Height::from_height(proof_timelock),
            Amount::ZERO,
        )
        .output_key(),
    );

    let bridge_proof_tx_input_idx = bridge_proof_tx_prevouts
        .iter()
        .position(|prevout| prevout.inner().script_pubkey == expected_spk)
        .ok_or_else(|| {
            ExecutorError::InvalidTxStructure(
                "bridge proof tx does not spend the ContestProofConnector".to_string(),
            )
        })? as u32;

    Ok(CounterproofInput {
        game_idx: game_index.get(),
        operator_pubkey: operator_xonly.into(),
        n_of_n_pubkey: n_of_n_xonly.into(),
        proof_timelock,
        bridge_proof_tx: RawBitcoinTx::from_raw_bytes(consensus::serialize(&bridge_proof_tx)),
        bridge_proof_tx_prevouts,
        bridge_proof_tx_input_idx,
        mode,
    })
}

/// Checks whether our canonical ASM view is a strictly heavier chain that contradicts the
/// operator's bridge proof, returning the [`HeavierChainProof`] witness to counter with, or
/// `None` when there is nothing to challenge.
///
/// The ASM prover builds the Moho state and proof asynchronously, so neither is guaranteed to
/// exist at `last_block_height` yet. That's fine: a missing one just errors out, and the duty
/// keeps getting re-emitted on retry ticks until the ASM catches up.
async fn detect_heavier_chain(
    output_handles: &OutputHandles,
    deposit_idx: DepositIdx,
    operator_idx: OperatorIdx,
    last_block_height: BitcoinBlockHeight,
    proof: &ProofReceipt,
    operator_pubkey: Buf32,
) -> Result<Option<HeavierChainProof>, ExecutorError> {
    let operator_commitment = BridgeProofOutput::from_ssz_bytes(proof.public_values().as_bytes())
        .map_err(|e| {
        ExecutorError::InvalidTxStructure(format!("decode bridge proof output ssz: {e:?}"))
    })?;

    let (anchor_hash, moho_state) =
        fetch_canonical_moho_state(output_handles, last_block_height).await?;

    let container = moho_state
        .export_state()
        .containers()
        .iter()
        .find(|c| c.container_id() == BRIDGE_SUBPROTOCOL_ID)
        .ok_or_else(|| {
            ExecutorError::AsmRpcErr("moho state missing bridge-v1 export container".to_string())
        })?;

    // Skip the challenge if the canonical chain has less PoW than the claimant's chain.
    if leq_little_endian(container.extra_data(), &operator_commitment.total_pow) {
        warn!(
            %deposit_idx,
            %operator_idx,
            "canonical chain is not heavier than the operator chain; cannot challenge",
        );
        return Ok(None);
    }

    let claim_unlock = OperatorClaimUnlockV1::new(deposit_idx, operator_pubkey);
    let mmr_idx = operator_commitment.mmr_idx;

    let (canonical_unlock_hash, inclusion_proof) = if container.entries_mmr().num_entries()
        <= mmr_idx
    {
        // The guest ignores the claim unlock hash and its inclusion proof when the
        // operator's committed index is out of bounds on the canonical chain.
        (claim_unlock.compute_hash(), MerkleProofB32::new_zero())
    } else {
        let (leaf_hash, inclusion_proof) =
            fetch_canonical_entry(output_handles, anchor_hash, mmr_idx).await?;
        if inclusion_proof.index() != mmr_idx
            || !container.entries_mmr().verify(&inclusion_proof, &leaf_hash)
        {
            return Err(ExecutorError::AsmRpcErr(format!(
                "canonical MMR entry at index {mmr_idx} does not verify against the anchor state"
            )));
        }

        // The canonical chain agrees with the operator's commitment; nothing to challenge.
        if leaf_hash == operator_commitment.claim_unlock.compute_hash() {
            return Ok(None);
        }

        (leaf_hash, inclusion_proof)
    };

    let moho_proof = fetch_moho_proof(output_handles, anchor_hash).await?;
    Ok(Some(HeavierChainProof::new(
        moho_state,
        moho_proof,
        canonical_unlock_hash,
        inclusion_proof,
    )))
}

/// Resolves the canonical block hash at the given anchor height and fetches the decoded
/// [`MohoState`] at it.
async fn fetch_canonical_moho_state(
    output_handles: &OutputHandles,
    last_block_height: BitcoinBlockHeight,
) -> Result<(bitcoin::BlockHash, MohoState), ExecutorError> {
    let block_hash = output_handles
        .bitcoind_rpc_client
        .get_block_hash(last_block_height)
        .await?;
    let moho_state = output_handles
        .asm_rpc_client
        .get_moho_state(block_hash)
        .await
        .map_err(|e| ExecutorError::AsmRpcErr(format!("get_moho_state: {e}")))?
        .ok_or_else(|| {
            ExecutorError::AsmRpcErr(format!("moho state unavailable at {block_hash}"))
        })?;

    Ok((block_hash, moho_state))
}

/// Fetches the leaf hash at `mmr_idx` in the canonical bridge export MMR with its inclusion proof.
async fn fetch_canonical_entry(
    output_handles: &OutputHandles,
    anchor_hash: bitcoin::BlockHash,
    mmr_idx: u64,
) -> Result<([u8; 32], MerkleProofB32), ExecutorError> {
    let entry = output_handles
        .asm_rpc_client
        .get_export_entry_proof(anchor_hash, BRIDGE_SUBPROTOCOL_ID, mmr_idx)
        .await
        .map_err(|e| ExecutorError::AsmRpcErr(format!("get_export_entry_proof: {e}")))?;

    Ok((
        entry.leaf_hash.0,
        MerkleProofB32::from_generic(&entry.proof),
    ))
}

/// Fetches the recursive Moho proof for `block_hash` from the ASM and rebuilds the
/// [`RecursiveMohoProof`] the same way the bridge proof assembles its input.
async fn fetch_moho_proof(
    output_handles: &OutputHandles,
    block_hash: bitcoin::BlockHash,
) -> Result<RecursiveMohoProof, ExecutorError> {
    let raw_moho_proof = output_handles
        .asm_rpc_client
        .get_moho_proof(block_hash)
        .await
        .map_err(|e| ExecutorError::AsmRpcErr(format!("get_moho_proof: {e}")))?
        .ok_or_else(|| {
            ExecutorError::AsmRpcErr(format!("moho proof unavailable at {block_hash}"))
        })?;
    let receipt = raw_moho_proof.0.receipt();
    let moho_output = MohoRecursiveOutput::from_ssz_bytes(receipt.public_values().as_bytes())
        .map_err(|e| {
            ExecutorError::AsmRpcErr(format!("decode moho recursive output ssz: {e:?}"))
        })?;
    Ok(RecursiveMohoProof::new(
        moho_output.attestation().clone(),
        receipt.proof().as_bytes().to_vec(),
    ))
}

fn counterproof_operator_keys(
    operator_table: &OperatorTable,
    operator_idx: OperatorIdx,
) -> (XOnlyPublicKey, XOnlyPublicKey) {
    let operator_xonly = operator_table
        .idx_to_btc_key(&operator_idx)
        .expect("operator_idx must be present in the operator table")
        .x_only_public_key()
        .0;

    let n_of_n_xonly = operator_table.aggregated_btc_key().x_only_public_key().0;

    (operator_xonly, n_of_n_xonly)
}

#[cfg(test)]
mod tests {
    use strata_bridge_test_utils::bridge_fixtures::test_operator_table;
    use strata_crypto::hash;

    use super::*;

    #[test]
    fn counterproof_keys_use_supplied_operator_table_snapshot() {
        let historical_table = test_operator_table(3, 0);
        let later_table = test_operator_table(4, 0);

        let (historical_operator_key, historical_aggregate_key) =
            counterproof_operator_keys(&historical_table, 1);
        let (later_operator_key, later_aggregate_key) = counterproof_operator_keys(&later_table, 1);

        assert_eq!(
            historical_operator_key, later_operator_key,
            "same operator index should resolve to the same operator key"
        );
        assert_ne!(
            historical_aggregate_key, later_aggregate_key,
            "aggregate key must come from the supplied table snapshot"
        );
    }

    #[test]
    fn claim_unlock_compute_hash_matches_raw_hash_of_ssz_encoding() {
        let table = test_operator_table(3, 0);
        let operator_pubkey = table.idx_to_btc_x_only_key(&2).unwrap();
        let claim_unlock = OperatorClaimUnlockV1::new(7, Buf32(operator_pubkey.serialize()));
        let committed_bytes = ssz::Encode::as_ssz_bytes(&claim_unlock);
        assert_eq!(claim_unlock.compute_hash(), hash::raw(&committed_bytes).0);
    }

    #[test]
    fn claim_unlock_identifies_the_operator_by_its_x_only_key() {
        let table = test_operator_table(3, 0);
        let operator_pubkey = table.idx_to_btc_x_only_key(&2).unwrap();
        let claim_unlock = OperatorClaimUnlockV1::new(7, Buf32(operator_pubkey.serialize()));

        let expected = table
            .idx_to_btc_key(&2)
            .expect("operator 2 is in the table")
            .x_only_public_key()
            .0
            .serialize();

        assert_eq!(claim_unlock.deposit_idx, 7);
        assert_eq!(claim_unlock.operator_pubkey.0, expected);
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn sample_proof_parses_the_groth16_proof_bytes() {
        let bytes: Vec<u8> = (0..N_WITHDRAWAL_INPUT_WIRES).map(|i| i as u8).collect();
        let json = serde_json::json!({ "groth16_proof": bytes }).to_string();

        let proof = parse_sample_proof(json.as_bytes()).expect("well-formed sample");
        assert_eq!(proof.0.as_slice(), bytes.as_slice());
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn sample_proof_rejects_other_lengths_and_missing_proofs() {
        let short = serde_json::json!({ "groth16_proof": vec![0u8; 128] }).to_string();
        assert!(parse_sample_proof(short.as_bytes()).is_err());
        assert!(parse_sample_proof(b"{}").is_err());
        assert!(parse_sample_proof(b"not json").is_err());
    }
}
