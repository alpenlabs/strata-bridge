//! Executor for the counterproof transaction.

use std::num::NonZero;

use bitcoin::{
    Amount, BlockHash, Network, ScriptBuf, Transaction, Txid, XOnlyPublicKey, consensus, relative,
};
use bitcoind_async_client::{error::ClientError, traits::Reader};
use btc_tracker::cpfp::DeadlineClass;
use metrics::counter;
use musig2::secp256k1::schnorr::Signature;
use ssz::Decode;
use strata_asm_proto_bridge::OperatorClaimUnlockV1;
use strata_asm_proto_bridge_txs::BRIDGE_SUBPROTOCOL_ID;
use strata_asm_prover_rpc::AsmProofApiClient;
use strata_asm_rpc::traits::AsmMohoApiClient;
use strata_bridge_connectors::{
    Connector, ParentTx,
    prelude::{ContestCounterproofWitness, ContestProofConnector},
};
use strata_bridge_counterproof::{
    BitcoinTxOut, BridgeCounterproofHost, CounterproofInput, CounterproofMode, CounterproofProgram,
    HeavierChainProof, RawBitcoinTx,
    statements::{extract_op_return_payload, leq_little_endian},
};
use strata_bridge_primitives::{
    operator_table::OperatorTable,
    proof::verify_bridge_proof,
    types::{BitcoinBlockHeight, DepositIdx, OperatorIdx},
};
use strata_bridge_proof::{
    BridgeProofOutput, MerkleProofB32, MohoRecursiveOutput, MohoState, RecursiveMohoProof,
};
use strata_bridge_sm::graph::config::GraphSMCfg;
use strata_bridge_tx_graph::transactions::counterproof::CounterproofTx;
use strata_identifiers::Buf32;
use strata_mosaic_client_api::types::{G16ProofRaw, N_WITHDRAWAL_INPUT_WIRES, Role};
use tracing::{info, warn};
use zkaleido::ProofReceipt;
#[cfg(feature = "sp1")]
use zkaleido_sp1_groth16_verifier::Sp1Groth16Proof;

use crate::{
    chain::{self, CpfpKind, publish_signed_transaction},
    config::{AsmFetchConfig, ExecutionConfig},
    errors::ExecutorError,
    graph::{
        asm_fetch::{fetch_with_retry, verify_moho_anchor},
        proving::prove_with_retry,
    },
    output_handles::OutputHandles,
    retry::ProofRetryConfig,
};

/// Handles a [`GraphDuty::PotentialCounterProof`]: verifies the observed bridge proof and publishes
/// a counterproof if there are grounds to challenge it, either because the proof is invalid or
/// because our heavier canonical chain contradicts its claim.
#[expect(clippy::too_many_arguments)]
pub(super) async fn evaluate_and_publish_counterproof(
    graph_cfg: &GraphSMCfg,
    cfg: &ExecutionConfig,
    output_handles: &OutputHandles,
    counterproof_tx: CounterproofTx,
    operator_idx: OperatorIdx,
    deposit_idx: DepositIdx,
    game_index: NonZero<u32>,
    last_block_height: BitcoinBlockHeight,
    n_of_n_signature: Signature,
    bridge_proof_txid: Txid,
    operator_table: &OperatorTable,
) -> Result<(), ExecutorError> {
    info!(%deposit_idx, %operator_idx, %game_index, %bridge_proof_txid, "evaluating potential counterproof for graph");

    // A failed lookup fails the duty, and the graph's retry tick emits it again.
    let bridge_proof_tx = output_handles
        .bitcoind_rpc_client
        .get_raw_transaction_verbosity_zero(&bridge_proof_txid)
        .await?
        .0;
    let proof = bridge_proof_receipt(&bridge_proof_tx);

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
        let bridge_proof_height =
            chain::tx_block_height(&output_handles.bitcoind_rpc_client, &bridge_proof_txid).await?;
        let Some(min_height) = bridge_proof_height
            .map(|height| height + u64::from(graph_cfg.counterproof_delay_blocks))
            .filter(|min_height| *min_height <= last_block_height)
        else {
            info!(%deposit_idx, %operator_idx, %game_index, "counterproof delay not elapsed; retrying later");
            return Ok(());
        };

        let Some(heavier_chain_proof) = detect_heavier_chain(
            output_handles,
            &cfg.asm_fetch,
            deposit_idx,
            operator_idx,
            min_height,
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
        &cfg.proof_call_retry,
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
    retry: &ProofRetryConfig,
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
            retry,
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

/// Prepares the prover inputs and generates the counterproof, returning the
/// [`G16ProofRaw`].
///
/// Under the SP1 host, the receipt's SP1-wrapped Groth16 proof is unwrapped
/// and gnark-compressed into a [`G16ProofRaw`]. Under the native host a zero-filled [`G16ProofRaw`]
/// is returned as a stand-in.
///
/// The proving is retried per `retry` when a call to the prover network fails transiently.
#[expect(clippy::too_many_arguments)]
async fn generate_counterproof(
    graph_cfg: &GraphSMCfg,
    retry: &ProofRetryConfig,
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
                prove_with_retry::<CounterproofProgram, _>(proof_input, host, retry).await?;
            G16ProofRaw([0u8; N_WITHDRAWAL_INPUT_WIRES])
        }
        #[cfg(feature = "sp1")]
        BridgeCounterproofHost::Sp1(host) => {
            let receipt =
                prove_with_retry::<CounterproofProgram, _>(proof_input, *host, retry).await?;
            let parsed = Sp1Groth16Proof::parse(receipt.proof().as_bytes())
                .expect("SP1 host must produce a parseable Groth16 proof");
            G16ProofRaw(parsed.proof.to_gnark_compressed_bytes())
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

/// Receipt borsh-encoded in the first output's `OP_RETURN`, else the default receipt.
///
/// The default receipt has no bridge proof output, so an undecodable payload is countered as
/// invalid.
fn bridge_proof_receipt(bridge_proof_tx: &Transaction) -> ProofReceipt {
    bridge_proof_tx
        .output
        .first()
        .and_then(|output| extract_op_return_payload(&output.script_pubkey))
        .and_then(|payload| borsh::from_slice(payload).ok())
        .unwrap_or_default()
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
        .map_err(|e| {
            ExecutorError::InvalidTxStructure(format!(
                "contest proof connector cannot be constructed: {e}"
            ))
        })?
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
/// The view is the newest one the ASM has proven that includes `min_height`. That height is the
/// same on every retry tick, so a prover that lags the tip still reaches it. A missing proof errors
/// out instead of being waited for, because the waiting attempts of the retry ticks would pile up.
///
/// An ASM RPC call that fails transiently is retried per `asm_fetch`.
async fn detect_heavier_chain(
    output_handles: &OutputHandles,
    asm_fetch: &AsmFetchConfig,
    deposit_idx: DepositIdx,
    operator_idx: OperatorIdx,
    min_height: BitcoinBlockHeight,
    proof: &ProofReceipt,
    operator_pubkey: Buf32,
) -> Result<Option<HeavierChainProof>, ExecutorError> {
    let operator_commitment = BridgeProofOutput::from_ssz_bytes(proof.public_values().as_bytes())
        .map_err(|e| {
        ExecutorError::InvalidTxStructure(format!("decode bridge proof output ssz: {e:?}"))
    })?;

    let (anchor_hash, moho_proof) =
        fetch_moho_proof_covering(output_handles, asm_fetch, min_height).await?;
    let moho_state = fetch_moho_state(output_handles, asm_fetch, anchor_hash).await?;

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
            fetch_canonical_entry(output_handles, asm_fetch, anchor_hash, mmr_idx).await?;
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

    Ok(Some(HeavierChainProof::new(
        moho_state,
        moho_proof,
        canonical_unlock_hash,
        inclusion_proof,
    )))
}

/// Fetches the decoded [`MohoState`] at `block_hash`.
async fn fetch_moho_state(
    output_handles: &OutputHandles,
    asm_fetch: &AsmFetchConfig,
    block_hash: BlockHash,
) -> Result<MohoState, ExecutorError> {
    fetch_with_retry(
        &output_handles.asm_rpc_client,
        asm_fetch,
        "get_moho_state",
        move |asm| async move { Ok(asm.get_moho_state(block_hash).await?) },
    )
    .await
    .map_err(|e| ExecutorError::AsmRpcErr(format!("get_moho_state: {e}")))?
    .ok_or_else(|| ExecutorError::AsmRpcErr(format!("moho state unavailable at {block_hash}")))
}

/// Fetches the leaf hash at `mmr_idx` in the canonical bridge export MMR with its inclusion proof.
async fn fetch_canonical_entry(
    output_handles: &OutputHandles,
    asm_fetch: &AsmFetchConfig,
    anchor_hash: BlockHash,
    mmr_idx: u64,
) -> Result<([u8; 32], MerkleProofB32), ExecutorError> {
    let entry = fetch_with_retry(
        &output_handles.asm_rpc_client,
        asm_fetch,
        "get_export_entry_proof",
        move |asm| async move {
            Ok(asm
                .get_export_entry_proof(anchor_hash, BRIDGE_SUBPROTOCOL_ID, mmr_idx)
                .await?)
        },
    )
    .await
    .map_err(|e| {
        ExecutorError::AsmRpcErr(format!("get_export_entry_proof at {anchor_hash}: {e}"))
    })?;

    Ok((
        entry.leaf_hash.0,
        MerkleProofB32::from_generic(&entry.proof),
    ))
}

/// Fetches the newest recursive Moho proof that covers the block at `min_height`, with the block it
/// is anchored at, and errors if the ASM has none yet. Rebuilds the [`RecursiveMohoProof`] the same
/// way the bridge proof assembles its input.
async fn fetch_moho_proof_covering(
    output_handles: &OutputHandles,
    asm_fetch: &AsmFetchConfig,
    min_height: BitcoinBlockHeight,
) -> Result<(BlockHash, RecursiveMohoProof), ExecutorError> {
    let block_hash = output_handles
        .bitcoind_rpc_client
        .get_block_hash(min_height)
        .await?;
    let entry = fetch_with_retry(
        &output_handles.asm_rpc_client,
        asm_fetch,
        "get_latest_moho_proof_covering",
        move |asm| async move { Ok(asm.get_latest_moho_proof_covering(block_hash).await?) },
    )
    .await
    .map_err(|e| {
        ExecutorError::AsmRpcErr(format!(
            "moho proof covering {block_hash} at height {min_height}: {e}"
        ))
    })?
    .ok_or_else(|| {
        ExecutorError::AsmRpcErr(format!(
            "no moho proof covers {block_hash} at height {min_height} yet"
        ))
    })?;
    let anchor_hash = verify_moho_anchor(
        &output_handles.bitcoind_rpc_client,
        &entry.anchor,
        min_height,
    )
    .await?;
    let receipt = entry.proof.0.receipt();
    let moho_output = MohoRecursiveOutput::from_ssz_bytes(receipt.public_values().as_bytes())
        .map_err(|e| {
            ExecutorError::AsmRpcErr(format!("decode moho recursive output ssz: {e:?}"))
        })?;
    let moho_proof = RecursiveMohoProof::new(
        moho_output.attestation().clone(),
        receipt.proof().as_bytes().to_vec(),
    );
    Ok((anchor_hash, moho_proof))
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
    use bitcoin::{
        TxOut, absolute, opcodes,
        script::{Builder, PushBytesBuf},
        transaction,
    };
    use strata_bridge_test_utils::bridge_fixtures::test_operator_table;
    use strata_crypto::hash;
    use zkaleido::{Proof, PublicValues};

    use super::*;

    fn test_receipt() -> ProofReceipt {
        ProofReceipt::new(Proof::new(vec![1, 2, 3]), PublicValues::new(vec![4, 5]))
    }

    fn op_return(data: Vec<u8>) -> ScriptBuf {
        ScriptBuf::new_op_return(PushBytesBuf::try_from(data).expect("data fits a push"))
    }

    fn tx_with_outputs(script_pubkeys: impl IntoIterator<Item = ScriptBuf>) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: script_pubkeys
                .into_iter()
                .map(|script_pubkey| TxOut {
                    value: Amount::ZERO,
                    script_pubkey,
                })
                .collect(),
        }
    }

    #[test]
    fn bridge_proof_receipt_reads_first_output_only() {
        let receipt = test_receipt();
        let tx = tx_with_outputs([
            op_return(borsh::to_vec(&receipt).expect("receipt serializes")),
            ScriptBuf::new_op_return([0x00]),
        ]);

        assert_eq!(bridge_proof_receipt(&tx), receipt);
    }

    #[test]
    fn bridge_proof_receipt_defaults_when_first_output_splits_the_payload() {
        let receipt_bytes = borsh::to_vec(&test_receipt()).expect("receipt serializes");
        let (head, tail) = receipt_bytes.split_at(receipt_bytes.len() / 2);
        let split_payload = Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .push_slice(PushBytesBuf::try_from(head.to_vec()).expect("head fits a push"))
            .push_slice(PushBytesBuf::try_from(tail.to_vec()).expect("tail fits a push"))
            .into_script();

        assert_eq!(
            bridge_proof_receipt(&tx_with_outputs([split_payload])),
            ProofReceipt::default()
        );
    }

    #[test]
    fn bridge_proof_receipt_defaults_when_proof_is_not_in_first_output() {
        let tx = tx_with_outputs([
            ScriptBuf::new(),
            op_return(borsh::to_vec(&test_receipt()).expect("receipt serializes")),
        ]);

        assert_eq!(bridge_proof_receipt(&tx), ProofReceipt::default());
    }

    #[test]
    fn bridge_proof_receipt_defaults_without_outputs() {
        assert_eq!(
            bridge_proof_receipt(&tx_with_outputs([])),
            ProofReceipt::default()
        );
    }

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
}
