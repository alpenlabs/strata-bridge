//! The graph types of schema v2.

use std::{collections::BTreeMap, num::NonZeroU16};

use bitcoin::{Amount, OutPoint, Txid, hashes::sha256};
use bitcoin_bosd::Descriptor;
use musig2::{AggNonce, PartialSignature, PubNonce, secp256k1::schnorr::Signature};
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::{
    covenant::CovenantId,
    operator_table::OperatorTable,
    types::{BitcoinBlockHeight, GraphIdx, OperatorIdx},
};
use strata_bridge_sm::graph::state::{AbortReason, CounterproofData};
use strata_bridge_tx_graph::game_graph::{
    AdminMultisig, DepositParams, GameGraphSummary, ProtocolParams,
};
use strata_predicate::PredicateKey;

/// A graph state machine as schema v2 stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GraphSM {
    pub(crate) context: GraphSMCtx,
    pub(crate) cfg: GraphSMCfg,
    pub(crate) state: GraphState,
}

/// A graph's context as schema v2 stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GraphSMCtx {
    pub(crate) covenant: CovenantId,
    pub(crate) graph_idx: GraphIdx,
    pub(crate) deposit_outpoint: OutPoint,
    pub(crate) stake_outpoint: OutPoint,
    pub(crate) unstaking_image: sha256::Hash,
    pub(crate) operator_table: OperatorTable,
}

/// A graph's configuration as schema v2 stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GraphSMCfg {
    pub(crate) game_graph_params: ProtocolParams,
    pub(crate) operator_fee: Amount,
    pub(crate) admin: AdminMultisig,
    pub(crate) payout_descs: BTreeMap<OperatorIdx, Descriptor>,
    pub(crate) bridge_proof_predicate: PredicateKey,
    pub(crate) counterproof_predicate: PredicateKey,
    pub(crate) proof_delay_blocks: u16,
    pub(crate) proof_retry_blocks: NonZeroU16,
    pub(crate) counterproof_delay_blocks: u16,
}

/// A graph state as schema v2 stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum GraphState {
    Created {
        last_block_height: BitcoinBlockHeight,
        awaiting_participation: bool,
    },
    GraphGenerated {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
    },
    AdaptorsVerified {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        pubnonces: BTreeMap<OperatorIdx, Vec<PubNonce>>,
    },
    NoncesCollected {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        pubnonces: BTreeMap<OperatorIdx, Vec<PubNonce>>,
        agg_nonces: Vec<AggNonce>,
        partial_signatures: BTreeMap<OperatorIdx, Vec<PartialSignature>>,
        stake_spent: Option<Txid>,
    },
    GraphSigned {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        agg_nonces: Option<Vec<AggNonce>>,
        signatures: Vec<Signature>,
        stake_spent: Option<Txid>,
    },
    Assigned {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        signatures: Vec<Signature>,
        assignee: OperatorIdx,
        deadline: BitcoinBlockHeight,
        recipient_desc: Descriptor,
        stake_spent: Option<Txid>,
    },
    Fulfilled {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        coop_payout_failed: bool,
        assignee: OperatorIdx,
        signatures: Vec<Signature>,
        fulfillment_txid: Txid,
        fulfillment_block_height: BitcoinBlockHeight,
        stake_spent: Option<Txid>,
    },
    Claimed {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        signatures: Vec<Signature>,
        fulfillment_txid: Option<Txid>,
        fulfillment_block_height: Option<BitcoinBlockHeight>,
        claim_block_height: BitcoinBlockHeight,
        stake_spent: Option<Txid>,
        payout_connector_spent: Option<Txid>,
    },
    Contested {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        signatures: Vec<Signature>,
        fulfillment_txid: Option<Txid>,
        fulfillment_block_height: Option<BitcoinBlockHeight>,
        contest_block_height: BitcoinBlockHeight,
        last_bridge_proof_attempt_height: Option<BitcoinBlockHeight>,
        stake_spent: Option<Txid>,
        payout_connector_spent: Option<Txid>,
    },
    BridgeProofPosted {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        signatures: Vec<Signature>,
        fulfillment_txid: Option<Txid>,
        contest_block_height: BitcoinBlockHeight,
        bridge_proof_txid: Txid,
        bridge_proof_block_height: BitcoinBlockHeight,
        stake_spent: Option<Txid>,
        payout_connector_spent: Option<Txid>,
    },
    BridgeProofTimedout {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        signatures: Vec<Signature>,
        fulfillment_txid: Option<Txid>,
        contest_block_height: BitcoinBlockHeight,
        expected_slash_txid: Txid,
        claim_txid: Txid,
    },
    CounterProofPosted {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        graph_summary: GameGraphSummary,
        signatures: Vec<Signature>,
        fulfillment_txid: Option<Txid>,
        contest_block_height: BitcoinBlockHeight,
        refuted_bridge_proof_txid: Option<Txid>,
        counterproofs_and_confs: BTreeMap<OperatorIdx, CounterproofData>,
        counterproof_nacks: BTreeMap<OperatorIdx, Txid>,
        last_bridge_proof_attempt_height: Option<BitcoinBlockHeight>,
        stake_spent: Option<Txid>,
        payout_connector_spent: Option<Txid>,
    },
    AllNackd {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        signatures: Vec<Signature>,
        claim_txid: Txid,
        fulfillment_txid: Option<Txid>,
        contest_block_height: BitcoinBlockHeight,
        expected_payout_txid: Txid,
        possible_slash_txid: Txid,
    },
    Acked {
        last_block_height: BitcoinBlockHeight,
        graph_data: DepositParams,
        signatures: Vec<Signature>,
        contest_block_height: BitcoinBlockHeight,
        expected_slash_txid: Txid,
        claim_txid: Txid,
        fulfillment_txid: Option<Txid>,
    },
    Withdrawn {
        claim_txid: Txid,
        payout_txid: Txid,
    },
    Slashed {
        claim_txid: Txid,
        slash_txid: Txid,
    },
    Aborted {
        claim_txid: Option<Txid>,
        reason: AbortReason,
    },
}
