//! Configuration of graph state machines.

use std::{collections::BTreeMap, num::NonZeroU16};

use bitcoin::Amount;
use bitcoin_bosd::Descriptor;
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::types::OperatorIdx;
use strata_bridge_tx_graph::game_graph::{AdminMultisig, ProtocolParams};
use strata_predicate::PredicateKey;

use crate::projection::ProtocolProjection;

/// Configuration for a graph state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSMCfg {
    /// Parameters of the Game Graph that are inherent to the protocol.
    pub game_graph_params: ProtocolParams,

    /// Fees paid to the operator for fronting a user.
    pub operator_fee: Amount,

    /// Admin multisig that locks the payout connector output.
    ///
    /// Signatures satisfying this threshold can be used to block payouts to the operator.
    pub admin: AdminMultisig,

    /// Each registered operator's payout descriptor, keyed by permanent operator index.
    ///
    /// Registrations are never removed and their descriptors never change, so a graph built
    /// from this map keeps the same scripts as registrations are added.
    pub payout_descs: BTreeMap<OperatorIdx, Descriptor>,

    /// Predicate key used to verify bridge proof.
    pub bridge_proof_predicate: PredicateKey,

    /// Predicate key used to verify bridge counterproof.
    pub counterproof_predicate: PredicateKey,

    /// Blocks past the contest block that every bridge proof attempt of the owner must cover.
    pub proof_delay_blocks: u16,

    /// Blocks between the owner's bridge proof attempts until one confirms.
    pub proof_retry_blocks: NonZeroU16,

    /// Blocks a watchtower waits after a bridge proof confirms before checking it against a
    /// heavier chain. An invalid bridge proof is countered at once.
    pub counterproof_delay_blocks: u16,
}

/// The protocol-level part of a [`GraphSMCfg`].
#[derive(Debug, Serialize)]
pub struct GraphProtocolCfg<'a> {
    game_graph_params: &'a ProtocolParams,
    operator_fee: Amount,
    admin: &'a AdminMultisig,
    payout_descs: &'a BTreeMap<OperatorIdx, Descriptor>,
    bridge_proof_predicate: &'a PredicateKey,
    counterproof_predicate: &'a PredicateKey,
}

impl ProtocolProjection for GraphSMCfg {
    type View<'a> = GraphProtocolCfg<'a>;

    fn protocol_projection(&self) -> Self::View<'_> {
        let Self {
            game_graph_params,
            operator_fee,
            admin,
            payout_descs,
            bridge_proof_predicate,
            counterproof_predicate,
            // Each operator sets its own proof pacing.
            proof_delay_blocks: _,
            proof_retry_blocks: _,
            counterproof_delay_blocks: _,
        } = self;
        GraphProtocolCfg {
            game_graph_params,
            operator_fee: *operator_fee,
            admin,
            payout_descs,
            bridge_proof_predicate,
            counterproof_predicate,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use bitcoin::{Network, relative};
    use strata_bridge_test_utils::{
        bitcoin::generate_xonly_pubkey,
        bridge_fixtures::{
            TEST_DEPOSIT_AMOUNT, TEST_MAGIC_BYTES, TEST_OPERATOR_FEE, random_p2tr_desc,
        },
    };

    use super::*;

    fn test_cfg() -> GraphSMCfg {
        GraphSMCfg {
            game_graph_params: ProtocolParams {
                network: Network::Regtest,
                magic_bytes: TEST_MAGIC_BYTES.into(),
                contest_timelock: relative::Height::from_height(45),
                proof_timelock: relative::Height::from_height(15),
                ack_timelock: relative::Height::from_height(35),
                nack_timelock: relative::Height::from_height(30),
                contested_payout_timelock: relative::Height::from_height(60),
                counterproof_n_data: NonZero::new(128 + 4).unwrap(),
                deposit_amount: TEST_DEPOSIT_AMOUNT,
                stake_amount: Amount::from_sat(100_000_000),
            },
            operator_fee: TEST_OPERATOR_FEE,
            admin: AdminMultisig {
                pubkeys: vec![generate_xonly_pubkey(), generate_xonly_pubkey()],
                threshold: 2,
            },
            payout_descs: BTreeMap::from([(0, random_p2tr_desc()), (1, random_p2tr_desc())]),
            bridge_proof_predicate: PredicateKey::always_accept(),
            counterproof_predicate: PredicateKey::always_accept(),
            proof_delay_blocks: 2,
            proof_retry_blocks: NonZeroU16::new(6).unwrap(),
            counterproof_delay_blocks: 3,
        }
    }

    fn projection(cfg: &GraphSMCfg) -> Vec<u8> {
        postcard::to_allocvec(&cfg.protocol_projection()).expect("projection must serialize")
    }

    #[test]
    fn protocol_projection_leaves_out_proof_pacing() {
        let cfg = test_cfg();

        let other_pacing = GraphSMCfg {
            proof_delay_blocks: cfg.proof_delay_blocks + 1,
            proof_retry_blocks: cfg.proof_retry_blocks.saturating_add(1),
            counterproof_delay_blocks: cfg.counterproof_delay_blocks + 1,
            ..cfg.clone()
        };
        assert_eq!(projection(&other_pacing), projection(&cfg));

        let other_fee = GraphSMCfg {
            operator_fee: cfg.operator_fee + Amount::from_sat(1),
            ..cfg.clone()
        };
        assert_ne!(projection(&other_fee), projection(&cfg));
    }

    /// `Network`, `MagicBytes`, `PredicateKey` and `Descriptor` all serialize differently depending
    /// on `is_human_readable`, and this config is persisted with postcard (non-human-readable). An
    /// upstream bump that switched any of them to a string-only impl would otherwise only surface
    /// when a node failed to recover its state machines.
    #[test]
    fn postcard_roundtrip() {
        let cfg = test_cfg();

        let bytes = postcard::to_allocvec(&cfg).expect("config must serialize");
        let decoded: GraphSMCfg = postcard::from_bytes(&bytes).expect("config must deserialize");

        assert_eq!(cfg, decoded);
    }
}
