//! Context for the Stake State Machine.

use bitcoin::{OutPoint, hashes::sha256};
use bitcoin_bosd::Descriptor;
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::{
    covenant::StakeKey,
    operator_table::{OperatorTable, PublicOperatorTable},
    types::OperatorIdx,
};
use strata_bridge_tx_graph::stake_graph::{SetupParams, StakeData};

use crate::{projection::ProtocolProjection, stake::config::StakeSMCfg};

/// Immutable execution context for one operator's stake for one covenant signing set.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StakeSMCtx {
    /// The signing set and operator whose stake this state machine tracks.
    stake_key: StakeKey,
    /// The immutable covenant membership and this node's signing participant.
    operator_table: OperatorTable,
}

impl StakeSMCtx {
    /// Creates a participant context for the signing set of `operator_table`.
    ///
    /// # Panics
    /// Panics if the owner is absent or the keys cannot be aggregated.
    pub fn new(operator_idx: OperatorIdx, operator_table: OperatorTable) -> Self {
        assert!(
            operator_table.contains_idx(&operator_idx),
            "The operator index must be included in the operator table"
        );
        let aggregate_pubkey = operator_table.aggregated_btc_key().x_only_public_key().0;
        Self {
            stake_key: StakeKey {
                aggregate_pubkey,
                operator: operator_idx,
            },
            operator_table,
        }
    }

    /// Returns the signing-set-qualified stake identity.
    pub const fn stake_key(&self) -> StakeKey {
        self.stake_key
    }

    /// Returns the stake owner.
    pub const fn operator_idx(&self) -> OperatorIdx {
        self.stake_key.operator
    }

    /// Returns the covenant membership and local signing participant.
    pub const fn operator_table(&self) -> &OperatorTable {
        &self.operator_table
    }

    /// Constructs the complete set of information required to construct the unstaking graph.
    ///
    /// # Parameters
    ///
    /// - `stake_funds`: The funding input for the stake transaction.
    /// - `unstaking_image`: The unstaking hash image whose preimage is revealed in the `Unstaking
    /// Intent` transaction
    /// - `unstaking_output_desc`: The descriptor where the operator wants to receive the staked
    ///   funds after unstaking.
    pub fn generate_setup_params(
        &self,
        stake_funds: OutPoint,
        unstaking_image: sha256::Hash,
        unstaking_output_desc: Descriptor,
    ) -> SetupParams {
        SetupParams {
            operator_index: self.operator_idx(),
            operator_pubkey: self
                .operator_table()
                .idx_to_btc_key(&self.operator_idx())
                .expect("operator index must be valid")
                .x_only_public_key()
                .0,
            n_of_n_pubkey: self
                .operator_table()
                .aggregated_btc_key()
                .x_only_public_key()
                .0,
            unstaking_image,
            unstaking_operator_descriptor: unstaking_output_desc,
            stake_funds,
        }
    }
}

/// The protocol-level part of a [`StakeSMCtx`].
#[derive(Debug, Serialize)]
pub struct StakeProtocolCtx {
    stake_key: StakeKey,
    operator_table: PublicOperatorTable,
}

impl ProtocolProjection for StakeSMCtx {
    type View<'a> = StakeProtocolCtx;

    fn protocol_projection(&self) -> Self::View<'_> {
        let Self {
            stake_key,
            operator_table,
        } = self;
        StakeProtocolCtx {
            stake_key: *stake_key,
            // The table's point of view is this node's own index.
            operator_table: operator_table.clone().into_public(),
        }
    }
}

/// Smaller version of [`StakeData`].
///
/// The original [`StakeData`] is obtained by adding  [`StakeSMCfg`] and [`StakeSMCtx`].
// NOTE: (@uncomputable) This struct is almost identical to `UnstakingInput`,
// but here the unstaking operator descriptor is of type `Descriptor`, which is validated.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MinimumStakeData {
    /// The UTXO that funds the stake transaction.
    pub stake_funds: OutPoint,
    /// The unstaking hash image.
    pub unstaking_image: sha256::Hash,
    /// The descriptor where the operator wants to receive the unstaked funds.
    pub unstaking_operator_desc: Descriptor,
}

impl MinimumStakeData {
    /// Combines the [`MinimumStakeData`] with [`StakeSMCfg`] and [`StakeSMCtx`]
    /// to obtain the original [`StakeData`].
    pub fn expand(&self, cfg: StakeSMCfg, ctx: &StakeSMCtx) -> StakeData {
        StakeData {
            protocol: cfg.protocol_params,
            setup: SetupParams {
                operator_index: ctx.operator_idx(),
                operator_pubkey: ctx
                    .operator_table()
                    .idx_to_btc_key(&ctx.operator_idx())
                    .expect("operator index must be valid")
                    .x_only_public_key()
                    .0,
                n_of_n_pubkey: ctx
                    .operator_table()
                    .aggregated_btc_key()
                    .x_only_public_key()
                    .0,
                unstaking_image: self.unstaking_image,
                unstaking_operator_descriptor: self.unstaking_operator_desc.clone(),
                stake_funds: self.stake_funds,
            },
        }
    }
}
