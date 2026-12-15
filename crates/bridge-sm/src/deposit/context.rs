//! Context for the Deposit State Machine.

use std::collections::BTreeSet;

use bitcoin::OutPoint;
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::{
    covenant::CovenantId,
    operator_table::{OperatorTable, PublicOperatorTable},
    types::{DepositIdx, OperatorIdx},
};

use crate::projection::ProtocolProjection;

/// Execution context for a single instance of the Deposit State Machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DepositSMCtx {
    /// The covenant whose membership signs this deposit.
    pub covenant: CovenantId,
    /// The index of the deposit being tracked in a Deposit State Machine.
    pub deposit_idx: DepositIdx,
    /// The output UTXO of the deposit request transaction for this deposit.
    pub deposit_request_outpoint: OutPoint,
    /// The output UTXO of the deposit transaction being tracked in a Deposit State
    /// Machine.
    pub deposit_outpoint: OutPoint,
    /// The operators involved in the signing of this deposit.
    pub operator_table: OperatorTable,
}

impl DepositSMCtx {
    /// Returns the covenant whose membership signs this deposit.
    pub const fn covenant(&self) -> CovenantId {
        self.covenant
    }

    /// Returns the deposit index.
    pub const fn deposit_idx(&self) -> DepositIdx {
        self.deposit_idx
    }

    /// Returns the outpoint of the deposit request transaction.
    pub const fn deposit_request_outpoint(&self) -> OutPoint {
        self.deposit_request_outpoint
    }

    /// Returns the outpoint of the deposit transaction.
    pub const fn deposit_outpoint(&self) -> OutPoint {
        self.deposit_outpoint
    }

    /// Returns the operator table.
    pub const fn operator_table(&self) -> &OperatorTable {
        &self.operator_table
    }

    /// Returns the operators that watch `owner`'s graph for this deposit: every member but `owner`.
    pub fn watchtower_idxs(&self, owner: OperatorIdx) -> BTreeSet<OperatorIdx> {
        self.operator_table
            .operator_idxs()
            .into_iter()
            .filter(|idx| *idx != owner)
            .collect()
    }
}

/// The protocol-level part of a [`DepositSMCtx`].
#[derive(Debug, Serialize)]
pub struct DepositProtocolCtx {
    covenant: CovenantId,
    deposit_idx: DepositIdx,
    deposit_request_outpoint: OutPoint,
    deposit_outpoint: OutPoint,
    operator_table: PublicOperatorTable,
}

impl ProtocolProjection for DepositSMCtx {
    type View<'a> = DepositProtocolCtx;

    fn protocol_projection(&self) -> Self::View<'_> {
        let Self {
            covenant,
            deposit_idx,
            deposit_request_outpoint,
            deposit_outpoint,
            operator_table,
        } = self;
        DepositProtocolCtx {
            covenant: *covenant,
            deposit_idx: *deposit_idx,
            deposit_request_outpoint: *deposit_request_outpoint,
            deposit_outpoint: *deposit_outpoint,
            // The table's point of view is this node's own index.
            operator_table: operator_table.clone().into_public(),
        }
    }
}
