//! Configuration of deposit state machines.

use bitcoin::{Amount, FeeRate, Network};
use serde::{Deserialize, Serialize};
use strata_l1_txfmt::MagicBytes;

use crate::projection::ProtocolProjection;

/// Configuration for a deposit state machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DepositSMCfg {
    /// The Bitcoin network (mainnet, testnet, regtest, etc.) used by the bridge.
    pub network: Network,
    /// The number of blocks after fulfillment confirmation after which the cooperative payout
    /// path is considered to have failed, unless all the payout partials have been collected by
    /// then. A deposit follows the node's current value, not the one stored with it.
    pub cooperative_payout_timeout_blocks: u64,
    /// The fixed deposit amount expected by the bridge protocol.
    pub deposit_amount: Amount,
    /// The fee amount that the operator charges for fronting a user.
    pub operator_fee: Amount,
    /// The "magic bytes" used in the OP_RETURN of the transactions to identify it as relevant to
    /// the bridge.
    pub magic_bytes: MagicBytes,
    /// The number of blocks after which the user can take back their deposit request.
    pub recovery_delay: u16,
    /// The fee rate that the safe-harbour sweep transaction pays.
    pub sweep_fee_rate: FeeRate,
}

impl DepositSMCfg {
    /// Returns the Bitcoin network used by the bridge.
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the cooperative payout timeout, in blocks.
    pub const fn cooperative_payout_timeout_blocks(&self) -> u64 {
        self.cooperative_payout_timeout_blocks
    }

    /// Returns the expected deposit amount.
    pub const fn deposit_amount(&self) -> Amount {
        self.deposit_amount
    }

    /// Returns the operator fee amount.
    pub const fn operator_fee(&self) -> Amount {
        self.operator_fee
    }

    /// Returns the magic bytes used in the OP_RETURN of relevant transactions.
    pub const fn magic_bytes(&self) -> MagicBytes {
        self.magic_bytes
    }

    /// Returns the fee rate that the safe-harbour sweep transaction pays.
    pub const fn sweep_fee_rate(&self) -> FeeRate {
        self.sweep_fee_rate
    }
}

/// The protocol-level part of a [`DepositSMCfg`].
#[derive(Debug, Serialize)]
pub struct DepositProtocolCfg {
    network: Network,
    deposit_amount: Amount,
    operator_fee: Amount,
    magic_bytes: MagicBytes,
    recovery_delay: u16,
    sweep_fee_rate: FeeRate,
}

impl ProtocolProjection for DepositSMCfg {
    type View<'a> = DepositProtocolCfg;

    fn protocol_projection(&self) -> Self::View<'_> {
        let Self {
            network,
            // How long a node waits for the cooperative payout is its own setting.
            cooperative_payout_timeout_blocks: _,
            deposit_amount,
            operator_fee,
            magic_bytes,
            recovery_delay,
            sweep_fee_rate,
        } = self;
        DepositProtocolCfg {
            network: *network,
            deposit_amount: *deposit_amount,
            operator_fee: *operator_fee,
            magic_bytes: *magic_bytes,
            recovery_delay: *recovery_delay,
            sweep_fee_rate: *sweep_fee_rate,
        }
    }
}

#[cfg(test)]
mod tests {
    use strata_bridge_test_utils::bridge_fixtures::{
        TEST_DEPOSIT_AMOUNT, TEST_MAGIC_BYTES, TEST_OPERATOR_FEE, TEST_RECOVERY_DELAY,
        TEST_SWEEP_FEE_RATE,
    };

    use super::*;

    fn test_cfg() -> DepositSMCfg {
        DepositSMCfg {
            network: Network::Regtest,
            cooperative_payout_timeout_blocks: 144,
            deposit_amount: TEST_DEPOSIT_AMOUNT,
            operator_fee: TEST_OPERATOR_FEE,
            magic_bytes: TEST_MAGIC_BYTES.into(),
            recovery_delay: TEST_RECOVERY_DELAY,
            sweep_fee_rate: TEST_SWEEP_FEE_RATE,
        }
    }

    fn projection(cfg: &DepositSMCfg) -> Vec<u8> {
        postcard::to_allocvec(&cfg.protocol_projection()).expect("projection must serialize")
    }

    #[test]
    fn protocol_projection_leaves_out_the_local_payout_timeout() {
        let cfg = test_cfg();

        let other_timeout = DepositSMCfg {
            cooperative_payout_timeout_blocks: cfg.cooperative_payout_timeout_blocks + 1,
            ..cfg.clone()
        };
        assert_eq!(projection(&other_timeout), projection(&cfg));

        let other_delay = DepositSMCfg {
            recovery_delay: cfg.recovery_delay + 1,
            ..cfg.clone()
        };
        assert_ne!(projection(&other_delay), projection(&cfg));
    }

    /// `Network` and `MagicBytes` serialize differently depending on `is_human_readable`, and this
    /// config is persisted with postcard (non-human-readable). An upstream bump that switched
    /// either to a string-only impl would otherwise only surface when a node failed to recover its
    /// state machines.
    #[test]
    fn postcard_roundtrip() {
        let cfg = test_cfg();

        let bytes = postcard::to_allocvec(&cfg).expect("config must serialize");
        let decoded: DepositSMCfg = postcard::from_bytes(&bytes).expect("config must deserialize");

        assert_eq!(cfg, decoded);
    }
}
