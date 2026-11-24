//! Whether the local operator may fund and broadcast a stake.
//!
//! A stake is published only for the signing set of the current or next covenant, and only once
//! membership has processed the publication height. Before that height, membership may report
//! covenants as current or next that the chain has already superseded. A signing set that only
//! superseded covenants use never admits deposits, so its stake would lock funds to no purpose.

use std::fmt;

use strata_bridge_primitives::{covenant::StakeKey, types::BitcoinBlockHeight};
use strata_bridge_sm::{operator_set::OperatorSetSM, stake::duties::StakeDuty};
use tracing::warn;

use crate::sm_types::UnifiedDuty;

/// Decides which stake publications the local operator dispatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakePublicationGate {
    publication_height: BitcoinBlockHeight,
}

/// Why a stake publication is withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withholding {
    /// Membership has not processed `publication_height`.
    Premature {
        /// The height membership must process before stakes are published.
        publication_height: BitcoinBlockHeight,
    },
    /// The stake's signing set is neither the current nor the next covenant's.
    Superseded,
}

impl fmt::Display for Withholding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Premature { publication_height } => write!(
                f,
                "membership has not processed the stake publication height {publication_height}"
            ),
            Self::Superseded => {
                f.write_str("the signing set is neither the current nor the next covenant's")
            }
        }
    }
}

impl StakePublicationGate {
    /// Creates a gate that publishes stakes once membership has processed `publication_height`.
    pub const fn new(publication_height: BitcoinBlockHeight) -> Self {
        Self { publication_height }
    }

    /// Returns why `duty` must not be dispatched, or `None` if it may be.
    ///
    /// Only duties that fund or broadcast a stake are ever withheld.
    pub fn withholding(
        &self,
        membership: &OperatorSetSM,
        duty: &UnifiedDuty,
    ) -> Option<Withholding> {
        // Only funding the local operator's stake (`PublishStakeData`) and broadcasting it
        // (`PublishStake`) lock funds. Every other stake duty, such as unstaking, still has to run
        // for superseded covenants.
        let stake_key = published_stake(duty)?;
        // Membership that has not yet processed the blocks that were buried at startup reports a
        // past state of the chain. The covenants it calls current or next may already have been
        // replaced, so neither can be trusted until replay reaches the publication height.
        if membership.last_block_height() < self.publication_height {
            return Some(Withholding::Premature {
                publication_height: self.publication_height,
            });
        }
        // Stakes belong to a signing set, so covenants with the same signing set share them.
        // The current covenant is the one deposit requests are addressed to as of the last
        // processed block, so stakes for its signing set are needed now.
        let signing_set = stake_key.aggregate_pubkey;
        if signing_set == membership.current_covenant().aggregate_pubkey {
            return None;
        }
        // The next covenant is the one the earliest pending admin activation that changes
        // membership will make current. Stakes for its signing set must confirm before it
        // activates so that it can admit deposits from its first block. Any other signing set
        // belongs only to covenants that have already been replaced.
        match membership.next_covenant() {
            Ok(Some(next)) if next.covenant.aggregate_pubkey == signing_set => None,
            Ok(_) => Some(Withholding::Superseded),
            // Withholding a stake the next covenant needs would block its deposits, while
            // publishing a superseded one only locks funds, so an unknown next covenant does not
            // withhold.
            Err(error) => {
                warn!(%error, %stake_key, "cannot derive the next covenant; publishing the stake");
                None
            }
        }
    }
}

/// The stake that `duty` funds or broadcasts, if any.
const fn published_stake(duty: &UnifiedDuty) -> Option<&StakeKey> {
    match duty {
        UnifiedDuty::Stake {
            stake_key,
            duty: StakeDuty::PublishStakeData { .. } | StakeDuty::PublishStake { .. },
        } => Some(stake_key),
        _ => None,
    }
}
