//! Membership state, history, and schedule validation.

use std::collections::BTreeSet;

use bitcoin::Txid;
use serde::{Deserialize, Serialize};
use strata_bridge_primitives::{
    covenant::CovenantId,
    operator_set_schedule::OperatorSetSchedule,
    operator_table::PublicOperatorTable,
    types::{BitcoinBlockHeight, OperatorIdx},
};
use thiserror::Error;

use super::schedule::{MembershipUpdate, SortedUpdates};
use crate::projection::ProtocolProjection;

/// The operation responsible for a recorded membership view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipCause {
    /// Membership trusted from registration intervals on first initialization.
    Initialization,
    /// A confirmed, externally validated exit at its original Bitcoin transaction position.
    Exit(ConfirmedExit),
    /// An applied admin update, including no-ops, retained for schedule provenance.
    Admin {
        /// The authorized operation, with additions preceding removals.
        update: MembershipUpdate,
        /// Whether any addition or removal took effect, even if the final set is unchanged.
        effective: bool,
    },
}

/// A confirmed exit whose transaction and registration identity have been validated.
///
/// Exits must be validated against membership at their position in Bitcoin transaction order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedExit {
    /// The permanent registration evicted, regardless of the source stake's covenant.
    pub operator_idx: OperatorIdx,
    /// The transaction that established the exit.
    pub txid: Txid,
    /// Its zero-based position within the block, for historical validation ordering.
    pub tx_index: u32,
    /// Whether the transaction was a slash or an unstaking intent.
    pub kind: ExitKind,
}

/// The validated reason for a registration's exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitKind {
    /// A confirmed unstaking intent for any stake of this registration.
    UnstakingIntent,
    /// A confirmed slash for this registration.
    Slash,
}

/// Indexed membership after one operation, retained in execution order.
///
/// Keys and descriptors are resolved through the historical registration schedule instead
/// of copying complete operator tables into every history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipSnapshot {
    /// The Bitcoin height at which this view was established.
    pub block_height: BitcoinBlockHeight,
    /// The last operation that produced the view.
    pub cause: MembershipCause,
    /// The permanent indices present after that operation.
    pub members: BTreeSet<OperatorIdx>,
}

/// The finalized covenant of a processed block and its exact public membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockCovenant {
    /// The covenant after every exit and admin operation in the block.
    pub covenant: CovenantId,
    /// The indexed membership that signs for [`Self::covenant`].
    pub operator_table: PublicOperatorTable,
}

/// Public operator membership, covenant identity, and ordered transition history.
///
/// Historical registrations and exits survive serialization. Membership is independent of
/// local signing identity and stake availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSetSM {
    /// Complete historical and future registrations, preserving permanent identities and
    /// resolving keys for current and historical membership without copying registration data.
    pub(super) registrations: OperatorSetSchedule,
    /// Remaining authorized admin operations, ordered by activation height with stable ties.
    /// Supplies due block transitions and projections used to prepare future covenants.
    pub(super) pending_updates: SortedUpdates,
    /// Permanently removed registration indices. Makes duplicate exits harmless and prevents
    /// later scheduled additions from reactivating an exited registration.
    pub(super) exited_operators: BTreeSet<OperatorIdx>,
    /// Finalized signing authority and its last effective admin activation height, used to
    /// identify covenant-scoped stakes. Automatic exits preserve the admin activation height.
    pub(super) current_covenant: CovenantId,
    /// Indexed membership and transition provenance in execution order, starting at
    /// initialization. The latest snapshot supplies current membership; earlier snapshots
    /// retain intermediate views.
    pub(super) membership_history: Vec<MembershipSnapshot>,
    /// Processed Bitcoin height, enforcing consecutive blocks and requiring pending updates
    /// and covenant preparation to target future heights.
    pub(super) last_block_height: BitcoinBlockHeight,
}

/// Invalid membership input or an unsupported membership transition.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OperatorSetError {
    /// Every actual membership step must retain at least one member.
    #[error("operator membership cannot be empty")]
    EmptyMembership,
    /// A schedule or event referenced an unregistered index.
    #[error("unknown operator index {0}")]
    UnknownOperator(OperatorIdx),
    /// Updates must activate after the processed height.
    #[error("admin updates must be later than processed height {0}")]
    InvalidSchedule(BitcoinBlockHeight),
    /// Public membership could not be constructed from the supplied registrations.
    #[error("invalid public operator membership")]
    InvalidMembership,
    /// Blocks must follow the processed height exactly; replay cannot create another successor.
    #[error("expected the block after {processed}, received {received}")]
    NonconsecutiveBlock {
        /// Last fully processed height.
        processed: BitcoinBlockHeight,
        /// Supplied block height.
        received: BitcoinBlockHeight,
    },
    /// Exit classifications must preserve Bitcoin transaction order.
    #[error("exit classifications are not in transaction order")]
    UnorderedExits,
    /// Existing registration identity or historical intervals cannot be rewritten.
    #[error("registration {0} is missing or has conflicting historical configuration")]
    RegistrationMismatch(OperatorIdx),
    /// Retained membership history does not cover the requested block.
    #[error("membership history is unavailable for block {0}")]
    HistoryUnavailable(BitcoinBlockHeight),
    /// The requested block has not been processed.
    #[error("block {requested} is beyond processed height {processed}")]
    UnprocessedBlock {
        /// Last fully processed height.
        processed: BitcoinBlockHeight,
        /// Requested block height.
        requested: BitcoinBlockHeight,
    },
    /// Preparation requires an activation beyond the processed height.
    #[error("preparation height {0} is not in the future")]
    InvalidPreparationHeight(BitcoinBlockHeight),
}

/// The protocol-level part of an [`OperatorSetSM`].
#[derive(Debug, Serialize)]
pub struct OperatorSetProjection<'a> {
    current_covenant: CovenantId,
    pending_updates: &'a [MembershipUpdate],
    registrations: &'a OperatorSetSchedule,
    exited_operators: &'a BTreeSet<OperatorIdx>,
}

impl ProtocolProjection for OperatorSetSM {
    type View<'a> = OperatorSetProjection<'a>;

    fn protocol_projection(&self) -> Self::View<'_> {
        // Covers the covenant in force, the updates still to apply, the registrations those
        // updates resolve to and the exits that bar a registration from being added again.
        let Self {
            registrations,
            pending_updates,
            exited_operators,
            current_covenant,
            membership_history: _,
            last_block_height: _,
        } = self;
        OperatorSetProjection {
            current_covenant: *current_covenant,
            pending_updates: pending_updates.as_slice(),
            registrations,
            exited_operators,
        }
    }
}

impl OperatorSetSM {
    /// Initializes from trusted registration intervals at the current processing height.
    ///
    /// `pending_updates` is sorted by activation height, preserving supplied order at equal
    /// heights. Every update must be later than `block_height` and reference known registrations.
    pub fn new(
        block_height: BitcoinBlockHeight,
        registrations: OperatorSetSchedule,
        pending_updates: Vec<MembershipUpdate>,
    ) -> Result<Self, OperatorSetError> {
        Self::validate_pending_updates(block_height, &registrations, &pending_updates)?;
        let pending_updates = SortedUpdates::from(pending_updates);
        let members = registrations
            .active_at(block_height)
            .map(|op| op.index())
            .collect();
        let active_table = Self::table_for(&registrations, &members)?;
        let boundary = Self::init_boundary(&registrations, block_height)?;
        let current_covenant = CovenantId::from_operator_table(&active_table, boundary)
            .map_err(|_| OperatorSetError::InvalidMembership)?;
        let exited_operators = registrations
            .iter()
            .filter(|op| {
                op.deactivation_height()
                    .is_some_and(|height| height <= block_height)
            })
            .map(|op| op.index())
            .collect();
        Ok(Self {
            registrations,
            pending_updates,
            exited_operators,
            current_covenant,
            membership_history: vec![MembershipSnapshot {
                block_height,
                cause: MembershipCause::Initialization,
                members,
            }],
            last_block_height: block_height,
        })
    }

    /// All immutable registrations, including past and future members.
    pub const fn registrations(&self) -> &OperatorSetSchedule {
        &self.registrations
    }

    /// Remaining authorized updates in nondecreasing activation-height order.
    pub fn pending_updates(&self) -> &[MembershipUpdate] {
        self.pending_updates.as_slice()
    }

    /// Registrations barred from reactivation, including configured past removals.
    pub const fn exited_operators(&self) -> &BTreeSet<OperatorIdx> {
        &self.exited_operators
    }

    /// The finalized covenant, whose height is the most recent effective admin boundary.
    pub const fn current_covenant(&self) -> CovenantId {
        self.current_covenant
    }

    /// Membership snapshots in execution order, beginning with initialization.
    pub fn membership_history(&self) -> &[MembershipSnapshot] {
        &self.membership_history
    }

    /// Reports effective transitions after initialization, including admin round trips.
    ///
    /// An effective admin update counts even when later operations at the same height restore
    /// the original signing set.
    pub fn transition_at(&self, height: BitcoinBlockHeight) -> bool {
        self.membership_history.windows(2).any(|pair| {
            pair[1].block_height == height
                && (pair[0].members != pair[1].members
                    || matches!(
                        pair[1].cause,
                        MembershipCause::Admin {
                            effective: true,
                            ..
                        }
                    ))
        })
    }

    /// The last fully processed block height.
    pub const fn last_block_height(&self) -> BitcoinBlockHeight {
        self.last_block_height
    }

    /// Resolves the covenant finalized for a processed block.
    ///
    /// Membership reflects every exit and admin operation in the block. The activation height is
    /// that of the most recent effective admin operation at or before the block, or the
    /// initialization boundary if there is none.
    ///
    /// # Errors
    ///
    /// Returns [`OperatorSetError::HistoryUnavailable`] for blocks before initialization and
    /// [`OperatorSetError::UnprocessedBlock`] for blocks beyond the processed height.
    pub fn covenant_at(
        &self,
        height: BitcoinBlockHeight,
    ) -> Result<BlockCovenant, OperatorSetError> {
        if height > self.last_block_height {
            return Err(OperatorSetError::UnprocessedBlock {
                processed: self.last_block_height,
                requested: height,
            });
        }

        let covered = self
            .membership_history
            .iter()
            .take_while(|snapshot| snapshot.block_height <= height);
        let mut final_snapshot = None;
        let mut admin_height = None;
        for snapshot in covered {
            if matches!(
                snapshot.cause,
                MembershipCause::Admin {
                    effective: true,
                    ..
                }
            ) {
                admin_height = Some(snapshot.block_height);
            }
            final_snapshot = Some(snapshot);
        }
        let final_snapshot = final_snapshot.ok_or(OperatorSetError::HistoryUnavailable(height))?;

        let activation_height = match admin_height {
            Some(admin_height) => admin_height,
            None => {
                Self::init_boundary(&self.registrations, self.membership_history[0].block_height)?
            }
        };
        let operator_table = self.historical_operator_table(final_snapshot)?;
        let covenant = CovenantId::from_operator_table(&operator_table, activation_height)
            .map_err(|_| OperatorSetError::InvalidMembership)?;

        Ok(BlockCovenant {
            covenant,
            operator_table,
        })
    }

    /// Builds the finalized public table without selecting a local participant.
    pub fn current_operator_table(&self) -> Result<PublicOperatorTable, OperatorSetError> {
        Self::table_for(&self.registrations, self.current_members())
    }

    /// Resolves an indexed historical view using the retained registration keys.
    pub fn historical_operator_table(
        &self,
        snapshot: &MembershipSnapshot,
    ) -> Result<PublicOperatorTable, OperatorSetError> {
        Self::table_for(&self.registrations, &snapshot.members)
    }

    /// Checks that pending operations are future-dated and reference known registrations.
    pub(super) fn validate_pending_updates(
        block_height: BitcoinBlockHeight,
        registrations: &OperatorSetSchedule,
        updates: &[MembershipUpdate],
    ) -> Result<(), OperatorSetError> {
        for update in updates {
            if update.activation_height <= block_height {
                return Err(OperatorSetError::InvalidSchedule(block_height));
            }
            for idx in update.additions.iter().chain(&update.removals) {
                if registrations.get(*idx).is_none() {
                    return Err(OperatorSetError::UnknownOperator(*idx));
                }
            }
        }
        Ok(())
    }

    /// The latest registration activation or deactivation at or before `block_height`.
    ///
    /// This is the admin boundary of membership initialized from registration intervals.
    ///
    /// # Errors
    ///
    /// Returns [`OperatorSetError::EmptyMembership`] if no interval boundary precedes the height.
    pub(super) fn init_boundary(
        registrations: &OperatorSetSchedule,
        block_height: BitcoinBlockHeight,
    ) -> Result<BitcoinBlockHeight, OperatorSetError> {
        registrations
            .iter()
            .flat_map(|op| {
                [Some(op.activation_height()), op.deactivation_height()]
                    .into_iter()
                    .flatten()
            })
            .filter(|height| *height <= block_height)
            .max()
            .ok_or(OperatorSetError::EmptyMembership)
    }

    pub(super) fn current_members(&self) -> &BTreeSet<OperatorIdx> {
        &self
            .membership_history
            .last()
            .expect("initialized membership history")
            .members
    }

    pub(super) fn table_for(
        registrations: &OperatorSetSchedule,
        members: &BTreeSet<OperatorIdx>,
    ) -> Result<PublicOperatorTable, OperatorSetError> {
        if members.is_empty() {
            return Err(OperatorSetError::EmptyMembership);
        }
        let entries = members
            .iter()
            .map(|idx| {
                let op = registrations
                    .get(*idx)
                    .ok_or(OperatorSetError::UnknownOperator(*idx))?;
                Ok((op.index(), op.p2p_key().clone(), op.covenant_public_key()))
            })
            .collect::<Result<Vec<_>, OperatorSetError>>()?;
        PublicOperatorTable::from_entries(entries).ok_or(OperatorSetError::InvalidMembership)
    }
}
