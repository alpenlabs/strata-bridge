//! This FoundationDB layer is based on top of the standard FoundationDB
//! Directory layer.
//!
//! See:
//! - <https://apple.github.io/foundationdb/developer-guide.html#directories>
//! - <https://docs.rs/foundationdb/latest/foundationdb/directory/index.html>
//!
//! This is effectively the standard method to do keyspaces/subspaces in the
//! logical Unix-style hierarchical way. Each directory has an associated
//! subspace used to store its content. The directory layer maps each path to a
//! short prefix used for the corresponding subspace. In effect, directories
//! provide a level of indirection for access to subspaces. Directory operations
//! are transactional.
//!
//! The root directory name is configurable (defaulting to "strata-bridge-v1").
//! This allows multiple bridge deployments to share the same FDB cluster if
//! needed. Data of schema version 1 lives directly under the root; later
//! versions live in a `vN` directory beneath it (see
//! [`data_path`](crate::schema::data_path)).
//!
//! Within this directory, we have different subspaces for different purposes.
//! Generally, you can imagine these subspaces as similar to tables in a relational
//! database.
//!
//! Note that there is no automatic indexing in FoundationDB. If you want to
//! efficiently query data using fields other than a primary key, you will need
//! to create your own indexes. Since FDB is transactional, you can and SHOULD
//! update the index in the same transaction as the data itself - maintaining
//! consistency.
//!
//! Subspaces and directories should be mostly created once then reused as they
//! require database transactions to create or open.

use std::fmt::Display;

use foundationdb::{
    RetryableTransaction,
    directory::{Directory, DirectoryError, DirectoryLayer, DirectoryOutput, DirectorySubspace},
};

use crate::fdb::LAYER_ID;

/// Stores the key prefixes for different data types in the database.
#[derive(Debug)]
pub struct Directories {
    /// Root subspace for the database.
    pub root: DirectorySubspace,

    /// Subspace for storing Schnorr signatures.
    pub signatures: DirectorySubspace,

    /// Subspace for storing Deposit SM states, keyed by `DepositIdx`.
    pub deposits: DirectorySubspace,

    /// Subspace for storing Graph SM states, keyed by (`DepositIdx`, `OperatorIdx`).
    pub graphs: DirectorySubspace,

    /// Subspace for storing Stake SM states, keyed by signing set and owner.
    pub stakes: DirectorySubspace,

    /// Subspace for storing claim-funding reservations, keyed by covenant and graph.
    pub claim_funding_reservations: DirectorySubspace,

    /// Subspace for storing stake-funding reservations, keyed by signing set and owner.
    pub stake_funding_reservations: DirectorySubspace,

    /// Subspace for storing withdrawal-funding outpoints, keyed by `DepositIdx`.
    pub fulfillment_funds: DirectorySubspace,

    /// Subspace for the singleton membership state.
    pub operator_set: DirectorySubspace,

    /// Subspace for the singleton safe-harbour latch (frozen destination address).
    pub safe_harbour: DirectorySubspace,

    /// Subspace for the schema version record and migration markers. `None` for a database
    /// written before it existed.
    pub meta: Option<DirectorySubspace>,

    /// Subspaces the root lacks. Each is left at the root subspace.
    pub missing: Vec<SubSpaceId>,
}

impl Directories {
    pub(crate) async fn setup(
        txn: &RetryableTransaction,
        path: &[String],
    ) -> Result<Self, DirectoryError> {
        let dir = DirectoryLayer::default();
        let DirectoryOutput::DirectorySubspace(root) =
            dir.create_or_open(txn, path, None, Some(LAYER_ID)).await?
        else {
            panic!("should receive a root subspace")
        };

        let signatures = open_subdir(&root, txn, SubSpaceId::Signatures).await?;
        let deposits = open_subdir(&root, txn, SubSpaceId::Deposits).await?;
        let graphs = open_subdir(&root, txn, SubSpaceId::Graphs).await?;
        let stakes = open_subdir(&root, txn, SubSpaceId::Stakes).await?;
        let claim_funding_reservations =
            open_subdir(&root, txn, SubSpaceId::ClaimFundingReservations).await?;
        let stake_funding_reservations =
            open_subdir(&root, txn, SubSpaceId::StakeFundingReservations).await?;
        let withdrawal_funding_outpoints =
            open_subdir(&root, txn, SubSpaceId::FulfillmentFunds).await?;
        let operator_set = open_subdir(&root, txn, SubSpaceId::OperatorSet).await?;
        let safe_harbour = open_subdir(&root, txn, SubSpaceId::SafeHarbour).await?;
        let meta = open_subdir(&root, txn, SubSpaceId::Meta).await?;

        Ok(Self {
            root,
            signatures,
            deposits,
            graphs,
            stakes,
            claim_funding_reservations,
            stake_funding_reservations,
            fulfillment_funds: withdrawal_funding_outpoints,
            safe_harbour,
            operator_set,
            meta: Some(meta),
            missing: Vec::new(),
        })
    }

    /// Opens the existing root directory and its subspaces without creating anything. The meta
    /// subspace is optional, since databases written before it existed lack it.
    pub(crate) async fn open(
        txn: &RetryableTransaction,
        path: &[String],
    ) -> Result<Self, DirectoryError> {
        let dirs = Self::open_partial(txn, path).await?;
        if dirs.missing.is_empty() {
            Ok(dirs)
        } else {
            Err(DirectoryError::DirectoryDoesNotExists)
        }
    }

    /// Opens the existing root directory and whichever of its subspaces exist without creating
    /// anything. The meta subspace is optional, as in [`Self::open`].
    pub(crate) async fn open_partial(
        txn: &RetryableTransaction,
        path: &[String],
    ) -> Result<Self, DirectoryError> {
        let dir = DirectoryLayer::default();
        let DirectoryOutput::DirectorySubspace(root) = dir.open(txn, path, Some(LAYER_ID)).await?
        else {
            panic!("should receive a root subspace")
        };

        let mut missing = Vec::new();
        let mut open = async |id| match open_existing_subdir(&root, txn, id).await {
            Err(DirectoryError::DirectoryDoesNotExists) => {
                missing.push(id);
                Ok(root.clone())
            }
            opened => opened,
        };
        let mut dirs = Self {
            signatures: open(SubSpaceId::Signatures).await?,
            deposits: open(SubSpaceId::Deposits).await?,
            graphs: open(SubSpaceId::Graphs).await?,
            stakes: open(SubSpaceId::Stakes).await?,
            claim_funding_reservations: open(SubSpaceId::ClaimFundingReservations).await?,
            stake_funding_reservations: open(SubSpaceId::StakeFundingReservations).await?,
            fulfillment_funds: open(SubSpaceId::FulfillmentFunds).await?,
            operator_set: open(SubSpaceId::OperatorSet).await?,
            safe_harbour: open(SubSpaceId::SafeHarbour).await?,
            meta: if root.exists(txn, &[SubSpaceId::Meta.to_string()]).await? {
                Some(open_existing_subdir(&root, txn, SubSpaceId::Meta).await?)
            } else {
                None
            },
            root: root.clone(),
            missing: Vec::new(),
        };
        dirs.missing = missing;
        Ok(dirs)
    }

    /// Clears all data stored in the directories. Only available in test mode.
    #[cfg(test)]
    pub async fn clear(&self, txn: &RetryableTransaction) -> Result<bool, DirectoryError> {
        let dir = DirectoryLayer::default();
        dir.remove_if_exists(txn, self.root.get_path()).await
    }
}

/// Opens (or creates) a named subdirectory under `parent`, returning its
/// [`DirectorySubspace`].
async fn open_subdir(
    parent: &DirectorySubspace,
    txn: &RetryableTransaction,
    id: SubSpaceId,
) -> Result<DirectorySubspace, DirectoryError> {
    let DirectoryOutput::DirectorySubspace(sub) = parent
        .create_or_open(txn, &[id.to_string()], None, Some(LAYER_ID))
        .await?
    else {
        panic!("should receive a subspace for {id}")
    };
    Ok(sub)
}

/// Opens an existing named subdirectory under `parent` without creating it.
async fn open_existing_subdir(
    parent: &DirectorySubspace,
    txn: &RetryableTransaction,
    id: SubSpaceId,
) -> Result<DirectorySubspace, DirectoryError> {
    let DirectoryOutput::DirectorySubspace(sub) =
        parent.open(txn, &[id.to_string()], Some(LAYER_ID)).await?
    else {
        panic!("should receive a subspace for {id}")
    };
    Ok(sub)
}

/// Every subspace of a schema version's directory.
pub const SUBSPACES: [SubSpaceId; 10] = [
    SubSpaceId::Signatures,
    SubSpaceId::Deposits,
    SubSpaceId::Graphs,
    SubSpaceId::Stakes,
    SubSpaceId::ClaimFundingReservations,
    SubSpaceId::StakeFundingReservations,
    SubSpaceId::FulfillmentFunds,
    SubSpaceId::OperatorSet,
    SubSpaceId::SafeHarbour,
    SubSpaceId::Meta,
];

/// Identifiers for the different subspaces in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubSpaceId {
    /// Subspace for storing Schnorr signatures.
    Signatures,
    /// Subspace for storing Deposit SM states, keyed by `DepositIdx`.
    Deposits,
    /// Subspace for storing Graph SM states, keyed by (`DepositIdx`, `OperatorIdx`).
    Graphs,
    /// Subspace for storing Stake SM states, keyed by signing set and owner.
    Stakes,
    /// Subspace for storing claim-funding reservations, keyed by covenant and graph.
    ClaimFundingReservations,
    /// Subspace for storing stake-funding reservations, keyed by signing set and owner.
    StakeFundingReservations,
    /// Subspace for storing withdrawal-funding outpoints.
    FulfillmentFunds,
    /// Subspace for the singleton membership state.
    OperatorSet,
    /// Subspace for the singleton safe-harbour latch.
    SafeHarbour,
    /// Subspace for the schema version record and migration markers.
    Meta,
}

impl From<SubSpaceId> for &'static str {
    fn from(value: SubSpaceId) -> Self {
        match value {
            SubSpaceId::Signatures => "signatures",
            SubSpaceId::Deposits => "deposits",
            SubSpaceId::Graphs => "graphs",
            SubSpaceId::Stakes => "stakes",
            SubSpaceId::ClaimFundingReservations => "claim_funding_reservations",
            SubSpaceId::StakeFundingReservations => "stake_funding_reservations",
            SubSpaceId::FulfillmentFunds => "fulfillment_funds",
            SubSpaceId::OperatorSet => "operator_set",
            SubSpaceId::SafeHarbour => "safe_harbour",
            SubSpaceId::Meta => "meta",
        }
    }
}

impl Display for SubSpaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s: &'static str = (*self).into();
        write!(f, "{}", s)
    }
}
