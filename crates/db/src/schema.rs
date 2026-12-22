//! Everything the bridge stores in FoundationDB, and the schema version it is stored at.
//!
//! Each table lives in its own subspace under the bridge's root directory. A change to how any
//! table encodes its keys or values changes the schema: bump [`SCHEMA_VERSION`] in the same
//! change and add the migration step from the previous version.

use std::fmt::{self, Display};

use foundationdb::directory::DirectorySubspace;
use strata_bridge_sm::projection::ProtocolProjection;

use crate::fdb::{
    dirs::{Directories, SubSpaceId},
    row_spec::{
        deposits::DepositStateRowSpec,
        funds::{
            ClaimFundingReservationRowSpec, StakeFundingReservationRowSpec,
            WithdrawalFundingRowSpec,
        },
        graphs::GraphStateRowSpec,
        kv::{KVRowSpec, PackableKey, SerializableValue},
        operator_set::OperatorSetRowSpec,
        safe_harbour::SafeHarbourRowSpec,
        signatures::SignatureRowSpec,
        stakes::StakeStateRowSpec,
    },
};

/// Version of the stored layout this build reads and writes.
///
/// v2: a deposit row's state gains `Registered` as its first variant and a reason on `Skipped`;
/// a graph row's `Created` state gains `awaiting_participation`.
///
/// v3: a graph row's state records the contest txid in `AllNackd`, `Acked` and `Slashed`, what
/// blocked the payout in the states that can be blocked, and the payout kind in `Withdrawn`.
pub const SCHEMA_VERSION: u32 = 3;

/// Directory path holding the data of schema `version` under the configured `root`.
///
/// Version 1 is the layout written before versioned directories existed, directly under the
/// root. Every other version lives in its own `vN` directory beneath the root, so a migration can
/// write it next to the data it copies.
pub fn data_path(root: &str, version: u32) -> Vec<String> {
    match version {
        1 => vec![root.to_string()],
        version => vec![root.to_string(), format!("v{version}")],
    }
}

/// How a table encodes its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// `postcard` encoding of a serde type. Positional: without a schema version bump, fields
    /// cannot be added, removed or reordered, and enum variants can only be appended.
    Postcard,
    /// Bitcoin consensus encoding in a fixed field order.
    Consensus,
    /// Fixed-size raw bytes.
    Raw,
}

impl Codec {
    /// Short lowercase name of the encoding.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postcard => "postcard",
            Self::Consensus => "consensus",
            Self::Raw => "raw",
        }
    }
}

impl Display for Codec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strict check of one stored row, given its full key and value bytes.
pub type RowCheck = fn(&Directories, &[u8], &[u8]) -> Result<(), RowError>;

/// Encodes the protocol-level part of one stored value, given its bytes.
pub type RowProjection = fn(&[u8]) -> Result<Vec<u8>, RowError>;

/// A table stored in its own subspace.
#[derive(Debug, Clone, Copy)]
pub struct Table {
    /// Subspace holding the table's rows.
    pub subspace: SubSpaceId,
    /// Encoding of the table's values.
    pub codec: Codec,
    /// Selects the table's subspace from the opened directories.
    pub dir: fn(&Directories) -> &DirectorySubspace,
    /// Checks one stored row with [`check_row`].
    pub check_row: RowCheck,
    /// Encodes the part of a stored value that every operator holds identically, or `None` for
    /// a table whose rows are local to each operator.
    pub protocol_projection: Option<RowProjection>,
}

/// Every table the bridge stores, in directory setup order.
pub const TABLES: [Table; 9] = [
    Table {
        subspace: SubSpaceId::Signatures,
        codec: Codec::Raw,
        dir: |dirs| &dirs.signatures,
        check_row: check_row::<SignatureRowSpec>,
        protocol_projection: None,
    },
    Table {
        subspace: SubSpaceId::Deposits,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.deposits,
        check_row: check_row::<DepositStateRowSpec>,
        protocol_projection: Some(project_row::<DepositStateRowSpec>),
    },
    Table {
        subspace: SubSpaceId::Graphs,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.graphs,
        check_row: check_row::<GraphStateRowSpec>,
        protocol_projection: Some(project_row::<GraphStateRowSpec>),
    },
    Table {
        subspace: SubSpaceId::Stakes,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.stakes,
        check_row: check_row::<StakeStateRowSpec>,
        protocol_projection: Some(project_row::<StakeStateRowSpec>),
    },
    Table {
        subspace: SubSpaceId::ClaimFundingReservations,
        codec: Codec::Consensus,
        dir: |dirs| &dirs.claim_funding_reservations,
        check_row: check_row::<ClaimFundingReservationRowSpec>,
        protocol_projection: None,
    },
    Table {
        subspace: SubSpaceId::StakeFundingReservations,
        codec: Codec::Consensus,
        dir: |dirs| &dirs.stake_funding_reservations,
        check_row: check_row::<StakeFundingReservationRowSpec>,
        protocol_projection: None,
    },
    Table {
        subspace: SubSpaceId::FulfillmentFunds,
        codec: Codec::Consensus,
        dir: |dirs| &dirs.fulfillment_funds,
        check_row: check_row::<WithdrawalFundingRowSpec>,
        protocol_projection: None,
    },
    Table {
        subspace: SubSpaceId::OperatorSet,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.operator_set,
        check_row: check_row::<OperatorSetRowSpec>,
        protocol_projection: Some(project_row::<OperatorSetRowSpec>),
    },
    Table {
        subspace: SubSpaceId::SafeHarbour,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.safe_harbour,
        check_row: check_row::<SafeHarbourRowSpec>,
        protocol_projection: Some(project_whole_row::<SafeHarbourRowSpec>),
    },
];

/// Why a stored row failed a strict check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowError {
    /// The key did not unpack.
    Key(String),
    /// The key unpacked but does not pack back to the stored bytes.
    KeyNotCanonical,
    /// The value did not decode.
    Value(String),
    /// The value decoded but does not encode back to the stored bytes, for example because of
    /// trailing bytes.
    ValueNotCanonical {
        /// Length of the stored value.
        stored_len: usize,
        /// Length of the value encoded again.
        reencoded_len: usize,
    },
    /// The value decoded but its protocol-level part did not encode.
    Projection(String),
}

impl Display for RowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(err) => write!(f, "key does not unpack: {err}"),
            Self::KeyNotCanonical => write!(f, "key does not pack back to the stored bytes"),
            Self::Value(err) => write!(f, "value does not decode: {err}"),
            Self::ValueNotCanonical {
                stored_len,
                reencoded_len,
            } => write!(
                f,
                "value does not encode back to the stored bytes ({stored_len} stored, \
                 {reencoded_len} re-encoded)"
            ),
            Self::Projection(err) => write!(f, "protocol-level part does not encode: {err}"),
        }
    }
}

/// Strictly checks one stored row of `RS`.
///
/// The key must unpack and pack back to the same bytes, and the value must decode and encode
/// back to the same bytes. Plain decoding is not enough: postcard ignores trailing bytes, so a
/// row written by a different layout can decode without error.
pub fn check_row<RS: KVRowSpec>(
    dirs: &Directories,
    key: &[u8],
    value: &[u8],
) -> Result<(), RowError> {
    let unpacked = RS::Key::unpack(dirs, key).map_err(|err| RowError::Key(format!("{err:?}")))?;
    let repacked = unpacked
        .pack(dirs)
        .map_err(|err| RowError::Key(format!("{err:?}")))?;
    if repacked.as_ref() != key {
        return Err(RowError::KeyNotCanonical);
    }
    decode_value_strict::<RS::Value>(value).map(|_| ())
}

/// Decodes a stored value and requires it to encode back to exactly the stored bytes.
pub fn decode_value_strict<V: SerializableValue>(bytes: &[u8]) -> Result<V, RowError> {
    let value = V::deserialize(bytes).map_err(|err| RowError::Value(format!("{err:?}")))?;
    let reencoded = value
        .serialize()
        .map_err(|err| RowError::Value(format!("does not encode again: {err:?}")))?;
    if reencoded.as_ref() != bytes {
        return Err(RowError::ValueNotCanonical {
            stored_len: bytes.len(),
            reencoded_len: reencoded.as_ref().len(),
        });
    }
    Ok(value)
}

/// Strictly decodes a stored value of `RS` and encodes its protocol-level part.
///
/// The value's type decides which of its fields are protocol-level; this decides the bytes.
pub fn project_row<RS>(value: &[u8]) -> Result<Vec<u8>, RowError>
where
    RS: KVRowSpec,
    RS::Value: ProtocolProjection,
{
    let decoded = decode_value_strict::<RS::Value>(value)?;
    postcard::to_allocvec(&decoded.protocol_projection())
        .map_err(|err| RowError::Projection(err.to_string()))
}

/// Strictly decodes a stored value of `RS` whose every byte is protocol-level, and returns it
/// as stored.
pub fn project_whole_row<RS: KVRowSpec>(value: &[u8]) -> Result<Vec<u8>, RowError> {
    decode_value_strict::<RS::Value>(value)?;
    Ok(value.to_vec())
}

#[cfg(test)]
mod tests {
    use bitcoin::{OutPoint, Txid, hashes::Hash};
    use bitcoin_bosd::Descriptor;
    use strata_asm_bridge_types::SafeHarborAddress;

    use super::*;
    use crate::fdb::row_spec::funds::WithdrawalFundingValue;

    /// Every data subspace the directories open must be registered exactly once. The meta
    /// subspace holds the version record itself and is not a table.
    #[test]
    fn every_subspace_is_registered_once() {
        let all = [
            SubSpaceId::Signatures,
            SubSpaceId::Deposits,
            SubSpaceId::Graphs,
            SubSpaceId::Stakes,
            SubSpaceId::ClaimFundingReservations,
            SubSpaceId::StakeFundingReservations,
            SubSpaceId::FulfillmentFunds,
            SubSpaceId::OperatorSet,
            SubSpaceId::SafeHarbour,
        ];
        for id in all {
            // Adding a subspace fails to compile here until it is listed above.
            match id {
                SubSpaceId::Signatures
                | SubSpaceId::Deposits
                | SubSpaceId::Graphs
                | SubSpaceId::Stakes
                | SubSpaceId::ClaimFundingReservations
                | SubSpaceId::StakeFundingReservations
                | SubSpaceId::FulfillmentFunds
                | SubSpaceId::OperatorSet
                | SubSpaceId::SafeHarbour => {}
                SubSpaceId::Meta => unreachable!("meta is not a table"),
            }
            let count = TABLES.iter().filter(|table| table.subspace == id).count();
            assert_eq!(count, 1, "{id} must be registered exactly once");
        }
        assert!(
            TABLES
                .iter()
                .all(|table| table.subspace != SubSpaceId::Meta)
        );
    }

    fn safe_harbour_address() -> SafeHarborAddress {
        let descriptor = Descriptor::new_p2tr(&[2u8; 32]).expect("valid x-only public key");
        SafeHarborAddress::try_from(descriptor).expect("p2tr accepted")
    }

    #[test]
    fn strict_decode_accepts_exact_postcard_bytes() {
        let address = safe_harbour_address();
        let bytes = address.serialize().expect("serialize");
        let decoded = decode_value_strict::<SafeHarborAddress>(&bytes).expect("exact bytes");
        assert_eq!(decoded, address);
    }

    #[test]
    fn strict_decode_rejects_trailing_postcard_bytes() {
        let mut bytes = safe_harbour_address().serialize().expect("serialize");
        // Plain postcard decoding ignores these.
        assert!(SafeHarborAddress::deserialize(&[bytes.as_slice(), &[0xff]].concat()).is_ok());
        bytes.push(0xff);
        assert_eq!(
            decode_value_strict::<SafeHarborAddress>(&bytes),
            Err(RowError::ValueNotCanonical {
                stored_len: bytes.len(),
                reencoded_len: bytes.len() - 1,
            })
        );
    }

    #[test]
    fn strict_decode_rejects_truncated_postcard_bytes() {
        let bytes = safe_harbour_address().serialize().expect("serialize");
        let result = decode_value_strict::<SafeHarborAddress>(&bytes[..bytes.len() - 1]);
        assert!(matches!(result, Err(RowError::Value(_))));
    }

    #[test]
    fn only_operator_local_tables_have_no_protocol_projection() {
        let local: Vec<_> = TABLES
            .iter()
            .filter(|table| table.protocol_projection.is_none())
            .map(|table| table.subspace)
            .collect();
        assert_eq!(
            local,
            [
                SubSpaceId::Signatures,
                SubSpaceId::ClaimFundingReservations,
                SubSpaceId::StakeFundingReservations,
                SubSpaceId::FulfillmentFunds,
            ]
        );
    }

    #[test]
    fn a_whole_row_projects_to_its_stored_bytes_once_strictly_decoded() {
        let mut bytes = safe_harbour_address().serialize().expect("serialize");
        assert_eq!(
            project_whole_row::<SafeHarbourRowSpec>(&bytes),
            Ok(bytes.clone())
        );

        bytes.push(0xff);
        assert!(matches!(
            project_whole_row::<SafeHarbourRowSpec>(&bytes),
            Err(RowError::ValueNotCanonical { .. })
        ));
    }

    #[test]
    fn strict_decode_accepts_consensus_rows() {
        let value = WithdrawalFundingValue(vec![OutPoint::new(Txid::all_zeros(), 3)]);
        let bytes = value.serialize().expect("serialize");
        assert!(decode_value_strict::<WithdrawalFundingValue>(&bytes).is_ok());
    }
}
