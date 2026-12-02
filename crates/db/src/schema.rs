//! Everything the bridge stores in FoundationDB, and the schema version it is stored at.
//!
//! Each table lives in its own subspace under the bridge's root directory. A change to how any
//! table encodes its keys or values changes the schema: bump [`SCHEMA_VERSION`] in the same
//! change and add the migration step from the previous version.

use std::fmt::{self, Display};

use foundationdb::directory::DirectorySubspace;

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
pub const SCHEMA_VERSION: u32 = 2;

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
    /// `postcard` encoding of a serde type. Positional: fields cannot be added, removed or
    /// reordered, and enum variants can only be appended.
    Postcard,
    /// Bitcoin consensus encoding in a fixed field order.
    Consensus,
    /// Fixed-size raw bytes.
    Raw,
}

/// Strict check of one stored row, given its full key and value bytes.
pub type RowCheck = fn(&Directories, &[u8], &[u8]) -> Result<(), RowError>;

/// Strict check of one stored value, given its bytes.
pub type ValueCheck = fn(&[u8]) -> Result<(), RowError>;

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
    /// Checks one stored value on its own with [`check_value`].
    pub check_value: ValueCheck,
}

/// Every table the bridge stores, in directory setup order.
pub const TABLES: [Table; 9] = [
    Table {
        subspace: SubSpaceId::Signatures,
        codec: Codec::Raw,
        dir: |dirs| &dirs.signatures,
        check_row: check_row::<SignatureRowSpec>,
        check_value: check_value::<SignatureRowSpec>,
    },
    Table {
        subspace: SubSpaceId::Deposits,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.deposits,
        check_row: check_row::<DepositStateRowSpec>,
        check_value: check_value::<DepositStateRowSpec>,
    },
    Table {
        subspace: SubSpaceId::Graphs,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.graphs,
        check_row: check_row::<GraphStateRowSpec>,
        check_value: check_value::<GraphStateRowSpec>,
    },
    Table {
        subspace: SubSpaceId::Stakes,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.stakes,
        check_row: check_row::<StakeStateRowSpec>,
        check_value: check_value::<StakeStateRowSpec>,
    },
    Table {
        subspace: SubSpaceId::ClaimFundingReservations,
        codec: Codec::Consensus,
        dir: |dirs| &dirs.claim_funding_reservations,
        check_row: check_row::<ClaimFundingReservationRowSpec>,
        check_value: check_value::<ClaimFundingReservationRowSpec>,
    },
    Table {
        subspace: SubSpaceId::StakeFundingReservations,
        codec: Codec::Consensus,
        dir: |dirs| &dirs.stake_funding_reservations,
        check_row: check_row::<StakeFundingReservationRowSpec>,
        check_value: check_value::<StakeFundingReservationRowSpec>,
    },
    Table {
        subspace: SubSpaceId::FulfillmentFunds,
        codec: Codec::Consensus,
        dir: |dirs| &dirs.fulfillment_funds,
        check_row: check_row::<WithdrawalFundingRowSpec>,
        check_value: check_value::<WithdrawalFundingRowSpec>,
    },
    Table {
        subspace: SubSpaceId::OperatorSet,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.operator_set,
        check_row: check_row::<OperatorSetRowSpec>,
        check_value: check_value::<OperatorSetRowSpec>,
    },
    Table {
        subspace: SubSpaceId::SafeHarbour,
        codec: Codec::Postcard,
        dir: |dirs| &dirs.safe_harbour,
        check_row: check_row::<SafeHarbourRowSpec>,
        check_value: check_value::<SafeHarbourRowSpec>,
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

/// Strictly checks one stored value of `RS` with [`decode_value_strict`].
pub fn check_value<RS: KVRowSpec>(value: &[u8]) -> Result<(), RowError> {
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
    fn strict_decode_accepts_consensus_rows() {
        let value = WithdrawalFundingValue(vec![OutPoint::new(Txid::all_zeros(), 3)]);
        let bytes = value.serialize().expect("serialize");
        assert!(decode_value_strict::<WithdrawalFundingValue>(&bytes).is_ok());
    }

    /// Directory of the golden rows recorded for `version`.
    fn golden_dir(version: u32) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("golden")
            .join(format!("v{version}"))
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        let hex = hex.trim();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("golden rows are hex"))
            .collect()
    }

    /// Every golden row recorded at [`SCHEMA_VERSION`] must still decode strictly. A failure means
    /// the stored encoding changed: bump [`SCHEMA_VERSION`], add a migration step from the
    /// previous version and record the new version's golden rows. Never re-record a released
    /// version's rows to make this pass.
    #[test]
    fn golden_rows_decode_strictly_at_this_schema() {
        let dir = golden_dir(SCHEMA_VERSION);
        for table in TABLES {
            let name: &str = table.subspace.into();
            let table_dir = dir.join(name);
            let mut rows: Vec<_> = std::fs::read_dir(&table_dir)
                .unwrap_or_else(|_| panic!("no golden rows for {name} at v{SCHEMA_VERSION}"))
                .map(|entry| entry.unwrap().path())
                .collect();
            rows.sort();
            assert!(!rows.is_empty(), "no golden rows for {name}");
            for path in rows {
                let bytes = decode_hex(&std::fs::read_to_string(&path).unwrap());
                if let Err(err) = (table.check_value)(&bytes) {
                    panic!(
                        "golden row {} no longer decodes at schema v{SCHEMA_VERSION}: {err}",
                        path.display()
                    );
                }
            }
        }
    }

    /// Writes a golden row unless it was already recorded.
    fn record(table: SubSpaceId, name: &str, bytes: &[u8]) {
        let table: &str = table.into();
        let dir = golden_dir(SCHEMA_VERSION).join(table);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.hex"));
        if !path.exists() {
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            std::fs::write(path, hex + "\n").unwrap();
        }
    }

    /// Records the rows of the tables this crate owns. State machine rows are recorded by the
    /// bridge-sm crate, which has their builders.
    #[test]
    #[ignore = "records golden rows; run explicitly when a schema version is added"]
    fn record_golden_db_rows() {
        use bitcoin::{
            Amount, ScriptBuf, Transaction, TxIn, TxOut, absolute::LockTime, transaction::Version,
        };
        use secp256k1::schnorr::Signature;

        use crate::{
            fdb::row_spec::funds::{ClaimFundingReservationValue, StakeFundingReservationValue},
            types::{ClaimFundingReservation, StakeFundingReservation},
        };

        let outpoint = OutPoint::new(Txid::all_zeros(), 1);
        let txout = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, 0x02]),
        };
        let unsigned_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                ..Default::default()
            }],
            output: vec![txout.clone()],
        };

        record(
            SubSpaceId::SafeHarbour,
            "p2tr",
            &safe_harbour_address().serialize().unwrap(),
        );
        record(
            SubSpaceId::Signatures,
            "schnorr",
            &Signature::from_slice(&[7u8; 64]).unwrap().serialize(),
        );
        record(
            SubSpaceId::ClaimFundingReservations,
            "reservation",
            &ClaimFundingReservationValue(ClaimFundingReservation {
                outpoint,
                txout: txout.clone(),
            })
            .serialize()
            .unwrap(),
        );
        record(
            SubSpaceId::StakeFundingReservations,
            "reservation",
            &StakeFundingReservationValue(StakeFundingReservation {
                unsigned_tx,
                prevouts: vec![txout],
                stake_output_vout: 0,
            })
            .serialize()
            .unwrap(),
        );
        record(
            SubSpaceId::FulfillmentFunds,
            "two_outpoints",
            &WithdrawalFundingValue(vec![outpoint, OutPoint::new(Txid::all_zeros(), 2)])
                .serialize()
                .unwrap(),
        );
    }
}
