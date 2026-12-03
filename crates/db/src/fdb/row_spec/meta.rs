//! Row specs for the schema version record and migration markers in the meta subspace.

use foundationdb::tuple::PackError;
use serde::{Deserialize, Serialize};

use super::kv::{KVRowSpec, PackableKey, SerializableValue};
use crate::fdb::dirs::Directories;

/// Key of one meta record. Each record is a singleton.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaKey {
    /// The [`SchemaRecord`].
    Schema,
    /// The [`Fence`].
    Fence,
    /// The [`FirstOpen`].
    FirstOpen,
}

impl MetaKey {
    const fn tag(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::Fence => "fence",
            Self::FirstOpen => "first_open",
        }
    }
}

/// Packing a meta key failed because the database has no meta subspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoMetaSubspace;

impl PackableKey for MetaKey {
    type PackingError = NoMetaSubspace;
    type UnpackingError = PackError;
    type Packed = Vec<u8>;

    fn pack(&self, dirs: &Directories) -> Result<Self::Packed, Self::PackingError> {
        let meta = dirs.meta.as_ref().ok_or(NoMetaSubspace)?;
        Ok(meta.pack(&(self.tag(),)))
    }

    fn unpack(dirs: &Directories, bytes: &[u8]) -> Result<Self, Self::UnpackingError> {
        let meta = dirs
            .meta
            .as_ref()
            .ok_or_else(|| PackError::Message("no meta subspace".into()))?;
        let (tag,) = meta.unpack::<(String,)>(bytes)?;
        [Self::Schema, Self::Fence, Self::FirstOpen]
            .into_iter()
            .find(|key| key.tag() == tag)
            .ok_or_else(|| PackError::Message(format!("unknown meta record {tag}").into()))
    }
}

/// The schema version the stored data is at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaRecord {
    /// Schema version of every row in this directory.
    pub version: u32,
    /// Version the data was migrated from, or `None` if it was written at `version`.
    pub migrated_from: Option<u32>,
    /// Tool and release that wrote this record.
    pub written_by: String,
}

/// Marks the directory as sealed: a migration has copied it forward, and no node may write to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fence {
    /// Schema version the data was copied to.
    pub target_version: u32,
    /// Tool and release that sealed it.
    pub sealed_by: String,
}

/// The first time a node opened this directory. After that, rolling back to the data a
/// migration started from is no longer safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstOpen {
    /// Node release that opened it.
    pub opened_by: String,
    /// Seconds since the Unix epoch.
    pub unix_secs: u64,
}

macro_rules! postcard_meta_value {
    ($ty:ty, $spec:ident, $doc:literal) => {
        impl SerializableValue for $ty {
            type SerializeError = postcard::Error;
            type DeserializeError = postcard::Error;
            type Serialized = Vec<u8>;

            fn serialize(&self) -> Result<Self::Serialized, Self::SerializeError> {
                postcard::to_allocvec(self)
            }

            fn deserialize(bytes: &[u8]) -> Result<Self, Self::DeserializeError> {
                postcard::from_bytes(bytes)
            }
        }

        #[doc = $doc]
        #[derive(Debug)]
        pub struct $spec;

        impl KVRowSpec for $spec {
            type Key = MetaKey;
            type Value = $ty;
        }
    };
}

postcard_meta_value!(
    SchemaRecord,
    SchemaRecordRowSpec,
    "Row spec for the [`SchemaRecord`]."
);
postcard_meta_value!(Fence, FenceRowSpec, "Row spec for the [`Fence`].");
postcard_meta_value!(
    FirstOpen,
    FirstOpenRowSpec,
    "Row spec for the [`FirstOpen`]."
);
