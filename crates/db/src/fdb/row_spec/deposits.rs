//! Row spec for Deposit SM states.

use std::convert::Infallible;

use foundationdb::tuple::PackError;
use strata_bridge_primitives::types::DepositIdx;
use strata_bridge_sm::deposit::{
    machine::DepositSM,
    state::{DepositState, SkipReason},
};

use super::kv::{KVRowSpec, PackableKey, SerializableValue};
use crate::fdb::dirs::Directories;

/// Key for a deposit state row: a single `DepositIdx`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositStateKey {
    /// Deposit index.
    pub deposit_idx: DepositIdx,
}

impl PackableKey for DepositStateKey {
    type PackingError = Infallible;
    type UnpackingError = PackError;
    type Packed = Vec<u8>;

    fn pack(&self, dirs: &Directories) -> Result<Self::Packed, Self::PackingError> {
        Ok(dirs.deposits.pack::<(u32,)>(&(self.deposit_idx,)))
    }

    fn unpack(dirs: &Directories, bytes: &[u8]) -> Result<Self, Self::UnpackingError> {
        let (deposit_idx,) = dirs.deposits.unpack::<(u32,)>(bytes)?;
        Ok(Self { deposit_idx })
    }
}

impl SerializableValue for DepositSM {
    type SerializeError = postcard::Error;
    type DeserializeError = postcard::Error;
    type Serialized = Vec<u8>;

    fn serialize(&self) -> Result<Self::Serialized, Self::SerializeError> {
        postcard::to_allocvec(self)
    }

    fn deserialize(bytes: &[u8]) -> Result<Self, Self::DeserializeError> {
        match postcard::from_bytes(bytes) {
            Err(postcard::Error::DeserializeUnexpectedEnd) => {
                // The shipped cap state was a unit variant at index 14, the last field in a
                // deposit row. Only that exact legacy payload is missing a reason.
                let ((context, cfg), state) = postcard::take_from_bytes(bytes)?;
                if state != [14] {
                    return Err(postcard::Error::DeserializeUnexpectedEnd);
                }
                Ok(DepositSM {
                    context,
                    cfg,
                    state: DepositState::Skipped(SkipReason::DepositCap),
                })
            }
            result => result,
        }
    }
}

/// ZST for the deposit state row spec.
#[derive(Debug)]
pub struct DepositStateRowSpec;

impl KVRowSpec for DepositStateRowSpec {
    type Key = DepositStateKey;
    type Value = DepositSM;
}
