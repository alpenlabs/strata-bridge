//! Schema v1 to v2: deposit and graph states gain monitoring fields, filled as absent since v1
//! rows hold nothing to derive them from. Every other byte is copied unchanged.

mod deposit;
mod graph;

use std::sync::Arc;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use strata_bridge_db::fdb::{dirs::SubSpaceId, row_spec::kv::SerializableValue};
use strata_bridge_sm::{
    deposit::{config::DepositSMCfg, context::DepositSMCtx, machine::DepositSM},
    graph::{config::GraphSMCfg, context::GraphSMCtx, machine::GraphSM},
};

use crate::step::{MigratedRow, Step, StepError};

/// Converts schema v1 rows to schema v2.
#[derive(Debug, Clone, Copy)]
pub(crate) struct V1ToV2;

impl Step for V1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }

    fn migrate_row(
        &self,
        table: SubSpaceId,
        key: &[u8],
        value: &[u8],
    ) -> Result<MigratedRow, StepError> {
        let value = match table {
            SubSpaceId::Deposits => convert::<StoredDepositSM, DepositSM>(value)?,
            SubSpaceId::Graphs => convert::<StoredGraphSM, GraphSM>(value)?,
            _ => value.to_vec(),
        };
        Ok(Some((key.to_vec(), value)))
    }
}

/// A state machine row at schema v1: only the state's layout differs from v2.
#[derive(Debug, Serialize, Deserialize)]
struct StoredSM<Ctx, Cfg, State> {
    context: Ctx,
    cfg: Arc<Cfg>,
    state: State,
}

type StoredDepositSM = StoredSM<DepositSMCtx, DepositSMCfg, deposit::DepositState>;
type StoredGraphSM = StoredSM<GraphSMCtx, GraphSMCfg, graph::GraphState>;

impl From<StoredDepositSM> for DepositSM {
    fn from(sm: StoredDepositSM) -> Self {
        Self {
            context: sm.context,
            cfg: sm.cfg,
            state: sm.state.into(),
        }
    }
}

impl From<StoredGraphSM> for GraphSM {
    fn from(sm: StoredGraphSM) -> Self {
        Self {
            context: sm.context,
            cfg: sm.cfg,
            state: sm.state.into(),
        }
    }
}

/// Decodes a v1 value strictly (it must encode back to the stored bytes) and encodes its
/// conversion.
fn convert<Old, New>(bytes: &[u8]) -> Result<Vec<u8>, StepError>
where
    Old: Serialize + DeserializeOwned + Into<New>,
    New: SerializableValue,
{
    let old: Old = postcard::from_bytes(bytes)
        .map_err(|err| StepError(format!("does not decode at schema v1: {err}")))?;
    if postcard::to_allocvec(&old).ok().as_deref() != Some(bytes) {
        return Err(StepError(
            "does not encode back to the stored bytes at schema v1".to_string(),
        ));
    }
    let new: New = old.into();
    new.serialize()
        .map(|bytes| bytes.as_ref().to_vec())
        .map_err(|err| StepError(format!("does not encode at schema v2: {err:?}")))
}

#[cfg(test)]
mod tests;
