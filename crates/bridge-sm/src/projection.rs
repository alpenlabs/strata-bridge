//! The part of a value that every operator running the same protocol holds identically.

use serde::Serialize;

/// Selects the protocol-level part of a value.
///
/// Operators compare a digest of these projections after migrating their stored data, so a
/// projection leaves out whatever differs between honest operators: a node's own index in an
/// operator table, locally configured timeouts and proof pacing, and how far a state machine has
/// progressed.
///
/// The type that owns the fields decides which of them are protocol-level. An implementation
/// destructures its type without `..`, so a new field does not compile until it is placed on one
/// side.
pub trait ProtocolProjection {
    /// The protocol-level part, borrowing from the value where it can.
    type View<'a>: Serialize
    where
        Self: 'a;

    /// Returns the protocol-level part of `self`.
    fn protocol_projection(&self) -> Self::View<'_>;
}

/// The protocol-level part of a state machine: its context and configuration, without its state.
#[derive(Debug, Serialize)]
pub struct MachineProjection<Ctx, Cfg> {
    pub(crate) context: Ctx,
    pub(crate) cfg: Cfg,
}
