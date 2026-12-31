//! The question the bridge asks: one [`Action`], wrapped in an [`AssessmentRequest`].

use std::{fmt, str::FromStr};

use bitcoin::{Amount, Txid};
use bitcoin_bosd::Descriptor;
use strata_bridge_primitives::types::{BitcoinBlockHeight, DepositIdx, OperatorIdx};

/// A version of the screening protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u16);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Current protocol version. A service must refuse a request with any other version.
pub const PROTOCOL_VERSION: Version = Version(1);

/// A deposit request this node may take part in: build the deposit's graphs and sign. Asked once
/// the request is registered, before anything is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositRequest {
    /// The deposit request transaction (DRT).
    pub drt_txid: Txid,
    /// The DRT output the deposit spends.
    pub drt_vout: u32,
    /// The amount the deposit locks in the bridge.
    pub amount: Amount,
}

/// A withdrawal request that ASM assigned to this node to pay: fund, sign and publish the payment
/// to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalRequest {
    /// The deposit whose withdrawal is being paid; the key of ASM's assignment entry.
    pub deposit_idx: DepositIdx,
    /// The operator ASM assigned the withdrawal to: this node.
    pub assignee: OperatorIdx,
    /// The Bitcoin height by which the assignee must pay.
    pub deadline: BitcoinBlockHeight,
    /// The deposit amount, before the operator fee.
    pub amount: Amount,
    /// The operator fee; the user receives `amount - operator_fee`.
    pub operator_fee: Amount,
    /// Where the payment goes.
    pub destination: Descriptor,
}

/// What the node is about to do, which waits for the decision.
///
/// Every field is fixed for the request: if any changes, it is a different request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Take part in a deposit.
    DepositRequest(DepositRequest),
    /// Pay a withdrawal.
    WithdrawalRequest(WithdrawalRequest),
}

/// One question to the screening service. The [`wire`](crate::wire) module defines its encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssessmentRequest {
    /// The protocol version; [`PROTOCOL_VERSION`] for requests built with [`Self::new`].
    pub version: Version,
    /// What the node is about to do.
    pub action: Action,
}

impl AssessmentRequest {
    /// Builds a request with the current [`PROTOCOL_VERSION`].
    pub const fn new(action: Action) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            action,
        }
    }

    /// The request's identity: the blake3 hash of its wire encoding.
    ///
    /// Every field takes part, so no two different requests share an ID. Changing the encoding
    /// changes every ID, and is a protocol change.
    pub fn id(&self) -> RequestId {
        let bytes = serde_json::to_vec(self).expect("a wire request holds only JSON-safe fields");
        RequestId::from_bytes(blake3::hash(&bytes).into())
    }
}

/// The identity of an [`AssessmentRequest`]: a hash of its content, displayed as lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId([u8; 32]);

impl RequestId {
    /// Wraps the raw hash.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw hash.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({self})")
    }
}

impl FromStr for RequestId {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(s, &mut bytes)?;
        Ok(Self(bytes))
    }
}
