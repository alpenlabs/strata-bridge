//! The wire format: how the crate's types are encoded.
//!
//! The structs here mirror the crate's types through `serde`'s remote derive. Every field that is
//! not a plain number or string names its encoding, and never uses its type's own `serde`
//! implementation:
//!
//! - a transaction ID is lowercase hex, in the byte order Bitcoin tools display;
//! - an amount is an integer number of satoshis;
//! - a destination is a BOSD descriptor as lowercase hex;
//! - a request ID is lowercase hex.
//!
//! The request and the answer are JSON objects of these types and reject unknown fields. Any change
//! to a name, an order or an encoding is a protocol change: bump
//! [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION) and upgrade both sides together. The tests hold
//! the exact bytes, so a change in a dependency fails there first.

use bitcoin::{Amount, Txid};
use bitcoin_bosd::Descriptor;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_with::{As, DisplayFromStr};

use crate::RequestId;

/// The encoding of [`crate::AssessmentRequest`].
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::AssessmentRequest", deny_unknown_fields)]
struct AssessmentRequest {
    #[serde(with = "Version")]
    version: crate::Version,
    #[serde(with = "Action")]
    action: crate::Action,
}

/// The encoding of [`crate::Version`]: the bare number.
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::Version")]
struct Version(u16);

/// The encoding of [`crate::Action`]: the request's fields, tagged with its `kind`.
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::Action", tag = "kind", rename_all = "snake_case")]
enum Action {
    DepositRequest(#[serde(with = "DepositRequest")] crate::DepositRequest),
    WithdrawalRequest(#[serde(with = "WithdrawalRequest")] crate::WithdrawalRequest),
}

/// The encoding of [`crate::DepositRequest`].
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::DepositRequest", deny_unknown_fields)]
struct DepositRequest {
    #[serde(with = "As::<DisplayFromStr>")]
    drt_txid: Txid,
    drt_vout: u32,
    #[serde(rename = "amount_sats", with = "bitcoin::amount::serde::as_sat")]
    amount: Amount,
}

/// The encoding of [`crate::WithdrawalRequest`].
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::WithdrawalRequest", deny_unknown_fields)]
struct WithdrawalRequest {
    deposit_idx: u32,
    assignee: u32,
    deadline: u64,
    #[serde(rename = "amount_sats", with = "bitcoin::amount::serde::as_sat")]
    amount: Amount,
    #[serde(rename = "operator_fee_sats", with = "bitcoin::amount::serde::as_sat")]
    operator_fee: Amount,
    #[serde(with = "As::<DisplayFromStr>")]
    destination: Descriptor,
}

/// The encoding of [`crate::Assessment`].
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::Assessment", deny_unknown_fields)]
struct Assessment {
    #[serde(with = "As::<DisplayFromStr>")]
    request_id: RequestId,
    #[serde(with = "Decision")]
    decision: crate::Decision,
    reason: String,
    assessed_at_ms: u64,
    expires_at_ms: u64,
}

/// The encoding of [`crate::Decision`].
#[derive(Serialize, Deserialize)]
#[serde(remote = "crate::Decision", rename_all = "snake_case")]
enum Decision {
    Proceed,
    Decline,
    Defer,
}

impl Serialize for crate::AssessmentRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AssessmentRequest::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for crate::AssessmentRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        AssessmentRequest::deserialize(deserializer)
    }
}

impl Serialize for crate::Assessment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Assessment::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for crate::Assessment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Assessment::deserialize(deserializer)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bitcoin::hashes::Hash;
    use serde::de::DeserializeOwned;
    use serde_json::Value;

    use super::{Amount, Descriptor, RequestId, Serialize, Txid};
    use crate::{DepositRequest, WithdrawalRequest};

    pub(crate) fn deposit() -> crate::AssessmentRequest {
        // Not symmetric, so that the byte order of the encoding shows.
        let mut txid = [0x11; 32];
        txid[0] = 0xaa;
        crate::AssessmentRequest::new(crate::Action::DepositRequest(DepositRequest {
            drt_txid: Txid::from_byte_array(txid),
            drt_vout: 0,
            amount: Amount::from_sat(1_000_000_000),
        }))
    }

    pub(crate) fn withdrawal() -> crate::AssessmentRequest {
        crate::AssessmentRequest::new(crate::Action::WithdrawalRequest(WithdrawalRequest {
            deposit_idx: 7,
            assignee: 1,
            deadline: 900,
            amount: Amount::from_sat(1_000_000_000),
            operator_fee: Amount::from_sat(10_000),
            destination: Descriptor::new_p2wpkh(&[0x33; 20]),
        }))
    }

    fn answer(decision: crate::Decision) -> crate::Assessment {
        crate::Assessment {
            request_id: RequestId::from_bytes([0xab; 32]),
            decision,
            reason: "clean".into(),
            assessed_at_ms: 1_000_000,
            expires_at_ms: 1_001_000,
        }
    }

    /// The exact bytes both sides exchange, with the request IDs they hash to. A change here is a
    /// protocol change, whether it comes from this crate or from a dependency.
    const DEPOSIT: &[u8] = br#"{"version":1,"action":{"kind":"deposit_request","drt_txid":"11111111111111111111111111111111111111111111111111111111111111aa","drt_vout":0,"amount_sats":1000000000}}"#;
    const DEPOSIT_ID: &str = "45760ea6967ec1e69db07b8e66791bf9691e34a653a04d5d538888124d67da4b";
    const WITHDRAWAL: &[u8] = br#"{"version":1,"action":{"kind":"withdrawal_request","deposit_idx":7,"assignee":1,"deadline":900,"amount_sats":1000000000,"operator_fee_sats":10000,"destination":"033333333333333333333333333333333333333333"}}"#;
    const WITHDRAWAL_ID: &str = "78db0c6c74af3e38addf389a356fd291163f9835932ffedb6fb190e427884161";
    const PROCEED: &[u8] = br#"{"request_id":"abababababababababababababababababababababababababababababababab","decision":"proceed","reason":"clean","assessed_at_ms":1000000,"expires_at_ms":1001000}"#;
    const DECLINE: &[u8] = br#"{"request_id":"abababababababababababababababababababababababababababababababab","decision":"decline","reason":"clean","assessed_at_ms":1000000,"expires_at_ms":1001000}"#;
    const DEFER: &[u8] = br#"{"request_id":"abababababababababababababababababababababababababababababababab","decision":"defer","reason":"clean","assessed_at_ms":1000000,"expires_at_ms":1001000}"#;

    #[track_caller]
    fn assert_encoding<T>(value: &T, bytes: &[u8])
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let encoded = serde_json::to_vec(value).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&encoded),
            String::from_utf8_lossy(bytes)
        );
        assert_eq!(serde_json::from_slice::<T>(bytes).unwrap(), *value);
    }

    #[test]
    fn requests_encode_to_and_decode_from_the_pinned_bytes() {
        for (request, bytes, id) in [
            (deposit(), DEPOSIT, DEPOSIT_ID),
            (withdrawal(), WITHDRAWAL, WITHDRAWAL_ID),
        ] {
            assert_encoding(&request, bytes);
            assert_eq!(request.id().to_string(), id);
        }
    }

    #[test]
    fn answers_encode_to_and_decode_from_the_pinned_bytes() {
        assert_encoding(&answer(crate::Decision::Proceed), PROCEED);
        assert_encoding(&answer(crate::Decision::Decline), DECLINE);
        assert_encoding(&answer(crate::Decision::Defer), DEFER);
    }

    /// Changing any single field, at the top level or inside the action, changes the ID.
    #[test]
    fn every_field_takes_part_in_the_id() {
        for request in [deposit(), withdrawal()] {
            let original = serde_json::to_value(&request).unwrap();
            let action_fields = original["action"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|key| *key != "kind")
                .map(|key| format!("/action/{key}"));
            for path in action_fields.chain(["/version".to_owned()]) {
                let mut changed = original.clone();
                let field = changed.pointer_mut(&path).unwrap();
                *field = match field {
                    Value::Number(n) => (n.as_u64().unwrap() + 1).into(),
                    // Another last digit keeps a hex string valid.
                    Value::String(s) => format!("{}0", &s[..s.len() - 1]).into(),
                    other => panic!("unexpected field type at {path}: {other}"),
                };
                let changed: crate::AssessmentRequest = serde_json::from_value(changed).unwrap();
                assert_ne!(changed.id(), request.id(), "{path} is not in the ID");
            }
        }
    }

    #[test]
    fn unknown_fields_are_rejected() {
        for (bytes, path) in [(DEPOSIT, ""), (DEPOSIT, "/action"), (WITHDRAWAL, "/action")] {
            let mut request: Value = serde_json::from_slice(bytes).unwrap();
            request.pointer_mut(path).unwrap()["extra"] = 1.into();
            assert!(serde_json::from_value::<crate::AssessmentRequest>(request).is_err());
        }
        let mut assessment: Value = serde_json::from_slice(PROCEED).unwrap();
        assessment["extra"] = 1.into();
        assert!(serde_json::from_value::<crate::Assessment>(assessment).is_err());
    }

    #[test]
    fn a_field_that_does_not_decode_is_rejected() {
        for (bytes, path) in [
            (DEPOSIT, "/action/drt_txid"),
            (WITHDRAWAL, "/action/destination"),
        ] {
            let mut request: Value = serde_json::from_slice(bytes).unwrap();
            *request.pointer_mut(path).unwrap() = "ff".into();
            assert!(serde_json::from_value::<crate::AssessmentRequest>(request).is_err());
        }
        let mut assessment: Value = serde_json::from_slice(PROCEED).unwrap();
        assessment["request_id"] = "ff".into();
        assert!(serde_json::from_value::<crate::Assessment>(assessment).is_err());
    }
}
