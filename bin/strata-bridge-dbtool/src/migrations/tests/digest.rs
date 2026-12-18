//! The digest of migrated protocol-level rows.

use bitcoin::{
    OutPoint, Txid,
    hashes::Hash,
    hex::FromHex,
    secp256k1::{PublicKey, SECP256K1, SecretKey},
};
use bitcoin_bosd::Descriptor;
use strata_asm_bridge_types::SafeHarborAddress;
use strata_bridge_db::fdb::{
    dirs::SubSpaceId,
    row_spec::{funds::WithdrawalFundingValue, kv::SerializableValue},
};
use strata_bridge_primitives::{
    operator_set_schedule::{OperatorSetSchedule, ScheduledOperator},
    types::P2POperatorPubKey,
};
use strata_bridge_sm::operator_set::OperatorSetSM;

use crate::migrations::digest::{digest_height, digest_rows};

type Row = (SubSpaceId, Vec<u8>, Vec<u8>);

/// A row every operator holds identically.
fn safe_harbour_row(key: &[u8]) -> Row {
    let descriptor = Descriptor::new_p2tr(&[2u8; 32]).expect("valid x-only public key");
    let address = SafeHarborAddress::try_from(descriptor).expect("p2tr accepted");
    let value = SerializableValue::serialize(&address).expect("serialize");
    (SubSpaceId::SafeHarbour, key.to_vec(), value)
}

/// A row of each operator's own wallet.
fn funding_row(vout: u32) -> Row {
    let value = WithdrawalFundingValue(vec![OutPoint::new(Txid::all_zeros(), vout)]);
    let value = value.serialize().expect("serialize");
    (
        SubSpaceId::FulfillmentFunds,
        vout.to_be_bytes().to_vec(),
        value,
    )
}

#[test]
fn digest_covers_protocol_rows_and_leaves_out_local_ones() {
    let protocol = digest_rows(&[safe_harbour_row(&[])]).unwrap();
    assert_ne!(protocol, digest_rows(&[]).unwrap());
    assert_ne!(protocol, digest_rows(&[safe_harbour_row(&[1])]).unwrap());

    let with_local = [funding_row(1), safe_harbour_row(&[]), funding_row(0)];
    assert_eq!(protocol, digest_rows(&with_local).unwrap());
}

#[test]
fn digest_rejects_a_row_that_does_not_decode_strictly() {
    let (table, key, mut value) = safe_harbour_row(&[]);
    value.push(0xff);
    assert!(digest_rows(&[(table, key, value)]).is_err());
}

/// The operator set of a single operator, initialized at `height`.
fn operator_set_row(height: u64) -> Row {
    let secret = SecretKey::from_slice(&[1; 32]).expect("valid secret key");
    let key = PublicKey::from_secret_key(SECP256K1, &secret)
        .x_only_public_key()
        .0;
    let operator = ScheduledOperator::new(
        0,
        key,
        P2POperatorPubKey::from(
            Vec::from_hex("0de7729dcbeb5069136ee4bff1c4f2fd822fe8fbc9b518df434d4f0c6312d8f5")
                .expect("valid hex"),
        ),
        Descriptor::new_p2tr(&key.serialize()).expect("valid x-only public key"),
        height,
        None,
    )
    .expect("valid registration");
    let schedule = OperatorSetSchedule::new(vec![operator]).expect("valid schedule");
    let operator_set = OperatorSetSM::new(height, schedule, vec![]).expect("valid operator set");
    let value = operator_set.serialize().expect("serialize");
    (SubSpaceId::OperatorSet, vec![], value)
}

#[test]
fn digest_height_is_the_operator_sets_processed_height() {
    let rows = [funding_row(0), operator_set_row(100), safe_harbour_row(&[])];
    assert_eq!(digest_height(&rows).unwrap(), Some(100));
    assert_eq!(digest_height(&[safe_harbour_row(&[])]).unwrap(), None);
}
