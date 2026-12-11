//! The digest of migrated protocol-level rows.

use bitcoin::{OutPoint, Txid, hashes::Hash};
use bitcoin_bosd::Descriptor;
use strata_asm_bridge_types::SafeHarborAddress;
use strata_bridge_db::fdb::{
    dirs::SubSpaceId,
    row_spec::{funds::WithdrawalFundingValue, kv::SerializableValue},
};

use crate::migrations::digest::digest_rows;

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
