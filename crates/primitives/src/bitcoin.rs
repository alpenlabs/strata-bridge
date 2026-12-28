//! Bitcoin primitives.

use arbitrary::{Arbitrary, Unstructured};
use bitcoin::{
    self, address::NetworkUnchecked, hashes::Hash, Address, BlockHash, Network, OutPoint,
    ScriptHash, Txid,
};
use serde::{de, Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// A wrapper around the [`bitcoin::Address<NetworkChecked>`] type.
///
/// This is created in order to couple addresses with the corresponding network and to preserve that
/// information across serialization/deserialization.
// TODO: <https://alpenlabs.atlassian.net/browse/STR-2700>
// Finish or clarify `arbitrary::Arbitrary` support for this type.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct BitcoinAddress {
    /// The [`bitcoin::Network`] that this address is valid in.
    network: Network,

    /// The actual [`Address`] that this type wraps.
    address: Address,
}

impl<'a> Arbitrary<'a> for BitcoinAddress {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // Generate an arbitrary `Network`
        let network = *u
            .choose(&[
                Network::Bitcoin,
                Network::Testnet,
                Network::Regtest,
                Network::Signet,
            ])
            .map_err(|_| arbitrary::Error::NotEnoughData)?;

        // Generate an arbitrary `Address`
        // Create a random hash to use for the address payload
        let hash: [u8; 20] = u.arbitrary()?;
        let address = match network {
            Network::Bitcoin | Network::Testnet | Network::Signet | Network::Regtest => {
                // TODO: <https://alpenlabs.atlassian.net/browse/STR-2701>
                // Support additional address types here.
                Address::p2sh_from_hash(
                    ScriptHash::from_slice(&hash).expect("must have right number of bytes"),
                    network,
                )
            }
            new_network => unimplemented!("{new_network} not supported"),
        };

        Ok(Self { network, address })
    }
}

impl BitcoinAddress {
    /// Parses a bitcoin address from a string and network.
    pub fn parse(address_str: &str, network: Network) -> anyhow::Result<Self> {
        let address = address_str.parse::<Address<NetworkUnchecked>>()?;

        let checked_address = address.require_network(network)?;

        Ok(Self {
            network,
            address: checked_address,
        })
    }
}

impl BitcoinAddress {
    /// Returns the address.
    pub const fn address(&self) -> &Address {
        &self.address
    }

    /// Returns the network.
    pub const fn network(&self) -> &Network {
        &self.network
    }
}

impl<'de> Deserialize<'de> for BitcoinAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct BitcoinAddressShim {
            network: Network,
            address: String,
        }

        let shim = BitcoinAddressShim::deserialize(deserializer)?;
        let address = shim
            .address
            .parse::<Address<NetworkUnchecked>>()
            .map_err(|_| de::Error::custom("invalid bitcoin address"))?
            .require_network(shim.network)
            .map_err(|_| de::Error::custom("address invalid for given network"))?;

        Ok(BitcoinAddress {
            network: shim.network,
            address,
        })
    }
}

/// One entry of a `gettxspendingprevout` answer: an outpoint, and the transaction that spends it
/// where the node knows one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PrevoutSpend {
    txid: Txid,

    vout: u32,

    /// Absent when nothing spends the outpoint.
    #[serde(rename = "spendingtxid")]
    spending_txid: Option<Txid>,

    /// The block that holds the spender. A node reports one only when it indexes the spenders of
    /// confirmed outputs.
    #[serde(rename = "blockhash")]
    block_hash: Option<BlockHash>,
}

impl PrevoutSpend {
    /// The outpoint that the entry is about.
    pub const fn outpoint(&self) -> OutPoint {
        OutPoint {
            txid: self.txid,
            vout: self.vout,
        }
    }

    /// The mempool transaction that spends the outpoint, if any. A spender that a block holds is
    /// not in the mempool and reads as `None`.
    pub const fn mempool_spender(&self) -> Option<Txid> {
        match self.block_hash {
            Some(_) => None,
            None => self.spending_txid,
        }
    }
}

/// A `gettxspendingprevout` answer whose entries do not line up with the outpoints asked about.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MisalignedPrevoutSpends {
    /// The answer holds another number of entries than the request held outpoints.
    #[error("the node answered about {got} outpoints, of {asked} asked about")]
    Length {
        /// Outpoints in the request.
        asked: usize,
        /// Entries in the answer.
        got: usize,
    },

    /// An entry is about another outpoint than the one at its place in the request.
    #[error("entry {index} of the answer is about {got}, not about {asked}")]
    Outpoint {
        /// The place of the entry in the answer.
        index: usize,
        /// The outpoint at that place in the request.
        asked: OutPoint,
        /// The outpoint that the entry is about.
        got: OutPoint,
    },
}

/// The mempool spender that each entry of `answer` names, or `None` where the entry names none.
///
/// Entry `i` must be about outpoint `i` of `outpoints`.
pub fn mempool_spenders_of(
    outpoints: &[OutPoint],
    answer: &[PrevoutSpend],
) -> Result<Vec<Option<Txid>>, MisalignedPrevoutSpends> {
    if answer.len() != outpoints.len() {
        return Err(MisalignedPrevoutSpends::Length {
            asked: outpoints.len(),
            got: answer.len(),
        });
    }
    outpoints
        .iter()
        .zip(answer)
        .enumerate()
        .map(|(index, (asked, entry))| {
            if entry.outpoint() != *asked {
                return Err(MisalignedPrevoutSpends::Outpoint {
                    index,
                    asked: *asked,
                    got: entry.outpoint(),
                });
            }
            Ok(entry.mempool_spender())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn outpoint(n: u8) -> OutPoint {
        OutPoint::new(Txid::from_byte_array([n; 32]), u32::from(n))
    }

    fn spender(n: u8) -> Txid {
        Txid::from_byte_array([0xa0 | n; 32])
    }

    /// An answer entry about `outpoint`, as the node writes it.
    fn entry_json(outpoint: OutPoint, spender: Option<Txid>) -> Value {
        let mut entry = json!({ "txid": outpoint.txid.to_string(), "vout": outpoint.vout });
        if let Some(spender) = spender {
            entry["spendingtxid"] = spender.to_string().into();
        }
        entry
    }

    fn parsed(entry: Value) -> PrevoutSpend {
        serde_json::from_value(entry).expect("a well-formed entry")
    }

    #[test]
    fn an_entry_names_the_spender_of_its_outpoint_or_none() {
        let got = mempool_spenders_of(
            &[outpoint(1), outpoint(2)],
            &[
                parsed(entry_json(outpoint(1), Some(spender(1)))),
                parsed(entry_json(outpoint(2), None)),
            ],
        );
        assert_eq!(
            got,
            Ok(vec![Some(spender(1)), None]),
            "an entry without a spending txid is an outpoint that the mempool does not spend"
        );
    }

    #[test]
    fn an_entry_whose_spender_a_block_holds_names_no_mempool_spender() {
        let mut confirmed = entry_json(outpoint(1), Some(spender(1)));
        confirmed["blockhash"] = BlockHash::all_zeros().to_string().into();
        let got = mempool_spenders_of(&[outpoint(1)], &[parsed(confirmed)]);
        assert_eq!(
            got,
            Ok(vec![None]),
            "a spender that the node reports in a block is not in its mempool"
        );
    }

    #[test]
    fn an_entry_with_fields_beyond_the_spender_still_parses() {
        let mut entry = entry_json(outpoint(1), Some(spender(1)));
        entry["spendingtx"] = "00".into();
        assert_eq!(
            parsed(entry).mempool_spender(),
            Some(spender(1)),
            "a field that the entry does not read must not fail the parse"
        );
    }

    #[test]
    fn an_answer_of_another_length_is_misaligned() {
        let got = mempool_spenders_of(
            &[outpoint(1), outpoint(2)],
            &[parsed(entry_json(outpoint(1), None))],
        );
        assert_eq!(
            got,
            Err(MisalignedPrevoutSpends::Length { asked: 2, got: 1 }),
            "a missing entry is not an unspent outpoint"
        );
    }

    #[test]
    fn an_entry_about_another_outpoint_is_misaligned() {
        let got = mempool_spenders_of(
            &[outpoint(1)],
            &[parsed(entry_json(outpoint(2), Some(spender(1))))],
        );
        assert_eq!(
            got,
            Err(MisalignedPrevoutSpends::Outpoint {
                index: 0,
                asked: outpoint(1),
                got: outpoint(2),
            }),
            "a spender is not taken for an outpoint that the entry does not name"
        );
    }

    #[test]
    fn an_entry_with_a_malformed_spender_does_not_parse() {
        let mut malformed = entry_json(outpoint(1), None);
        malformed["spendingtxid"] = "not a txid".into();
        assert!(
            serde_json::from_value::<PrevoutSpend>(malformed).is_err(),
            "a spender that does not parse is not an unspent outpoint"
        );
    }
}
