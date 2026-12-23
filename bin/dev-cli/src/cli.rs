use std::path::PathBuf;

use bitcoin::{address::NetworkUnchecked, Address, BlockHash, Network};
use clap::{Parser, Subcommand};
use secp256k1::XOnlyPublicKey;
use strata_bridge_primitives::{covenant::CovenantId, types::BitcoinBlockHeight};

#[derive(Parser)]
#[command(
    name = "dev-cli",
    about = "Strata Bridge-in/Bridge-out CLI for dev environment",
    version
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum Commands {
    BridgeIn(BridgeInArgs),

    DeriveKeys(DeriveKeysArgs),

    /// Create and publish a mock checkpoint.
    CreateAndPublishMockCheckpoint(CreateAndPublishMockCheckpointArgs),

    /// Publish a Defcon1 admin transaction activating the ASM safe harbour.
    Defcon1(Defcon1Args),

    /// Publish an admin transaction updating the ASM bridge operator set.
    OperatorSetUpdate(OperatorSetUpdateArgs),

    /// Contest a claim transaction.
    Contest(ContestArgs),

    /// Post a claim transaction.
    Claim(ClaimArgs),

    /// Post an empty bridge proof receipt transaction.
    BridgeProof(BridgeProofArgs),

    /// Post an unstaking intent transaction.
    UnstakingIntent(UnstakingIntentArgs),

    /// Compute or verify the operator wallet bootstrap checkpoint from the node's UTXO set.
    WalletBirthday(WalletBirthdayArgs),
}

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Derive operator keys and addresses from a master xpriv seed",
    version
)]
pub(crate) struct DeriveKeysArgs {
    #[arg(help = "32-byte hex-encoded seed (64 hex characters)")]
    pub(crate) seed: String,

    #[arg(
        help = "network to derive addresses for",
        default_value_t = Network::Regtest
    )]
    pub(crate) network: Network,
}

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Send the deposit request on bitcoin",
    long_about = "Send the deposit request on bitcoin for the covenant that a bridge node reports \
                  as current and ready to admit deposits. The covenant's aggregate key can spend \
                  the request into a deposit.\n\n\
                  If no deposit transaction spends the request, the depositor reclaims the funds \
                  through its recovery path after the params' recovery delay, using the recovery \
                  key this command logs. This command cannot stop the request from being \
                  broadcast again later, and a ready covenant does not guarantee that the request \
                  is admitted once it is included in a block.",
    version
)]
pub(crate) struct BridgeInArgs {
    #[arg(long, help = "execution environment address to mint funds to")]
    pub(crate) ee_address: String,

    #[arg(long, help = "the path to the params file")]
    pub(crate) params: PathBuf,

    #[arg(
        long,
        required_unless_present = "unchecked",
        help = "url of the bridge node RPC whose current, ready covenant the request is for"
    )]
    pub(crate) bridge_node_url: Option<String>,

    #[arg(
        long,
        conflicts_with = "bridge_node_url",
        help = "build the request for the aggregate key of every operator in the params file \
                without asking a bridge node whether that covenant is current and ready"
    )]
    pub(crate) unchecked: bool,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(about = "Create and publish a mock checkpoint", version)]
pub(crate) struct CreateAndPublishMockCheckpointArgs {
    #[arg(
        long,
        default_value = "1",
        help = "number of withdrawal logs to include"
    )]
    pub(crate) num_withdrawals: usize,

    #[arg(long, default_value = "1", help = "checkpoint epoch")]
    pub(crate) epoch: u32,

    #[arg(
        long,
        help = "genesis L1 height (defaults to `genesis_height` from the params file)"
    )]
    pub(crate) genesis_l1_height: Option<u32>,

    #[arg(long, help = "start OL block slot for the L2 range")]
    pub(crate) ol_start_slot: u64,

    #[arg(long, help = "end OL block slot for the L2 range")]
    pub(crate) ol_end_slot: u64,

    #[arg(
        long,
        default_value = "0",
        help = "operator node index to assign withdrawals to"
    )]
    pub(crate) assignee_node_idx: u32,

    #[arg(long, help = "the path to the params file")]
    pub(crate) params: PathBuf,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Publish a Defcon1 admin tx activating the ASM safe harbour",
    version
)]
pub(crate) struct Defcon1Args {
    #[arg(
        long,
        help = "hex-encoded seed of the council signer (operator 0 in test setups)"
    )]
    pub(crate) seed: String,

    #[arg(
        long,
        default_value = "1",
        help = "admin action sequence number (must exceed the council's last seqno)"
    )]
    pub(crate) seqno: u64,

    #[arg(long, default_value_t = Network::Regtest, help = "bitcoin network")]
    pub(crate) network: Network,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Publish an admin tx adding and removing ASM bridge operators",
    version
)]
pub(crate) struct OperatorSetUpdateArgs {
    #[arg(
        long,
        help = "hex-encoded seed of the strata administrator signer (operator 0 in test setups)"
    )]
    pub(crate) seed: String,

    #[arg(
        long,
        required_unless_present = "remove",
        help = "x-only covenant key of an operator to add; repeatable"
    )]
    pub(crate) add: Vec<XOnlyPublicKey>,

    #[arg(long, help = "ASM index of an operator to remove; repeatable")]
    pub(crate) remove: Vec<u32>,

    #[arg(
        long,
        default_value = "1",
        help = "admin action sequence number (must exceed the administrator's last seqno)"
    )]
    pub(crate) seqno: u64,

    #[arg(long, default_value_t = Network::Regtest, help = "bitcoin network")]
    pub(crate) network: Network,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(about = "Contest a claim transaction", version)]
pub(crate) struct ContestArgs {
    #[arg(long, help = "deposit index of the graph")]
    pub(crate) deposit_idx: u32,

    #[arg(long, help = "operator index of the graph")]
    pub(crate) operator_idx: u32,

    #[arg(long, help = "url of the bridge node RPC")]
    pub(crate) bridge_node_url: String,

    #[arg(long, help = "index of the operator node contesting the claim")]
    pub(crate) contester_node_idx: u32,

    #[arg(long, help = "hex-encoded seed of the contesting operator")]
    pub(crate) seed: String,

    #[arg(long, help = "the path to the params file")]
    pub(crate) params: PathBuf,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(about = "Post a claim transaction", version)]
pub(crate) struct ClaimArgs {
    #[arg(long, help = "deposit index of the graph")]
    pub(crate) deposit_idx: u32,

    #[arg(long, help = "operator index of the graph")]
    pub(crate) operator_idx: u32,

    #[arg(long, help = "url of the bridge node RPC")]
    pub(crate) bridge_node_url: String,

    #[arg(long, help = "hex-encoded seed of the claiming operator")]
    pub(crate) seed: String,

    #[arg(long, help = "the path to the params file")]
    pub(crate) params: PathBuf,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(about = "Post an empty bridge proof receipt transaction", version)]
pub(crate) struct BridgeProofArgs {
    #[arg(long, help = "deposit index of the graph")]
    pub(crate) deposit_idx: u32,

    #[arg(long, help = "operator index of the graph")]
    pub(crate) operator_idx: u32,

    #[arg(long, help = "url of the bridge node RPC")]
    pub(crate) bridge_node_url: String,

    #[arg(long, help = "hex-encoded seed of the graph-owning operator")]
    pub(crate) seed: String,

    #[arg(long, help = "the path to the params file")]
    pub(crate) params: PathBuf,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Post an unstaking intent transaction",
    long_about = "Post an unstaking intent transaction, in a package with a CPFP child that the \
                  operator's general wallet funds.\n\n\
                  Prints the aggregate signatures of the unstaking intent and unstaking \
                  transactions, to back up outside the bridge node, and tests the package against \
                  the node's mempool before it is broadcast.\n\n\
                  An unstaking intent removes its operator from the operator set for good. \
                  --dry-run stops before the broadcast.",
    version
)]
pub(crate) struct UnstakingIntentArgs {
    #[arg(long, help = "operator index of the stake graph")]
    pub(crate) operator_idx: u32,

    #[arg(long, help = "url of the bridge node RPC")]
    pub(crate) bridge_node_url: String,

    #[arg(long, help = "hex-encoded seed of the unstaking operator")]
    pub(crate) seed: String,

    #[arg(long, help = "the path to the params file")]
    pub(crate) params: PathBuf,

    #[arg(
        long,
        requires = "covenant_activation_height",
        help = "x-only aggregate key of the stake's covenant; defaults to the bridge node's current covenant"
    )]
    pub(crate) covenant_aggregate_pubkey: Option<XOnlyPublicKey>,

    #[arg(
        long,
        requires = "covenant_aggregate_pubkey",
        help = "activation height of the stake's covenant; defaults to the bridge node's current covenant"
    )]
    pub(crate) covenant_activation_height: Option<BitcoinBlockHeight>,

    #[arg(
        long,
        help = "test the package against the node's mempool and print it as hex instead of broadcasting it; the hex reveals the unstaking preimage, so keep it secret"
    )]
    pub(crate) dry_run: bool,

    #[arg(
        long,
        help = "directory that keeps the scanned state of the general wallet between runs; defaults to `~/.dev-cli/wallets`"
    )]
    pub(crate) wallet_dir: Option<PathBuf>,

    #[arg(
        long,
        help = "first block to scan for funds of the general wallet when --wallet-dir has no state of it yet; defaults to `genesis_height` from the params file"
    )]
    pub(crate) wallet_scan_height: Option<BitcoinBlockHeight>,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

impl UnstakingIntentArgs {
    /// The covenant whose stake to unstake, or `None` for the bridge node's current covenant.
    pub(crate) fn covenant(&self) -> Option<CovenantId> {
        Some(CovenantId {
            aggregate_pubkey: self.covenant_aggregate_pubkey?,
            activation_height: self.covenant_activation_height?,
        })
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    about = "Compute or verify the operator_wallet bootstrap checkpoint from the node's UTXO set",
    version
)]
pub(crate) struct WalletBirthdayArgs {
    #[arg(
        long,
        help = "general wallet address (`general_wallet_address` from derive-keys)"
    )]
    pub(crate) general_address: Address<NetworkUnchecked>,

    #[arg(
        long,
        help = "reserved wallet address (`reserved_wallet_address` from derive-keys)"
    )]
    pub(crate) reserved_address: Address<NetworkUnchecked>,

    #[arg(
        long,
        help = "base URL of a mempool/esplora API whose block hash must match the node's, e.g. https://mempool.space/api"
    )]
    pub(crate) explorer_url: Option<String>,

    #[arg(
        long,
        help = "verify mode: the configured bootstrap_height, which must be at or below the birthday"
    )]
    pub(crate) expect_height: Option<u64>,

    #[arg(
        long,
        requires = "expect_height",
        help = "verify mode: the configured bootstrap_block_hash, which must be the node's block at --expect-height"
    )]
    pub(crate) expect_block_hash: Option<BlockHash>,

    #[arg(
        long,
        default_value_t = 3600,
        value_parser = clap::value_parser!(u64).range(1..),
        help = "seconds to wait for each node RPC; a mainnet scantxoutset runs for minutes"
    )]
    pub(crate) rpc_timeout: u64,

    #[clap(flatten)]
    pub(crate) btc_args: BtcArgs,
}

#[derive(Parser, Debug, Clone)]
pub(crate) struct BtcArgs {
    #[arg(
        long = "btc-url",
        help = "url of the bitcoind node",
        env = "BTC_URL",
        default_value = "http://localhost:18443/wallet/default"
    )]
    pub(crate) url: String,

    #[arg(
        long = "btc-user",
        help = "user for the bitcoind node",
        env = "BTC_USER",
        default_value = "rpcuser"
    )]
    pub(crate) user: String,

    #[arg(
        long = "btc-pass",
        help = "password for the bitcoind node",
        env = "BTC_PASS",
        default_value = "rpcpassword"
    )]
    pub(crate) pass: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGGREGATE_PUBKEY: &str =
        "ac407ba319846e25d69c1c0cb2a845ab75ef93ad2e9e846cdc5cf6da766e00b2";

    fn parse_unstaking_intent(extra_args: &[&str]) -> Result<UnstakingIntentArgs, clap::Error> {
        let args = [
            "dev-cli",
            "unstaking-intent",
            "--operator-idx",
            "1",
            "--bridge-node-url",
            "http://localhost:1234",
            "--seed",
            "00",
            "--params",
            "params.toml",
        ];
        let cli = Cli::try_parse_from(args.iter().chain(extra_args))?;
        match cli.command {
            Commands::UnstakingIntent(args) => Ok(args),
            other => panic!("expected the unstaking-intent command, got {other:?}"),
        }
    }

    #[test]
    fn unstaking_intent_selects_the_given_covenant() {
        let args = parse_unstaking_intent(&[
            "--covenant-aggregate-pubkey",
            AGGREGATE_PUBKEY,
            "--covenant-activation-height",
            "42",
        ])
        .expect("both covenant arguments must parse");

        assert_eq!(
            args.covenant(),
            Some(CovenantId {
                aggregate_pubkey: AGGREGATE_PUBKEY.parse().unwrap(),
                activation_height: 42,
            }),
            "the covenant arguments must select that covenant's stake"
        );
    }

    #[test]
    fn unstaking_intent_defaults_to_the_current_covenant() {
        let args = parse_unstaking_intent(&[]).expect("covenant arguments must be optional");

        assert_eq!(
            args.covenant(),
            None,
            "without covenant arguments the bridge node's current covenant must be used"
        );
    }

    #[test]
    fn unstaking_intent_broadcasts_unless_told_otherwise() {
        let args = parse_unstaking_intent(&[]).expect("the dry run must be optional");
        assert!(!args.dry_run, "the intent must be broadcast by default");

        let args = parse_unstaking_intent(&["--dry-run"]).expect("the dry run must parse");
        assert!(args.dry_run, "--dry-run must select the dry run");
    }

    #[test]
    fn unstaking_intent_rejects_a_partial_covenant() {
        for partial in [
            ["--covenant-aggregate-pubkey", AGGREGATE_PUBKEY],
            ["--covenant-activation-height", "42"],
        ] {
            assert!(
                parse_unstaking_intent(&partial).is_err(),
                "{partial:?} alone must be rejected, since a covenant needs both its key and height"
            );
        }
    }
}
