# dev-cli

Strata Bridge CLI for dev environment.

## Commands

### `bridge-in`

Send a deposit request transaction on bitcoin.

```bash
dev-cli bridge-in \
  --btc-url http://127.0.0.1:18443/wallet/testwallet \
  --btc-user user \
  --btc-pass password \
  --params ./params.toml \
  --ee-address 0x<EVM_ADDRESS>
```

### `create-and-publish-mock-checkpoint`

Create and broadcast a mock checkpoint via a taproot commit-reveal envelope.

```bash
dev-cli create-and-publish-mock-checkpoint \
  --btc-url http://127.0.0.1:18443/wallet/testwallet \
  --btc-user user \
  --btc-pass password \
  --num-withdrawals 1 \
  --epoch 1 \
  --ol-start-slot 0 \
  --ol-end-slot 1 \
  --assignee-node-idx 0 \
  --params ./params.toml
```

The network, magic bytes, withdrawal amount (`protocol.deposit_amount`) and default genesis L1 height (`genesis_height`, override with `--genesis-l1-height`) come from the params file.

### `claim`

Post a claim transaction for a given deposit by reconstructing the game graph, signing the claim with the operator's watchtower key and broadcasting it.

```bash
dev-cli claim \
  --deposit-idx 0 \
  --operator-idx 0 \
  --bridge-node-url http://127.0.0.1:4781 \
  --seed <HEX_ENCODED_SEED> \
  --params ./params.toml \
  --btc-url http://127.0.0.1:18443/wallet/testwallet \
  --btc-user user \
  --btc-pass password
```

### `contest`

Contest a claim transaction by signing and broadcasting a challenge via the game graph.

> **Note:** An operator cannot contest its own graph. The contester must be a different operator than the graph owner.

```bash
dev-cli contest \
  --deposit-idx 0 \
  --operator-idx 0 \
  --bridge-node-url http://127.0.0.1:4781 \
  --contester-node-idx 1 \
  --seed <HEX_ENCODED_SEED> \
  --params ./params.toml \
  --btc-url http://127.0.0.1:18443/wallet/testwallet \
  --btc-user user \
  --btc-pass password
```

### `unstaking-intent`

Post the unstaking intent of an operator's stake, in a package with a CPFP child that the operator's general wallet funds. The stake is the one in the bridge node's current covenant, unless `--covenant-aggregate-pubkey` and `--covenant-activation-height` select another.

> **Warning:** An unstaking intent removes its operator from the operator set for good.

```bash
dev-cli unstaking-intent \
  --operator-idx 0 \
  --bridge-node-url http://127.0.0.1:4781 \
  --seed <HEX_ENCODED_SEED> \
  --params ./params.toml \
  --btc-url http://127.0.0.1:18443 \
  --btc-user user \
  --btc-pass password \
  --dry-run
```

The command:

1. Prints a JSON object with the aggregate signatures of the unstaking intent and unstaking transactions, and the covenant, setup parameters and txids that they belong to. Store it outside the bridge node: with the seed and the params file, it holds what both transactions need if the node's database is lost. No command reads it back yet.
2. Scans the general wallet derived from `--seed` and funds the child with its confirmed outputs, at the node's next-block fee estimate. The first scan starts at `genesis_height` of the params file, or at `--wallet-scan-height` if the funds arrived earlier. A scan saves its progress every 100 blocks, and retries for five minutes if the node drops out of reach. Later runs resume from the last saved block, which `--wallet-dir` keeps (`~/.dev-cli/wallets` by default). It holds public keys and transactions, and no secret. Delete the directory of the wallet to scan it again, for example from another height or on a regtest chain that was reset.
3. Runs `testmempoolaccept` on the package. The intent pays no fee, so the node always reports `min relay fee not met` for it; the command accepts that reason and fails on any other. The node judges neither the child nor the intent's scripts in this case. The command verifies the preimage and the aggregate signatures itself.
4. Broadcasts the package, and returns once the intent is in the node's mempool. It does not bump the fee afterwards.

`--dry-run` stops after step 3 and prints the package as a JSON array of hex strings, the intent first. The intent reveals the unstaking preimage: anyone who has it can broadcast the intent and block the operator's payouts.

An operator whose general funds are in Fireblocks has nothing in the wallet derived from the seed. Fund `general_wallet_address` from `derive-keys` first.

### `wallet-birthday`

Compute the `[operator_wallet]` bootstrap checkpoint for a bridge node: the block holding the oldest output either operator wallet still has unspent, found with one `scantxoutset` over both addresses on your own node. The addresses are the `general_wallet_address` and `reserved_wallet_address` printed by `derive-keys`, or the `general wallet address:` / `reserved wallet address:` lines the node logs at startup.

```bash
dev-cli wallet-birthday \
  --general-address <GENERAL_WALLET_ADDRESS> \
  --reserved-address <RESERVED_WALLET_ADDRESS> \
  --explorer-url https://mempool.space/api \
  --btc-url http://127.0.0.1:18443/wallet/testwallet \
  --btc-user user \
  --btc-pass password
```

The output is the `[operator_wallet]` table to paste into the node config. `--explorer-url` is optional: when given, the command fails if `<url>/block-height/<height>` (a mempool/esplora API; use `https://mempool.space/signet/api` on signet) disagrees with the node, which is what catches a node following another chain. Passing `--expect-height`, and optionally `--expect-block-hash`, switches to verify mode: it prints a one-line verdict and exits non-zero unless the configured height is at or below the birthday and the hash is the node's block at that height. The scan takes minutes on mainnet: `--rpc-timeout` bounds it in seconds (default 3600), and run it against the node's RPC port directly, since a reverse proxy's idle timeout can cut it off.
