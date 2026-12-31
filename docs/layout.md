# Repository layout

This page lists each crate, binary and top-level directory, and says what it is for. Package
names are in parentheses where they differ from the directory name. Each crate's `lib.rs` doc
comment has more.

## How the crates stack

The node is built in layers. An arrow means "depends on", and only the main edges
are drawn.

```mermaid
flowchart TB
    bin["bin/strata-bridge"]
    orch["orchestrator"]
    exec["bridge-exec"]
    sm["bridge-sm"]
    integ["<b>integrations</b><br/>db, btc-tracker, operator-wallet, asm-events,<br/>p2p-service, mosaic-client, secret-service-client"]
    proofs["<b>proofs</b><br/>bridge-counterproof, bridge-proof, common"]
    proto["<b>protocol types</b><br/>tx-graph, connectors, primitives, key-deriv, algebra"]
    bin --> orch
    orch --> exec
    orch --> sm
    orch --> integ
    exec --> sm
    exec --> integ
    exec --> proofs
    sm --> proofs
    sm --> proto
    integ --> proto
    proofs --> proto
```

*Figure 1: dependencies between the layers of the workspace.*

The diagram groups crates, so it hides the edges inside a group.

## Node

These crates make up the bridge node itself.

- [`bin/strata-bridge`](../bin/strata-bridge) (`strata-bridge`): the node binary. It runs the
  startup checks, wires the services together, and serves the RPC and the health endpoint. See
  [node.md](node.md).
- [`crates/orchestrator`](../crates/orchestrator) (`strata-bridge-orchestrator`): the event
  pipeline. It reads every input, turns it into state-machine events, persists the result and
  dispatches duties. See [orchestrator.md](orchestrator.md).
- [`crates/bridge-sm`](../crates/bridge-sm) (`strata-bridge-sm`): the four pure state machines
  for deposits, graphs, stakes and the operator set. See
  [state-machines.md](state-machines.md).
- [`crates/bridge-exec`](../crates/bridge-exec) (`strata-bridge-exec`): the duty executors.
  Each one carries out one kind of duty. Some publish a transaction. Others gossip signing
  data, start Mosaic or proof work, or send a nag. See [executors.md](executors.md).
- [`crates/btc-tracker`](../crates/btc-tracker) (`btc-tracker`): the chain client over ZMQ and
  RPC, and the transaction driver, which owns each published transaction until it is buried or can
  no longer confirm. See
  [tx-driver.md](tx-driver.md).
- [`crates/operator-wallet`](../crates/operator-wallet) (`operator-wallet`): the operator's
  general and reserved wallets, their leases, and the Fireblocks backend. See
  [wallet.md](wallet.md).
- [`crates/rpc`](../crates/rpc) (`strata-bridge-rpc`): the JSON-RPC traits and types of the
  `stratabridge` namespace.
- [`crates/common`](../crates/common) (`strata-bridge-common`): logging and tracing setup, and
  the params type that the binaries share.
- [`crates/memory_pprof`](../crates/memory_pprof) (`memory_pprof`): a small HTTP server that
  exposes jemalloc heap profiles. It is used only with the `memory_profiling` feature.

## Protocol types

These crates define the objects of the bridge protocol. They do no I/O.

- [`crates/primitives`](../crates/primitives) (`strata-bridge-primitives`): the shared types,
  such as operator and deposit indices, the operator table, covenant identities and script
  helpers.
- [`crates/connectors`](../crates/connectors) (`strata-bridge-connectors`): the connectors of
  the transaction graph. A connector is an output together with the ways it can be spent.
- [`crates/tx-graph`](../crates/tx-graph) (`strata-bridge-tx-graph`): the transactions of the
  game graph and the stake graph, and the order in which they are signed. See
  [tx-graph.md](tx-graph.md).
- [`crates/key-deriv`](../crates/key-deriv) (`strata-bridge-key-deriv`): the derivation paths
  for every operator key. The secret service uses the same derivation.
- [`crates/algebra`](../crates/algebra) (`algebra`): small functional abstractions, such as
  retry strategies and semigroups, that the other crates share.

## Integrations

Each of these crates connects the node to one external process.

- [`crates/asm-events`](../crates/asm-events) (`strata-bridge-asm-events`): the feed of
  assignments and the safe-harbour flag from the ASM runner. See [asm.md](asm.md).
- [`crates/p2p-types`](../crates/p2p-types) (`strata-bridge-p2p-types`) and
  [`crates/p2p-service`](../crates/p2p-service) (`strata-bridge-p2p-service`): the message
  types that operators gossip, and the service that sends and receives them. See
  [p2p.md](p2p.md).
- [`crates/mosaic-client-api`](../crates/mosaic-client-api) (`strata-mosaic-client-api`) and
  [`crates/mosaic-client`](../crates/mosaic-client) (`strata-mosaic-client`): the trait that
  the node codes against, and its JSON-RPC implementation. See [mosaic.md](mosaic.md).
- [`crates/screening-api`](../crates/screening-api) (`strata-bridge-screening-api`): the types and
  the wire format that the node shares with a screening service. See
  [screening-api.md](screening-api.md).
- [`crates/screening-client`](../crates/screening-client) (`strata-bridge-screening-client`): the
  client that asks the operator's screening sidecar over that API. See
  [screening-sidecar.md](screening-sidecar.md).
- [`crates/db`](../crates/db) (`strata-bridge-db`): the FoundationDB layout, the row encodings
  and the client. See [storage.md](storage.md).

## Secret service

The secret service is a separate signer process with its own crates. See
[secret-service.md](secret-service.md).

- [`crates/secret-service-proto`](../crates/secret-service-proto): the signer traits and the
  wire protocol.
- [`crates/secret-service-client`](../crates/secret-service-client): the QUIC client that the
  node uses.
- [`crates/secret-service-server`](../crates/secret-service-server): the server side of the
  transport. It handles connections and leaves the signing to an implementation of the traits.
- [`bin/secret-service`](../bin/secret-service): the reference server. It derives every key
  from one seed file.

## Proofs

See [proofs.md](proofs.md) for what each proof shows.

- [`crates/proofs/common`](../crates/proofs/common) (`strata-bridge-proof-common`): the code
  that both proofs share, including the check of a Moho proof against the pinned genesis.
- [`crates/proofs/bridge-proof`](../crates/proofs/bridge-proof) (`strata-bridge-proof`): the
  bridge proof program and its hosts.
- [`crates/proofs/bridge-counterproof`](../crates/proofs/bridge-counterproof)
  (`strata-bridge-counterproof`): the counterproof program and its hosts.
- [`guest-builder/sp1`](../guest-builder/sp1) (`strata-bridge-sp1-guest-builder`): builds the
  two SP1 guests into ELF files. The guests themselves, `guest-bridge-proof/` and
  `guest-counterproof/`, are separate workspaces with their own `Cargo.lock`. See
  [its README](../guest-builder/sp1/README.md).
- [`bin/proof-datatool`](../bin/proof-datatool): prints the predicate for a guest ELF.

### Crates compiled into a guest

A zkVM guest cannot do I/O, so every crate that a guest compiles must stay free of it. The two
guests compile different sets of workspace crates.

| Guest | Workspace crates it compiles |
| --- | --- |
| Bridge proof | `proofs/common`, `proofs/bridge-proof` |
| Counterproof | the two above, plus `proofs/bridge-counterproof`, `connectors`, `primitives`, `key-deriv`, `algebra` |

The three `proofs` crates enforce the rule in their manifests. Their host-only dependencies sit
under a `cfg(not(target_os = "zkvm"))` section, so the guest build never sees them.
`connectors`, `primitives` and `key-deriv` have no such fence. `algebra` keeps its host-only
dependencies behind default features, which the guest path turns off. Beyond that, these four
stay guest-compatible by convention, and the guest build in CI is what catches a violation.

## Tools and tests

- [`bin/dev-cli`](../bin/dev-cli): a command-line tool for development only. It drives the bridge
  in local manual testing and in the functional tests, for example by sending a deposit
  request. See [its README](../bin/dev-cli/README.md).
- [`bin/strata-bridge-dbtool`](../bin/strata-bridge-dbtool): reads the node's database offline
  and verifies that every row decodes. Its commands only read, except `init`, which
  writes only when given `--write`.
- [`crates/test-utils`](../crates/test-utils) (`strata-bridge-test-utils`): generators and
  fixtures for tests. No production crate depends on it outside of tests.
- [`functional-tests`](../functional-tests): Python tests that run real nodes against
  `bitcoind`. See [testing.md](testing.md).

## Other

- [`docker`](../docker): the Dockerfiles, entrypoints and configs for the local compose stack.
  [`compose.yml`](../compose.yml) is the stack itself.
- [`scripts`](../scripts): CI check scripts.
- [`.github`](../.github): the workflows and the actions they share. See
  [ci-and-release.md](ci-and-release.md).
- [`flake.nix`](../flake.nix): a Nix development shell. It is unmaintained.

## External dependencies

The node's protocol-level dependencies come from other Alpen Labs repositories. Each is pinned
by tag in the root [`Cargo.toml`](../Cargo.toml).

| Repository | What the bridge uses from it |
| --- | --- |
| [asm](https://github.com/alpenlabs/asm) | The bridge subprotocol's types and transaction parsers, the params types, and the RPC client for the ASM runner |
| [moho](https://github.com/alpenlabs/moho) | The Moho state and proof types that the bridge proof checks |
| [strata-common](https://github.com/alpenlabs/strata-common) | The SPS-50 transaction format and the predicate types |
| [strata-p2p](https://github.com/alpenlabs/strata-p2p) | The gossipsub transport |
| [mosaic](https://github.com/alpenlabs/mosaic) | The Mosaic RPC types and circuit constants |
| [zkaleido](https://github.com/alpenlabs/zkaleido) | The zkVM abstraction, with its SP1 and native hosts |
