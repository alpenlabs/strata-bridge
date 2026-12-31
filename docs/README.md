# Contributor docs

These pages explain how a Strata bridge operator node is put together and what it guarantees.
They link to the code for the details. The bridge protocol itself is specified outside this
repo. These pages cover it only where the architecture needs it.

Read them in this order:

- [Architecture](architecture.md): the node, its neighbours, the event pipeline, and the
  properties that hold across components.
- [Repository layout](layout.md): what each crate is for.
- [Security model](security-model.md): what the node guarantees and assumes, its trust
  boundaries, and how to triage a finding.

Node and orchestration:

- [The node binary](node.md): startup, modes, RPC, health.
- [Orchestrator](orchestrator.md): inputs, routing, two-pass blocks, persistence, dispatch.

State machines:

- [State machines](state-machines.md): the shared shape, error taxonomy, signals, testing.
- [Deposit](deposit.md), [Graph](graph.md), [Stake](stake.md),
  [Operator set and covenants](operator-set.md).
- [Safe harbour](safe-harbour.md): the emergency sweep.

Execution:

- [Duty executors](executors.md), [Bitcoin tracker and transaction driver](tx-driver.md),
  [Operator wallet](wallet.md), which also covers fees and CPFP.

Protocol objects:

- [Transaction graph, connectors and keys](tx-graph.md).
- [Proofs](proofs.md).

Integrations:

- [Peer-to-peer layer](p2p.md), [ASM integration](asm.md), [Mosaic integration](mosaic.md),
  [Secret service](secret-service.md), [Storage](storage.md), [Screening API](screening-api.md),
  [Screening sidecar](screening-sidecar.md).

Contributing:

- [Developer workflow](development.md), [Testing](testing.md),
  [CI and release](ci-and-release.md).

Tool-specific guides live next to the code:

- [`dev-cli`](../bin/dev-cli/README.md)
- [Functional tests](../functional-tests/README.md)
- [SP1 guest builder](../guest-builder/sp1/README.md)
- [Docker stack](../docker/README.md)

If you change behaviour a page describes, update the page in the same PR.
