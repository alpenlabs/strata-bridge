# Transaction graph, connectors and keys

`crates/tx-graph`, `crates/connectors`, `crates/key-deriv`, `crates/primitives`: how the presigned game graph and the stake graph are represented, built and signed.

## One graph per deposit and operator

_`GraphIdx`, `StakeKey`, `GameIndex = DepositIdx + 1`, local reconstruction from `DepositParams`. Source: tx-graph.md_

## Transactions

_Table: name, inputs, outputs, who signs, timelocks, presigned or not. Source: tx-graph.md_

## Connectors

_Table: connector, what it locks, spend paths, which transaction takes each. Source: tx-graph.md_

## Naming rules

_Connectors by what they gate, paths by outcome, `Connector` versus `Output`. Source: tx-graph.md_

## Signing order as a wire format

_`GameFunctor::pack`, the per-watchtower grouping, the deposit gate. Source: tx-graph.md_

## Fees and anchors

_Zero-fee presigned transactions, keyed and multi anchors, v3. Source: tx-graph.md, wallet.md._

## Key hierarchy

_Static per seed, per covenant, per game, per stake, per pair. Source: tx-graph.md_

## Invariants

_Determinism assumptions, value conservation, vector-length checks. Source: tx-graph.md_
