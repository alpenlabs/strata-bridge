# Proofs

`crates/proofs/*`, `guest-builder/sp1`, `bin/proof-datatool`: the bridge proof, the counterproof, how they bind to the graph and the garbled circuit, and how the guests are pinned.

## Bridge proof statement

_Inputs, checks, public values._

## Counterproof statement

_Validation phase, immediate-success cases, the two modes._

## Binding to the graph

_Connector key, OP_RETURN at vout 0, SIGHASH_DEFAULT, game index._

## Relationship to the garbled circuit

_Wire layout, `G16ProofRaw`, the field-order invariant._

## Backends

_SP1 versus native; what the native host does not prove._

## Building and pinning guests

_The pinning chain and what breaks on change; `proof-datatool`._

## Executors and timing

_Owner proof at `contest_height + proof_delay`, watchtower mode selection._

## Invariants, assumptions, configuration

_Not yet written._

## CI and release

_Not yet written._
