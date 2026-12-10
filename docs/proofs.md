# Proofs

`crates/proofs/*`, `guest-builder/sp1`, `bin/proof-datatool`: the bridge proof, the counterproof, how they bind to the graph and the garbled circuit, and how the guests are pinned.

## Bridge proof statement

_Inputs, checks, public values. Source: proofs.md_

## Counterproof statement

_Validation phase, immediate-success cases, the two modes. Source: proofs.md_

## Binding to the graph

_Connector key, OP_RETURN at vout 0, SIGHASH_DEFAULT, game index. Source: proofs.md_

## Relationship to the garbled circuit

_Wire layout, `G16ProofRaw`, the field-order invariant. Source: proofs.md_

## Backends

_SP1 versus native; what the native host does not prove. Source: proofs.md_

## Building and pinning guests

_The pinning chain and what breaks on change; `proof-datatool`. Source: proofs.md_

## Executors and timing

_Owner proof at `contest_height + proof_delay`, watchtower mode selection. Source: proofs.md_

## Invariants, assumptions, configuration

_Source: proofs.md_

## CI and release

_Source: proofs.md_
