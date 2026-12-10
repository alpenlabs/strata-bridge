# ASM integration

`crates/asm-events` and the RPC calls elsewhere: what the node reads from its ASM runner, what it derives itself, and what it trusts.

## The three uses of the runner

_Assignments and safe harbour, proof inputs, the startup params check. Source: asm-integration.md_

## The feed

_Forwarder, coalescing, concurrent fetches, the failure matrix. Source: asm-integration.md_

## From snapshot to events

_Mux priority, routing, assignment rules, the halting case. Source: asm-integration.md_

## What the bridge derives itself

_Deposits, exits, fulfillments via ASM parser crates; operator set from params. Source: asm-integration.md_

## Proof inputs

_Moho state, proof and MMR proofs; where verification happens. Source: asm-integration.md_

## Reorgs and divergence

_Buried-only, hash-keyed; STR-2667. Source: asm-integration.md_

## Invariants, assumptions, configuration

_Source: asm-integration.md_
