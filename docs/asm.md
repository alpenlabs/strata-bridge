# ASM integration

`crates/asm-events` and the RPC calls elsewhere: what the node reads from its ASM runner, what it derives itself, and what it trusts.

## The three uses of the runner

_Assignments and safe harbour, proof inputs, the startup params check._

## The feed

_Forwarder, coalescing, concurrent fetches, the failure matrix._

## From snapshot to events

_Mux priority, routing, assignment rules, the halting case._

## What the bridge derives itself

_Deposits, exits, fulfillments via ASM parser crates; operator set from params._

## Proof inputs

_Moho state, proof and MMR proofs; where verification happens._

## Reorgs and divergence

_Buried-only, hash-keyed._

## Invariants, assumptions, configuration

_Not yet written._
