# Mosaic integration

`crates/mosaic-client-api` and `crates/mosaic-client`: the garbled-circuit process, the tablesets per operator pair, and the setup, deposit and contest flows.

## Roles and tablesets

_Garbler is watchtower, evaluator is operator; two tablesets per pair. Source: mosaic-s2.md_

## Setup lifecycle

_Background, retry, abort semantics, health, the vk-hash startup check. Source: mosaic-s2.md_

## Deposit flow

_Adaptor and fault keys, registration, verification, the poller and retry tick. Source: mosaic-s2.md_

## Contest flow

_Completed adaptor signatures, evaluation, NACK, single-use tablesets, fault-secret reuse. Source: mosaic-s2.md_

## Identity mapping

_Peer ids, setup inputs, game and deposit wire encoding. Source: mosaic-s2.md, proofs.md_

## What the node persists

_Nothing Mosaic-specific; keys inside machine state. Source: mosaic-s2.md_

## Failure handling

_Fixed-delay retry, no evaluation timeout. Source: mosaic-s2.md_

## Invariants and assumptions

_Source: mosaic-s2.md_
