# Mosaic integration

`crates/mosaic-client-api` and `crates/mosaic-client`: the garbled-circuit process, the tablesets per operator pair, and the setup, deposit and contest flows.

## Roles and tablesets

_Garbler is watchtower, evaluator is operator; two tablesets per pair._

## Setup lifecycle

_Background, retry, abort semantics, health, the vk-hash startup check._

## Deposit flow

_Adaptor and fault keys, registration, verification, the poller and retry tick._

## Contest flow

_Completed adaptor signatures, evaluation, NACK, single-use tablesets, fault-secret reuse._

## Identity mapping

_Peer ids, setup inputs, game and deposit wire encoding._

## What the node persists

_Nothing Mosaic-specific; keys inside machine state._

## Failure handling

_Fixed-delay retry, no evaluation timeout._

## Invariants and assumptions

_Not yet written._
