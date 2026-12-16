# Bitcoin tracker and transaction driver

`crates/btc-tracker`: the ZMQ/RPC chain client with reorg handling, and the driver that owns every published transaction until it is buried or dead. Fee policy and child planning are in wallet.md.

## Chain client

_Streams, backfill, reorgs, the disconnect-order assumption, `TxStatus` semantics._

## Driver architecture

_Tracker, per-transaction `Package` state machine, broadcaster, bumper; concurrency limits._

## Package state diagram

_Pending, mempool, mined, conflicted, ended; reorg transitions._

## How a package ends

_Burial, conflict burial, `Unbumpable`, rejected non-CPFP send; `DriveErr` mapping._

## Invariants

_Not yet written._
