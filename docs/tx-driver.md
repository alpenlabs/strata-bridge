# Bitcoin tracker and transaction driver

`crates/btc-tracker`: the ZMQ/RPC chain client with reorg handling, and the driver that owns every published transaction until it is buried or dead. Fee policy and child planning are in wallet.md.

## Chain client

_Streams, backfill, reorgs, the disconnect-order assumption, `TxStatus` semantics. Source: exec-driver-wallet.md_

## Driver architecture

_Tracker, per-transaction `Package` state machine, broadcaster, bumper; concurrency limits. Source: exec-driver-wallet.md_

## Package state diagram

_Pending, mempool, mined, conflicted, ended; reorg transitions. Source: exec-driver-wallet.md_

## How a package ends

_Burial, conflict burial, `Unbumpable`, rejected non-CPFP send; `DriveErr` mapping. Source: exec-driver-wallet.md_

## Invariants

_Source: exec-driver-wallet.md_
