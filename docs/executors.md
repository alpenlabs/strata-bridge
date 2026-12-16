# Duty executors

`crates/bridge-exec`: one executor per duty, the data each one needs from the duty, what it signs, and the single publish path.

## The executor contract

_No state-machine reads; funds rows only; idempotency by first-writer-wins rows and mempool re-drive; retries only via re-emitted duties._

## Executor catalogue

_Table: duty, inputs carried, signer, funding source, CPFP kind, deadline class._

## Funds rows and restart

_Claim, stake and fulfillment reservations; rehydration as leases._

## The publish path

_`CpfpKind`, `ParentFee`, anchor validation, the fallback without CPFP._

## Signing routes

_S2 keys, per-game tweak, Fireblocks RAW sighash._

## Mosaic gate

_No claim or fronting until evaluator setup completes._

## Invariants

_Not yet written._
