# Duty executors

`crates/bridge-exec`: one executor per duty, the data each one needs from the duty, what it signs, and the single publish path.

## The executor contract

_No state-machine reads; funds rows only; idempotency by first-writer-wins rows and mempool re-drive; retries only via re-emitted duties. Source: exec-driver-wallet.md_

## Executor catalogue

_Table: duty, inputs carried, signer, funding source, CPFP kind, deadline class. Source: exec-driver-wallet.md_

## Funds rows and restart

_Claim, stake and fulfillment reservations; rehydration as leases. Source: exec-driver-wallet.md, storage.md_

## The publish path

_`CpfpKind`, `ParentFee`, anchor validation, the fallback without CPFP. Source: exec-driver-wallet.md_

## Signing routes

_S2 keys, per-game tweak, Fireblocks RAW sighash. Source: exec-driver-wallet.md, mosaic-s2.md_

## Mosaic gate

_No claim or fronting until evaluator setup completes. Source: mosaic-s2.md_

## Invariants

_Source: exec-driver-wallet.md_
