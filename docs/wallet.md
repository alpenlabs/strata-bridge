# Operator wallet

`crates/operator-wallet` and the fee policy it serves: two watch-only wallets, custody and signer selection, leases, fee estimation and CPFP child planning, and the Fireblocks backend. This page supersedes the former fee-bumping page.

## Wallets and custody

_General and reserved; keys never held; signer and custody enums._

## Leases

_Drop, commit, prune at bury depth, overlap for replacement children, selection under the write guard._

## Fee sources and policy

_Where the next-block estimate comes from, the premium, floor and cap, the lazy fee memo, the deadline class._

## CPFP child planning

_Anchors (keyed and multi), owned outputs, the child that spends one and adds the smallest general input; what each duty declares as `CpfpKind`._

## Funding selection

_Confirmed versus buried inputs per duty kind._

## Sync

_Source of UTXOs and the pruning rule._

## Fireblocks

_RAW sighash signing, polling, idempotent external ids, local verification, the presigned-payout caveat._

## Invariants

_Not yet written._
