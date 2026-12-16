# Stake state machine and stake lifecycle

One per (signing set, operator): funding, unstaking presigning, publication, the unstaking intent and its preimage, unstaking, and slashing.

## States and transition table

_Not yet written._

## Owner versus peer asymmetry

_Not yet written._

## Preimage derivation and binding

_Derived in S2 from the funding outpoint; delivered only to graphs of the same stake._

## Publication gate

_Held back for replaced covenants and until replay catches up._

## Unstaking

_Intent, timelock, unstaking transaction; the fulfillment rule once the preimage is revealed; the dev-cli entry point._

## Slashing

_Retained preimage, other graphs abort, the admin burn the node only observes._

## Invariants

_Not yet written._
