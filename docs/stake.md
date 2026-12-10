# Stake state machine and stake lifecycle

One per (signing set, operator): funding, unstaking presigning, publication, the unstaking intent and its preimage, unstaking, and slashing.

## States and transition table

_Source: bridge-sm.md_

## Owner versus peer asymmetry

_Source: bridge-sm.md_

## Preimage derivation and binding

_Derived in S2 from the funding outpoint; delivered only to graphs of the same stake. Source: opset-and-sweep.md_

## Publication gate

_Held back for replaced covenants and until replay catches up. Source: opset-and-sweep.md_

## Unstaking

_Intent, timelock, unstaking transaction; the fulfillment rule once the preimage is revealed; the dev-cli entry point. Source: opset-and-sweep.md, bridge-sm.md_

## Slashing

_Retained preimage, other graphs abort, the admin burn the node only observes. Source: opset-and-sweep.md_

## Invariants

_Source: bridge-sm.md, opset-and-sweep.md_
