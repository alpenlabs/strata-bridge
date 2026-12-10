# Operator set and covenants

The singleton membership machine: where membership comes from, how exits are validated, how covenants succeed one another, and how deposit indices stay canonical across them.

## Membership sources

_Params registration intervals and validated on-chain exits. Source: opset-and-sweep.md_

## Covenant identity

_A covenant is an operator set. `StakeKey` is keyed by the set's aggregate key, so each set has its own stakes; `CovenantId` adds the last admin-change height and is what deposit indices are allocated under. State what the height distinguishes. Source: opset-and-sweep.md_

## Block application order

_Exits first, admin updates second, at most one successor per block, never empty. Source: opset-and-sweep.md_

## Exit validation

_The historical N-of-N script check with ASM's parsers. Source: opset-and-sweep.md_

## Admin updates and pre-staking

_Time-delayed changes, stakes prepared for the next covenant. Source: opset-and-sweep.md_

## Deposit indices and the collision halt

_Per-covenant offset, `Skipped` requests still consume an index, why a collision halts. Source: opset-and-sweep.md, orchestrator.md_

## Startup reconciliation with the ASM

_Genesis-only today, STR-3621. Source: asm-integration.md_

## Invariants

_Source: opset-and-sweep.md_
