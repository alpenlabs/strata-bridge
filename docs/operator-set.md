# Operator set and covenants

The singleton membership machine: where membership comes from, how exits are validated, how covenants succeed one another, and how deposit indices stay canonical across them.

## Membership sources

_Params registration intervals and validated on-chain exits._

## Covenant identity

_A covenant is an operator set. `StakeKey` is keyed by the set's aggregate key, so each set has its own stakes; `CovenantId` adds the last admin-change height and is what deposit indices are allocated under. State what the height distinguishes._

## Block application order

_Exits first, admin updates second, at most one successor per block, never empty._

## Exit validation

_The historical N-of-N script check with ASM's parsers._

## Admin updates and pre-staking

_Time-delayed changes, stakes prepared for the next covenant._

## Deposit indices and the collision halt

_Per-covenant offset, `Skipped` requests still consume an index, why a collision halts._

## Startup reconciliation with the ASM

_Genesis-only today._

## Invariants

_Not yet written._
