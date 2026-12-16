# Storage

`crates/db` and `bin/strata-bridge-dbtool`: FoundationDB layout, the write model, recovery, and what an operator must know about the data.

## Backend and layout

_FoundationDB 7.3, directory and tuple layers, the nine subspaces with key, value and codec._

## Ownership

_Who writes and reads each table._

## Write model

_Causal groups, one transaction per group, ordering, retry, halt on failure._

## Recovery

_Paged read, decode-or-fail, identity checks, config override, resume height._

## Reservations

_First-writer-wins and wallet leasing._

## Schema versioning

_Postcard rules, `SCHEMA_VERSION`, root directory as escape hatch, no migrations yet._

## Database operations

_`[db]` config, several nodes per cluster, dbtool `status` and `verify`, growth, backup expectations._

## Invariants

_Not yet written._
