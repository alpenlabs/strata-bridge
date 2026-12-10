# Storage

`crates/db` and `bin/strata-bridge-dbtool`: FoundationDB layout, the write model, recovery, and what an operator must know about the data.

## Backend and layout

_FoundationDB 7.3, directory and tuple layers, the nine subspaces with key, value and codec. Source: storage.md_

## Ownership

_Who writes and reads each table. Source: storage.md_

## Write model

_Causal groups, one transaction per group, ordering, retry, halt on failure. Source: storage.md_

## Recovery

_Paged read, decode-or-fail, identity checks, config override, resume height. Source: storage.md_

## Reservations

_First-writer-wins and wallet leasing. Source: storage.md_

## Schema versioning

_Postcard rules, `SCHEMA_VERSION`, root directory as escape hatch, no migrations yet (STR-4458). Source: storage.md_

## Database operations

_`[db]` config, several nodes per cluster, dbtool `status` and `verify`, growth, backup expectations. Source: storage.md_

## Invariants

_Source: storage.md_
