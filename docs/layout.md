# Repository layout

What each crate, binary and top-level directory is for. Package names are given where they differ from the directory name. Crates compiled into a zkVM guest are flagged and must stay free of I/O.

## Node

_`bin/strata-bridge`, `crates/orchestrator`, `crates/bridge-sm`, `crates/bridge-exec`, `crates/btc-tracker`, `crates/operator-wallet`, `crates/common`, `crates/rpc`, `crates/memory_pprof`. Source: tooling-tests-ci.md_

## Protocol types

_`crates/primitives`, `crates/tx-graph`, `crates/connectors`, `crates/key-deriv`, `crates/algebra`. Which of these the counterproof guest compiles. Source: tooling-tests-ci.md, tx-graph.md_

## Integration

_`crates/asm-events`, `crates/p2p-types`, `crates/p2p-service`, `crates/mosaic-client-api`, `crates/mosaic-client`, `crates/db`._

## Secret service

_`crates/secret-service-proto`, `-client`, `-server`, `bin/secret-service`._

## Proofs

_`crates/proofs/common`, `bridge-proof`, `bridge-counterproof`, `guest-builder/sp1`, `bin/proof-datatool`._

## Tools and tests

_`bin/dev-cli`, `bin/strata-bridge-dbtool`, `crates/test-utils`, `functional-tests`, `docker`, `scripts`, `test-data` (verify: analyst reports it absent)._

## External dependencies

_Pinned `alpenlabs/asm` and `moho` crates and tags; `strata-p2p`; `bitcoind` version floor. Source: asm-integration.md, p2p.md_
