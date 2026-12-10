# Developer workflow

Prerequisites, build, lint, test and coverage, and where the local recipes differ from CI.

## Prerequisites

_FDB client and server, bitcoind, protoc, SP1 toolchain for guests, uv. Source: tooling-tests-ci.md_

## Build and lint

_`just` recipes; what `just lint` does not cover (bins, taplo). Source: tooling-tests-ci.md_

## Unit tests

_nextest, `ZKVM_MOCK`, the services tests need. Source: tooling-tests-ci.md_

## Functional tests and coverage

_Pointers to testing.md and `just cov-unit`._

## Workspace conventions

_Lints denied, toolchain policy, the crates.io cooldown, feature flags. Source: tooling-tests-ci.md_
