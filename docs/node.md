# The node binary

`bin/strata-bridge`: how it starts, what it checks, the services it wires, the RPC it serves, and how it reports health.

## Modes and CLI

_Operator mode; the watchtower stub; config versus params split. Source: orchestrator.md_

## Startup sequence and checks

_Recovery from FDB, bitcoind and ASM checks, predicate and Mosaic vk checks, dev-mode skips. Source: orchestrator.md, proofs.md, asm-integration.md_

## Service wiring

_Diagram of tasks and channels; which tasks are critical. Source: orchestrator.md_

## RPC surface

_`stratabridge` namespace method table; cached registry and its staleness; exposure. Source: orchestrator.md_

## Health, metrics and logging

_`/healthz` components and the staleness rule, `strata_bridge_*` metrics, OTLP env vars. Source: orchestrator.md_

## Features and deployment

_`sp1` on the live path, `memory_profiling`, `fireblocks`; Docker image and compose stack pointers. Source: tooling-tests-ci.md_

## Configuration reference

_Config and params fields that the other pages do not own._
