# The node binary

`bin/strata-bridge`: how it starts, what it checks, the services it wires, the RPC it serves, and how it reports health.

## Modes and CLI

_Operator mode; the watchtower stub; config versus params split._

## Startup sequence and checks

_Recovery from FDB, bitcoind and ASM checks, predicate and Mosaic vk checks, dev-mode skips._

## Service wiring

_Diagram of tasks and channels; which tasks are critical._

## RPC surface

_`stratabridge` namespace method table; cached registry and its staleness; exposure._

## Health, metrics and logging

_`/healthz` components and the staleness rule, `strata_bridge_*` metrics, OTLP env vars._

## Features and deployment

_`sp1` on the live path, `memory_profiling`, `fireblocks`; Docker image and compose stack pointers._

## Configuration reference

_Config and params fields that the other pages do not own._
