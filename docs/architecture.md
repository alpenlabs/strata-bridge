# Architecture

One bridge operator node, end to end: the processes it runs beside, the event pipeline, the state machines, the duties and executors, and the properties the whole holds together. Protocol detail appears only where the architecture needs it.

## The node at a glance

_One process, one pipeline task, detached duty tasks, an RPC task and health probes. Diagram of the node and the six external processes it talks to: bitcoind, the ASM runner, the secret service, Mosaic, FoundationDB, and peer nodes. Source: orchestrator.md, mosaic-s2.md_

## Roles and covenants

_Operator, watchtower and signer are points of view the same node takes per graph, not modes. A covenant is an operator set, which is to say one N-of-N signing set; `CovenantId` adds the height of the last admin change. Deposits, graphs and stakes pin the covenant they were admitted under, and several covenants coexist. Source: opset-and-sweep.md, orchestrator.md_

## Inputs and the event pipeline

_Buried blocks, ASM snapshots, gossip, Mosaic events and ticks enter one prioritised mux; events are routed, classified, applied to a fixed point, persisted in causal groups, and only then dispatched as duties. Diagram. Source: orchestrator.md_

## Two-pass block processing

_Stakes and membership over the whole block first, then deposits and graphs transaction by transaction: each transaction is applied across the machines it touches before the next one, so the next transaction sees the updated state. The safe-harbour scan runs last. Persistence and dispatch happen once per block. Source: orchestrator.md, opset-and-sweep.md_

## State machines, duties and signals

_The four pure state machines and their keys; duties go to executors, signals to sibling machines, cross-machine context carries the unstaking preimage. Error taxonomy: what is fatal, what is ignored. Protocol phase to state machine map. Source: bridge-sm.md_

## Duties, executors and the transaction driver

_A duty carries everything the executor needs; executors read only the chain, external services and their own funds rows. Publish path, CPFP, and how confirmations come back only as buried blocks. Source: exec-driver-wallet.md_

## Finality and bury depth

_The one `bury_depth` and its uses: state-machine blocks, driver status, lease pruning, settled reserved outputs, conflict burial. Source: exec-driver-wallet.md_

## State and persistence

_In-memory registry, one snapshot per state machine in FoundationDB, persist-before-dispatch, replay from the lowest stored height on restart. Source: storage.md, orchestrator.md_

## Proofs in a contested withdrawal

_Who proves what and when: the owner's bridge proof, the watchtower's counterproof, the garbled-circuit NACK. Trust anchors baked into the guests. Source: proofs.md_

## Where secrets live

_Table of every secret and which process holds it: S2, Mosaic, node memory, config, Fireblocks. Source: mosaic-s2.md_

## Safe harbour

_The one irreversible switch: ASM Defcon signal, first-write latch, admission halt, duty suppression, sweep. Source: opset-and-sweep.md_
