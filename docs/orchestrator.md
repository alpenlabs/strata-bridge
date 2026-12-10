# Orchestrator

`crates/orchestrator`: the layer that turns inputs into state-machine events, applies them, persists the result and dispatches duties. It owns ordering, admission, persistence, the safe-harbour latch and dispatch policy; the state machines own the protocol logic.

## Inputs and priorities

_The mux order and why own messages come first. Source: orchestrator.md_

## Off-chain path

_Routing to tracked machines, classification, sender and recipient checks, nag dedup. Source: orchestrator.md, p2p.md_

## On-chain path

_Two-pass block processing: the membership and stake pass over the whole block, then the deposit and graph pass applying each transaction across its machines before the next (a transaction sees the state the previous one left); exit observation, membership advance, the deposit admission pipeline (cap, stake readiness, index allocation, collision); one persist and one dispatch per block. Source: orchestrator.md_

## Applicator and signals

_Fixed-point application, mutation-driven persistence, the signal routing table. Source: orchestrator.md, bridge-sm.md_

## Cross-machine context

_The unstaking preimage: how it is resolved and what it suppresses. Source: bridge-sm.md_

## Persistence and recovery

_Causal groups, ordering, partial-commit tolerance, replay gates. Source: orchestrator.md, storage.md_

## Duty dispatch

_Safe-harbour suppression, the stake publication gate, detached execution and the idempotency assumption. Source: orchestrator.md_

## Covenants and coexistence

_A covenant is an operator set; `StakeKey` keys stakes by the set, `CovenantId` adds the admin-change height for index allocation; the collision halt. Source: orchestrator.md, opset-and-sweep.md_

## Invariants

_The table, with enforcement sites. Source: orchestrator.md_

## Assumptions, interfaces, configuration

_Source: orchestrator.md_
