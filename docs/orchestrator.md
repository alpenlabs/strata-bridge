# Orchestrator

`crates/orchestrator`: the layer that turns inputs into state-machine events, applies them, persists the result and dispatches duties. It owns ordering, admission, persistence, the safe-harbour latch and dispatch policy; the state machines own the protocol logic.

## Inputs and priorities

_The mux order and why own messages come first._

## Off-chain path

_Routing to tracked machines, classification, sender and recipient checks, nag dedup._

## On-chain path

_Two-pass block processing: the membership and stake pass over the whole block, then the deposit and graph pass applying each transaction across its machines before the next (a transaction sees the state the previous one left); exit observation, membership advance, the deposit admission pipeline (cap, stake readiness, index allocation, collision); one persist and one dispatch per block._

## Applicator and signals

_Fixed-point application, mutation-driven persistence, the signal routing table._

## Cross-machine context

_The unstaking preimage: how it is resolved and what it suppresses._

## Persistence and recovery

_Causal groups, ordering, partial-commit tolerance, replay gates._

## Duty dispatch

_Safe-harbour suppression, the stake publication gate, detached execution and the idempotency assumption._

## Covenants and coexistence

_A covenant is an operator set; `StakeKey` keys stakes by the set, `CovenantId` adds the admin-change height for index allocation; the collision halt._

## Invariants

_The table, with enforcement sites._

## Assumptions, interfaces, configuration

_Not yet written._
