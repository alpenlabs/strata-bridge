# Deposit state machine

One per deposit index: from the deposit request through signing, assignment, fulfillment, the cooperative payout, and the sweep.

## States and terminals

_Including `Skipped` and `Aborted`. Source: bridge-sm.md_

## Transition table

_State x event to state and outputs. Source: bridge-sm.md_

## Deposit signing round

_Graph availability gate, nonces, partials, deposit transaction. Source: bridge-sm.md, tx-graph.md_

## Assignment and fulfillment

_`WithdrawalAssigned`, the fulfillment duty and its re-emission, recipient and deadline invariants. Source: asm-integration.md_

## Cooperative payout and the hostage rule

_Why the assignee never publishes its own partial; coop-deadline exclusivity. Source: bridge-sm.md_

## Sweep round

_Safe-harbour sweep as an N-of-N round within the deposit machine. Source: opset-and-sweep.md_

## Classifier, retry and nag tables

_Source: bridge-sm.md_

## Invariants

_Source: bridge-sm.md_
