# Deposit state machine

One per deposit index: from the deposit request through signing, assignment, fulfillment, the cooperative payout, and the sweep.

## States and terminals

_Including `Skipped` and `Aborted`._

## Transition table

_State x event to state and outputs._

## Deposit signing round

_Graph availability gate, nonces, partials, deposit transaction._

## Assignment and fulfillment

_`WithdrawalAssigned`, the fulfillment duty and its re-emission, recipient and deadline invariants._

## Cooperative payout and the hostage rule

_Why the assignee never publishes its own partial; coop-deadline exclusivity._

## Sweep round

_Safe-harbour sweep as an N-of-N round within the deposit machine._

## Classifier, retry and nag tables

_Not yet written._

## Invariants

_Not yet written._
