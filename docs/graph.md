# Graph state machine

One per (deposit, operator): the non-cooperative withdrawal game from the owner's and each watchtower's point of view.

## States and terminals

_Source: bridge-sm.md_

## Transition table

_Source: bridge-sm.md_

## Graph generation and signing

_`DepositParams`, Mosaic adaptor verification, the packing order of signatures. Source: tx-graph.md, mosaic-s2.md_

## Claim, contest, proof, counterproof, payout

_The game as the machine sees it, with timelocks. Source: bridge-sm.md, proofs.md_

## The two-fact abort and slash ordering

_Stake spend matched against the expected slash before any abort; the states that settle on one fact. Source: bridge-sm.md_

## Classifier order per state

_Source: bridge-sm.md_

## Retry and nag tables

_Source: bridge-sm.md_

## Post-STF hook: unstaking burn

_Source: bridge-sm.md_

## Invariants

_Source: bridge-sm.md_
