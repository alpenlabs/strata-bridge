# Peer-to-peer layer

`crates/p2p-types`, `crates/p2p-service` and the orchestrator's ingress: what operators gossip, how it is signed twice, and what is checked before a message reaches a state machine.

## Message catalogue

_Table: variant, key, sender, meaning, consuming machine. Source: p2p.md_

## Wire format

_Envelope and payload layers, freshness window. Source: p2p.md_

## Signing encoding

_Domain separation by kind, context and nag kind; stability tests. Source: p2p.md_

## Outbound path

_Sign, loop back, gossip; the bounded queue. Source: p2p.md_

## Inbound path and authentication

_Library checks, then decode and verify, then membership per machine, then owner checks. Source: p2p.md_

## Nags

_Generation, recipient filter, serving, dedup windows, self-nag, the descriptor exception. Source: p2p.md_

## Ordering, idempotency and replay

_First-writer-wins, no app-level freshness. Source: p2p.md_

## Connection management and rate limiting

_Source: p2p.md_

## Invariants and configuration

_Source: p2p.md_
