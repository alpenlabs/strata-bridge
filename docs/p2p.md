# Peer-to-peer layer

`crates/p2p-types`, `crates/p2p-service` and the orchestrator's ingress: what operators gossip, how it is signed twice, and what is checked before a message reaches a state machine.

## Message catalogue

_Table: variant, key, sender, meaning, consuming machine._

## Wire format

_Envelope and payload layers, freshness window._

## Signing encoding

_Domain separation by kind, context and nag kind; stability tests._

## Outbound path

_Sign, loop back, gossip; the bounded queue._

## Inbound path and authentication

_Library checks, then decode and verify, then membership per machine, then owner checks._

## Nags

_Generation, recipient filter, serving, dedup windows, self-nag, the descriptor exception._

## Ordering, idempotency and replay

_First-writer-wins, no app-level freshness._

## Connection management and rate limiting

_Not yet written._

## Invariants and configuration

_Not yet written._
