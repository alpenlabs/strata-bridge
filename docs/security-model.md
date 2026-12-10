# Security model

What a bridge node guarantees, what it assumes, whom it trusts at each interface, when it halts on purpose, and which gaps are known and accepted. Written for triaging a security finding.

## What the node guarantees

_Numbered list in the asm style: own messages before external input; only buried blocks reach state machines; persist before dispatch; a peer message never crashes the node; first nonce and partial win, which is what makes S2's deterministic MuSig2 nonces safe; the assignee never publishes its own payout partial; the safe-harbour latch is irreversible. Source: every report's_

## Deliberate halts

_Every fatal condition and why halting is right: deposit index collision, invariant violation on an on-chain event, persist failure, ASM params mismatch, startup checks. Source: orchestrator.md, opset-and-sweep.md_

## What the node assumes

_bitcoind (txindex, honest chain, ZMQ ordering), the ASM runner (unproven assignments and safe harbour), params distribution, peers (membership allowlist, idempotency as replay protection), S2 and Mosaic reachability, FoundationDB access control, executor idempotency. Source: of each report._

## Trust boundaries by interface

_Table: interface, what crosses it, what is verified on this side, what is trusted. Rows for bitcoind RPC/ZMQ, ASM RPC, P2P envelope vs app signature, S2, Mosaic, Fireblocks, FDB, bridge RPC. Source: of each report._

## Secrets and what a compromised node can do

_S2 blind-signing consequences, fault-secret reuse, P2P key export. Source: mosaic-s2.md_

## Proof soundness anchors

_Genesis and verifying keys baked into the guests, params predicates, the Mosaic vk hash check; the native host, dev mode and the `AlwaysAccept` predicate are test-only configurations and are stated as such. Source: proofs.md_

## Known gaps and accepted risks

_Items the team has decided to carry, each with its ticket where one exists: STR-3621, STR-2667, STR-4458, STR-3889, all-of-N sweep liveness, no app-level P2P freshness. Source: open questions across reports, to be confirmed by Rajil._
