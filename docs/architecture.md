# Architecture

A bridge operator node is one process that watches Bitcoin, talks to the other operators, and
publishes the transactions the bridge protocol requires of it. Everything it decides is decided by
a small set of pure state machines; everything else in the node exists to feed those machines
events in the right order, save what they decide, and carry out the duties they emit. This page
describes that shape and the properties that hold across it. The protocol itself is specified in
"Glock-based Strata Bridge (v1)" and appears here only where the architecture needs it.

## The node at a glance

The node runs beside six other processes and trusts each of them differently.

```mermaid
flowchart LR
    subgraph chain["chain and sidesystem"]
        btc["bitcoind<br/>(RPC + ZMQ)"]
        asm["ASM runner<br/>(JSON-RPC)"]
    end
    subgraph node["strata-bridge (one process)"]
        direction TB
        pipeline["orchestrator pipeline"]
        sms["state machines"]
        exec["duty executors"]
        driver["transaction driver"]
        rpc["JSON-RPC + /healthz"]
        pipeline <--> sms
        pipeline -->|duties| exec --> driver
    end
    subgraph own["operator's own services"]
        s2["secret service<br/>(QUIC, mTLS)"]
        mosaic["Mosaic<br/>(JSON-RPC)"]
        fdb[("FoundationDB")]
    end
    peers["other operators<br/>(gossipsub)"]
    btc -->|buried blocks| pipeline
    driver -->|packages| btc
    asm -->|assignments,<br/>safe harbour| pipeline
    exec -->|proof inputs| asm
    peers <-->|signed messages| pipeline
    exec -->|sign| s2
    exec <-->|circuits, adaptors| mosaic
    pipeline -->|snapshots| fdb
    fdb -->|recovery| rpc
```

- **bitcoind** is the node's view of the chain, over RPC for queries and ZMQ for block
  notifications. It is trusted: a lying bitcoind misleads this node and only this node.
- **The ASM runner** ([alpenlabs/asm](https://github.com/alpenlabs/asm)) is a separate process,
  usually run by the same operator, that the node queries over JSON-RPC for withdrawal
  assignments, the safe-harbour flag, and the inputs to proofs. The node never runs the ASM
  state transition itself and never reads ASM manifests; see [asm.md](asm.md).
- **The secret service** holds every protocol key and signs blindly; see
  [secret-service.md](secret-service.md).
- **Mosaic** runs the garbled-circuit protocol between each pair of operators; see
  [mosaic.md](mosaic.md).
- **FoundationDB** holds one snapshot per state machine. Bridge state is not on local disk; see
  [storage.md](storage.md).
- **Other operators** are reached over one gossipsub topic. Every message is signed twice, and
  membership is checked per state machine before a message is acted on; see [p2p.md](p2p.md).

Inside the process there is one pipeline task, one detached task per duty, a transaction driver,
a read-only RPC server with its own copy of the state, and health probes. The pipeline is a
critical task: any error in it ends the process, and the node recovers from FoundationDB on the
next start. [node.md](node.md) covers startup, the RPC surface and health.

## Roles and covenants

The protocol names three roles: *signer*, which co-signs the presigned transaction graphs;
*operator* (also *filler*), which fronts withdrawals and claims reimbursement; and *watchtower*,
which contests bad claims. A node is not configured as one of these. It is a signer for every
graph, the operator of the graphs that carry its own operator index, and a watchtower for every
other operator's graphs. Each state machine takes the point of view its key implies, so the same
transition code runs as owner on one graph and as watchtower on the next.

A **covenant** is an operator set: one N-of-N signing set, identified by the untweaked MuSig2
aggregate of its members' keys. Every deposit, graph and stake is admitted under a covenant and
stays bound to it for life, which is what lets covenants coexist. When the operator set changes
(an admin addition or removal, an unstaking, a slash) the node prepares stakes for the next
covenant while the old covenant's deposits and graphs keep running under the old one. The code's
[`CovenantId`](../crates/primitives/src/covenant.rs) refines this with the height of the last
admin change, so that two admin activations of the same set are told apart for deposit-index
allocation; stakes are keyed by the aggregate key alone, since a set that returns can reuse its
stakes. [operator-set.md](operator-set.md) covers membership, exits and index allocation.

## Inputs and the event pipeline

Every input the node has is read by one multiplexer in a fixed priority order and handled by one
single-threaded loop. The order is a design decision: the node's own published messages come
first, so that what it has told peers is applied to its own state before anything else; shutdown
is observed only between events; chain facts come before anything derived from them.

| Priority | Source | Event |
| --- | --- | --- |
| 1 | Own published messages, looped back | `OuroborosMessage` |
| 2 | Shutdown request | `Shutdown` |
| 3 | bitcoind via the tracker, buried blocks only | `Block` |
| 4 | ASM snapshot | `SafeHarbour`, then `Assignment` |
| 5 | Gossip from peers, after signature verification | `GossipMessage` |
| 5 | Mosaic adaptor verification | `MosaicEvent` |
| 6 | Nag timer, retry timer | `NagTick`, `RetryTick` |

Each event goes through the same stages.

```mermaid
flowchart TB
    mux["EventsMux<br/>priority select"] --> route["route<br/>which state machines"]
    route --> classify["classify<br/>input → typed SM event<br/>(sender and recipient checks)"]
    classify --> apply["Applicator<br/>apply to a fixed point,<br/>draining signals"]
    apply --> persist["Persister<br/>one FDB transaction<br/>per causal group"]
    persist --> dispatch["DutyDispatcher<br/>filter, then spawn<br/>one task per duty"]
    dispatch --> exec["executors"]
```

*Route* finds the state machines an input concerns, by the indices the input names, and drops
inputs for machines this node does not track. *Classify* turns the input into a typed event, and
for a peer message checks that the sender is a member of the target machine's operator table and
is the operator it claims to be. *Apply* runs the event, then every signal it produced, then the
signals those produced, until the queue is empty. *Persist* writes the machines that changed, in
groups: a machine and the machines its signals reached are one group, so a signal's cause and
effect land in one transaction. *Dispatch* happens only after every group has committed. If
persistence fails, nothing is dispatched and the pipeline ends.

The code is [`Pipeline`](../crates/orchestrator/src/pipeline.rs),
[`EventsMux`](../crates/orchestrator/src/events_mux.rs),
[`Applicator`](../crates/orchestrator/src/applicator.rs) and
[`Persister`](../crates/orchestrator/src/persister.rs); see [orchestrator.md](orchestrator.md).

## Two-pass block processing

A block is one batch: one applicator, one commit, one dispatch. Within it the node makes two
passes over the block's transactions.

1. **Membership and stakes.** Every transaction is checked against every tracked stake, and
   slash and unstaking transactions are validated against the historical N-of-N scripts, which
   needs the spent output from bitcoind. Membership advances to the block, and stakes for the
   next covenant are prepared.
2. **Deposits and graphs.** Every transaction is classified against every tracked deposit and
   graph and applied, across all the machines it touches, before the next transaction is looked
   at; a later transaction therefore sees the state an earlier one left. After each transaction
   the node tries to register it as a deposit request, so that a take-back in the same
   transaction frees its cap slot first.

The first pass finishes before the second starts, so deposit admission sees the block-final
covenant and the stakes it needs. Last, while the safe-harbour latch is set, a scan over the
deposits runs in the same batch. The passes are in
[`events_classifier/onchain.rs`](../crates/orchestrator/src/events_classifier/onchain.rs).

Only buried blocks reach this loop. The tracker in `btc-tracker` holds blocks back until they
are `bury_depth` deep and absorbs reorgs shallower than that itself, so the state machines never
see a block undone.

## State machines, duties and signals

The four state machines in [`crates/bridge-sm`](../crates/bridge-sm) are pure: a transition takes
a state and an event and returns a new state, a list of **duties** for the executors, and a list
of **signals** for sibling machines. They do no I/O and read no storage.

| Machine | One per | Terminal states |
| --- | --- | --- |
| `OperatorSetSM` | node (singleton) | none |
| `StakeSM` | (covenant, operator) | `Unstaked`, `Slashed` |
| `DepositSM` | deposit index | `Spent`, `Aborted`, `Skipped` |
| `GraphSM` | (deposit, operator) | `Withdrawn`, `Slashed`, `Aborted` |

```mermaid
flowchart LR
    os["OperatorSetSM"] -->|"InitializeStake"| st["StakeSM"]
    gr["GraphSM"] -->|"GraphAvailable"| dp["DepositSM"]
    dp -->|"CooperativePayoutFailed<br/>DepositRequestTakenBack"| gr
    st -.->|"unstaking preimage<br/>(cross-machine context)"| gr
    st -.->|"unstaking preimage<br/>(cross-machine context)"| dp
```

Signals are the only way one machine changes another, and they are applied in the same batch as
their cause. One piece of data crosses machines without a signal: a stake's revealed unstaking
preimage is read just in time from the registry and handed to the graph or deposit machine as
read-only context. It lets a watchtower burn an unstaking operator's payout, and it stops this
node fronting a withdrawal it could no longer claim. Context creates no causal edge, so it is
never the reason two machines are persisted together.

A transition that cannot accept an event returns one of three errors, and the orchestrator maps
them to two outcomes. `Duplicate` and `Rejected` are logged and ignored. `InvalidEvent` is an
invariant violation, and the node halts on it. Events whose content comes from peers are softened
so that `InvalidEvent` becomes `Rejected`: a peer cannot crash the node. Events derived from the
chain are not softened, since a chain fact the machine cannot accept means the node's model of
the world is wrong, and continuing would be worse than stopping.

Two timers drive progress without new facts. On a retry tick each machine re-emits the duty its
current state is waiting on. On a nag tick each machine asks peers for the contributions it is
missing, and answers the nags addressed to it. Neither tick changes state, so neither is
persisted.

The protocol maps onto the machines as follows.

| Protocol phase | Machine |
| --- | --- |
| Key exchange, entry and exit, admin updates | `OperatorSetSM` |
| Staking, unstaking, slash observation | `StakeSM` |
| Deposit request, graph signing, deposit | `DepositSM` and `GraphSM` |
| Assignment, fulfillment, cooperative payout | `DepositSM` |
| Claim, contest, proofs, payout, slash, burn | `GraphSM` |
| Safe harbour sweep | `DepositSM` |

[state-machines.md](state-machines.md) covers the shared machinery; each machine has its own page.

## Duties, executors and the transaction driver

A duty carries everything its executor needs. The executor reads the chain, the external
services, and its own funds rows in the database; it never reads state-machine state. This is a
convention the executors keep rather than a type the compiler checks, and it is what lets the
machines be replayed from storage without the executors noticing.

```mermaid
sequenceDiagram
    participant SM as state machine
    participant P as pipeline
    participant E as executor
    participant W as wallet
    participant D as tx driver
    participant B as bitcoind
    SM->>P: duty
    P->>P: persist, filter (safe harbour, stake gate)
    P->>E: spawn detached task
    E->>W: fund and lease inputs
    E->>E: build and sign (S2 / Fireblocks)
    E->>D: publish with CpfpKind
    D->>B: send parent, then [parent, child] packages
    B-->>D: mempool / confirmations
    D-->>E: buried (ends the task)
    B-->>P: buried block (ZMQ)
    P->>SM: chain event
```

The dispatcher spawns each duty as a detached task, contains its panics, and never retries. A
retry is the state machine emitting the same duty again on the next retry tick, which is why
every executor must be idempotent: a withdrawal fulfillment, a stake funding, or a claim funding
is recorded in a first-writer-wins row before it is broadcast, and a later run of the same duty
adopts what the first run recorded.

An executor hands its signed transaction to the publish path with a `CpfpKind` that says which
output a fee-bumping child may spend and how the parent's fee is known. The driver in
`btc-tracker` owns the transaction from there: it sends the parent bare, opens a package, bumps
it with a child on every block and tick until it is buried or a conflicting spend is, and reports
the outcome. Executors never carry a confirmation back to a state machine. The machines learn
what happened on chain from buried blocks, through the same tracker, and from nothing else.

Fees and the child-planning side of CPFP are in [wallet.md](wallet.md); the driver and its package
state machine are in [tx-driver.md](tx-driver.md); the executor catalogue is in
[executors.md](executors.md).

## Finality and bury depth

The node has one notion of finality, `bury_depth` in the protocol params, and uses it at every
point where it decides that the chain will not change its mind:

- the tracker releases a block to the state machines only once it is `bury_depth` deep;
- the driver reports a transaction as done, and ends its package, at the same depth;
- the wallet drops a lease on an outpoint only once the spend is deeper than `bury_depth`, so a
  reorg cannot return an input to selection while a transaction that spends it is still alive;
- the driver gives up on a transaction only when a conflicting spend is that deep;
- at startup, stake publication is held until membership has caught up to the tip less
  `bury_depth`.

Because the depth is in the params, every operator agrees on when a deposit, a stake or a
withdrawal became final, which is what keeps their deposit indices and signing rounds in step.

## State and persistence

The registry of state machines lives in memory. After each batch the orchestrator writes a
postcard snapshot of every machine that changed to FoundationDB, one transaction per causal
group, membership and stake groups first and then deposits in index order. There is no event log:
each snapshot carries the height of the last block the machine processed, and that is the
replay cursor.

On restart the node loads every snapshot, fails if any row does not decode, and resumes the block
feed from the lowest cursor it found (or `genesis_height` on an empty database). Machines already
at or past a replayed block ignore it, deposit requests are deduplicated by outpoint, and old
blocks never admit deposits under membership that has since moved on. A crash between the groups
of one batch therefore leaves a prefix of the batch committed, and replay completes the rest.
[storage.md](storage.md) covers the layout and the database operations an operator must know.

## Proofs in a contested withdrawal

When a watchtower contests a claim, the game moves to proofs, and three parties prove things at
three moments.

```mermaid
sequenceDiagram
    participant O as owner (operator)
    participant C as Bitcoin
    participant W as watchtower
    participant M as Mosaic (watchtower side)
    participant MO as Mosaic (owner side)
    W->>C: contest
    Note over O: wait proof_delay_blocks
    O->>C: bridge proof (SP1 receipt in OP_RETURN)
    Note over W: invalid receipt, or heavier chain after counterproof_delay_blocks?
    W->>M: complete adaptor signatures with the counterproof
    W->>C: counterproof
    O->>MO: evaluate the counterproof
    alt circuit rejects the counterproof
        MO-->>O: fault secret
        O->>C: NACK, then contested payout
    else circuit accepts it
        Note over W: after the NACK timelock
        W->>C: ACK, then slash
    end
```

The **bridge proof** shows that the ASM's export record, under a Moho proof from the pinned
genesis, contains this operator's claim-unlock entry for this deposit. The **counterproof** shows
the bridge proof is bad: it does not verify, or a heavier chain since the same genesis contradicts
its export entry. The counterproof's public output is exactly the garbled circuit's input, which
is what ties the proof to the lock: the watchtower completes the adaptor signatures its
counterproof transaction needs from that output, and the owner extracts the fault secret for a
NACK only if evaluating the circuit on that same input rejects the counterproof. [proofs.md](proofs.md) covers the statements,
and [mosaic.md](mosaic.md) the circuit side.

A chain of trust anchors holds this together. The ASM genesis and the Moho verifying key are
baked into the bridge-proof guest; the bridge-proof verifying key is baked into the counterproof
guest; the params pin both guests' predicates; and the Mosaic circuit pins the counterproof
verifying key. Startup checks the last two links, each guest against its params predicate and
the circuit against the counterproof guest, and refuses to run on a mismatch. A change to any
guest changes every anchor downstream of it.

## Where secrets live

| Secret | Held by | Leaves it? |
| --- | --- | --- |
| Operator MuSig2 key, general and reserved wallet keys | secret service | never; signs only |
| MuSig2 nonce material | secret service | never |
| Unstaking preimages | secret service, derived per stake | returned to the node when a stake duty needs them |
| P2P Ed25519 key | secret service | exported to the node at startup for libp2p |
| Adaptor and fault secrets | Mosaic | never |
| Fireblocks API secret (optional custody) | node config | n/a |
| Native proof-host signing keys (tests only) | node config | n/a |

A compromised node can obtain any signature from the secret service and one share of any N-of-N
signature, and can read its own preimages; it cannot learn a key. The secret service derives
MuSig2 nonces deterministically from the message and key set, and the state machines keep that
safe by accepting the first nonce from each peer and rejecting the rest, so no key is ever
asked to sign the same message under two aggregate nonces.

## Safe harbour

The one irreversible switch in the node is the safe-harbour latch.

```mermaid
flowchart LR
    asm["ASM: Defcon flag<br/>at the tip"] --> latch["latch<br/>(first write wins,<br/>persisted first)"]
    latch --> admit["stop admitting<br/>deposits"]
    latch --> abort["abort deposits whose<br/>signing round has not begun"]
    latch --> sweep["N-of-N sweep of every<br/>live deposit to the<br/>safe-harbour address"]
    latch --> suppress["drop withdrawal-path duties<br/>at dispatch"]
```

The flag is read from the ASM at every buried block. The first activation the node sees is
persisted before anything acts on it, survives restarts, and is never cleared. From then on no
deposit request is admitted, deposits whose signing round has not begun are aborted, and every
deposit the bridge still holds is moved to the configured safe-harbour address by an N-of-N
signing round among the members of that deposit's own covenant. Duties on the withdrawal path
(fulfillment, payouts, claims, bridge proofs) are dropped at dispatch; defensive duties (contest,
counterproof, slash, burn) are not, so a dishonest operator gains nothing from the emergency.
[safe-harbour.md](safe-harbour.md) covers the scan and the sweep round.
