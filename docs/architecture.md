# Architecture

A bridge operator node is one process. It watches Bitcoin, exchanges messages with the other
operators, and publishes the transactions that the bridge protocol requires of it.

The design rests on one separation. A small set of pure state machines makes every decision.
The rest of the node serves them: it feeds them events in the right order, saves what they
decide, and carries out the duties they emit.

This page describes that shape and the properties that hold across it. The protocol itself is
specified outside this repo, and appears here only where the architecture needs it.

## The node at a glance

The node depends on six other processes.

```mermaid
flowchart LR
    subgraph chain["chain and sidesystem"]
        btc["bitcoind<br/>(RPC + ZMQ)"]
        asm["ASM runner<br/>(JSON-RPC)"]
    end
    subgraph node["strata-bridge (one process)"]
        direction TB
        orchestrator["orchestrator"]
        sms["state machines"]
        exec["duty executors"]
        driver["transaction driver"]
        rpc["JSON-RPC + /healthz"]
        orchestrator <--> sms
        orchestrator -->|duties| exec --> driver
    end
    subgraph own["operator's own services"]
        s2["secret service<br/>(QUIC, mTLS)"]
        mosaic["Mosaic<br/>(JSON-RPC)"]
        fdb[("FoundationDB")]
    end
    peers["other operators<br/>(gossipsub)"]
    btc -->|buried blocks| orchestrator
    driver -->|packages| btc
    asm -->|assignments,<br/>safe harbour| orchestrator
    asm -->|proof inputs| exec
    peers <-->|signed messages| orchestrator
    exec -->|sign| s2
    exec <-->|circuits, adaptors| mosaic
    orchestrator -->|snapshots| fdb
    fdb -->|recovery| rpc
```

*Figure 1: the node and the six processes it depends on.*

Each neighbour plays a different part, and the node trusts each one differently.

- **bitcoind** is the node's view of the chain. The node queries it over RPC and receives block
  notifications over ZMQ. The node trusts it fully, so a lying bitcoind misleads this node, and
  only this node.
- **The ASM runner** ([alpenlabs/asm](https://github.com/alpenlabs/asm)) is a separate process,
  usually run by the same operator. The node asks it over JSON-RPC for three things: withdrawal
  assignments, the safe-harbour flag, and the inputs to proofs. The node never runs the ASM
  state transition itself. See [asm.md](asm.md).
- **The secret service** holds every protocol key. It signs what the node asks it to sign. It
  checks that a request is well formed, and never whether the protocol calls for the
  signature. See [secret-service.md](secret-service.md).
- **Mosaic** runs the garbled-circuit protocol between each pair of operators. See
  [mosaic.md](mosaic.md).
- **FoundationDB** stores one snapshot per state machine. It can run on another host, so the
  latest bridge state may not be on the node's local disk. See [storage.md](storage.md).
- **Other operators** are reached over one gossipsub topic. Every message carries two
  signatures. Before the node acts on a message, it checks that the sender is a member of the
  state machine the message is for. See [p2p.md](p2p.md).

Inside the process, the work is split across a few kinds of task. The orchestrator pipeline is
a single task that processes every event. Each duty runs in its own detached task. A
transaction driver, a read-only RPC server and a set of health probes run beside them. The RPC
server keeps its own copy of the state, which it rebuilds from FoundationDB.

The orchestrator pipeline is a critical task. Any error in it ends the process, and the node
recovers from FoundationDB on the next start. [node.md](node.md) covers startup, the RPC
surface and health.

## Roles and covenants

The protocol names three roles.

- A *signer* co-signs the presigned transaction graphs.
- An *operator*, also called a *filler*, fronts withdrawals and claims reimbursement. It can
  claim cooperatively, with signatures from the other operators, or unilaterally, through its
  presigned graph.
- A *watchtower* contests bad claims.

A node performs all three. It is a signer for every graph. It is the operator of the graphs
that carry its own operator index. It is a watchtower for every other operator's graphs. Each
state machine works out its point of view from its key, so the same transition code runs as
owner on one graph and as watchtower on the next.

A **covenant** is an operator set, which is to say one N-of-N signing set. It is identified by
the untweaked MuSig2 aggregate of its members' keys.

Every deposit, graph and stake is admitted under one covenant and stays bound to it for life.
This binding is what lets covenants coexist. Suppose the operator set changes, through an admin
addition or removal, an unstaking, or a slash. The node prepares stakes for the next covenant.
Meanwhile, the deposits and graphs of the old covenant keep running under the old one.

The code has a finer identity, [`CovenantId`](../crates/primitives/src/covenant.rs), which adds
the height of the last admin change to the aggregate key. The height tells apart two admin
activations of the same set, and deposit indices are allocated per `CovenantId`. Stakes are
keyed by the aggregate key alone. A set that returns therefore reuses its stakes, if they are
still present. [operator-set.md](operator-set.md) covers membership, exits and index
allocation.

## Inputs and the event pipeline

Every input to the node is read by one multiplexer and handled by one single-threaded loop.
The multiplexer reads its sources in a fixed priority order, and the order is a design
decision. Four rules explain it.

- The node's own published messages come first. What the node has told its peers is applied to
  its own state before anything else.
- Shutdown is observed only between events, so an event in progress always completes.
- Chain facts come before anything derived from them.
- A participation or fulfillment decision only gates the node's own actions, so it comes after
  every observation. A takeback, a reassignment or a safe-harbour activation that is already
  queued lands first.

| Priority | Source | Event |
| --- | --- | --- |
| 1 | Own published messages, looped back | `OuroborosMessage` |
| 2 | Shutdown request | `Shutdown` |
| 3 | bitcoind via the tracker, buried blocks only | `Block` |
| 4 | ASM snapshot | `SafeHarbour`, then `Assignment` |
| 5 | Gossip from peers, after signature verification | `GossipMessage` |
| 6 | Mosaic adaptor verification | `MosaicEvent` |
| 7 | This node's participation decisions, from a local channel | `ParticipationDecided` |
| 8 | This node's fulfillment decisions, from a local channel | `FulfillmentDecided` |
| 9 | Nag timer | `NagTick` |
| 10 | Retry timer | `RetryTick` |

Each event then goes through the same stages.

```mermaid
flowchart LR
    mux["EventsMux<br/>priority select"] --> route["route<br/>which state machines"]
    route --> classify["classify<br/>input → typed SM event<br/>(sender and recipient checks)"]
    classify --> apply["Applicator<br/>apply to a fixed point,<br/>draining signals"]
    apply --> persist["Persister<br/>one FDB transaction<br/>per causal group"]
    persist --> dispatch["DutyDispatcher<br/>filter, then spawn<br/>one task per duty"]
    dispatch --> exec["executors"]
```

*Figure 2: the stages that every event passes through.*

1. **Route.** The router reads the indices that the input names and finds the state machines it
   concerns. An input for a machine that this node does not track is dropped.
2. **Classify.** The classifier turns the input into a typed event. For a peer message it also
   checks the sender. The sender must be in the target machine's operator table, and must be
   the operator it claims to be.
3. **Apply.** The applicator runs the event. It then runs every signal the event produced, and
   every signal those produced, until none remain.
4. **Persist.** The persister writes the machines that changed, in groups. A machine and the
   machines its signals reached form one group, and each group is one database transaction. A
   signal's cause and its effect therefore land together.
5. **Dispatch.** Duties are dispatched only after every group has committed. If persistence
   fails, nothing is dispatched and the pipeline ends.

Code ref: [`Pipeline`](../crates/orchestrator/src/pipeline.rs),
[`EventsMux`](../crates/orchestrator/src/events_mux.rs),
[`Applicator`](../crates/orchestrator/src/applicator.rs) and
[`Persister`](../crates/orchestrator/src/persister.rs); also see [orchestrator.md](orchestrator.md).

## Two-pass block processing

A block is processed as one batch: one applicator, one commit per causal group, and one
dispatch. Within the
batch, the node makes two passes over the block's transactions.

1. **Membership and stakes.** Every transaction is checked against every tracked stake state
   machine. Slash and unstaking transactions are also validated against the historical N-of-N
   scripts, which requires fetching the spent output from bitcoind. At the end of the pass,
   membership advances to the block, and stakes for the next covenant are prepared.
2. **Deposits and graphs.** Every transaction is classified against every tracked deposit and
   graph, and applied across all the machines it touches. This happens one transaction at a
   time, so each transaction is applied on the latest view of the state machines.

The first pass finishes before the second starts. Deposit admission therefore sees the
covenant as it stands at the end of the block, along with the stakes that covenant needs.

If the safe-harbour latch is set, no new deposit request is admitted. Deposits already
in progress are split by one test: whether every operator's nonce for the deposit transaction
has been collected. A deposit past that point runs to completion, and is then swept.
[Safe harbour](#safe-harbour) covers the deposits that had not got that far.

Code ref: [`events_classifier/onchain.rs`](../crates/orchestrator/src/events_classifier/onchain.rs).

Only buried blocks reach this loop. The tracker in `btc-tracker` holds each block back until it
is `bury_depth` blocks deep, and absorbs shallower reorgs itself. The state machines never see a
block undone.

## State machines, duties and signals

The four state machines in [`crates/bridge-sm`](../crates/bridge-sm) are pure. A transition
takes a state and an event. It returns a new state, a list of **duties** for the executors, and
a list of **signals** for sibling machines. The machines do no I/O and produce no other side
effects directly.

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

*Figure 3: the signals between state machines, and the unstaking preimage passed as context.*

Signals are the only way one machine changes another. A signal is applied in the same batch as
the event that caused it.

One piece of data crosses machines without a signal: the unstaking preimage that a stake
reveals. The registry reads it just in time and hands it to the graph or deposit machine as
read-only context. The context has two uses. It lets a watchtower burn the payout of an
operator that is unstaking. It also stops this node from fronting a withdrawal that it could no
longer claim.

Context creates no causal edge, so it never causes two machines to be persisted together. This
is a workaround. It keeps each persistence group within the transaction size that FoundationDB
allows.

A transition that cannot accept an event returns one of three errors. The orchestrator maps
them to two outcomes.

- `Duplicate` and `Rejected` are logged and ignored.
- `InvalidEvent` is an invariant violation, and the node halts on it.

The source of the event changes this mapping. For events whose content comes from peers,
`InvalidEvent` is softened to `Rejected`, so that a peer cannot crash another peer's node.
Events derived from the chain are not softened. A chain fact that a machine cannot accept means
the node's model of the world is wrong. Continuing would be worse than stopping.

Two timers drive progress when no new fact arrives. On a retry tick, each machine re-emits the
duty that its current state is waiting on. The exception is a deposit in `Registered`, which
repeats its duty on each new block instead. On a nag tick, each machine asks its peers for the
contributions it is missing, and answers the nags addressed to it. Neither tick changes state,
so neither is persisted.

The protocol maps onto the machines as follows.

| Protocol phase | Machine |
| --- | --- |
| Key exchange, entry and exit, admin updates | `OperatorSetSM` |
| Staking, unstaking, slash observation | `StakeSM` |
| Deposit request, graph signing, deposit | `DepositSM` and `GraphSM` |
| Assignment, fulfillment, cooperative payout | `DepositSM` |
| Claim, contest, proofs, payout, slash, burn | `GraphSM` |
| Safe harbour sweep | `DepositSM` |

[state-machines.md](state-machines.md) covers the shared machinery. Each machine also has its
own page.

## Duties, executors and the transaction driver

A duty carries everything its executor needs. The executor reads from three places: the chain,
the external services, and its own funds rows in the database. It never reads state-machine
state. The compiler does not check this rule; the executors keep it by convention. The rule
matters because it lets the machines be replayed from storage without the executors noticing.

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
    D-->>E: valid tx status (ends the task)
    B-->>P: buried block (ZMQ)
    P->>SM: chain event
```

*Figure 4: the path of a duty from a state machine to the chain, and back as a chain event.*

The dispatcher spawns each duty as a detached task and contains its panics. It never retries.
A retry happens when the state machine emits the same duty again: on the next new block for a
participation request, and on the next retry tick for the others. A withdrawal is paid again only
through a new approval, which the retry tick asks for.

The same duty can therefore run more than once, so every executor must be idempotent.

Withdrawal fulfillment shows how. The executor chooses the inputs that fund the fulfillment
transaction. Before it broadcasts, it records those inputs in a database row. Only the first
write to that row succeeds. A later run of the same duty finds the row and uses the recorded
inputs instead of choosing new ones, so both runs spend the same inputs.

Stake funding and claim funding work the same way.

Publication goes through one path. The executor hands over its signed transaction together
with a `CpfpKind`. The `CpfpKind` says which output a fee-bumping child may spend, and how the
parent's fee is known. From there, the driver in `btc-tracker` owns the transaction. It first
sends the parent on its own.

What happens next depends on whether a child is possible. If the executor named no output for
a child, the driver only tracks the transaction. Otherwise, it bumps the transaction with a
child on each block and each tick, for as long as the parent is unconfirmed. Bumping on ticks
pauses after three attempts in a row that send nothing. Bumping stops for good once the parent
is mined, a conflicting spend appears, or no viable child can be built.

When the transaction reaches
the status that the executor asked to wait for, the driver reports it, and the duty's task
ends.

Executors never carry a confirmation back to a state machine. The machines learn what happened
on chain from buried blocks, which arrive through the same tracker. They have no other source.

A participation decision reaches a deposit as an ordinary event too. A deposit in `Registered` emits
a duty that asks whether this node takes part in it. It does so when it is registered, and again on
every new block. The retry tick does not repeat this duty. The decision arrives as a
`ParticipationDecided` event, and the state machine does not depend on who produced it. Today it
comes from this node's executor, which asks the [screening sidecar](screening-sidecar.md) if one is
configured and publishes the decision on a local channel that the multiplexer reads. A late or
repeated decision finds the deposit already decided and changes nothing.

Fees and the planning of CPFP children are in [wallet.md](wallet.md). The driver and its
package state machine are in [tx-driver.md](tx-driver.md). The executor catalogue is in
[executors.md](executors.md).

## Finality and bury depth

The node has one notion of finality: `bury_depth`, set in the protocol params. It applies
wherever the node decides that the chain will not change its mind.

- The tracker releases a block to the state machines only once it is `bury_depth` blocks deep.
- The driver reports a transaction as done and ends its package at the same depth, provided
  that the caller waits on `TxStatus::Buried`.
- The wallet drops a lease on an outpoint only once the spend is deeper than `bury_depth`.
- The driver gives up on a transaction when a conflicting spend is that deep. It also gives up
  earlier if a broadcast is rejected and a fee-bumping child cannot rescue it.
- At startup, stake publication is held until membership has caught up to the tip less
  `bury_depth`.

The depth lives in the params, so every operator agrees on when a deposit, a stake or a
withdrawal became final. That agreement keeps their deposit indices and signing rounds in
step.

## State and persistence

The registry of state machines lives in memory. After each batch, the orchestrator writes a
snapshot of every machine that changed to FoundationDB. Each causal group is one transaction.
Groups for membership and stakes are written first, followed by deposits in index order.

There is no event log. Each snapshot carries the height of the last block its machine
processed, and that height is the replay cursor. A machine in a terminal state carries no cursor,
since no later block can change it.

On restart, the node loads every snapshot, and fails if any row does not decode. It then
resumes the block feed from the lowest cursor it found, or from `genesis_height` on an empty
database. Three rules make the replay safe.

- A machine that is already at or past a replayed block ignores it.
- Deposit requests are deduplicated by outpoint.
- An old block never admits a deposit under membership that has since moved on.

A crash between the groups of one batch therefore leaves a part of the batch committed, and
replay completes the rest. [storage.md](storage.md) covers the layout and the database
operations an operator must know.

## Proofs in a contested withdrawal

When a watchtower contests a claim, the game moves to proofs.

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

*Figure 5: a contested withdrawal, from the contest to its two outcomes.*

Two proofs are involved. The **bridge proof** comes from the owner. It shows that the ASM's
export record contains this operator's claim-unlock entry for this deposit, under a Moho proof
that starts from the pinned genesis. The **counterproof** comes from a watchtower. It shows
that the bridge proof is not valid, in one of two ways: the bridge proof does not verify, or a
heavier chain from the same genesis contradicts its export entry.

The garbled circuit ties the counterproof to the lock. The public output of the counterproof
is exactly the input of the circuit. The watchtower uses that output to complete the adaptor
signatures that its counterproof transaction needs. The owner then evaluates the circuit on
the same input. Only if the circuit rejects the counterproof does the owner obtain the fault
secret, which it needs to sign a NACK. [proofs.md](proofs.md) covers the statements, and
[mosaic.md](mosaic.md) covers the circuit side.

A chain of trust anchors holds this together.

1. Two anchors are baked into the bridge-proof guest: the Moho verifying key and the Moho
   genesis state. The genesis state is derived from the ASM genesis and the ASM verifying key.
2. The counterproof guest bakes in the same two anchors. It checks the heavier chain against
   them. It also bakes in the bridge-proof verifying key.
3. The params pin the predicates of both guests.
4. The Mosaic circuit pins the counterproof verifying key.

Startup checks the last two links: each guest against its predicate in the params, and the
circuit against the counterproof guest. The node refuses to run on a mismatch. Dev mode skips
both checks. A change to any guest changes every anchor downstream of it.

## Where secrets live

| Secret | Held by | Leaves it? |
| --- | --- | --- |
| Operator MuSig2 key, reserved wallet key | secret service | never; signs only |
| General wallet key | secret service, or a Fireblocks vault when configured | never; signs only |
| MuSig2 nonce material | secret service | never |
| Unstaking preimages | secret service, derived per stake | returned to the node when a stake duty needs them |
| P2P Ed25519 key | secret service | exported to the node at startup for libp2p |
| Adaptor and fault secrets | Mosaic | never |
| Fireblocks API secret (optional custody) | node config | n/a |
| Native proof-host signing keys | node config | n/a |

The secret service exports one key: the P2P key, which libp2p needs inside the node's own
process. It never exports any other. That is a statement about its API, and it is weaker
than key secrecy against a compromised node. A compromised node can obtain any signature from
the secret service, including one share of any N-of-N signature. It can also read its own
preimages.

The secret service derives MuSig2 nonces deterministically from the message and the key set.
This is a design choice, and the state machines are what make it safe. They accept the first
nonce from each peer and reject any later one, so a key is never asked to sign the same message
under two aggregate nonces.

The secret service does not enforce that rule itself. It signs under whatever aggregate nonce
the node supplies. The guarantee therefore holds for a node that runs the state machines
faithfully. It does not hold against an attacker who controls the node, since that attacker can
ask for signatures that the state machines would never request.

## Safe harbour

The safe-harbour latch is the one irreversible switch in the node.

```mermaid
flowchart LR
    asm["ASM: Defcon flag<br/>at the tip"] --> latch["latch<br/>(first write wins,<br/>persisted first)"]
    latch --> admit["stop admitting<br/>deposits"]
    latch --> abort["abort deposits that have not<br/>collected their deposit nonces"]
    latch --> sweep["N-of-N sweep of every<br/>live deposit to the<br/>safe-harbour address"]
    latch --> suppress["drop withdrawal-path duties<br/>and participation requests<br/>at dispatch"]
```

*Figure 6: what the safe-harbour latch sets in motion.*

The node reads the flag from the ASM at every buried block. The first activation it sees is
persisted before anything acts on it. The latch survives restarts and is never cleared.

Once the latch is set, four things follow:

- No new deposit request is admitted.
- A deposit that has not yet collected its deposit nonces is aborted. No partial signature has
  been shared for it, so the abort is safe. A deposit past that point completes, and is then
  swept.
- Every deposit that the bridge still holds is swept to the configured safe-harbour address.
  The sweep is an N-of-N signing round among the members of that deposit's own covenant.
- Duties on the withdrawal path are dropped at dispatch. These are fulfillment, payouts, claims
  and bridge proofs. So are requests for a participation decision, since the deposits that wait
  for one are aborted.

Defensive duties are not dropped: contest, counterproof, slash and burn all still run. A
dishonest operator therefore gains nothing from the emergency.

The same rule has a cost for an honest operator. Suppose an operator has a unilateral claim in
progress when the latch activates. Its bridge proof and its payouts are now suppressed, while a
watchtower's contest and slash are not. That operator may therefore be slashed.

[safe-harbour.md](safe-harbour.md) covers the scan and the sweep round.
