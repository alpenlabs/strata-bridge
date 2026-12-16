# Sidecar

A bridge operator can attach a **sidecar**: a separate service that decides whether this node may take two of its own actions. The bridge defines the question, holds the action until the answer arrives, and enforces it. What the sidecar decides, and how, is up to the operator who runs it.

The sidecar is off by default. A node without a `[sidecar]` section behaves exactly as before.

## The two actions

| Action | Asked when | If the sidecar declines |
|---|---|---|
| **Take part in a deposit request** | The node registers a new deposit request, before it produces graph data or signs | This node never signs. A deposit needs every operator, so it does not complete, and the depositor takes the request back after the recovery delay. The deposit index stays allocated, so indices stay aligned across operators. |
| **Pay a withdrawal assigned to this node** | In the fulfillment executor, next to its deadline check, before it funds the payment | This node does not pay. ASM reassigns the withdrawal after its deadline, and another operator pays it. |

A decision controls only this node's own action. The node keeps processing every block, assignment and peer message, and every defensive duty keeps running. A decision never revokes a transaction already signed or published.

## The rules

- **Silence is never a decision.** The node acts only on a `proceed` or `decline` that answers the exact request and is still fresh. No answer, an error, a malformed or stale answer, and `defer` all leave the action waiting, and the node asks again.
- **`defer` is not an error.** A sidecar that cannot decide yet (a lookup is slow, data has not arrived, a manual review is queued) answers `defer`.
- **A deposit decision is final.** It acts only on a deposit in `Registered`, and once applied it is stored with the deposit. A late or repeated answer cannot revive a deposit that was taken back or already decided.
- **A withdrawal approval is checked on every attempt.** Each attempt to pay checks the answer again; an approval counts while it is valid (at most 300 s) and only for the exact assignment it answers.

## Deposit requests, end to end

1. A buried block carries a deposit request. The node validates it, allocates its deposit index and applies the deposit cap exactly as without a sidecar. A request over the cap is registered directly as `Skipped(CapReached)`.
2. Without a sidecar, every other request starts in `Accepted` and its graphs are built, as before. With a sidecar, it starts in `Registered` and waits there until the hook decides. `Registered` keeps the unsigned deposit transaction.
3. The deposit's graph state machines are created in the same block either way, from that block's covenant and stake bindings, so a late approval cannot bind the deposit to a newer covenant or stake. While the deposit is in `Registered`, its graphs wait: they produce no graph data, do not ask peers for theirs, and reject peers' graph data, so nothing is signed.
4. While in `Registered`, the deposit still processes new blocks, a takeback by the depositor and a safe-harbour abort, which move it to `Aborted` and abort its graphs. Peer messages for it are rejected and recovered through nags once the node takes part.
5. The pipeline asks the hook about every deposit in `Registered` after every committed batch, and once at startup. The first ask starts a call in the background.
6. When the answer arrives, the client wakes the pipeline (`SidecarHookDecision`). The mux delivers it after any observation already queued, so a takeback or safe-harbour update lands first. The pipeline then applies the answer:
   - `proceed`: `ParticipationDecided { participate: true }` moves the deposit to `Accepted` and signals its graphs (`ParticipationAccepted`). They stop waiting, and this node's own graph starts producing its graph data, in one causal group persisted before any duty runs;
   - `decline`: `ParticipationDecided { participate: false }` moves it to the terminal `Skipped(ScreeningFailed)`. Its graphs keep waiting and sign nothing. The index stays allocated, and the depositor takes the request back after the recovery delay.

   The deposit state machine rejects `ParticipationDecided` in any state other than `Registered`, so a late or repeated answer changes nothing.

A deposit in `Registered` counts against `max_active_deposits`. Nothing is asked while safe harbour is active: the safe-harbour scan aborts registered deposits.

The skip reason is persisted. The monitoring RPC reports `Deposit cap reached` for a cap refusal and `Transaction screening failed` for a sidecar decline, including after restart. Structured logs record `cap_reached` and `screening_failed`, respectively.

## Withdrawals, end to end

1. ASM assigns a withdrawal to this node. The deposit state machine in `Assigned` emits the payment duty (`FulfillWithdrawalRequest`) on every buried block and every retry tick.
2. A payment this node already broadcast and that is still in the mempool is re-driven without asking, so a restarted node keeps fee-bumping a payment that is already public.
3. Any other attempt is checked by the fulfillment executor, next to its deadline check, in order:
   1. The duty must still match the deposit's assignment as last persisted: this node, the same deadline and destination. A stale duty is dropped, never paid.
   2. The executor pays only if the sidecar has answered `proceed` for this exact assignment and the answer has not expired. Recorded funding inputs do not stand in for an answer: the record is keyed by deposit index only and outlives the payment it was made for. The attempt that asks waits up to 60 s for the answer, so a fresh approval is used before it expires, and after the wait checks again that the fulfillment window is open and that the duty still matches the assignment (safe harbour can sweep the deposit meanwhile); otherwise it skips this attempt, and the next attempt of the duty checks again.
4. On `decline` this node never pays: ASM reassigns the withdrawal after its deadline and another operator pays it. The node still serves that deposit's other duties.
5. Under safe harbour nothing is asked; the dispatcher suppresses withdrawal duties as before.

## The wire

One JSON-RPC 2.0 method, `sidecar_assess`, over HTTP(S). The types live in `crates/sidecar-api`; both sides use them.

Request:

```json
{ "version": 1,
  "action": { "kind": "deposit_request",
              "drt_txid": "<hex>", "drt_vout": 0, "amount_sats": 200000000 } }
```

```json
{ "version": 1,
  "action": { "kind": "withdrawal_request",
              "deposit_idx": 7, "assignee": 1, "deadline": 900530,
              "amount_sats": 200000000, "operator_fee_sats": 300000,
              "destination": "<hex BOSD descriptor>" } }
```

Answer:

```json
{ "request_id": "<hex>", "decision": "proceed", "reason": "clean",
  "assessed_at_ms": 1763370000000, "expires_at_ms": 1763370060000 }
```

- `request_id` is the blake3 hash of the request's JSON, computed with `crates/sidecar-api`. Any changed field is a new request.
- An answer counts only if its `request_id` matches, it was not given in the future, it has not expired, and it lives no longer than 300 s.
- Both sides reject unknown fields. Adding or renaming a field is a protocol change: bump `version` and upgrade both sides together.
- Network, which policy the sidecar applies, and how the two are paired are deployment settings, not on the wire.

## Timing

A deposit answer wakes the pipeline at once, and again once it has expired and the 2 s retry interval has passed; a failed call, or a `defer`, schedules its own wake-up 2 s later. A withdrawal answer wakes nothing: the executor attempt that asked waits for it (up to 60 s), and otherwise the duty's next attempt (every buried block and retry tick) asks again. The same request is never asked more than once per retry interval. Calls run in the order they were asked, eight at a time.

Answers live in memory only and count for at most 300 s. After a restart every pending action is asked again.

## Configuration

```toml
[sidecar]
kind = "enabled"
endpoint = "https://sidecar.internal:8099"
token_env = "BRIDGE_SIDECAR_TOKEN"
# request_timeout = { secs = 5, nanos = 0 }   # optional, default 5 s
```

- `endpoint`: plain HTTP is accepted only on a loopback address; a remote sidecar needs HTTPS. The URL must carry no credentials, query or fragment.
- `token_env`: the environment variable holding the bearer token sent with every call. No secret goes in the TOML file. Required, except on a node running with `dev = true` off mainnet.
- `request_timeout`: whole-call timeout, between 1 ms and 300 s.

The retry interval (2 s), the longest answer lifetime (300 s) and the number of concurrent calls (8) are fixed in the client; they follow from the node's own load and are not tuning knobs.

## Failure behaviour

- **The sidecar is down or slow.** Actions wait. Observation and defensive duties continue. A stalled call is cut off at `request_timeout`. Each failure is logged by class (`timeout`, `connect`, `http_status=N`, `rpc_error=CODE "message"`, `decode`, `stale_or_unbound`, `panicked`, `other`), never with the raw error.
- **The sidecar or its screening provider is down.** Deposits stay in `Registered` and withdrawals are not paid; the client asks again every 2 s.
- **The section is removed.** Deposits still in `Registered` move to `Accepted` without screening when the node starts, because screening is then off on purpose.

## Who owns what

- `crates/sidecar-api`: the wire types, the request ID, the freshness rule and the JSON-RPC method.
- `crates/sidecar-client`: the HTTP client, the in-memory answers, the background worker and wake-ups, and `SidecarHook` for `SidecarClient`.
- `crates/bridge-sm`: the `Registered` deposit state, the `ParticipationDecided` event, the `Skipped` reasons, and graphs that wait in `Created` until the node takes part. No sidecar dependency.
- `crates/bridge-exec`: the `SidecarHook` trait and its request and decision types, and the withdrawal check next to the deadline check. No sidecar dependency.
- `crates/orchestrator`: re-exports the hook, the `SidecarHookDecision` event, and asking about and applying deposit decisions after every committed batch. No sidecar dependency.
- `bin/strata-bridge`: the `[sidecar]` configuration and its wiring.

## Writing a sidecar

Depend on `strata-bridge-sidecar-api` and implement `SidecarRpcServer` (always generated; the bridge enables the `client` feature). Answer `defer` when you cannot decide yet. Refuse a request whose `version` you do not know.

## Tests

```sh
cargo test -p strata-bridge-sidecar-api --all-features
cargo nextest run -p strata-bridge-sidecar-client
cargo test -p strata-bridge-sm --lib
cargo test -p strata-bridge-exec --lib sidecar_hook
cargo nextest run -p strata-bridge-orchestrator -E 'test(/sidecar_hook|participation|registered|decision/)'
```

Some orchestrator tests need a FoundationDB cluster.
