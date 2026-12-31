# Screening sidecar

A bridge operator can attach a **screening sidecar**: a separate service that screens deposit requests and withdrawals, and decides whether this node may act on them. The bridge defines the question, holds the action until the answer arrives, and enforces it. What the sidecar decides, and how, is up to the operator who runs it. On this page, "the sidecar" always means the screening sidecar.

It is off by default. A node without a `[screening_sidecar]` section behaves exactly as with `kind = "disabled"`. The node logs at startup whether the screening sidecar is enabled.

## The two actions

| Action | Asked when | If the sidecar declines |
|---|---|---|
| **Take part in a deposit request** | The node registers a new deposit request, before it produces graph data or signs | This node never signs. A deposit needs every operator, so it does not complete, and the depositor takes the request back after the recovery delay. The deposit index stays allocated, so indices stay aligned across operators. |
| **Pay a withdrawal assigned to this node** | ASM assigns a withdrawal to this node, before the payment duty is emitted | This node does not pay now. A decline is not final: the next duty asks again. If the sidecar keeps declining, ASM reassigns the withdrawal after its deadline, and another operator can pay it. |

A decision controls only this node's own action. The node keeps processing every block, assignment and peer message, and every defensive duty keeps running. A decision never revokes a transaction already signed or published.

## The rules

- **Silence is never a decision.** The client accepts only a `proceed` or `decline` that answers the exact request and is still fresh. No answer, an error, a malformed or stale answer, and `defer` all leave the action waiting, and the node asks again.
- **`defer` is not an error.** A sidecar that cannot decide yet (a lookup is slow, data has not arrived, a manual review is queued) answers `defer`.
- **A deposit decision is final.** It acts only on a deposit in `Registered`, and once applied it is stored with the deposit. A late or repeated decision cannot revive a deposit that was taken back or already decided.
- **A withdrawal decision is not final.** It counts only while the withdrawal is assigned to the operator it names. It is not stored, so every later payment attempt needs an approval of its own.

## Deposit requests, end to end

1. A buried block carries a deposit request. The node validates it, allocates its deposit index and applies the deposit cap exactly as without a sidecar. A request over the cap is registered directly as `Skipped(CapReached)`.
2. Every other request is registered in `Registered`. With a sidecar it stays in `Registered` until the sidecar decides; after a `proceed` it moves to `Accepted` and its graphs are built, as without it. Without a sidecar that happens at once. `Registered` keeps the unsigned deposit transaction.
3. The deposit's graph state machines are created in the same block either way, from that block's covenant and stake bindings, so a late approval cannot bind the deposit to a newer covenant or stake. While the deposit is in `Registered`, its graphs wait: they produce no graph data, do not ask peers for theirs, and reject peers' graph data, so nothing is signed.
4. While in `Registered`, the deposit still processes new blocks, a takeback by the depositor and a safe-harbour abort, which move it to `Aborted` and abort its graphs. Peer messages for it are rejected and recovered through nags once the node takes part.
5. While in `Registered`, the deposit state machine emits the `RequestParticipation` duty: when the deposit is registered, and again on every new buried block. The retry tick does not repeat it. The executor runs the duty: it asks the sidecar hook and waits for the decision. Requests for a deposit that is already being asked about do nothing.
6. The executor publishes the decision as a local `ParticipationDecided` event for that deposit. The deposit state machine does not depend on who produced it. The event loop takes it after any chain, assignment or safe-harbour event already queued, so a takeback or safe-harbour abort lands first. The deposit state machine then applies it:
   - `proceed` moves the deposit to `Accepted` and signals its graphs. They stop waiting, and this node's own graph starts producing its graph data, in one causal group persisted before any duty runs;
   - `decline` moves it to the terminal `Skipped(ScreeningFailed)`. Its graphs keep waiting and sign nothing. The index stays allocated, and the depositor takes the request back after the recovery delay.

   Outside `Registered` the event changes nothing, so a late or repeated decision has no effect.
7. If the client gives up without a decision (see [Timing](#timing)), nothing is published. The deposit stays in `Registered`, and the next new block asks again.

A deposit in `Registered` counts against `max_active_deposits`. Under safe harbour the duty is suppressed, so nothing new is asked, and the safe-harbour scan aborts registered deposits.

The skip reason is persisted. The monitoring RPC reports `Deposit cap reached` for a cap refusal and `Transaction screening failed` for a sidecar decline, including after restart. The node logs a cap refusal with `reason = "cap_reached"` and a decline with the same text as the RPC.

## Withdrawals, end to end

1. ASM assigns a withdrawal to this node. The deposit state machine in `Assigned` emits the `RequestFulfillmentDecision` duty on every assignment update from ASM and every retry tick.
2. A payment this node already broadcast and that is still in the mempool is re-driven without asking, so a restarted node keeps fee-bumping a payment that is already public.
3. Otherwise the executor checks that the fulfillment window is still open, asks the sidecar hook, and waits for the decision. Requests for an assignment that is already being asked about do nothing.
4. The executor publishes the answer as a local `FulfillmentDecided` event, approved or declined, that names the deposit and the assignee. The deposit state machine does not depend on who produced it. The event loop takes it after any chain, assignment or safe-harbour event already queued.
5. If the deposit is still `Assigned` to this node, the state machine decides:
   - approved: it emits the payment duty (`FulfillWithdrawalRequest`) for the current assignment. The recipient of a withdrawal never changes, and a new assignment only moves the deadline later. The payment duty passes the usual filters, so nothing is paid if safe harbour was activated or this node's unstaking preimage was revealed during the wait. The payment executor then checks the fulfillment window again before it pays;
   - declined: it emits nothing and stays in `Assigned`, so nothing is paid.

   If the withdrawal is now assigned to another operator, or is already paid, the decision changes nothing.
6. After a decline, or without a decision, the next assignment update or retry tick asks again. To keep this node from paying, the sidecar must decline every time it is asked, until ASM reassigns the withdrawal after its deadline. The node still serves that deposit's other duties.
7. Under safe harbour nothing new is asked: withdrawal duties, decision requests included, are suppressed before dispatch.

## The wire

One JSON-RPC method, `screening_assess`, over HTTP(S). [Screening API](screening-api.md) describes the messages, the request ID and the rules for changing the format. On top of those rules:

- The client accepts an answer that lives for at most 300 s.
- The times in an answer are compared with the bridge node's clock, so keep both clocks in sync. If the sidecar's clock runs more than 5 s ahead, the node drops its answers as stale and the action waits.
- Network, which policy the sidecar applies, and how the two are paired are deployment settings, not on the wire.

## Timing

One duty makes one request. After a failed call, a stale answer or a `defer`, the client calls the sidecar again 2 s later, up to 30 times. That gives the sidecar at least a minute to decide. If every call runs into `request_timeout`, the request ends after 31 timeouts plus that minute: about 3.5 minutes with the default 5 s.

If the client gives up, the action waits for its next duty: a deposit asks again on the next new buried block, and a withdrawal on the next assignment update from ASM or retry tick. So after a longer outage, or a long `defer`, an action does not resume within seconds.

The client remembers no answers, so every duty asks the sidecar. After a restart every pending action is asked again: a deposit on the next new buried block, not when the node starts, and a withdrawal on the next assignment update from ASM or retry tick. The first retry tick fires when the node starts.

## Configuration

```toml
[screening_sidecar]
kind = "enabled"
endpoint = "https://sidecar.internal:8099"
token_env = "BRIDGE_SIDECAR_TOKEN"
# request_timeout = { secs = 5, nanos = 0 }   # optional, default 5 s
```

- `endpoint`: plain HTTP is accepted only on a loopback address; a remote sidecar needs HTTPS. The URL must carry no credentials, query or fragment.
- `token_env`: the environment variable holding the bearer token sent with every call. No secret goes in the TOML file. Required, except on a node running with `dev = true` off mainnet.
- `request_timeout`: whole-call timeout, between 1 ms and 300 s.

The node checks this section at startup, before it starts any service, and does not start if it is invalid. The check does not contact the sidecar.

The retry delay (2 s), the number of retries (30) and the longest answer lifetime (300 s) are fixed in the client.

## Failure behaviour

- **The sidecar is down or slow.** Actions wait. Observation and defensive duties continue. A stalled call is cut off at `request_timeout`. Before each retry the node logs why: a failed call at `warn` with its error, a `defer` at `debug` with its reason.
- **The sidecar or its screening provider is down.** Deposits stay in `Registered` and withdrawals are not paid. Once the retries of a request run out, a deposit is asked about on the next new block, and a withdrawal on the next assignment update from ASM or retry tick.
- **The sidecar declines.** The node logs the decline at `warn` with the sidecar's reason.
- **The section is removed.** Deposits still in `Registered` move to `Accepted` without screening on the first new buried block after the node starts: that block asks about them, and without a sidecar the answer is to take part. Screening is then off on purpose.

## Who owns what

- `crates/screening-api`: the request and answer types, their wire format, the request ID, the freshness rule and the JSON-RPC method.
- `crates/screening-client`: the `[screening_sidecar]` configuration, and `ScreeningClient`, the HTTP client with its retries that implements `SidecarHook`.
- `crates/bridge-sm`: the `Registered` deposit state, the `RequestParticipation` and `RequestFulfillmentDecision` duties, the `ParticipationDecided` and `FulfillmentDecided` events, the `Skipped` reasons, and graphs that wait in `Created` until the node takes part. No sidecar dependency.
- `crates/bridge-exec`: the `SidecarHook` trait, running both requests, and publishing each decision as a local event. It uses the request types of `crates/screening-api` and does not know the client.
- `crates/orchestrator`: whether new deposits wait for a decision (`SMConfig::sidecar_hook_enabled`), and routing each decision to its deposit. It does not know the client.
- `bin/strata-bridge`: the startup check of the configuration, and the wiring.

## Writing a sidecar

Depend on `strata-bridge-screening-api` and implement `ScreeningApiServer` (always generated; the bridge enables the `client` feature), or follow [Screening API](screening-api.md) in another language. Answer `defer` when you cannot decide yet. Refuse a request whose `version` you do not know.

## Tests

```sh
cargo test -p strata-bridge-screening-api --all-features
cargo nextest run -p strata-bridge-screening-client
cargo test -p strata-bridge-sm --lib
cargo test -p strata-bridge-exec --lib sidecar_hook
cargo nextest run -p strata-bridge-orchestrator -E 'test(/participation|registration|decision|waiting|hook|fulfillment/)'
```

Some orchestrator tests need a FoundationDB cluster.
