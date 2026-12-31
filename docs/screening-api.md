# Screening API

`crates/screening-api`: how a bridge node asks a separate service, run by the same operator, whether it may take two of its own actions. The crate holds everything both sides share. A service written in Rust depends on it; one in another language implements this page.

## Types and wire format

The crate keeps two things apart.

- **The types** (`AssessmentRequest`, `Assessment`) use the `rust-bitcoin` types and those of `crates/primitives`. The bridge and the service work only with these.
- **The wire format** (the `wire` module) names the encoding of every field that is not a plain number or string, through `serde`'s remote derive. A `Txid`, an `Amount` or a descriptor never uses its own `serde` implementation. A field that does not decode fails the whole message.

## Method

One JSON-RPC 2.0 method over HTTP(S), `screening_assess`. It takes the request as its only positional parameter and returns the answer as its result:

```json
{ "jsonrpc": "2.0", "id": 1, "method": "screening_assess", "params": [ { "version": 1, "action": { } } ] }
```

A deposit request that the node may take part in:

```json
{ "version": 1,
  "action": { "kind": "deposit_request",
              "drt_txid": "<hex>", "drt_vout": 0, "amount_sats": 200000000 } }
```

A withdrawal that ASM assigned to the node:

```json
{ "version": 1,
  "action": { "kind": "withdrawal_request",
              "deposit_idx": 7, "assignee": 1, "deadline": 900530,
              "amount_sats": 200000000, "operator_fee_sats": 300000,
              "destination": "<hex>" } }
```

The answer:

```json
{ "request_id": "<hex>", "decision": "proceed", "reason": "clean",
  "assessed_at_ms": 1763370000000, "expires_at_ms": 1763370060000 }
```

| Field | Encoding |
| --- | --- |
| `version` | Integer. A service must answer an unknown version with a JSON-RPC error |
| `drt_txid` | Lowercase hex, in the byte order that Bitcoin tools display |
| `drt_vout` | Integer, the output of that transaction |
| `deposit_idx`, `assignee` | Integers: the deposit and the operator that ASM assigned it to |
| `amount_sats`, `operator_fee_sats` | Integer satoshis. The user receives the amount minus the fee |
| `deadline` | Bitcoin block height |
| `destination` | BOSD descriptor, lowercase hex |
| `request_id` | 32-byte hash, lowercase hex |
| `decision` | `proceed`, `decline` or `defer` |
| `reason` | A short machine-readable reason, for logs and reports. The bridge does not act on it |
| `assessed_at_ms`, `expires_at_ms` | Unix time in milliseconds |

## Request ID

The ID is the blake3 hash of the request's JSON, without whitespace and with the fields in the order shown above. The same question always has the same ID, and any changed field makes a new request. An implementation in another language must reproduce the JSON byte for byte. The tests of the `wire` module hold example requests with their IDs.

## When an answer counts

- It carries the ID of the request that was asked.
- It is not dated more than 5 s in the future, has not expired, and lives no longer than the caller allows.
- It is `proceed` or `decline`. `defer` means "not yet".

Anything else is the same as no answer: the action waits and the node asks again. Silence is never a decision.

## Changing the format

Both sides reject unknown fields, and a service refuses a version it does not know. Any change to a name, an order or an encoding is therefore a protocol change: bump `PROTOCOL_VERSION` and upgrade both sides together.

The tests hold the exact bytes of every message. If one fails after a dependency update, the dependency changed the format: fix the encoding in `wire`, not the test.
