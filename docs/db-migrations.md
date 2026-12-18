# Database schema and migrations

A bridge node keeps state that cannot be rebuilt from the chain: collected nonces and
signatures, funding reservations, the safe-harbour latch. A deployed bridge can never
regenesis, so every release must be able to start on the data the previous release wrote.

## For operators

Before starting a new release, stop the bridge and run that release's db tool against the
bridge's own config file:

```bash
strata-bridge-dbtool --config config.toml status
```

`status` shows the cluster and root directory, the stored schema version, and every table with
its row count and whether each row decodes strictly. Reads never need a flag.

A fresh node creates its database once:

```bash
strata-bridge-dbtool --config config.toml init --write
```

On development and staging nodes, `create_if_missing = true` under `[db]` lets the node do this
itself on first start, when the root directory does not exist at all. It defaults to `false`;
leave it off in production, where a mistyped root directory or cluster file must stop the node
rather than start it on an empty database.

A database written before version records existed is recorded once, after every row has been
checked:

```bash
strata-bridge-dbtool --config config.toml init --adopt --write
```

When a release changes the stored layout, stop the bridge and migrate with the new release's
tool before starting it:

```bash
strata-bridge-dbtool --config config.toml migrate          # dry run: counts and digest
strata-bridge-dbtool --config config.toml migrate --write  # copy forward
strata-bridge-dbtool --config config.toml status
```

`migrate` does nothing on a release without a storage change, so it is safe to run on every
upgrade. It seals the old data and copies it into the new version's directory, leaving the old
data in place. Compare the printed digest with the other operators before starting: it covers
only the protocol-level state every operator must share.

The digest compares only between nodes that stopped at the same block height, which `migrate`
prints next to it: the operator set, deposits and graphs all move with each processed block.
A node whose `max_active_deposits` cap skipped a deposit holds no graphs for it, so its digest
differs from a node without the cap. A matching digest shows that the operators hold the same
state, not that the migration converted it correctly.

Until a node of the new release has started, `undo --write` deletes the migrated copy and
unseals the old data, so the previous release can start again. It does the same after a
`migrate --write` that failed part-way. Once the new release has run, the old data is stale and
`prune --version <old> --write` deletes it; `prune` refuses before that.

The node refuses to start on a missing root (unless `create_if_missing` is set), a database
without a version record, a database of another schema version, or data sealed by a migration.
Each refusal names the command that resolves it.

The tool ships in the bridge image and with the release binaries. Built from source it is
`cargo build --release --bin strata-bridge-dbtool` at the same tag as the node.

## For developers

[`crates/db/src/schema.rs`](../crates/db/src/schema.rs) declares every stored table with its
subspace and value codec, and `SCHEMA_VERSION`, the layout this build reads and writes.

Postcard, which encodes the state machines, is positional: a field cannot be added, removed,
reordered or retyped without changing the bytes, and enum variants can only be appended. Types
from other crates (musig2, bitcoin, mosaic, zkaleido, predicate and descriptor types) are part of
the encoding too, so a dependency bump can change it.

When a change alters the stored encoding:

1. Bump `SCHEMA_VERSION`. Data of version 1 sits directly under the root; every later version
   gets its own `vN` directory beneath it.
2. Add the migration step from the previous version to
   [the db tool's `migrations` module](../bin/strata-bridge-dbtool/src/migrations/step.rs) and
   list it in `STEPS`. The step decodes rows with frozen copies of the previous version's types
   (the current types are what changed), converts them, and must be deterministic. A step must
   never change a value already committed in a signed transaction.
3. Tick "Storage change" in the PR template and describe the migration in the release notes.
