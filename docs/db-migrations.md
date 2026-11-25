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

Until a node of the new release has started, `undo --write` deletes the migrated copy and
unseals the old data, so the previous release can start again. Once the new release has run,
the old data is stale and `prune --version <old> --write` deletes it.

The node never creates its database and refuses to start on a missing root, a database without
a version record, a database of another schema version, or data sealed by a migration. Each
refusal names the command that resolves it.

The tool ships in the bridge image and with the release binaries. Built from source it is
`cargo build --release --bin strata-bridge-dbtool` at the same tag as the node.

## For developers

[`crates/db/src/schema.rs`](../crates/db/src/schema.rs) declares every stored table with its
subspace and value codec, and `SCHEMA_VERSION`, the layout this build reads and writes.

Postcard, which encodes the state machines, is positional: a field cannot be added, removed,
reordered or retyped without changing the bytes, and enum variants can only be appended. Types
from other crates (musig2, bitcoin, mosaic, zkaleido, predicate and descriptor types) are part of
the encoding too, so a dependency bump can change it.

Golden rows guard this. `crates/db/golden/v<N>/<table>/` holds encoded rows of every state
variant, recorded once for schema version N. `golden_rows_decode_strictly_at_this_schema`
requires every row of the current version to decode and re-encode to the same bytes, so any
change to the stored encoding fails CI.

When it fails:

1. Bump `SCHEMA_VERSION`. Data of version 1 sits directly under the root; every later version
   gets its own `vN` directory beneath it.
2. Add the migration step from the previous version to
   [`crates/db-migrations`](../crates/db-migrations/src/step.rs) and list it in
   `registered_steps`. The step decodes rows with frozen copies of the previous version's types
   (the current types are what changed), converts them, and must be deterministic. A step must
   never change a value already committed in a signed transaction.
3. Record the new version's golden rows. Update `GOLDEN_SCHEMA_DIR` in
   `crates/bridge-sm/src/testing/golden.rs`, then run the recorders:

   ```bash
   cargo nextest run -p strata-bridge-sm -p strata-bridge-db --run-ignored only -E 'test(record_golden)'
   ```
4. Tick "Storage change" in the PR template and describe the migration in the release notes.

Never re-record a released version's golden rows to make the check pass: they are the bytes
that deployed nodes hold.
