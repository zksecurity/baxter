# Database migrations

For installation, backups and recovery, follow the
[operator upgrade guide](deploy.md#upgrading-from-v090-rc4-through-rc7).
This page describes changes to the on-disk format.

## Adding a migration

1. Add the next file in `internal/database/migrations/`. Use a four-digit
   sequence number and a short description, for example
   `0006_add_policy_index.sql`. Baxter embeds the files in the binary and
   applies them in order. Never edit, rename or reorder a released file.
2. Keep the SQL inside the transaction opened by `database.Open`. Avoid
   transaction control statements, connection settings and external side
   effects. Foreign keys are enabled. Keep the namespace and migration
   ledger readable by the code that runs before the upgrade.
3. For a data conversion, register a Go function in `conversions` in
   `internal/database/migrate.go` under the exact SQL filename. It runs
   after that file's SQL using the same `*Tx`. For readable records use
   `tx.Decode` and `tx.Encode`. For tokenized credentials and encrypted
   records from schemas 1–4 use `tx.DecodeSecret` and `tx.EncodeSecret`
   with the appropriate record labels. Never write plaintext secret values
   to a table, temporary file or log. Return errors to roll back. Treat
   released converters and their input formats as immutable too.
4. Add the file's SHA-256 digest to `TestMigrationLedger`. Use
   `sha256sum internal/database/migrations/0006_add_policy_index.sql`
   with the actual filename. The ledger records SQL bytes, including
   comments and whitespace. It cannot detect edits to Go code.
5. Exercise a fresh database and an upgrade from the previous schema
   with representative rows. Check both after reopening. Inject a failure
   during conversion and verify the old data and ledger survived, then
   retry. Run `go test ./internal/database ./internal/credservice`.

## What happens at unlock

For an existing database, Baxter authenticates the namespace and checks
the installed sequence, filenames and digests before running any pending
steps. A newer schema, gap or mismatch stops unlock. All pending steps
and their ledger entries commit together after a foreign key check.
There are no automatic downgrades.

For a new database, migrations run on empty tables before Baxter imports
the namespace and any legacy approvals and secrets. Converters must
accept an empty database. The importer must produce the latest format
directly. Baxter builds the database in a private file, syncs it, then
renames it into place and syncs the directory. After that point the
database is authoritative. Authenticated digests of the original files
let a restart finish cleanup without importing them twice.

Keep operational logs separate. A migration must work even when every
log file has been removed.
