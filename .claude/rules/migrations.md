---
paths:
  - "crates/rsauth-postgres/migrations/**"
  - "crates/rsauth-postgres/src/**"
---

# Migrations

Migrations in `crates/rsauth-postgres/migrations/` are plain SQL that sqlx embeds and applications run through `rsauth::migrate`.

## Before 1.0

No database exists that must be upgraded, so there is one baseline migration and no migration history.

1. Migrations may be edited or reset until the 1.0.0 release. Change the schema by editing `20261126170000_baseline.up.sql` (and its `.down.sql`) directly. Do not add a new migration file, and never write data migrations, upgrade paths, or plain-text leftovers for old rows.
2. Follow the `postgres-column-alignment` rule.
3. Change the repositories in `crates/rsauth-postgres/src/` and the startup schema check if the change needs it.
4. Run `make test-db` when Postgres is up.

## From 1.0

Committed migrations are immutable: add a new migration for every change. The hook `.claude/hooks/deny-migration-edits.py` enforces this; it is paused until the 1.0.0 release (not wired in `.claude/settings.json`), and the `version-bump` skill turns it back on with the `1.0.0` bump. A migration is append-only once a release tag includes it (sqlx checksums applied files), and breaking schema changes ship as expand, then contract; see "Upgrades and Compatibility" in `docs/design/rsauth.md`.

## Not Allowed

- Applying or reverting migrations by hand against a developer's database: `sqlx migrate run` or `revert`, `sqlx database drop` or `reset`. Tests use throwaway databases.
