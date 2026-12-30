---
paths:
  - "crates/rsauth-postgres/migrations/**"
  - "crates/rsauth-postgres/src/**"
---

# Migrations

Migrations in `crates/rsauth-postgres/migrations/` are plain SQL that sqlx embeds and applications run through `rsauth::migrate`.

## Before 1.0

Use [the compatibility guidance](../skills/code-quality/COMPATIBILITY.md) to check whether the target schema can be recreated. Keep applied migrations intact for persistent installations.

1. For disposable schemas, edit `20261126170000_baseline.up.sql` and its `.down.sql` together. For persistent installations, preserve the applied baseline and append a migration.
2. Follow the `postgres-column-alignment` rule.
3. Change the repositories in `crates/rsauth-postgres/src/` and the startup schema check if the change needs it.
4. Run `cargo test --workspace --all-features --all-targets -- --ignored --skip real_browser_device_approval --skip fetches_microsoft_keys` when Postgres is up.

## From 1.0

Committed migrations are immutable: add a new migration for every change. The hook `.claude/hooks/deny-migration-edits.py` enforces this; it is paused until the 1.0.0 release (not wired in `.claude/settings.json`), and the `version-bump` skill turns it back on with the `1.0.0` bump. A migration is append-only once a release tag includes it (sqlx checksums applied files), and breaking schema changes ship as expand, then contract; see "Upgrades and Compatibility" in `docs/design/rsauth.md`.

## Not Allowed

- Applying or reverting migrations by hand against a developer's database: `sqlx migrate run` or `revert`, `sqlx database drop` or `reset`. Tests use throwaway databases.
