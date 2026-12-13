---
paths:
  - "crates/rsauth-postgres/migrations/**"
  - "crates/rsauth-postgres/src/**"
---

# Migrations (Committed Files Are Read-Only for AI)

Migrations in `crates/rsauth-postgres/migrations/` are plain SQL that sqlx embeds and applications run through `rsauth::migrate`. sqlx stores a checksum for every applied migration in `auth._sqlx_migrations` and refuses to run when a committed file changes, so committed migrations are append-only.

## Workflow

1. Add `<timestamp>_<name>.up.sql` and `<timestamp>_<name>.down.sql` with a timestamp after the newest file.
2. Write the SQL in the new files. Follow the `postgres-column-alignment` rule; keep `.down.sql` an exact revert of `.up.sql`.
3. Change the repositories in `crates/rsauth-postgres/src/` and the startup schema check if the change needs it.
4. **Stop**: tell the developer to review the migration, and run `make test-db` when Postgres is up.

## Allowed

- **Read** any migration file with the Read or Glob tools.
- Write SQL in migration files that are **not committed yet**.

## Not Allowed

- Modifying, renaming, or deleting a migration that exists in the last commit, even to fix a comment. Fix mistakes with a new migration.
- Applying or reverting migrations by hand: `sqlx migrate run` or `revert`, `sqlx database drop` or `reset`.
- Shell commands against `crates/rsauth-postgres/migrations/`; use the file tools.

Before 1.0 the owner may ask to squash the history into one baseline (see CLAUDE.md). The owner does that squash, or turns the hook off for it; the hook stays on for everything else.

`.claude/hooks/deny-migration-edits.py` enforces this for Claude Code.
