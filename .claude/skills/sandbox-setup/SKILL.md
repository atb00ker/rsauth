---
name: sandbox-setup
description: Prepare a fresh container or cloud sandbox to build and check this repository (wasm32 target, wasm-bindgen CLI, pnpm, Postgres for database tests). Use at the start of a session on a new machine, or when `make check` or `make test-db` fails because a tool, target, or service is missing.
---

# Sandbox Setup

Steps for a fresh Linux container. Run them once per machine, in this order, before `make check`.

## Every Session

1. `pnpm install` (Node.js from `.nvmrc`, pnpm 10). Without `node_modules`, Biome, markdownlint, `tsc`, and the TypeScript tests fail.
2. `rustup target add wasm32-unknown-unknown` and `cargo install wasm-bindgen-cli --version <v> --locked`, where `<v>` is the exact `wasm-bindgen = "=<v>"` pin in the root `Cargo.toml`. `make vault` (run by `make type-check` and `make test`) needs both; a different CLI version fails.
3. `make check`.

## Postgres for `make test-db`

Docker usually cannot run in a sandbox; use a local Postgres 16 server instead (`/usr/lib/postgresql/16/bin`). `initdb` refuses to run as root, so run it as the `postgres` user:

```bash
mkdir -p /tmp/pgdata && chown postgres /tmp/pgdata
su postgres -c "/usr/lib/postgresql/16/bin/initdb -D /tmp/pgdata --auth=trust"
su postgres -c "/usr/lib/postgresql/16/bin/pg_ctl -D /tmp/pgdata -o '-p 5433' -l /tmp/pg.log start"
make test-db DATABASE_URL=postgres://postgres@localhost:5433/postgres
```

Each test creates a throwaway database from the maintenance database, so the server needs no setup beyond this.

## What Only CI Checks

- CI may run a newer stable Clippy than the sandbox; fix what CI reports even when local Clippy is clean.
- `make boundaries` builds each sign-in method alone (`scripts/check-methods.sh`). Lints that fire only under some feature sets (`clippy::unused_async`, `clippy::redundant_clone`) stay off in `Cargo.toml`: turning them on breaks those single-method builds.

## Transient Failures

Registry timeouts and 429s are transient: re-run the failed job once. Anything that fails twice is a real failure; fix it.
