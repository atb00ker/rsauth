# Development

How to work on RSAuth itself: the repository layout, the tools, and the checks. Applications that use RSAuth start with the [integration guide](./integration.md) instead.

## Repository Layout

| Path | Role |
| --- | --- |
| `crates/rsauth` | Facade: the only supported Rust surface; features `postgres`, `password`, and `email` (default), `microsoft`, `oidc`, `passkey`, `axum`, `smtp`, `webauthn`, and `vault` (opt-in), `opaque`, `migrate`, `contracts`, `crypto`, `testing`, `ts` |
| `crates/rsauth-core` | Domain: value objects, entities, ports, services, `AuthError`, request helpers (`bearer`, `client_ip`) |
| `crates/rsauth-crypto` | Session token issuer, HMAC-SHA256 keyed hasher, digest, and two-factor cipher |
| `crates/rsauth-microsoft` | Microsoft Entra ID access token verifier and the HTTPS fetch of the tenant's signing keys |
| `crates/rsauth-oidc` | OpenID Connect ID token verifier and the HTTPS fetch of the provider's discovery document and keys |
| `crates/rsauth-smtp` | SMTP `Mailer` on lettre (rustls on aws-lc-rs, `AUTH_SMTP_*` settings, a development log mode); depends on the core only |
| `crates/rsauth-webauthn` | WebAuthn verifier of security keys and passkeys (a second factor) on ring; pure Rust, no IO |
| `crates/rsauth-opaque` | OPAQUE password authentication (the only password protocol) on `opaque-ke`: the server port and a Rust client; pure Rust, no IO |
| `crates/rsauth-vault` | Client side of the key vault: data key, slots, seal, proof, recovery keys, record encryption; pure Rust, builds for WebAssembly |
| `crates/rsauth-postgres` | sqlx repositories and embedded migrations in the `auth` schema |
| `crates/rsauth-contracts` | Request and response DTOs (serde, utoipa, optional ts-rs) |
| `crates/rsauth-axum` | Opt-in axum adapter: router, guard layer, extractors, HTTP error responses |
| `packages/contracts` | npm package `@rsauth/contracts`, installed from git |
| `examples/server` | Minimal axum application that uses the facade |
| `docs` | [Design](./design/rsauth.md), [integration guide](./integration.md), and [ADRs](./adr/README.md) |

## Development

Prerequisites: Rust stable (1.94 or newer), Node.js 22.18 or newer with pnpm 10 (the TypeScript tests run on Node's built-in type stripping), and Docker for the local Postgres.

```sh
make install         # pnpm and Cargo dependencies
make check           # format, lint, type-check, test, boundaries
pnpm db:start        # local Postgres 18 on port 5433
make test-db         # tests that need Postgres, one throwaway database each (DATABASE_URL overrides)
make contracts       # regenerate TypeScript bindings after changing a contract
make package         # install @rsauth/contracts from git (HEAD) into a scratch app and type-check it
```

`make help` lists every target. [CLAUDE.md](../CLAUDE.md) holds the project rules for people and Claude Code.

## Shared Template

RSAuth follows the conventions of [template-rust-init](https://github.com/host39/template-rust-init) where they fit a library: the toolchain, `rustfmt.toml`, `.editorconfig`, `.nvmrc`, Biome and markdownlint settings, the Rust import and boundary scripts, Dependabot, the husky pre-commit hook with lint-staged, the VS Code settings, and the Claude Code rules, skills, settings, and migration hook.

These parts of the template do not apply, because RSAuth is a library that applications add, not an application:

| Template Part | Why Not Here |
| --- | --- |
| `apps/` (API, web, desktop, mobile), `native.mk`, `packages/native` | No application of its own; `examples/server` shows the facade in use |
| `packages/core`, `packages/database`, `packages/middleware`, `packages/logger` | The `crates/rsauth-*` crates play these roles for authentication |
| Seed data, `make migrate`, `make migrations` | Applications run the embedded migrations with `rsauth::migrate`; tests use throwaway databases |
| Bruno tests, `docs/openapi.md`, deployment guides, `.dockerignore` | No deployable API; axum route tests live in `crates/rsauth-axum/tests/routes` |
| `document-titles`, `shared-css-styles`, `add-domain`, `architecture`, `api-response-patterns`, `bruno-tests`, `dotted-error-messages`, `undraw-illustrations`, `.claude/launch.json` | Web app, API scaffolding, and app error conventions; RSAuth errors are `AuthError` variants |
| `rsauth` rule | Tells applications how to use RSAuth |
| `create-project.mjs` | Creates a project from the template |
| `code-quality.yml` workflow name | `ci.yml` holds the same lint and Rust jobs plus the method, package, and vault checks |
