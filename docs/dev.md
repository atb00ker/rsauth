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
make audit           # cargo deny (advisories, licenses, sources) and pnpm audit --prod; needs cargo-deny
```

`make help` lists every target. [CLAUDE.md](../CLAUDE.md) holds the project rules for people and Claude Code.

## Dependency Updates

RSAuth follows the [DotMCP dependency review](https://github.com/atb00ker/dotmcp/blob/main/development/skills/dependency-updates/SKILL.md): a routine update waits at least seven full days after the exact version was published upstream. For a grouped update, count from the newest version it adds, including versions that appear only in a lock file. The date a pull request was opened says nothing about a release's age.

| Ecosystem | Cooldown |
| --- | --- |
| npm (pnpm) | `minimumReleaseAge: 10080` (minutes) in `pnpm-workspace.yaml`: pnpm does not resolve a newer version until it is seven days old |
| npm, Cargo, GitHub Actions (Dependabot) | `cooldown.default-days: 7` in `.github/dependabot.yml` for version updates |
| Cargo (by hand) | Cargo has no stable setting, so check the publication date on crates.io before running `cargo update` and merge only versions at least seven days old |

A verified Critical CVE that affects a version RSAuth uses is the only exception. Take the smallest update that fixes it, on its own: Dependabot security updates do not wait for the cooldown, and for pnpm add only that package to `minimumReleaseAgeExclude` in the same pull request and remove it once the version is seven days old. The pull request links the official advisory, names the affected and fixed versions, and says how the affected code was verified (`cargo tree -i <crate>` or `pnpm why <package>`, and the tests that cover the affected code). Other updates stay on the routine schedule.

## Dependency Audits

`make audit` runs `cargo deny --all-features check` with the rules in [`deny.toml`](../deny.toml) and `pnpm audit --prod`. The Security workflow runs the same checks plus [zizmor](https://docs.zizmor.sh/) on the workflows, on every pull request, every push to `main`, and weekly, so an advisory published after a merge still shows up. Vulnerabilities and unsound crates fail; an unmaintained crate fails only as a direct dependency. An advisory that cannot be fixed yet goes into `ignore` in `deny.toml` with the reason it does not apply and a review date.

## Shared Template

RSAuth follows the conventions of [template-rust-init](https://github.com/atb00ker/template-rust-init) where they fit a library: the toolchain, `rustfmt.toml`, `.editorconfig`, `.nvmrc`, Biome and markdownlint settings, the Rust import and boundary scripts, Dependabot, the husky pre-commit hook with lint-staged, the VS Code settings, and the Claude Code rules, skills, and settings.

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
