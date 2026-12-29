# CLAUDE.md

Before starting a substantial task, read the [development working agreement](.claude/DEVELOPMENT.md) and follow the guidance relevant to the task alongside the user's latest instructions and this repository's instructions.

RSAuth: a reusable authentication and authorization library for Rust applications on sqlx and Postgres. It is functions first: applications add the `rsauth` crate, run its migrations, and call its services and request helpers from any HTTP framework (or none); axum applications can turn on the opt-in `axum` feature to mount its router and guard. Sign-in methods (`password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`) are chosen at build time (one Cargo feature each; provider methods off by default) and at startup with `AUTH_METHODS`; each has its own service, built only while enabled. The design is [docs/design/rsauth.md](./docs/design/rsauth.md); read it before changing behavior, and [ADR-004](./docs/adr/004-functions-first.md) for why axum is opt-in.

The product idea is [docs/IDEA.md](./docs/IDEA.md) and the architecture map is [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).

## Workspace

| Area | Local guidance |
| --- | --- |
| Design and integration | [Design spec](docs/design/rsauth.md), [integration guide](docs/integration.md) (keep it in step with the facade and the package), [integration review](docs/integration-review.md) (the check of an application that uses RSAuth, with `scripts/check-integration.sh`), [reference](docs/reference.md) (features, first integration, HTTP routes, settings; the README only says what RSAuth is and links here) and [development guide](docs/dev.md) |
| Layers and dependencies | [ADR-001](docs/adr/001-architecture.md) (architecture and storage), [ADR-004](docs/adr/004-functions-first.md) (functions first, axum opt-in, the name RSAuth), [what applications may rely on](docs/adr/025-what-applications-may-rely-on.md) (`User::admits`, the database contract) and [boundary checks](boundaries.config.mjs) |
| Sign-in methods | [Methods and Microsoft](docs/adr/003-sign-in-methods.md), [OpenID Connect](docs/adr/005-openid-connect.md), [sign-ins made for one server](docs/adr/027-sign-in-bound-to-the-server.md) (`AUTH_PUBLIC_URL`), [Okta and Auth0](docs/adr/026-okta-and-auth0-sign-in.md), [passkeys and administrator reset of second factors](docs/adr/015-passkey-sign-in.md) (`passkey`, `AUTH_MFA_ADMIN_RESET`, `PasskeyService`) |
| Passwords | [OPAQUE](docs/adr/011-opaque-password-authentication.md), the only password protocol (`AUTH_OPAQUE_SETUP`, `rsauth-opaque`), [setup rotation](docs/adr/017-opaque-setup-rotation.md) (`AUTH_OPAQUE_SETUP_PREVIOUS`, rekey grants, `rekey_start` and `rekey_finish`) and [brute-force protection](docs/adr/002-lockout-and-upgrades.md) (with the deferred upgrade policy) |
| Second factors | [TOTP, recovery codes, step-up](docs/adr/008-two-factor-authentication.md) (`AUTH_MFA`) and [security keys and passkeys](docs/adr/009-security-keys.md) (`AUTH_MFA_WEBAUTHN`, `rsauth-webauthn`) |
| Key vault | [End-to-end encryption vault](docs/adr/007-e2ee-vault.md) (`rsauth-vault`), [the server slot](docs/adr/029-server-vault-slot.md) (every account encrypted, "The server can open my data" or "Only my devices can open it", `VaultKeys`, `Memory`, `DeviceKey`, start over), [security key slots](docs/adr/012-vault-security-keys.md) (WebAuthn PRF, `rsauth_vault::prf`), [browsers that stay unlocked](docs/adr/030-browser-stays-unlocked.md) (`@rsauth/vault/kept`), [password slots](docs/adr/016-vault-password-slots.md) (export key, stale slots, `rsauth_vault::password`) and [records, files and retired keys](docs/adr/023-shared-record-encryption.md) (`Keys::seal_value`, `Keys::file_sealer`, `standing`, `admit`) and [sharing between accounts](docs/adr/024-sharing-between-encrypted-accounts.md) (`SharingService`, `Identity`, `Trust`, `Group`), [own keys and slots](docs/adr/031-own-keys-and-slots.md) |
| Accounts and email | [SMTP and password recovery](docs/adr/013-smtp-mailer.md) (`AUTH_SMTP_*`, `AUTH_PASSWORD_RECOVERY_URL`, `rsauth-smtp`, `RecoveryService`), [self-signup with approval](docs/adr/014-self-signup.md) (`AUTH_REGISTRATION`, `AUTH_SIGNUP_*`, `SignupService`) and [encryption at rest](docs/adr/028-server-side-encryption.md) of display names and what applications' servers read (`AUTH_ENCRYPTION_KEY` and its `_PREVIOUS`, `Sealer`, `reseal`) |
| Cryptography and TLS | [Cryptography baseline](docs/adr/018-crypto-baseline.md) (every primitive, its size and quantum exposure; rules for algorithm agility, symmetric first, hybrid post-quantum, audited libraries, timing) and [post-quantum TLS](docs/adr/010-post-quantum-tls.md) of the outbound fetches (aws-lc-rs, `X25519MLKEM768`) |
| Security review | [RSAuth security review](.claude/skills/rsauth-security-review/SKILL.md) |
| Database | [Migrations](.claude/rules/migrations.md), [column alignment](.claude/rules/postgres-column-alignment.md) and [parallel reads](.claude/rules/parallel-db-reads.md) |
| Logs and errors | [Structured logging](.claude/rules/structured-logging.md) |
| Releases and maintenance | [Changelog](CHANGELOG.md) (release contents and upgrade notes), [version files and migration hook](.claude/skills/version-bump/SKILL.md) and [dependency updates](docs/dependency-updates.md) |

The [package map](docs/dev.md#package-map) describes the checkout. Read applicable [path rules](.claude/rules/) for the files you touch.

## Local Checks

Select checks using [verification guidance](.claude/skills/run-checks/SKILL.md) and the repository's [CI path selection](scripts/ci-scope.sh). Run commands from the workspace root. Building `@rsauth/vault` needs the wasm32 target and the `wasm-bindgen` CLI.

| Change | Commands |
| --- | --- |
| Markdown, rules or skills | `pnpm check:markdown` and `pnpm exec markdownlint ".claude/**/*.md"` for hidden instructions. Verify changed links and examples. |
| Rust | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `bash scripts/lint-rust-imports.sh`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps`, `cargo test --workspace`, `cargo test -p rsauth` (the facade without the features other members turn on), `pnpm boundaries`, `bash scripts/check-defaults.sh` (no HTTP, OpenAPI or mail crate by default) and `bash scripts/check-methods.sh` (each sign-in method builds alone) |
| TypeScript | `make vault` (builds `packages/vault/pkg`), `pnpm check:all`, `pnpm type-check`, `pnpm test`, `pnpm --filter @rsauth/vault test:browser` (needs Chrome, or `CHROMIUM_PATH`) |
| Contracts | `make contracts` regenerates `packages/contracts/ts/generated/`. Review new files, update the Zod validators and check consumers. `make package` installs `@rsauth/contracts` from git (the committed HEAD) into a scratch app and type-checks it. |
| Database behavior | `DATABASE_URL=postgres://postgres:postgres@localhost:5433/postgres cargo test --workspace --all-features -- --ignored` runs PostgreSQL tests; each gets a throwaway database. Point `DATABASE_URL` at another server to use it. |
| Integrated workspace or dependency changes | `make check` formats files, runs lint, type checks, tests, boundaries and the facade's feature builds. CI regenerates TypeScript bindings to check for drift. After a dependency change, `make audit` checks advisories, licenses and sources against [`deny.toml`](deny.toml); the Security workflow runs it too. |

Run `make check` before considering work done. If a check needs infrastructure that is not running (Postgres for the database tests), say so instead of skipping it silently. Use `make help` to discover all targets.

## RSAuth Rules

- **Generic by design.** Code, docs, examples, tests, table and column names, error codes, and configuration never mention a particular application. Application-specific data stays in the application, in its own tables that reference `auth.users (id)`. Examples use neutral names (`example`, `my-app`, `widgets`).
- Domain rules live in `rsauth-core`. Adapters (`rsauth-crypto`, `rsauth-postgres`, `rsauth-https`, `rsauth-microsoft`, `rsauth-oidc`, `rsauth-opaque`, `rsauth-smtp`, `rsauth-axum`) implement ports or translate HTTP; no domain logic in repositories or handlers.
- Sign-in methods stay isolated: each is a Cargo feature, and a method the build leaves out has no code in it (gate its service, routes, and wiring with `#[cfg(feature = "...")]`; `scripts/check-methods.sh` builds each method alone). A method that `AUTH_METHODS` does not enable gets no service object, no routes, and no token checks, and code shared by every method never calls into a method's service. Keep tests that seal a disabled method's ports passing (`crates/rsauth-core/src/services/auth/tests.rs`).
- `rsauth-core` must not depend on `axum`, `http`, `sqlx`, `utoipa`, `ts-rs`, `argon2`, or any other rsauth crate; the other crates follow the table in the design (`pnpm boundaries`).
- The `rsauth` facade is the only supported Rust surface and the composition root: it wires the adapters into the core services. Applications and `examples/server` use the facade, never the inner crates.
- Services fail with `AuthError` variants that carry human-readable messages and stable codes. Only `Internal` uses a dotted key (`AuthError::internal("rsauth.users.insert.failed", error)`). Each variant's HTTP status (a plain number, `AuthError::status`) and client-safe message (`public_message`) live in the core so every framework answers alike; axum responses (`HttpError`, headers, body) live in `rsauth-axum`.
- Functions first: every operation is reachable through the services and the core's request helpers without axum. Anything security-relevant that an HTTP adapter needs (token parsing, proxy handling, status codes) goes into the core on plain types, never only into `rsauth-axum`. The facade's default features stay free of HTTP crates.
- Follow [compatibility](.claude/skills/code-quality/COMPATIBILITY.md). Public enums that may grow are `#[non_exhaustive]`; configuration and inputs use builders or constructors. See "Upgrades and Compatibility" in the design.
- Migrations: every table lives in the `auth` schema; use `text` plus `CHECK` instead of enum types; see the [local migration rule](.claude/rules/migrations.md) for baseline changes and immutable history.
- Versions: everything stays at its current version (`0.1.0`) until the owner asks for a new one; then follow the `version-bump` skill. Until `1.0.0` a breaking change does not bump the version by itself; from `1.0.0` on, versions follow semver.
- Releases: record every change under "Unreleased" in `CHANGELOG.md`, with upgrade notes for anything an application must do.
- Never log passwords, tokens, or hashes. Log with `tracing` macros and `rsauth.*` dotted keys; no `println!` / `eprintln!` / `dbg!` (Clippy denies them). Library crates never install a subscriber.
- Dependency versions match the RustInit template (`axum` 0.8.9, `sqlx` 0.9.1, `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48) so applications compile one copy of each crate. Crates enable only the features they use; the application picks the sqlx TLS backend. No `reqwest`: the only outbound HTTP calls are `rsauth-microsoft`'s fetch of the tenant's signing keys and `rsauth-oidc`'s fetch of the provider's discovery document and keys, both through `rsauth-https`, with hyper and rustls on the aws-lc-rs provider with `prefer-post-quantum` (`X25519MLKEM768` first), given to the client config explicitly, never installed process-wide (`pnpm boundaries` keeps HTTP clients out of every crate but `rsauth-https`, and aws-lc out of the core and the vault).
- After changing a contract struct, run `make contracts` and update the Zod schema in `packages/contracts/ts/index.ts` (it must `satisfies` the generated type). Internal TypeScript imports use the `#generated/*` subpath import, never `./` or `../`.
- Rust uses `crate::` paths (no `super::` outside test modules), barrels in `lib.rs` and `mod.rs`, and no glob imports outside tests.
- No em-dashes in docs, code comments, or commit messages.

## Local Safeguards

- [Claude permissions](.claude/settings.json) govern local commands. `pnpm db:start` and `pnpm db:stop` start and stop the local Postgres from `docker-compose.yml` (host port 5433), `pnpm db:reset` recreates its volume, `make install` and `make update` change dependencies, and `make clean` deletes build output, dependencies and the database volume. These are the developer's: give the user the command instead of running it.
- Husky runs [staged checks](.husky/pre-commit) and the [push guard](.husky/pre-push). Refresh the cached default after a branch change with `git remote set-head origin --auto`. The [local deletion helper](scripts/delete-merged-branch) requires verified ancestry. Follow [shipping](.claude/skills/ship-change/SKILL.md) for rebased changes.
- The [migration edit hook](.claude/hooks/deny-migration-edits.py) is paused until `1.0.0`; the [version workflow](.claude/skills/version-bump/SKILL.md) turns it on.
