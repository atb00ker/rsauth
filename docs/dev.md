# Development

How to work on RSAuth itself: the repository layout, the tools, and the checks. Applications that use RSAuth start with the [integration guide](./integration.md) instead.

## Package Map

RSAuth is a Cargo workspace of small crates behind one public crate, laid out as Rust libraries usually are: `crates/` holds the Rust code, `packages/` the npm packages made from it, and `examples/` an application that uses both.

- Applications depend on `rsauth` alone. The other crates are its parts, and none of them is a supported API.
- `rsauth-core` has the rules and the ports; each adapter crate implements them for one technology and knows no other adapter (the two provider crates share `rsauth-https`). A new provider, database, or framework is a new crate and a new feature, without a change to the others.
- `crates/rsauth/tests/facade` tests the library as an application sees it, through the public API.

| Path | Role |
| --- | --- |
| `crates/rsauth-core` | Domain: value objects, entities, `Principal`, ports, services (`AuthService` for what every method shares, `SessionService` for the sessions of every method that issues them, `EmailService`, `ForwardService`, `DeviceService` (sign-in of a device without a browser), `SharingService`, `MicrosoftService`, `OidcService` (one instance each for `oidc`, `google`, `apple`, `okta`, and `auth0`), `AdminService`, `AccessTokenService` (personal access tokens with scopes, while `AUTH_ACCESS_TOKENS` is on), `VaultService` (always: every account has a vault, ADR-029), `MfaService` (while `AUTH_MFA` is on: TOTP, recovery codes, security keys while `AUTH_MFA_WEBAUTHN` is on, the second sign-in step, step-up), `OpaqueService` (password sign-in, OPAQUE only, while `password` is enabled), `RecoveryService` (password recovery by email, while `password` and `email` are enabled and `AUTH_PASSWORD_RECOVERY_URL` is set), `SignupService` (self-signup with administrator approval, while `AUTH_SIGNUP_LINK_URL` is set), `PasskeyService` (usernameless passkey sign-in, while `passkey` is enabled), `LoginGuard`, `RateLimiter`), `AuthError` (with `status` and `public_message`), framework-free request helpers (`bearer`, `client_ip`); in-memory fakes under the `testing` feature |
| `crates/rsauth-crypto` | Session `TokenIssuer`, SHA-256 `Digest`, `VaultBoxes` for the server's copy of data keys, and `MfaCipher` (XChaCha20-Poly1305 for authenticator secrets, HMAC-SHA1 and HMAC-SHA256 for codes) (implements core ports) |
| `crates/rsauth-https` | Internal HTTPS fetch of the two provider adapters (`Fetcher`): hyper, rustls on aws-lc-rs with hybrid post-quantum key exchange ([ADR-010](./adr/010-post-quantum-tls.md)), `HTTPS_PROXY`/`NO_PROXY`, `https` only (plus loopback `http` when asked), and `KeyCache`, the signing key cache both adapters share (freshness, cooldown, one refresh task), and the token header checks of both; no other rsauth crate |
| `crates/rsauth-microsoft` | Microsoft Entra ID access token verifier (implements the core `IdentityVerifier` port) and `HttpsKeys`, the fetch of the tenant's signing keys on `rsauth-https`; token signatures on aws-lc-rs |
| `crates/rsauth-oidc` | OpenID Connect ID token verifier of `oidc`, `google`, `apple`, `okta`, and `auth0` (implements the core `IdentityVerifier` port) and `HttpsDocuments`, the fetch of the provider's discovery document and keys on `rsauth-https`; token signatures on aws-lc-rs |
| `crates/rsauth-webauthn` | Opt-in WebAuthn verifier of security keys and passkeys ([ADR-009](./adr/009-security-keys.md)): implements the core `PasskeyVerifier` port with its own CBOR, COSE, and attestation (`none`, `packed`) parsing on aws-lc-rs; pure, no IO, no OpenSSL, no rsauth crate but the core; the facade exposes it as `rsauth::webauthn` (feature `webauthn`) |
| `crates/rsauth-opaque` | OPAQUE password authentication, the only password protocol ([ADR-011](./adr/011-opaque-password-authentication.md)): implements the core `OpaqueServer` port on `opaque-ke` (suite `opaque-v1`: ristretto255, 3DH with SHA-512, Argon2id) and holds the Rust client; pure, no IO, no rsauth crate but the core; the facade exposes it as `rsauth::opaque` (feature `opaque`, on by default) |
| `crates/rsauth-smtp` | Opt-in built-in SMTP mailer ([ADR-013](./adr/013-smtp-mailer.md)): implements the core `Mailer` port with lettre (tokio executor, rustls on aws-lc-rs with hybrid post-quantum key exchange unless the application installed a default provider, bundled Mozilla roots) and reads the `AUTH_SMTP_*` variables (`SmtpConfig`, `SmtpBuilder`, `SmtpMailer`); a development log mode; no database, HTTP, OpenAPI, or other rsauth crate but the core; the facade exposes it as `rsauth::smtp` (feature `smtp`) |
| `crates/rsauth-vault` | Opt-in client side of the end-to-end encryption key vault ([ADR-007](./adr/007-e2ee-vault.md)): data key, slot wraps, seal, proof, recovery keys, record encryption, sharing between accounts ([ADR-024](./adr/024-sharing-between-encrypted-accounts.md)), and the WebAuthn PRF options and readers of security key slots (`prf`, [ADR-012](./adr/012-vault-security-keys.md)); pure Rust on RustCrypto, no IO, no other rsauth crate, builds for wasm32; the facade exposes it as `rsauth::vault` (feature `vault`) |
| `crates/rsauth-postgres` | sqlx repositories and embedded migrations in the `auth` schema, tracked in `auth._sqlx_migrations` |
| `crates/rsauth-contracts` | Request and response DTOs (serde + utoipa; `ts-rs` under the `ts` feature) |
| `crates/rsauth-axum` | Opt-in axum adapter: router (`OpenApiRouter<S>` with its own state), guard layer, `AuthUser` extractors, `ConnectInfo` client info, `HttpError` responses; route tests in `tests/routes` |
| `crates/rsauth` | Facade: `RsAuth::builder()` (the composition root, with the startup schema check), `migrate`, curated re-exports; features `postgres`, `password`, and `email` (default), `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `passkey`, `forward`, `axum`, `smtp`, `webauthn`, `vault`, `vault-os`, and `vault-ctap` (opt-in), `opaque`, `migrate`, `contracts`, `crypto`, `testing`, `ts`; one feature per sign-in method, forwarded to the core and the axum adapter, so a method left out has no code in the build (`scripts/check-methods.sh`) |
| `crates/rsauth-vault-ctap` | Opt-in USB security keys for vault slots in native clients ([ADR-012](./adr/012-vault-security-keys.md#usb-security-keys-on-linux)): CTAP2 over HID as `prf::native::Authenticator`; no rsauth crate but `rsauth-vault`; the facade exposes it as `rsauth::vault::ctap` (feature `vault-ctap`) |
| `crates/rsauth-vault-wasm` | wasm-bindgen bindings to `rsauth-vault` for `@rsauth/vault`; not published, no other rsauth crate |
| `packages/contracts` | npm package `@rsauth/contracts`: generated TS types + Zod schemas |
| `packages/vault` | npm package `@rsauth/vault`: `rsauth-vault` as WebAssembly with a typed wrapper; `make vault` builds `pkg/` (wasm32 target + `wasm-bindgen` CLI) |
| `interop/soft-key` | `rsauth-vault-ctap` against soft-fido2, a software security key; a workspace of its own, since soft-fido2 is AGPL-3.0. `cargo test` there; `--include-ignored` as root also plugs the key in with uhid |
| `examples/server` | Minimal axum application that uses the facade (docs and smoke tests) |
| `docs` | [Design spec](./design/rsauth.md), [integration guide](./integration.md), [reference](./reference.md) (features, routes, settings; its Rust examples run as doctests of the facade), this development guide, [ADRs](./adr/README.md) |

## Development

Prerequisites: Rust stable (1.94 or newer), Node.js 22.18 or newer with pnpm 10 (the TypeScript tests run on Node's built-in type stripping), and Docker for the local Postgres. `make check` also builds `@rsauth/vault`, which needs the wasm32 target and the `wasm-bindgen` CLI in the version that the root `Cargo.toml` pins.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
make install         # pnpm and Cargo dependencies
make check           # format, lint, API docs, type-check, test, boundaries
pnpm db:start        # local Postgres on port 5433
DATABASE_URL=postgres://postgres:postgres@localhost:5433/postgres \
  cargo test --workspace --all-features --all-targets -- --ignored --skip real_browser_device_approval --skip fetches_microsoft_keys   # tests that need Postgres, one throwaway database each
make contracts       # regenerate TypeScript bindings after changing a contract
make package         # install both npm packages into scratch apps from HEAD; needs what make vault needs
make audit           # cargo deny (advisories, licenses, sources) and pnpm audit --prod; needs cargo-deny
```

`make help` lists every target. [CLAUDE.md](../CLAUDE.md) holds the project rules for people and Claude Code.

### Upgrade Local PostgreSQL From 18 to 19

Run the backup from the checkout whose Compose file still pins PostgreSQL 18. Stop applications, jobs and tests that write to the source database. Keep them stopped until the restore is verified. PostgreSQL 19 needs a new data directory. Keep the old image, Compose configuration and volume together for rollback.

Run the blocks in the same Bash shell. They cover the stock local database `rsauth`, bootstrap role `postgres`, and default Compose project `rsauth`. Set `source_project` to the actual project name if yours differs. Protect the backup directory outside the checkout. The dumps contain account data and role password hashes.

```bash
set -euo pipefail
umask 077
source_project=rsauth
backup=$(mktemp -d "$HOME/rsauth-pg18-backup.XXXXXX")
docker compose -p "$source_project" config > "$backup/compose18.yml"
docker compose -f "$backup/compose18.yml" config --images
docker compose -p "$source_project" exec -T postgres psql -U postgres -Atc 'SHOW server_version'
```

Confirm that the saved image and running server are both PostgreSQL 18, then dump the roles and database.

```bash
docker compose -p "$source_project" exec -T postgres \
  pg_dumpall -U postgres --roles-only > "$backup/roles.sql"
docker compose -p "$source_project" exec -T postgres \
  pg_dump -U postgres --format=custom --create rsauth > "$backup/rsauth.dump"
```

Create a separate Compose project and a fresh named volume. Use an unused project name and loopback port if `rsauth-pg19` or 5434 is taken. Start with the same bootstrap role as the source so role grants attributed to `postgres` restore correctly. The maintenance database starts empty of application data.

```bash
cat > "$backup/compose19.yml" <<'YAML'
services:
  postgres:
    image: postgres:19.0@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8
    ports: ["127.0.0.1:5434:5432"]
    environment:
      POSTGRES_DB: postgres
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: postgres
    volumes: ["postgres_data:/var/lib/postgresql"]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U postgres -d postgres"]
      interval: 2s
      timeout: 5s
      retries: 10
volumes:
  postgres_data:
YAML

target_project=rsauth-pg19
test "$target_project" != "$source_project"
if docker volume inspect "${target_project}_postgres_data" >/dev/null 2>&1; then
  printf 'Choose an unused target project name for a fresh volume.\n' >&2
  exit 1
fi
target=(docker compose -p "$target_project" -f "$backup/compose19.yml")
"${target[@]}" up -d --wait
test "$(grep -Fxc 'CREATE ROLE postgres;' "$backup/roles.sql")" -eq 1
sed '/^CREATE ROLE postgres;$/d' "$backup/roles.sql" |
  "${target[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d postgres
"${target[@]}" exec -T postgres \
  pg_restore --exit-on-error --create -U postgres -d postgres < "$backup/rsauth.dump"
```

The role restore omits the one duplicate bootstrap `CREATE ROLE` and retains its attributes, password and grants. If a restore fails, inspect the error and retry into another fresh target volume. Verify PostgreSQL 19, expected records, ownership and grants. Point a test instance of the application at port 5434 and sign in with the existing application configuration and server keys before cutting over. Back up other databases and handle custom tablespaces, extensions, and server or HBA configuration separately if you added them.

To roll back, stop writes, point the application back at port 5433, and, if needed, start the original service with `docker compose -p "$source_project" -f "$backup/compose18.yml" up -d --wait`. Keep the old volume and the dumps until you accept the upgrade. Changes made after switching to 19 need separate reconciliation before a rollback.

### Seeded Sharing Histories

Run the in-memory service histories and the request-size checks with the native vault enabled.

```bash
cargo test -p rsauth --features crypto,vault-os --test facade ring::
```

The seeded suite runs one history of 20 operations by default. A failure reports its seed. Repeat that seed with `RSAUTH_HISTORIES=1` and `RSAUTH_SEED`; the seed controls the operations and fixture randomness, while the service assigns its usual account IDs.

```bash
RSAUTH_HISTORIES=1 RSAUTH_SEED=17 cargo test -p rsauth --features crypto,vault-os --test facade seeded_histories_match_the_visibility_ledger
RSAUTH_HISTORIES=2000 cargo test --release -p rsauth --features crypto,vault-os --test facade seeded_histories_match_the_visibility_ledger
```

Run the same ledger on PostgreSQL with an active test database and the usual `DATABASE_URL`. Each invocation runs one seed in an isolated database.

```sh
RSAUTH_SEED=17 cargo test -p rsauth --features opaque,vault-os --test facade seeded_history_matches_the_visibility_ledger_on_postgres -- --ignored
```

### A Server That Lies

`ring::sync` runs the real key ring against a fake server that serves stale, missing, interrupted and forged pages. The fixtures use a fixed seed, and the ring keeps every check.

```bash
cargo test -p rsauth --features crypto,vault-os --test facade ring::sync
```

A server can leave out a change without the device noticing, unless another change depends on it. The group then stays at its last checked state. The next change to it, or a read from the ring stored before the gap, brings it up to date.

## Dependency Updates

Updates do not wait before `1.0.0`. See [dependency updates](./dependency-updates.md).

## Dependency Audits

`make audit` runs `cargo deny --all-features check` with the rules in [`deny.toml`](../deny.toml) and `pnpm audit --prod`. The Security workflow runs the same checks plus [zizmor](https://docs.zizmor.sh/) on the workflows, on every pull request, every push to `main`, and weekly, so an advisory published after a merge still shows up. Vulnerabilities and unsound crates fail; an unmaintained crate fails only as a direct dependency. An advisory that cannot be fixed yet goes into `ignore` in `deny.toml` with the reason it does not apply and a review date.

## Shared Template

RSAuth follows the conventions of [template-rust-init](https://github.com/atb00ker/template-rust-init) where they fit a library: the Make targets, the toolchain, `rustfmt.toml`, `.editorconfig`, `.nvmrc`, Biome and markdownlint settings, the Rust import and boundary scripts, Dependabot, the `Code quality` and `Security` workflows with path selection, the husky hooks with lint-staged, the VS Code settings, and the Claude Code rules, skills, and settings.

These parts of the template do not apply, because RSAuth is a library that applications add, not an application:

| Template Part | Why Not Here |
| --- | --- |
| `apps/` (API, web, desktop, mobile), `native.mk`, `packages/native` | No application of its own; `examples/server` shows the facade in use |
| `packages/core`, `packages/database`, `packages/middleware`, `packages/logger` | The `crates/rsauth-*` crates play these roles for authentication |
| Seed data, `make setup`, `dev`, `migrate`, `seed`, `migrations` and `build` | Applications run the embedded migrations with `rsauth::migrate`; tests use throwaway databases |
| Bruno tests, `docs/openapi.md`, deployment guides, `.dockerignore` | No deployable API; axum route tests live in `crates/rsauth-axum/tests/routes` |
| `document-titles`, `shared-css-styles`, `add-domain`, `architecture`, `api-response-patterns`, `bruno-tests`, `dotted-error-messages`, `undraw-illustrations`, `.claude/launch.json` | Web app, API scaffolding, and app error conventions; RSAuth errors are `AuthError` variants |
| `rsauth` rule | Tells applications how to use RSAuth |
| `create-project.mjs` | Creates a project from the template |
