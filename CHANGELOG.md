# Changelog

All notable changes to RSAuth are recorded here. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with tags `vMAJOR.MINOR.PATCH`. The `rsauth` crate and the npm packages `@rsauth/contracts` and `@rsauth/vault` share one version.

The owner decides every version: before `1.0.0` it changes only when the owner asks (a breaking change alone does not bump it), and from `1.0.0` on it follows semver. Before `1.0`, a minor release may break. Every release lists its breaking changes, its schema changes, and whether it may be skipped under "Upgrade Notes", with the exact steps. The compatibility rules behind them are in [Upgrades and Compatibility](./docs/design/rsauth.md#upgrades-and-compatibility).

## [Unreleased]

The first release of RSAuth: reusable authentication and authorization for Rust applications on sqlx and Postgres, functions first with an opt-in axum adapter. Licensed under MIT. The [design](./docs/design/rsauth.md) holds the full specification and the [integration guide](./docs/integration.md) the steps for applications.

### Changed

- The [integration review](./docs/integration-review.md) checks an application that uses RSAuth: `scripts/check-integration.sh` finds what a search can prove, and a list covers the rest. Upgrade: nothing, but run it once for each application.
- The client side (`vault`, `opaque`) in WebAssembly no longer needs a JavaScript runtime: `rsauth-core` took uuid's randomness from one, for ids that only the server makes. A client can now run in any WebAssembly host, with the randomness the application gives it. Upgrade: nothing for applications.
- Encrypted accounts can share ([#148](https://github.com/atb00ker/rsauth/issues/148), [ADR-024](./docs/adr/024-sharing-between-encrypted-accounts.md)). Every account gets a sharing key, and a group of accounts a key of its own that is encrypted for each member and replaced when somebody is removed. People check each other's keys with a 30-digit code, and a changed key is never accepted silently. `rsauth::vault` and `@rsauth/vault` gain the client side (`Identity`, `Trust`, `Group`; `createGroup`, `openGroup`, `changeGroup`), `PublicKey::seal` (`sealFor`) for a value only one account can open, and `SharingService` at `auth.sharing()` with the `/auth/sharing` routes the server side, on while `AUTH_VAULT` is on. Upgrade: recreate the database (five `auth.sharing_*` tables in the baseline migration); custom ports of a server with the vault on set `Ports::sharing`; `POST /auth/vault/disable` can answer `409 SHARING_ACTIVE`.
- Shared record encryption ([ADR-023](./docs/adr/023-shared-record-encryption.md)). `rsauth::vault` and `@rsauth/vault` gain one format for records (`Keys::seal_value`, `sealValue`) and files (`Keys::file_sealer`, `sealFile`), `standing`, which tells a device whether it may send plaintext, and `Keys::open_retired` for records from before a rotation. `rsauth::admit` is the matching check for application servers. Rotating and disabling now leave a retired key, listed at `GET /auth/vault/retired` (`VaultService::retired`), so an interrupted rotation loses nothing and a server cannot hide a vault from a device that holds its key. Upgrade: recreate the database (`auth.vault_retired_keys` replaces `auth.vault_epochs` in the baseline migration); `Keys::rotate` takes the random source first; `Rotation::new` and `VaultService::disable` take the retired seal, and the requests carry `retiredSeal` and `retiredWrap`; a key id that the account used before is refused; custom implementations of `VaultRepository` follow its changed `save`, `delete`, and `retired`.
- Security check: registering a new password with an enrollment ends the account's sessions, access tokens, and open second-step challenges. Before, a session opened with the old password between a recovery's reset and the new password survived it. Upgrade: nothing for applications.
- Security check: approving or rejecting an account (`POST /admin/users/{id}/approve` and `/reject`, `POST /auth/signup/decide`) needs a recent step-up while `AUTH_MFA` is on, and `POST /auth/signup/review` an `aal2` session, as every other administrator write and read. `AdminService::reject` is new, and `SignupService::approve` and `reject` take the administrator (`actor`) and check it themselves. Upgrade: pass the caller to them, and handle `STEP_UP_REQUIRED` on the decision page.
- Security check: rejecting an account deletes it only while it is still pending, in one step, so an account approved meanwhile stays. `UserRepository` gains `reject`; custom implementations of the port add it.
- Security check: the plain-text part of the approval mail quotes every line of the applicant's note, so a note cannot pass for the mail's own Approve and Reject links.
- `loadVault` of `@rsauth/vault` tries again after a failed load instead of repeating the first failure. Upgrade: nothing for applications.
- The facade covers what it left out: `rsauth::contracts` now holds every DTO (access tokens, self-signup, and `PasswordResetRequest` were missing), `rsauth::ports::AccessTokenRepository` lets custom storage serve access tokens, and `rsauth::VaultScheme` names the type of `Vault::scheme`. Every public type implements `Debug`, without secrets, so an application can derive it on a struct that holds a service. CI builds the API documentation and checks the oldest supported Rust. Upgrade: nothing for applications.
- Repository tooling follows the RustInit template. `make lint`, `format`, `type-check`, `boundaries`, `ci` and `test-db` are gone: use `make check`, or the direct command (`pnpm boundaries`, `cargo test --workspace --all-features -- --ignored` with `DATABASE_URL`). The `CI` workflow is now `Code quality` (`.github/workflows/code-quality.yml`), runs only the jobs the changed paths need, and runs on pushes to `main` and pull requests only; a push guard (`.husky/pre-push`) refuses to delete the default branch. Upgrade: nothing for applications.
- Dependency and workflow audits ([#121](https://github.com/atb00ker/rsauth/issues/121)): `deny.toml` (vulnerabilities and unsound crates fail, unmaintained only for direct dependencies, permissive licenses, no wildcards, no unknown registries or Git sources), `make audit` (`cargo deny` and `pnpm audit --prod`), and a Security workflow (cargo-deny, `pnpm audit --prod`, zizmor) on pull requests, pushes to `main`, and weekly. CI installs Rust with the runner's `rustup` instead of `dtolnay/rust-toolchain`. Two advisories in OPAQUE's dependencies are listed as accepted until opaque-ke 5 is stable: [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) (crypto-bigint 0.5, not on the ristretto255 path) and [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) (curve25519-dalek 4.1.3, whose AVX-512 backend runs only in nightly builds). Upgrade: build applications that use the `opaque` feature with a stable toolchain.
- Timestamps and durations move from `chrono` to `jiff` 0.2 ([#128](https://github.com/atb00ker/rsauth/issues/128)), since `chrono` is unmaintained ([RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543)). Every public time is a `jiff::Timestamp` and every duration a `jiff::SignedDuration` (`Principal`, the entities, the configuration builders, the `Clock` port, the contracts); Postgres columns go through `jiff-sqlx`, the contracts use the `jiff` features of `ts-rs` and `utoipa`, and no rsauth crate pulls in `chrono` any more. The JSON stays RFC 3339 strings. Upgrade: an application that passes times to or reads them from RSAuth switches those values to `jiff`.
- No compatibility before 1.0: the server reads stored passphrase slots with the same Argon2id floor as new ones (`KdfParams::parse` refuses one pass under 46 MiB), so no weaker slot opens; `KdfParams::strong` is gone. This also makes the client and server agree on the bounds again.
- No compatibility before 1.0: `POST /auth/vault` needs `epoch` (`CreateVaultRequest::epoch` is an `i64`, the Zod schema and `@rsauth/vault`'s `NewVault` require it), `rsauth-vault` always sends it, and `VaultService::create` checks every start epoch against the last disabled vault's. A body without `epoch` no longer starts at 1.
- Security check: expired personal access tokens no longer count against the limit of 50 per account, so an account that let tokens expire is not locked out of new ones until `purge` runs.
- Security check: `rsauth-vault` refuses Argon2id parameters under OWASP's weakest settings (one pass needs at least 46 MiB, otherwise two passes) when it builds or opens a passphrase slot, as the server already did for uploaded slots, so `Keys::passphrase_with` cannot make a weak slot for an offline client.
- Security check: a password change or recovery, an administrator's password reset or change of an account, and an administrator's reset of its second factors now revoke the account's personal access tokens with its sessions, so a token made with a stolen password does not outlive the reset and a disabled account's tokens do not come back when it is enabled again. `AccessTokenRepository` gains `delete_all`; custom implementations of the port add it.
- Security check: every RSAuth service operation on a caller refuses a personal access token caller with `401` (`Principal::require_sign_in`), so code that hands a token's `Principal` from a service route to `AdminService`, `VaultService`, `SessionService`, `MfaService`, `OpaqueService`, or another RSAuth service gets nothing, as the axum guard already ensured for RSAuth's routes. Before, an administrator's `read` token passed that way could administer accounts, and two-factor step-up did not apply to it.
- Consolidate shared development guidance in DotMCP and retain the RSAuth-specific security review.
- Security check ([#97](https://github.com/atb00ker/rsauth/issues/97)): every answer of the axum router carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, so no browser or proxy cache keeps session tokens, recovery codes, or account data; `RESPONSE_HEADERS` lists them for applications on other frameworks. The lock files take `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650, 0659), replace yanked `serde`, `sha2`, and `pin-project-lite` releases, and take `minimatch` 11.0.13; Dependabot and pnpm wait seven days before taking a new release ([#120](https://github.com/atb00ker/rsauth/issues/120), [dependency updates](./docs/dev.md#dependency-updates)); a verified Critical CVE fix is the only exception.
- No compatibility across releases before 1.0 ([#92](https://github.com/atb00ker/rsauth/issues/92)): stored roles, sign-in methods, assurance levels, and email challenge purposes are read strictly (an unknown value fails as a corrupt row instead of reading as `user`, `aal1`, or being skipped), `Role::stored` and `Assurance::stored` are gone, and `rsauth-contracts` and `@rsauth/contracts` refuse a role, factor kind, or sign-in method they do not know. Pin `@rsauth/contracts` to the server's release.

### Added

#### Library

- `AuthService::find_user` finds the active account a person names by username or verified email address, for applications whose people invite or share with each other. A disabled or pending account is not found, so an application that forgets the check cannot share with one or tell its people that it exists (`User::is_active`). `UserRepository` gains `find_by_username` and `find_by_email`, and `EmailRepository` loses `account`, which read the same row. Upgrade: a custom implementation of the ports follows; an application's own `is_disabled` and `is_pending` checks after `find_user` can go.
- The `rsauth` facade crate, the only supported Rust surface and the composition root: `RsAuth::builder()` takes the application's `PgPool` (`pool`) or custom ports (`ports`) and the settings (`config`), and `build()` checks the `auth` schema and starts the services. Features: one per sign-in method (`password` and `email`, default, `microsoft`, `oidc`, and `passkey`), `postgres` (default), `opaque` (the OPAQUE client and server, which `password` turns on), `axum`, `smtp`, `webauthn`, `vault`, `vault-os`, `migrate`, `contracts`, `crypto`, `testing` (in-memory fakes of every port), and `ts`. The default features hold no HTTP or OpenAPI crate ([ADR-004](./docs/adr/004-functions-first.md)).
- Services for every operation, usable from any framework or none: `AuthService`, `SessionService`, `AdminService`, and one service per sign-in method, each built only while its method or feature is on. Framework-free request helpers: `bearer` (the token of an `Authorization` header value) and `client_ip` (the client address behind trusted proxies). `AuthError` carries a stable code, its HTTP status (`status`), and a message safe to show (`public_message`).
- The opt-in axum adapter (feature `axum`): router (`OpenApiRouter` with its own state), guard layer (`guard()`, `require(role)`, `optional()`, `admit_pending()`), `AuthUser` and `OptionalAuthUser` extractors, and `HttpError` responses.
- `rsauth::migrate(&pool)` applies the embedded migrations, tracked in `auth._sqlx_migrations`, and `rsauth::schema_status(&pool)` compares the applied ones with them; `build()` refuses a schema that is out of date, newer, or different. `rsauth::VERSION` holds the library version.
- Structured logs under `rsauth.*` dotted keys; passwords, tokens, and hashes are never logged.
- Dependency versions matching the RustInit template: `axum` 0.8.9, `sqlx` 0.9.1, `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48. The library turns on no sqlx TLS backend. Minimum Rust version 1.94.

#### Accounts and Sessions

- Opaque 256-bit bearer session tokens, stored only as SHA-256 hashes and revocable at once. Sessions slide for 30 days up to 90 days from sign-in, record the client IP and user agent, and are rebuilt into a `Principal` from the database on every request. A session verifies only while every method it was established with is on.
- First-run setup: while no active administrator exists, the setup token (configured, or generated and logged once at startup) makes the caller the first administrator, with any enabled sign-in method.
- Registration modes (`AUTH_REGISTRATION`: `off`, the default, `pending`, `open`) and pending accounts that wait for approval (`ACCOUNT_PENDING`).
- Roles `administrator`, `manager`, and `user`, ordered by privilege. Account administration: list, get, invite, enroll, approve, reject, change display name, role, or disabled state, unlock, and delete. The last approved, enabled administrator cannot be removed, disabled, or demoted.
- Session management: the caller's own sessions (current one flagged), revoke one, revoke all others.
- Brute-force protection ([ADR-002](./docs/adr/002-lockout-and-upgrades.md)): account lockout with doubling lock lengths, the same steps for unknown usernames, and per-IP failure and request limits. `AuthService::purge` deletes expired records.

#### Sign-In Methods

- Methods chosen at build time and at startup ([ADR-003](./docs/adr/003-sign-in-methods.md)): a build has only the methods its Cargo features name (the others have no service, routes, storage wiring, verifier, or dependencies in the binary; `AuthMethod::compiled` tells whether it has one, and CI builds the facade with each method alone), and `AUTH_METHODS` picks among them at startup. A method that is off gets no service, no routes, and no token checks; naming one the build lacks fails at startup.
- `password`: OPAQUE password authentication (RFC 9807, [ADR-011](./docs/adr/011-opaque-password-authentication.md)) on `opaque-ke` with the suite `opaque-v1`; the server never sees a password and stores no password hash. Server setup in `AUTH_OPAQUE_SETUP` (`opaque-v1:<base64url>`), rotation with `AUTH_OPAQUE_SETUP_PREVIOUS` ([ADR-017](./docs/adr/017-opaque-setup-rotation.md)), administrator enrollment tokens, and a Rust client in `rsauth::opaque`.
- `microsoft`: Microsoft Entra ID access tokens checked on every request against the tenant's published keys (`AUTH_MICROSOFT_*`).
- `oidc`: OpenID Connect sign-in with any standards-compliant provider by issuer URL, exchanging the ID token once for a session ([ADR-005](./docs/adr/005-openid-connect.md)); issuer aliases, hosted domains, and more client ids (`AUTH_OIDC_CLIENTS`).
- `google`: Google sign-in as its own method next to `oidc` ([ADR-019](./docs/adr/019-google-and-apple-sign-in.md)): a Google ID token from the web, Android, or iOS exchanged once for a session at `POST /auth/google/session`, with Google's issuer, keys, and RS256 fixed (`AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENTS`, `AUTH_GOOGLE_HOSTED_DOMAINS`, `AUTH_GOOGLE_NEW_ACCOUNTS`).
- `apple`: Sign in with Apple as its own method ([ADR-019](./docs/adr/019-google-and-apple-sign-in.md)): an Apple identity token from an app on an Apple platform or the web exchanged once for a session at `POST /auth/apple/session`, with Apple's issuer and RS256 fixed (`AUTH_APPLE_CLIENT_ID`, `AUTH_APPLE_CLIENTS`, `AUTH_APPLE_NEW_ACCOUNTS`).
- Provider methods (`microsoft`, `oidc`, `google`, `apple`) are off by default in the build and in `AUTH_METHODS`, and never contact their provider unless compiled in and enabled; even then nothing is fetched before the first token.
- `email`: passwordless email sign-in with a one-time code and a magic link from one mailed challenge ([ADR-006](./docs/adr/006-email-sign-in.md)), and verified addresses for every account.
- `passkey`: usernameless sign-in with a discoverable passkey that verifies the user ([ADR-015](./docs/adr/015-passkey-sign-in.md)).
- `forward` ([#113](https://github.com/atb00ker/rsauth/issues/113)): forward-auth sign-in for the web app behind a trusted reverse proxy such as Authelia ([ADR-021](./docs/adr/021-forward-auth.md)), off by default in the build and in `AUTH_METHODS`. `POST /auth/forward/session` exchanges the user the proxy asserts (`Remote-User`) once for a session, only when the connection's peer lies in `AUTH_FORWARD_PROXIES` and the request holds exactly one unambiguous value; accounts are linked by `AUTH_FORWARD_PROVIDER` and the user, pending unless `AUTH_FORWARD_NEW_ACCOUNTS=active`, and `POST /auth/forward/setup` makes the first administrator (`AUTH_FORWARD_USER_HEADER`, `AUTH_FORWARD_NAME_HEADER`).

#### Two-Factor Authentication

- Off unless `AUTH_MFA=true` ([ADR-008](./docs/adr/008-two-factor-authentication.md)): authenticator app codes (TOTP), recovery codes, a second sign-in step, per-role enforcement (`AUTH_MFA_REQUIRED_ROLES`), step-up for sensitive changes, and a lockout of its own. Authenticator secrets are sealed with XChaCha20-Poly1305 under `AUTH_MFA_KEY`, with a format version and key id.
- Security keys and passkeys as a second factor and for step-up, several per account, while `AUTH_MFA_WEBAUTHN=true` ([ADR-009](./docs/adr/009-security-keys.md)), verified by `rsauth-webauthn` (feature `webauthn`).
- `AUTH_MFA_ADMIN_RESET`: administrators with step-up clear another account's second factors.

#### Self-Signup and Recovery

- Built-in SMTP mailer, the opt-in feature `smtp` ([ADR-013](./docs/adr/013-smtp-mailer.md)), or the application's own `Mailer`.
- Password recovery by email as an OPAQUE re-registration, while `password` and `email` are on and `AUTH_PASSWORD_RECOVERY_URL` is set.
- Self-signup with administrator approval by email for every sign-in method ([ADR-014](./docs/adr/014-self-signup.md)).

#### Personal Access Tokens

- Off unless `AUTH_ACCESS_TOKENS=true` ([#117](https://github.com/atb00ker/rsauth/issues/117), [ADR-022](./docs/adr/022-personal-access-tokens.md)): a person creates a token for a service client from a recent session (`POST /auth/tokens`), names its scopes (`read`, `write`) and its expiry (up to `AUTH_ACCESS_TOKEN_MAX_DAYS`, default 365), and sees it once; RSAuth stores its SHA-256 in `auth.access_tokens`. `GET /auth/tokens` lists and `DELETE /auth/tokens/{id}` revokes; both need a session.
- `auth.guard().scope(Scope::Read)` (or `AccessTokenService::verify` without axum) admits only access tokens holding the scope, with the account's current state and role on every request; browser sessions never pass it, and every other guard and RSAuth route refuses access tokens. `Principal::access` names the token and its scopes.

#### End-to-End Encryption Key Vault

- Off unless `AUTH_VAULT=true` ([ADR-007](./docs/adr/007-e2ee-vault.md)): clients wrap a data key they made into slots, the server stores only opaque wraps under a sealed header with a scheme (`rsauth/v1`), and applications encrypt their own records.
- Slot kinds: passphrase, recovery key, security key through the WebAuthn PRF extension ([ADR-012](./docs/adr/012-vault-security-keys.md)), and the OPAQUE password through its export key ([ADR-016](./docs/adr/016-vault-password-slots.md)).
- The client crate `rsauth-vault` (`rsauth::vault`, feature `vault`) and the npm package `@rsauth/vault` (WebAssembly with a typed wrapper).
- Passphrase slots take the library's default Argon2id cost (`Keys::passphrase`) or the caller's within its bounds (`Keys::passphrase_with`), for native clients that calibrate the cost to the machine.
- `Keys::rotate` returns the header the server will store beside the request, like `Changes::finish`, and `rotate` of `@rsauth/vault` returns `{ rotation, header }`, so holders that keep the vault themselves with no server never apply the epoch rule by hand ([#118](https://github.com/atb00ker/rsauth/issues/118)).

#### Cryptography

- Hybrid post-quantum TLS (`X25519MLKEM768`) for the outbound fetches of Microsoft and OpenID Connect sign-in, on rustls with aws-lc-rs ([ADR-010](./docs/adr/010-post-quantum-tls.md)); `AUTH_TLS_HYBRID_ONLY=true` refuses providers without the hybrid group.
- A written cryptography baseline with algorithm ids on every long-lived format and one constant-time comparison helper ([ADR-018](./docs/adr/018-crypto-baseline.md)).
- Display names sealed at rest ([ADR-020](./docs/adr/020-sealed-display-names.md)): Postgres storage keeps `auth.users.display_name` as XChaCha20-Poly1305 ciphertext under a key derived for names from the required setting `AUTH_ENCRYPTION_KEY`, the server key for every value encrypted at rest (with a format version, a key id, and the account id as associated data), so a dump or backup shows no names. `rsauth::ports::Names` does the same for custom storage. Usernames and email addresses stay in plain text.

#### Web Package

- `@rsauth/contracts`, installed from git: TypeScript types generated from the Rust DTOs, Zod schemas that `satisfies` them, and `authRoutes`.

#### Documentation

- The [design](./docs/design/rsauth.md), the [integration guide](./docs/integration.md), the [reference](./docs/reference.md) (features, a compiled first integration, HTTP routes, settings), the [development guide](./docs/dev.md), the [ADRs](./docs/adr/README.md), the [brand kit](./docs/brand/README.md), and the example server (`examples/server`).

### Upgrade Notes

#### How to Upgrade an Application

1. Read the "Upgrade Notes" of every release after the one you run, up to the target, oldest first.
2. Bump the `tag` of `rsauth` in `Cargo.toml` and of `@rsauth/contracts` (and `@rsauth/vault`, if used) in `package.json` together, in one commit. Run `cargo tree -d`: it should list no second copy of `axum`, `sqlx`, or `utoipa` (a release that moves one of them to a new major version says so here).
3. Make the code changes the notes list. They stay inside the application's one RSAuth adapter module when the application keeps all RSAuth usage there.
4. Run the migrate step (`rsauth::migrate(&pool)`, then the application's own migrations). New auth migrations apply automatically. Before `1.0.0` a release may squash or change migrations; its notes then say how to recreate the `auth` schema.
5. Run the full test suite, including the database tests, which run the same migrate step.
6. Deploy: run the migrate step before the new version serves traffic. `RsAuth::build()` refuses to start while auth migrations are pending ("Auth schema is out of date: run migrations") and on a schema newer than itself.

#### This Release

- First release; there is no earlier release to upgrade from. Pin `rsauth = { git = "https://github.com/atb00ker/rsauth", rev = "<commit>" }` (a `tag` once one is on GitHub) and `@rsauth/contracts` at the same ref, and follow the [integration guide](./docs/integration.md).
- Schema: creates the `auth` schema with the embedded migrations.
- Schema: one baseline migration, edited in place until `1.0.0`; earlier commits of `main` had more or a different baseline. There is no upgrade path from an earlier commit ([#116](https://github.com/atb00ker/rsauth/issues/116)): accounts, sessions, second factors, and vaults are not carried over. `rsauth::migrate` fails on the changed baseline and `RsAuth::build()` refuses to start ("Auth schema does not match this version of rsauth"). To move an installation to this release:
  1. Stop the application.
  2. Set `AUTH_ENCRYPTION_KEY` (32 random bytes as base64url, from the secret store) and the other settings this release requires; `RsAuth::build()` names a missing one.
  3. Drop the `auth` schema (`DROP SCHEMA auth CASCADE`), or recreate the whole database. `CASCADE` also drops the foreign keys of application tables that reference `auth.users`, so recreate those tables (or the database) with the application's own migrations, or delete their rows: the accounts they point to are gone.
  4. Run the migrate step, start the application, and create the first administrator again with `AUTH_SETUP_TOKEN`; people sign up or are invited again.

[Unreleased]: https://github.com/atb00ker/rsauth/commits/main
