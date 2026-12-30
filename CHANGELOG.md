# Changelog

All notable changes to RSAuth are recorded here. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with tags `vMAJOR.MINOR.PATCH`. The `rsauth` crate and the npm packages `@rsauth/contracts` and `@rsauth/vault` share one version.

The owner decides every version: before `1.0.0` it changes only when the owner asks (a breaking change alone does not bump it), and from `1.0.0` on it follows semver. Before `1.0`, a minor release may break. Every release lists its breaking changes, its schema changes, and whether it may be skipped under "Upgrade Notes", with the exact steps. The compatibility rules behind them are in [Upgrades and Compatibility](./docs/design/rsauth.md#upgrades-and-compatibility).

## [Unreleased]

The first release of RSAuth: reusable authentication and authorization for Rust applications on sqlx and Postgres, functions first with an opt-in axum adapter. Licensed under MIT. The [design](./docs/design/rsauth.md) holds the full specification and the [integration guide](./docs/integration.md) the steps for applications.

### Security

- Requests for sign-in and recovery mails need the answer to a captcha that the server makes and checks itself (ALTCHA, `AUTH_EMAIL_CAPTCHA`, on by default), and are limited per address, IP address and known device (`POST /auth/email/device`). A new request leaves earlier codes usable, and a wrong code counts only against the request it is sent with ([#354](https://github.com/atb00ker/rsauth/issues/354)). Upgrade note: bundle the npm widget `altcha` and send its answer as `captcha` ([guide](./docs/integration.md#show-the-captcha)), or set `AUTH_EMAIL_CAPTCHA=false`. Keep the `request` that `/auth/email/start` and `/auth/password/forgot` answer and send it with the code; `startPasswordRecovery` takes the request object. In Rust, `EmailService::start` and `RecoveryService::forgot` are async and take the captcha answer, `redeem_code` and `reset_code` take the request. Custom ports: `KeyedHasher::stretch`, `EmailRepository::redeem` takes a `Guess`, and email needs `Ports::replays`. Recreate the database (`auth.replays`, `auth.email_challenges`).
- `AUTH_TRUSTED_PROXIES` refuses a range with the prefix 0. A refused role (`rsauth.access.role-refused`) and a refused ID token (`rsauth.oidc.token-rejected`, also from the verifier, except a token that is only too old) are logged at info ([#342](https://github.com/atb00ker/rsauth/issues/342)). Upgrade note: name the proxy's own addresses in place of `0.0.0.0/0` or `::/0`.
- Adding or removing a second factor ends the account's other sessions in the same transaction, also for a sign-in under way at that moment, and the notice always goes out ([#340](https://github.com/atb00ker/rsauth/issues/340)). Upgrade note: custom ports: `MfaRepository::confirm` returns the count of ended sessions, `MfaRepository::remove` and `PasskeyRepository::remove` take the `Caller`, and `Added::Added` and `Removal::Removed` carry the count.
- Adding or removing a second factor ends the account's personal access tokens. With `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE=false` the request says instead whether they end (`accessTokens`), and the setup status tells clients to ask (`accessTokenChoice`) ([#353](https://github.com/atb00ker/rsauth/issues/353)). Upgrade note: tell people that programs with a token need a new one after such a change; `MfaService::confirm`, `finish`, `remove`, `register`, `enroll_key` and `remove_key` take the choice (`None` by default), and custom ports take `Enrolling` or `AccessTokenChoice`.
- Removing an email address or a sign-in passkey is refused with `LAST_SIGN_IN` when nothing else signs in to the account ([#335](https://github.com/atb00ker/rsauth/issues/335)). Upgrade note: handle `422 LAST_SIGN_IN` where `DELETE /auth/email` answered `403`; `EmailRepository::remove` and `PasskeyRepository::remove` of custom ports take the ways the server accepts (`AcceptedWays`).
- `end_restored_access` also ends the lasting credentials that applications check with `User::admits` ([#338](https://github.com/atb00ker/rsauth/issues/338)). Upgrade note: after a restore, tell people to make their passwords for other programs and device keys again.
- A tab of `@rsauth/vault/kept` that read the vault before the key was replaced no longer deletes the newer key that another tab stored ([#345](https://github.com/atb00ker/rsauth/issues/345)).
- A rotation takes a body up to 15 MiB and `POST /auth/sharing/changes` up to 12 MiB, so that the largest account and the largest group tree fit with the largest trust. `GET /auth/vault/retired` answers `{ items }` without `total`, which counted only the page ([#347](https://github.com/atb00ker/rsauth/issues/347)). Upgrade note: read retired keys until a page is shorter than 100; raise a proxy body limit for the rotation; a custom `VaultRepository` implements `retired_summary` in place of `retired`.
- After a reload or a finished vault transfer the new device starts the next one at once. While another session has a transfer open, the start answers `409 VAULT_TRANSFER_PENDING` with `retryAfterSecs` instead of `VAULT_CONFLICT` ([#343](https://github.com/atb00ker/rsauth/issues/343)). Upgrade note: show the wait for this code.
- An answer that reads shared groups holds at most 256 KB and reads about as much as it sends, also for one group with a long history ([#337](https://github.com/atb00ker/rsauth/issues/337)). Upgrade note: while a group has `rest`, read `GET /auth/sharing/groups/{id}` again with its `from` and `past` (`GroupState::extend`). `SharingService::group` and `JobSharing::group` take `past`, a custom `SharingRepository` cuts `page` and `view` at the limit and `GroupPage::fill` takes `more`; `GROUPS_PAGE_BYTES` is now `SHARING_ANSWER_BYTES` and `SHARING_GROUPS_BYTES`.
- When the manager that `renew_shared_groups` picked for a group fails, it renews the group with another manager ([#334](https://github.com/atb00ker/rsauth/issues/334)). Upgrade note: `SharingService::due` and a custom `SharingRepository::due` take the accounts to leave out.
- "Stop Sharing When a Key Changes" covers every list the account is in, every change whose notice is open, and the switch to end-to-end encryption. Comparing the codes ends the hold, and `Trust::dismiss` keeps a held notice ([#332](https://github.com/atb00ker/rsauth/issues/332)).
- The notice about a changed key says `EndToEnd` only when a key the person accepted signed the new one: a change that is not confirmed stays `NotConfirmed` whatever follows, and `ServerCanOpen` stands beside it. The server takes `vouch` only in the rotation that turns on end-to-end encryption ([#333](https://github.com/atb00ker/rsauth/issues/333)). Upgrade note: `Trust::notices` can list two notices for one account.
- Every shared group can get a new key: a group and the groups inside it list at most 3,000 people together (`MAX_LISTED`), checked on the device and on the server, and `KeyRing::chores` skips a group that waits for a key comparison and goes on with the next ([#336](https://github.com/atb00ker/rsauth/issues/336)). Upgrade note: split larger trees before upgrading.
- Six rules for accounts, sessions and restores ([#341](https://github.com/atb00ker/rsauth/issues/341)): sign-in answers do not depend on the limit of wrong passwords, display names refuse line separators and invisible or reordering characters, `VaultService::open_for` refuses disabled and pending accounts, a session from before a rekey makes no password slot, an account has at most 1,000 open invitations, and `Trust::accept_restore` lets a device read again after the person confirmed a restore. Upgrade note: recreate the development database (new column `auth.sessions.outdated`), call `accept_restore` as in [After Restoring a Backup](./docs/integration.md#after-restoring-a-backup), and in custom ports add `OpaqueRepository::outdated` and fill `StoredGroups::invited`.

### Added

#### Library

- The `rsauth` facade crate, the only supported Rust surface and the composition root: `RsAuth::builder()` takes the application's `PgPool` (`pool`) or custom ports (`ports`) and the settings (`config`), and `build()` checks the `auth` schema and starts the services. Cargo features: one per sign-in method (`email` and `password` by default, `forward`, `passkey`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`), `postgres` (default), `opaque`, `axum`, `smtp`, `webauthn`, `vault`, `vault-os`, `vault-ctap`, `migrate`, `contracts`, `crypto`, `testing` (in-memory fakes of every port) and `ts`. The default features hold no HTTP or OpenAPI crate ([ADR-004](./docs/adr/004-functions-first.md)).
- Services for every operation, usable from any framework or none: `AuthService`, `SessionService`, `AdminService`, and one service per sign-in method and feature, each built only while it is on. Framework-free request helpers: `bearer` (the token of an `Authorization` header value) and `client_ip` (the client address behind trusted proxies). `AuthError` carries a stable code, its HTTP status (`status`) and a message safe to show (`public_message`). `AuthService::find_user` finds the active account a person names by username or verified email address.
- The opt-in axum adapter (feature `axum`): router (`OpenApiRouter` with its own state), guard layer (`guard()`, `require(role)`, `optional()`, `admit_pending()`), `AuthUser` and `OptionalAuthUser` extractors, and `HttpError` responses. Every answer carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`; `RESPONSE_HEADERS` lists them for other frameworks.
- `rsauth::migrate(&pool)` applies the embedded migrations, tracked in `auth._sqlx_migrations`, and `rsauth::schema_status(&pool)` compares the applied ones with them; `build()` refuses a schema that is out of date, newer or different. `rsauth::VERSION` holds the library version. The [database contract](./docs/adr/025-what-applications-may-rely-on.md) names what application tables may reference.
- Structured logs under `rsauth.*` dotted keys; passwords, tokens and hashes are never logged. Times are `jiff::Timestamp` and durations `jiff::SignedDuration`.
- Settings that would do nothing are refused: `AuthConfig::parse` stops on an `AUTH_` variable that belongs to a method or feature that is off, or that no setting is called, and names the closest one.
- Dependency versions matching the RustInit template: `axum` 0.8.9, `sqlx` 0.9.1, `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48. The library turns on no sqlx TLS backend. Minimum Rust version 1.94. The client side (`vault`, `opaque`) runs in any WebAssembly host, with the randomness the application gives it.

#### Accounts and Sessions

- Opaque 256-bit bearer session tokens, stored only as SHA-256 hashes and revocable at once. Sessions slide for 30 days up to 90 days from sign-in, record the client IP and user agent, and are rebuilt into a `Principal` from the database on every request. A session verifies only while every method it was established with is on. An account has at most 100; another sign-in ends the least recently used.
- A request acts only while its caller has access: the axum guard checks a request with a body again once the body has arrived, and writes check the session, role and proven password again in their transaction. Applications learn when an account's access ends from `User::access_ended_at`, and `User::admits(created_at)` checks an application's own lasting credential against it.
- First-run setup: while no active administrator exists, the setup token (configured, or generated and logged once at startup) makes the caller the first administrator, with any enabled sign-in method.
- Registration modes (`AUTH_REGISTRATION`: `off`, the default, `pending`, `open`) and pending accounts that wait for approval (`ACCOUNT_PENDING`).
- Roles `administrator`, `manager` and `user`, ordered by privilege. Account administration: list, get, invite, enroll, approve, reject, change display name, role or disabled state, unlock and delete. The last approved, enabled administrator cannot be removed, disabled or demoted.
- Session management: the caller's own sessions (current one flagged), revoke one, revoke all others.
- Brute-force protection ([ADR-002](./docs/adr/002-lockout-and-upgrades.md)): account lockout with doubling lock lengths (`AUTH_LOCKOUT_MAX_MINUTES`, 1 hour by default), the same steps for unknown usernames, a lockout of their own for known devices, a stop for new devices after 100 wrong passwords in a row, and per-IP failure and request limits that count IPv6 networks too. `auth.unlock_account` unlocks an account from the database, and `AuthService::purge` deletes expired records.
- `rsauth::end_restored_access` invalidates sessions, access tokens, password links and unfinished authentication after a PostgreSQL restore, and gives devices a new sharing history ([after restoring a backup](./docs/integration.md#after-restoring-a-database-backup)).

#### Sign-In Methods

- Methods chosen at build time and at startup ([ADR-003](./docs/adr/003-sign-in-methods.md)): a build has only the methods its Cargo features name (the others have no service, routes, storage wiring, verifier or dependencies in the binary; `AuthMethod::compiled` tells whether it has one), and `AUTH_METHODS` picks among them at startup. A method that is off gets no service, no routes and no token checks; naming one the build lacks fails at startup.
- `password`: OPAQUE password authentication (RFC 9807, [ADR-011](./docs/adr/011-opaque-password-authentication.md)) on `opaque-ke` with the suite `opaque-v1`; the server never sees a password and stores no password hash. Server setup in `AUTH_OPAQUE_KEY` (`opaque-v1:<base64url>`), rotation with `AUTH_OPAQUE_KEY_PREVIOUS` ([ADR-017](./docs/adr/017-opaque-setup-rotation.md)), administrator enrollment tokens and a Rust client in `rsauth::opaque`. New passwords need 15 characters (`AUTH_PASSWORD_MIN_LENGTH`, 8 to 64).
- `microsoft`: Microsoft Entra ID access tokens checked on every request against the tenant's published keys (`AUTH_MICROSOFT_*`).
- `oidc`: OpenID Connect sign-in with any standards-compliant provider by issuer URL, exchanging the ID token once for a session ([ADR-005](./docs/adr/005-openid-connect.md)); issuer aliases, hosted domains and more client ids (`AUTH_OIDC_CLIENTS`). `AUTH_OIDC_ALGORITHMS` also accepts `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`.
- `google` and `apple`: Google sign-in and Sign in with Apple as methods of their own ([ADR-019](./docs/adr/019-google-and-apple-sign-in.md)), at `POST /auth/google/session` and `POST /auth/apple/session` (`AUTH_GOOGLE_*`, `AUTH_APPLE_*`).
- `okta` and `auth0`: an ID token of an Okta organization or an Auth0 tenant exchanged once for a session ([ADR-026](./docs/adr/026-okta-and-auth0-sign-in.md), `AUTH_OKTA_*`, `AUTH_AUTH0_*`).
- Provider methods are off by default in the build and in `AUTH_METHODS`, and nothing is fetched from a provider before the first token.
- `email`: passwordless sign-in with a one-time code and a magic link from one mailed challenge ([ADR-006](./docs/adr/006-email-sign-in.md)), and verified addresses for every account. Changing or removing an address needs the password, is told to the old address and ends the access that was there before; administrators can remove an address.
- `passkey`: usernameless sign-in with a discoverable passkey that verifies the user ([ADR-015](./docs/adr/015-passkey-sign-in.md)).
- `forward`: forward-auth sign-in for the web app behind a trusted reverse proxy such as Authelia ([ADR-021](./docs/adr/021-forward-auth.md)), only from a peer in `AUTH_FORWARD_PROXIES`.
- A sign-in is made for one server ([ADR-027](./docs/adr/027-sign-in-bound-to-the-server.md), `AUTH_PUBLIC_URL`): provider sign-ins, passkeys, security keys and passwords are bound to its address with `bindToServer` (`rsauth::bind_to_server`), and a mailed code carries a tag of it.
- [Browser approval for device clients](./docs/integration.md#browser-approval-for-a-device): an opt-in RFC 8628 exchange with a Rust client helper and TypeScript contracts.

#### Two-Factor Authentication

- Off unless `AUTH_MFA=true` ([ADR-008](./docs/adr/008-two-factor-authentication.md)): authenticator app codes (TOTP), recovery codes, a second sign-in step, per-role enforcement (`AUTH_MFA_REQUIRED_ROLES`), step-up for sensitive changes and a lockout of its own. Authenticator secrets are sealed with XChaCha20-Poly1305 under `AUTH_MFA_KEY`, with a format version and key id.
- Security keys and passkeys as a second factor and for step-up, several per account, while `AUTH_MFA_WEBAUTHN=true` ([ADR-009](./docs/adr/009-security-keys.md)), verified by `rsauth-webauthn` (feature `webauthn`).
- The first second factor and every sign-in passkey need the password, or a mailed code for an account without one, confirmed in the session. With email sign-in the account's address gets a notice when a factor or passkey is added or removed.
- `AUTH_MFA_ADMIN_RESET`: administrators with step-up clear another account's second factors.

#### Self-Signup and Recovery

- Built-in SMTP mailer, the opt-in feature `smtp` ([ADR-013](./docs/adr/013-smtp-mailer.md)), or the application's own `Mailer`.
- Password recovery by email as an OPAQUE re-registration, while `password` and `email` are on and `AUTH_PASSWORD_RECOVERY_URL` is set. It never removes every enrolled second factor; `GET /auth/setup` says which recovery paths the deployment offers ([account recovery](./docs/account-recovery.md)).
- Self-signup with administrator approval by email for every sign-in method ([ADR-014](./docs/adr/014-self-signup.md)). Approving and rejecting need step-up while `AUTH_MFA` is on.

#### Personal Access Tokens

- Off unless `AUTH_ACCESS_TOKENS=true` ([ADR-022](./docs/adr/022-personal-access-tokens.md)): a person creates a token for a service client from a recent session (`POST /auth/tokens`), names its scopes (`read`, `write`) and its expiry (up to `AUTH_ACCESS_TOKEN_MAX_DAYS`, default 365), and sees it once; RSAuth stores its SHA-256. `GET /auth/tokens` lists and `DELETE /auth/tokens/{id}` revokes; both need a session.
- `auth.guard().scope(Scope::Read)` (or `AccessTokenService::verify` without axum) admits only access tokens holding the scope; browser sessions never pass it, and every other guard, RSAuth route and RSAuth service refuses access tokens. A password change or recovery and an administrator's change or reset revoke them.

#### End-to-End Encryption Key Vault

- Every account is encrypted ([ADR-007](./docs/adr/007-e2ee-vault.md), [ADR-029](./docs/adr/029-server-vault-slot.md)): clients wrap a data key they made into slots, the server stores the wraps under a sealed header with a scheme (`rsauth/v1`), and applications encrypt their own records. By default the server can open an account's data through a server slot; "Enable End-to-End Encryption" turns that off, and `AUTH_END_TO_END_BY_DEFAULT` starts new accounts that way.
- Slot kinds: passphrase (Argon2id with a minimum cost, checked on both sides), recovery key, security key through the WebAuthn PRF extension ([ADR-012](./docs/adr/012-vault-security-keys.md), with USB keys on Linux through `vault-ctap`) and the OPAQUE password through its export key ([ADR-016](./docs/adr/016-vault-password-slots.md)).
- The client crate `rsauth-vault` (`rsauth::vault`) and the npm package `@rsauth/vault` (WebAssembly with a typed wrapper), with one format for records and files ([ADR-023](./docs/adr/023-shared-record-encryption.md)). `Keys::rotate` changes the data key and keeps the retired ones until records are sealed again.
- A new device opens an end-to-end vault by [transfer from an unlocked one](./docs/integration.md#open-a-new-device-from-an-unlocked-device) or with another slot, and `@rsauth/vault/kept` keeps a browser unlocked until sign-out ([ADR-030](./docs/adr/030-browser-stays-unlocked.md)).
- Application jobs open a server-readable vault with a logged reason (`VaultService::open_for`, `VaultService::open_for_job`), and `RsAuth::check_job_on` holds their checks through the caller's transaction.

#### Sharing Between Accounts

- Accounts share what they encrypt ([ADR-024](./docs/adr/024-sharing-between-encrypted-accounts.md), [ADR-031](./docs/adr/031-own-keys-and-slots.md)): every account has a sharing key, and a group of accounts a key of its own, encrypted for each member and replaced when somebody is removed. Groups nest, a new member is invited until they accept, and people compare keys with a 30-digit code.
- `KeyRing` in `rsauth-vault` reads signed histories and plans batches of changes; `SharingService` and the `/auth/sharing` routes save them atomically and page through what changed. `RsAuth::sharing_on` commits them with application rows, server jobs use `SharingService::for_job`, and `RsAuth::renew_shared_groups` renews groups after departures and key changes.

#### Cryptography

- Hybrid post-quantum TLS (`X25519MLKEM768`) for the outbound fetches of provider sign-in, on rustls with aws-lc-rs ([ADR-010](./docs/adr/010-post-quantum-tls.md)); `AUTH_TLS_HYBRID_ONLY=true` refuses providers without the hybrid group.
- A written cryptography baseline with algorithm ids on every long-lived format and one constant-time comparison helper ([ADR-018](./docs/adr/018-crypto-baseline.md)).
- Encryption at rest under `AUTH_ENCRYPTION_KEY` ([ADR-020](./docs/adr/020-sealed-display-names.md), [ADR-028](./docs/adr/028-server-side-encryption.md)): display names, and what applications seal with `rsauth::sealer`. `AUTH_ENCRYPTION_KEY_PREVIOUS` and `rsauth::reseal` replace the key. A lost key does not stop sign-in. Back the key up apart from the database. Usernames and email addresses stay in plain text.

#### Web Package

- `@rsauth/contracts`, installed from git: TypeScript types generated from the Rust DTOs, Zod schemas that `satisfies` them, and `authRoutes`.

#### Documentation and Checks

- The [design](./docs/design/rsauth.md), the [integration guide](./docs/integration.md), whose vault and sharing examples are compiled as tests ([#330](https://github.com/atb00ker/rsauth/issues/330)), the [integration review](./docs/integration-review.md) with `scripts/check-integration.sh`, the [reference](./docs/reference.md) (features, a compiled first integration, HTTP routes, settings), the [development guide](./docs/dev.md), the [ADRs](./docs/adr/README.md), the [brand kit](./docs/brand/README.md) with [BRANDING.md](BRANDING.md) for logo permissions, and the example server (`examples/server`).
- `make audit` and a Security workflow check dependencies and workflows ([`deny.toml`](./deny.toml)).

### Changed

- The ID token providers share one set of routes, every first administrator is made by `UserRepository::claim`, and a test compares the lockout rule in SQL with the core's ([#348](https://github.com/atb00ker/rsauth/issues/348)). Upgrade note for custom ports: `Ports::new` takes a `VaultPorts` (`vaults`, `sharing`, `digest`, `keys`) instead of the setters `vaults`, `sharing`, `digest` and `vault_keys`, and `BuildError::VaultUnavailable` is gone; `UserRepository::claim` replaces `IdentityRepository::claim` and `EmailRepository::promote`; `UserRepository::count` and `SharingRepository::memberships` are gone (`SharingTransaction::memberships` stays).
- PostgreSQL 16 is the oldest supported version, tested in CI, and the documents match the code ([#352](https://github.com/atb00ker/rsauth/issues/352)).
- The API description says what the server does: the form of a mailed code, the username and password rules, `429` on every rate-limited route, `403 ACCOUNT_PENDING` on every route that refuses a pending account, and `408`, `413` and `415` for bodies. `@rsauth/contracts` leaves out sign-in methods, factor kinds and token scopes it does not know instead of refusing the answer ([#350](https://github.com/atb00ker/rsauth/issues/350)).
- A vault slot's scheme is `rsauth/v1`, the setup status always carries its switches, the vault's proof and wrap labels are `/v1`, and `@rsauth/vault/kept` stores keys in the `rsauth-kept` database. `rsauth::Scheme` is now `VaultScheme`, and the error code `SHARING_MISSING`, which no route sent, is gone ([#351](https://github.com/atb00ker/rsauth/issues/351)).
- `scripts/check-integration.sh` judges each match on a line, knows the email columns and quoted names, and also refuses private columns named before `auth.users`. The example server purges hourly and stops cleanly on SIGTERM, and CI checks it with the script and no longer cancels runs on `main` ([#349](https://github.com/atb00ker/rsauth/issues/349)).
- `rsauth.notice.sent` is logged when the mail was sent, `rsauth.notice.failed` names the account, and `RsAuth::drain` waits for the mails on their way ([#346](https://github.com/atb00ker/rsauth/issues/346)). Upgrade note: call `drain` when the server stops; custom wiring replaces `Ports::notices` with `Ports::spawner`.
- Every approval deletes the request for approval, with its address and note, also `AuthService::approve`, `AdminService::approve` and first-run setup ([#344](https://github.com/atb00ker/rsauth/issues/344)). Upgrade note: `UserPatch::approve` is gone, use `UserRepository::approve`; a custom `claim` port deletes the request.
- The tests of the session cleanup and of the described statuses fail when the faults of [#304](https://github.com/atb00ker/rsauth/issues/304) and [#318](https://github.com/atb00ker/rsauth/issues/318) come back; the vault transfer routes name the codes of their `403` ([#331](https://github.com/atb00ker/rsauth/issues/331)).
- Tests fail without the session lifetimes, the rate limit of the setup and sign-up decision routes and the choice of the current sharing key, the public routes are a written list, and the 1,000 group renewal counts statements instead of seconds. CI's database step needs no internet; a weekly `Scheduled tests` workflow runs the device approval in a browser and the fetch of Microsoft's keys ([#339](https://github.com/atb00ker/rsauth/issues/339)).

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
- Schema: the baseline migration is edited in place until `1.0.0`; earlier commits of `main` had a different one. There is no upgrade path from an earlier commit ([#116](https://github.com/atb00ker/rsauth/issues/116)): accounts, sessions, second factors, and vaults are not carried over. `rsauth::migrate` fails on the changed baseline and `RsAuth::build()` refuses to start ("Auth schema does not match this version of rsauth"). To move an installation to this release:
  1. Stop the application.
  2. Set `AUTH_ENCRYPTION_KEY` (32 random bytes as base64url, from the secret store) and the other settings this release requires; `RsAuth::build()` names a missing one.
  3. Drop the `auth` schema (`DROP SCHEMA auth CASCADE`), or recreate the whole database. `CASCADE` also drops the foreign keys of application tables that reference `auth.users`, so recreate those tables (or the database) with the application's own migrations, or delete their rows: the accounts they point to are gone.
  4. Run the migrate step, start the application, and create the first administrator again with `AUTH_SETUP_TOKEN`; people sign up or are invited again.

[Unreleased]: https://github.com/atb00ker/rsauth/commits/main
