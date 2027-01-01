# Integration Guide

How a sqlx + Postgres application adopts RSAuth, step by step: the Rust dependency, the migrate step, the database contract, configuration, calling the services, the optional axum adapter, error mapping, tests, the web client, Microsoft sign-in, OpenID Connect sign-in, email sign-in, the key vault, two-factor authentication, and OPAQUE password authentication. The design behind each step is in [design/rsauth.md](./design/rsauth.md). RSAuth needs PostgreSQL 16 or later.

The library is functions first. Every operation is a method on its services, and the request helpers (`bearer`, `client_ip`, `AuthError::status`, `AuthError::public_message`) work on plain strings, so an application on any HTTP framework, gRPC, or no server at all uses it the same way (step 5). Axum applications can also turn on the `axum` feature for ready routes, a guard layer, and extractors (step 6).

Two rules make upgrades cheap:

- Use the `rsauth` facade crate only. The inner crates (`rsauth-core`, `rsauth-axum`, and so on) may change in any release.
- Keep all rsauth usage in one adapter module of the application. It maps `AuthError` into the application's error type and the caller (`Principal`, or `AuthUser` with axum) into the application's own actor type, so an upgrade touches one module.

## 1. Add the Rust Dependency

Pin a commit with `rev` until the first release tag exists, then a tag. Cargo records the exact commit in `Cargo.lock` either way.

```toml
# Cargo.toml (workspace root)
[workspace.dependencies]
rsauth = { git = "https://github.com/atb00ker/rsauth", rev = "<commit>", default-features = false }
# Once a release tag is on GitHub: tag = "<release>" instead of rev.

# Same versions as rsauth, so Cargo builds one copy of each.
sqlx = { version = "0.9.1", default-features = false }
# Only with the `axum` feature:
axum = "0.8.9"
utoipa = "6.0.0"
utoipa-axum = "0.3.0"
```

Each member enables only the features it needs. The workspace line turns the default features off, so each member names what it uses, its sign-in methods too: without one, startup fails with `rsauth.config.invalid AUTH_METHODS` and `auth.opaque()` does not exist. The default features, `postgres`, `password`, and `email`, give the services, the request helpers, Postgres storage, and password and email sign-in, with no HTTP crate.

Each sign-in method is a feature of its own: `password`, `email`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `passkey`, and `forward`. A build has only the methods it names. The others have no service, routes, storage wiring, verifier, or dependencies in it, so their code is not in the binary at all, and `AUTH_METHODS` cannot enable them: startup fails with `rsauth.config.invalid AUTH_METHODS`. An application that signs in with OpenID Connect only, for example, builds with `default-features = false, features = ["axum", "oidc", "postgres"]`, and `AUTH_METHODS=oidc`.

| Feature | Gives | Typical member |
| --- | --- | --- |
| `postgres` (default) | `RsAuth::builder().pool`, the startup schema check (turns on `migrate` and `crypto`) | the crate that serves requests |
| `password` (default) | Password sign-in over OPAQUE: `OpaqueService`, its routes, and the administrator's invite, enroll, unlock, and record counts (turns on `opaque`) | the crate that serves requests |
| `email` (default) | Email sign-in: `EmailService` and its routes; with `password`, password recovery by email (`RecoveryService`) | the crate that serves requests |
| `passkey` (opt-in) | Usernameless passkey sign-in: `PasskeyService` and its routes (turns on `webauthn`) | the crate that serves requests |
| `opaque` | `rsauth::opaque`, the OPAQUE server the builder uses while password sign-in is on, `generate_setup`, and a Rust client of the same suite (step 16); a client alone takes it without `password` | Rust clients |
| `axum` (opt-in) | `RsAuth::router`, `guard`, `AuthUser`, `OptionalAuthUser`, `HttpError`, `request_scope` (turns on `contracts`) | an axum HTTP crate |
| `migrate` | `migrate`, `schema_status`; Postgres and sqlx only, no HTTP, OpenAPI, or hashing crates | the crate that runs migrations |
| `contracts` | `rsauth::contracts::*`, the request and response DTOs | contracts crate |
| `crypto` | `rsauth::ports::{HmacHasher, MfaCipher, RandomTokens, ShaDigest}`, to combine with custom storage | crate with custom storage |
| `microsoft` (opt-in) | Microsoft sign-in: `MicrosoftService`, its setup route, and `rsauth::microsoft`, the token verifier and the HTTPS fetch of the tenant's keys; rustls on aws-lc-rs ([TLS and Build Requirements](#tls-and-build-requirements)) | the crate that serves requests, with Microsoft sign-in |
| `oidc` (opt-in) | OpenID Connect sign-in: `OidcService`, its routes, and `rsauth::oidc`, the ID token verifier and the HTTPS fetch of the provider's documents; rustls on aws-lc-rs ([TLS and Build Requirements](#tls-and-build-requirements)) | the crate that serves requests, with OpenID Connect sign-in |
| `google` (opt-in) | Google sign-in: its setup and session routes, on the ID token verifier of `oidc` ([Sign In With Google](#sign-in-with-google)) | the crate that serves requests, with Google sign-in |
| `apple` (opt-in) | Sign in with Apple, the same way ([Sign In With Apple](#sign-in-with-apple)) | the crate that serves requests, with Apple sign-in |
| `okta` (opt-in) | Okta sign-in, the same way ([Sign In With Okta](#sign-in-with-okta)) | the crate that serves requests, with Okta sign-in |
| `auth0` (opt-in) | Auth0 sign-in, the same way ([Sign In With Auth0](#sign-in-with-auth0)) | the crate that serves requests, with Auth0 sign-in |
| `forward` (opt-in) | Forward-auth sign-in behind a trusted reverse proxy ([Forward Auth Behind a Reverse Proxy](#forward-auth-behind-a-reverse-proxy)) | the crate that serves requests, behind a sign-on portal |
| `smtp` (opt-in) | `rsauth::smtp::{SmtpConfig, SmtpBuilder, SmtpMailer}`, the built-in `Mailer` over SMTP with lettre and rustls on aws-lc-rs ([Send Mail With the Built-In Mailer](#send-mail-with-the-built-in-mailer)); off by default, so applications with their own mailer build no mail crate | the crate that serves requests, when it does not bring its own mailer |
| `webauthn` (opt-in) | `rsauth::webauthn::WebAuthnVerifier`, which the builder uses while `AUTH_MFA_WEBAUTHN` is on; aws-lc-rs ([TLS and Build Requirements](#tls-and-build-requirements)), no OpenSSL, no IO | the crate that serves requests, when security keys are on |
| `vault` (opt-in) | `rsauth::vault`, the client side of the end-to-end encryption vault; pure Rust, builds for `wasm32-unknown-unknown` with `default-features = false` | a client crate (native, Tauri, WebAssembly) |
| `vault-ctap` (opt-in) | `rsauth::vault::ctap`, USB security keys for vault slots over CTAP2, on Linux ([ADR-012](./adr/012-vault-security-keys.md#usb-security-keys-on-linux)) | a Linux desktop client |
| `vault-os` (opt-in) | `rsauth::vault::OsRandom`, the operating system's random generator (turns on `vault`); with `postgres`, `RsAuth::renew_shared_groups` | a native client, or the server that runs the renewal job |
| `testing` | `rsauth::testing::Fakes`, in-memory ports for tests without Postgres | `[dev-dependencies]` |
| `ts` | `ts_rs::TS` on `rsauth::contracts::*`, for applications whose own ts-rs types embed them (turns on `contracts`) | contracts crate |

```toml
# apps/api/Cargo.toml: an axum application. On another framework, leave out `axum`.
rsauth = { workspace = true, features = ["axum", "email", "password", "postgres"] }

[dev-dependencies]
rsauth = { workspace = true, features = ["axum", "email", "password", "postgres", "testing"] }

# packages/database/Cargo.toml: the crate with the migrate step stays free of HTTP crates.
rsauth = { workspace = true, features = ["migrate"] }
```

Depend on the facade with the `migrate` feature there, not on `rsauth-postgres`: the inner crates may change in any release. Dependency rules of the application (for example a boundaries check that keeps the database crate free of HTTP crates) should allow `rsauth` in that crate.

The library turns on no sqlx TLS backend: the application builds the `PgPool` and picks one, for example `features = ["postgres", "runtime-tokio", "tls-rustls-aws-lc-rs"]` on its own `sqlx` line (see below). `cargo tree -d` should list no second copy of `sqlx` (or of `axum` and `utoipa` with the `axum` feature); if it does, align the application's versions with the library's `Cargo.toml`.

### TLS and Build Requirements

The `microsoft`, `oidc`, `google`, `apple`, `okta`, and `auth0` features make the library's HTTPS requests (the provider's signing keys), and the `smtp` feature opens SMTP connections to the mail server. Their TLS runs on rustls's aws-lc-rs provider with `prefer-post-quantum`: the client offers the hybrid post-quantum key exchange `X25519MLKEM768` first and falls back to `X25519` for servers without it, so a recorded fetch cannot be decrypted later by a quantum computer ([ADR-010](./adr/010-post-quantum-tls.md)).

- **Build.** aws-lc-rs compiles the AWS-LC C library (`aws-lc-sys`): every machine and image that builds the application needs a C compiler (`build-essential` on Debian and Ubuntu, `build-base` on Alpine, the MSVC build tools on Windows), and `cmake` on targets where the build script asks for it and for FIPS builds. The `webauthn` and `passkey` features check signatures with aws-lc-rs, so they need the same. Applications without any of these features build no C.
- **Hybrid only.** `AUTH_TLS_HYBRID_ONLY=true` turns the fallback off for those key fetches: TLS 1.3 with `X25519MLKEM768` only, and a provider without it fails sign-in at the key fetch. Turn it on when every provider the application uses offers the group (a self-hosted provider behind Caddy 2.10 or later, or nginx on OpenSSL 3.5 or later; check with the `openssl s_client` command below). Microsoft Entra ID does not offer it yet. `false` or unset keeps the fallback; any other value stops startup. In code it is `AuthConfig::builder().tls_hybrid_only(true)`. It does not change a key source or verifier of your own, or the SMTP mailer (see the SMTP bullet below).
- **Root certificates.** The key fetches trust the platform's certificates, or those of `SSL_CERT_FILE` and `SSL_CERT_DIR`. A file or directory that cannot be read logs `rsauth.https.roots.load-failed` with its path. When none is left, the fetches trust Mozilla's bundled list and log `rsauth.https.roots.bundled`.
- **One provider in your own TLS code.** The library hands its provider to each client configuration and never installs a process-wide default. When the application's rustls has both ring and aws-lc-rs compiled in (for example sqlx with `tls-rustls-ring-webpki` plus one of these features) and the application calls `rustls::ClientConfig::builder()` or `ServerConfig::builder()` itself, rustls cannot choose and panics: install one provider at startup (`rustls::crypto::aws_lc_rs::default_provider().install_default()`) or use `builder_with_provider`. sqlx and the library are not affected.
- **SMTP and a process default.** The `smtp` feature's mailer (lettre) is the one exception to the rule above: lettre takes rustls's process-wide default provider when the application installed one, and builds aws-lc-rs with `prefer-post-quantum` only when none is installed. An application that installs ring's provider (`rustls::crypto::ring::default_provider().install_default()`) therefore sends mail with classical key exchange only, and one that installs aws-lc-rs without `prefer-post-quantum` still offers `X25519MLKEM768`, but not first. To keep hybrid post-quantum key exchange to the mail server, install nothing, or install aws-lc-rs with rustls's `prefer-post-quantum` feature on (`rustls::crypto::aws_lc_rs::default_provider().install_default()`). Check what the mail server negotiates with `openssl s_client -starttls smtp -groups X25519MLKEM768 -connect <host>:587` (or `-connect <host>:465` without `-starttls`) from OpenSSL 3.5 or later.
- **Database.** The Postgres TLS backend stays the application's choice. `tls-rustls-aws-lc-rs` is recommended: one TLS provider in the build, and hybrid post-quantum key exchange once the Postgres server offers it (OpenSSL 3.5 or later, with `X25519MLKEM768` in Postgres 18's `ssl_groups`).
- **Inbound TLS.** Requests to the application are the reverse proxy's (or load balancer's) job, not the library's. Offer `X25519MLKEM768` there too: Caddy 2.10 and later offer it by default, and nginx built against OpenSSL 3.5 or later offers it with its default groups (if `ssl_ecdh_curve` is set, list `X25519MLKEM768` first). Check a host with `openssl s_client -groups X25519MLKEM768 -connect <host>:443` from OpenSSL 3.5 or later.

## 2. Run the Auth Migrations First

The library owns the Postgres schema `auth` and tracks its migrations in `auth._sqlx_migrations`, apart from the application's `_sqlx_migrations`. The application's migrate step runs them first, because the application's tables reference `auth.users`:

```rust,ignore
/// The migrate step: the `auth` schema first, then the application's own migrations.
async fn migrate(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    rsauth::migrate(pool).await?;
    sqlx::migrate!().run(pool).await?;
    Ok(())
}
```

- `rsauth::migrate` is safe on every start and from several processes at once: applied migrations are skipped, and a Postgres advisory lock serializes the runs. It fails on auth migrations it does not know (below).
- `sqlx migrate run` (sqlx-cli) only knows the application's migrations. Use a migrate binary or startup code like the function above, also in deploy scripts and containers.
- Database tests use the same order. With `#[sqlx::test]`, turn off the automatic migrations and call the function:

```rust
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres"]
async fn widgets_follow_their_owner(pool: PgPool) {
    crate::migrate(&pool).await.expect("migrated");
    // ...
}
```

- `RsAuth::build()` checks the schema at startup. Pending auth migrations fail it with "Auth schema is out of date: run migrations". Auth migrations the library does not know (another version migrated the database) fail it with "Auth schema is newer than this version of rsauth", and so does `rsauth::migrate`.
- The pool can be the application's own (same database, separate schema, foreign keys possible) or a pool to another database (no foreign keys across databases).

## 3. Reference `auth.users` From Your Tables

`auth.users (id uuid primary key)` is the heart of the database contract: no release renames, retypes, or drops it. Application tables reference it, with column order following the alignment rule (8-byte, 4-byte, `uuid`, `boolean`, variable length):

```sql
CREATE TABLE widgets (
  created_at timestamptz NOT NULL,
  id         uuid        PRIMARY KEY,
  owner_id   uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  name       text        NOT NULL
);

CREATE INDEX widgets_owner_id_idx ON widgets (owner_id);
```

- `ON DELETE CASCADE` removes the application's rows when an administrator deletes the account; use `ON DELETE SET NULL` on a nullable column for rows that outlive their author. A reference without either (Postgres' default `NO ACTION`, or `RESTRICT`) blocks deleting the account: `DELETE /admin/users/{id}` then answers `409 USER_IN_USE`, and the administrator can disable the account instead.
- Application data about a person (profile fields, settings, per-application permissions) lives in the application's tables keyed by the user id, for example `user_settings (user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE, ...)`.
- What belongs to one session, such as a push registration, references it: `session_id uuid NOT NULL REFERENCES auth.sessions (id) ON DELETE CASCADE`, with an index. `Principal::session_id` is the id. The row goes when the person signs out, the session is revoked, or `purge` deletes it after its end. Always use `ON DELETE CASCADE`: any other reference makes signing out fail.
- Records that nobody can read without the account's vault reference it: `REFERENCES auth.vaults (user_id) ON DELETE CASCADE`, so that they go when the person starts over ([ADR-029](./adr/029-server-vault-slot.md)). Without `ON DELETE CASCADE`, starting over answers `409 VAULT_IN_USE` until they are gone. Add `REFERENCES auth.users (id) ON DELETE CASCADE` on the same column, so that deleting the account still deletes them.
- To resolve usernames inside a query or transaction of your own, such as the people a text mentions, use `SELECT id FROM auth.accounts_named($1) WHERE is_active` with an array of usernames. It compares them case-insensitively and leaves out unknown ones. Do not tell the caller what it found for people they have no relation to.
- An operator or a tool that reaches the database unlocks a locked account with `SELECT auth.unlock_account($1)` ([A Locked-Out Administrator](#16-opaque-password-authentication)).
- These four and `auth.users (id)` are the whole database contract ([ADR-025](./adr/025-what-applications-may-rely-on.md)). Never write to `auth` tables and never read them directly: they can change in any release, and they hold OPAQUE records and token hashes. Use the services (`auth.service()`, `auth.admin()`) and the HTTP routes. If the application needs account data that the library does not offer, add it to the library as a general capability.
- Work outside a signed-in request (background jobs, schedulers) reads accounts with `auth.service().user(id)` or, for many at once, `auth.service().users(&ids)`: role, disabled state, username, and display name, without an administrator caller. Select the application's own rows first, then resolve their user ids this way instead of joining `auth.users` for anything but `id`.
- People who invite or share with each other type a username or an email address: `auth.service().find_user(handle)` answers the account, by verified addresses only. A disabled or pending account is not found, like one that does not exist. The answer still tells whether an active account exists, so call it for a signed-in caller after checking that they may invite, and limit how often each caller may ask. Show the caller only the handle they typed: the account carries the person's other handle too.
- Do not grant read-only reporting roles access to the `auth` schema.

## 4. Configure

`AuthConfig::parse(&env)` reads these variables from a `HashMap` of the environment; blank values count as unset. One `ConfigError` (`rsauth.config.invalid AUTH_...`) names every invalid variable, so startup fails with the whole list.

A setting that would do nothing stops the start too, so a typo or a forgotten switch never leaves you with less protection than you asked for: a variable that begins with `AUTH_` and belongs to a method or feature that is off (also when set to `false`), or that no setting is called (the error names the closest one). An application with `AUTH_*` variables of its own names them: `AuthConfig::parse_with(&env, &["AUTH_MY_SETTING"])`. `AUTH_MFA` also needs a method a second factor covers (`password`, `email`, or `passkey`). The variables Kubernetes adds for a service called `auth` or `auth-...` (`AUTH_SERVICE_HOST`, `AUTH_PORT_80_TCP`) are left alone.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_METHODS` | `password` (required in a build without the `password` feature) | Enabled sign-in methods, comma-separated: `password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, `forward` (for example `password,oidc`), each only if the build has its feature. A method that is off has no routes and its tokens are refused unread |
| `AUTH_PUBLIC_URL` | required unless the only methods are `microsoft` and `forward`, without security keys and self-signup | The address clients reach this server at, as an origin such as `https://auth.example.com` (lowercase; `http://` only to the loopback host). A sign-in is made for it ([The Server's Address](#the-servers-address)) |
| `AUTH_OPAQUE_KEY` | required while `password` is enabled | The OPAQUE server setup, `opaque-v1:` and base64url (step 16); password sign-in is OPAQUE only |
| `AUTH_OPAQUE_KEY_PREVIOUS` | unset | The setup `AUTH_OPAQUE_KEY` replaced, while records still move off it ([Rotate the Setup](#rotate-the-setup)); refused at startup when unreadable, of another suite, equal to the current setup, or set while password sign-in is off |
| `AUTH_PASSWORD_MIN_LENGTH` | `15` | The fewest characters of a new password, 8 to 64. `GET /auth/setup` answers it as `passwordMinLength`, and clients check it (step 16; read only while password sign-in is on) |
| `AUTH_OPAQUE_ENROLL_HOURS` | `72` | How long an enrollment link from an administrator stays valid, 1 to 720 hours (step 16; read only while `password` is enabled) |
| `AUTH_REGISTRATION` | `off` | While `password` is enabled: password sign-ups after the first (administrator) account: `off`, `pending` (the account waits for an administrator's approval), or `open` |
| `AUTH_SETUP_TOKEN` | random, logged once at startup | Token required for the first registration (16 or more characters, no whitespace) |
| `AUTH_ENCRYPTION_KEY` | required with Postgres storage | 32 random bytes as base64url (`openssl rand -base64 32 \| tr '+/' '-_'`), the server key for encryption at rest, which seals display names and what the application seals ([Encryption at Rest](#encryption-at-rest)); the same on every instance, from the secret store |
| `AUTH_ENCRYPTION_KEY_PREVIOUS` | unset | The key `AUTH_ENCRYPTION_KEY` replaced, while values still move off it ([Replace the Key](#replace-the-key)); refused when unreadable, equal to the current key, or set without it |
| `AUTH_SESSION_TTL_DAYS` | `30` | Sliding session lifetime (this and the next while a method other than `microsoft` is enabled) |
| `AUTH_SESSION_MAX_DAYS` | `90` | Absolute session lifetime (at least the TTL) |
| `AUTH_TRUSTED_PROXIES` | empty | Comma-separated IPs or CIDRs (no `/0`) whose `X-Forwarded-For` is trusted |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | While `password` is enabled, as the next two: wrong passwords in a row before the account locks |
| `AUTH_LOCKOUT_MINUTES` | `15` | First lockout length (doubles each time) |
| `AUTH_LOCKOUT_MAX_MINUTES` | `60` | Longest lockout (at least the first) |
| `AUTH_IP_FAILURE_LIMIT` | `30` | Failed logins per client IP per 15 minutes |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | Requests per client IP per minute to the public auth routes |
| `AUTH_ACCESS_TOKENS` | `false` | Turns on personal access tokens for service clients: `auth.access_tokens()`, the `/auth/tokens` routes, and storage access ([Personal Access Tokens](#personal-access-tokens)) |
| `AUTH_READ_CREDENTIALS` | `false` | Turns on [read credentials](#read-credentials), independently of personal access tokens |
| `AUTH_ACCESS_TOKEN_MAX_DAYS` | `365` | While either token feature is on: longest lifetime a new credential may ask for (1 to 3650 days) |
| `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` | `true` | While `AUTH_ACCESS_TOKENS` is on: every added or removed second factor ends the account's access tokens. `false` lets the person choose with each change ([Personal Access Tokens](#personal-access-tokens)) |
| `AUTH_SIGNUP_LINK_URL` | none | Turns on self-signup notifications: your decision page for the mailed Approve and Reject links ([Self-Signup With Approval](#self-signup-with-approval)) |
| `AUTH_SIGNUP_NOTIFY` | administrators | Addresses that get the approval mail instead of the active administrators with a verified address. Set it unless an administrator has one: only email sign-in verifies addresses, and with nobody to mail the start logs `rsauth.signup.nobody-to-notify` |
| `AUTH_SIGNUP_TTL_DAYS` | `7` | How long the approval links work |
| `AUTH_SIGNUP_PER_HOUR` / `AUTH_SIGNUP_IP_PER_HOUR` | `20` / `3` | Requests per hour in all that are mailed, each to every recipient; requests per client IP per hour |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | How recent a sign-in must be for sensitive changes (a vault after starting over, starting over, a new vault key while the server can open the account, an access token, an address change of an account without a password, and how long a confirmed password counts; `REAUTH_REQUIRED` otherwise), 1 to 1440 |
| `AUTH_END_TO_END_BY_DEFAULT` | `false` | New accounts start with end-to-end encryption: their first vault has no server slot. `build()` refuses it until the application calls `clients_show_recovery_key()` ([Start New Accounts With End-to-End Encryption](#start-new-accounts-with-end-to-end-encryption)) |

- The `AUTH_MICROSOFT_*` variables of [Microsoft sign-in](#11-microsoft-sign-in) are read only while `microsoft` is in `AUTH_METHODS`, and the `AUTH_OIDC_*` variables of [OpenID Connect sign-in](#12-openid-connect-sign-in) only while `oidc` is.
- While no active administrator exists and `AUTH_SETUP_TOKEN` is unset, `build()` generates a token and logs it once (`rsauth.setup.token-issued`); the operator copies it into the first registration (or the setup route of a provider, email, or forward auth). Set `AUTH_SETUP_TOKEN` when several instances run, since each would generate its own.
- Behind a reverse proxy, list the proxy in `AUTH_TRUSTED_PROXIES`, or every client shares the proxy's address in the per-IP limits.
- When several instances run, have the load balancer route by client address. The per-IP counts live in each instance, and a finished sign-in gives back the slot of its start only at the instance that took it.
- Applications that keep configuration elsewhere build it with `AuthConfig::builder()` (for example `.registration(Signups::Pending).setup_token(token).build()?`). Two settings exist only there: `failure_window` (15 minutes) and `touch_interval` (1 hour).
- Document the `AUTH_*` variables with the application's own environment variables.

### The Server's Address

`AUTH_PUBLIC_URL` is the one address of this server. A client makes its sign-in for the address it sends its requests to, and the server refuses a sign-in made for another one, so a dishonest server cannot pass yours on ([ADR-027](./adr/027-sign-in-bound-to-the-server.md)). Never fill it from the `Host` header.

`bindToServer(server, value)` of `@rsauth/contracts` (`rsauth::bind_to_server` in Rust) is the base64url SHA-256 of the server's origin, a line feed, and `value`. Both take any `http` or `https` address of the server and read its origin alike; an address without one, such as `auth.example.com`, is an error:

| Sign-in | The client |
| --- | --- |
| `oidc`, `google`, `apple`, `okta`, `auth0` | makes a random value, gives the provider `bindToServer(server, random)` as `nonce`, and sends `random` as `nonce` to RSAuth |
| Passkeys and security keys | replaces `options.challenge` with `bindToServer(server, options.challenge)` before `navigator.credentials` |
| OPAQUE finishes (sign-in, confirmation, password change) | sends `serverProof: bindToServer(server, sessionKey)` |
| Mailed codes (sign-in, address change, password recovery) | sends `await codeForServer(server, typed)` (`rsauth::code_for_server`), and nothing when it is `null` |

**Applications with several servers** (a client that lets a person add a server) check this themselves, since RSAuth sees only its own side:

- `server` is the address the client really sends its requests to. Never take it from an answer of a server, such as a setup or discovery field.
- A web app served by the API's own origin still binds the address it sends to, not `window.location.origin`, when the two can differ.
- A client that reaches the server under a private address needs the public one from its own configuration.
- On `null` from `codeForServer`, say that the code is mistyped or was mailed for another server, and name the server the screen is connected to.
- Keep sessions, passwords, and device tokens per server, and send each only to its own.

### Encryption at Rest

Some data the server has to read itself: tokens for other services, secrets of connected accounts, content it puts in mail. Seal it with the `Sealer` that RSAuth seals display names with ([ADR-028](./adr/028-server-side-encryption.md)), never with a cipher of your own. It protects a copied database or backup and a database several applications share. It does not protect against somebody who controls the running server: use the vault ([step 14](#14-encrypting-application-data)) where the server does not need the data.

```rust
use rsauth::{AuthError, RsAuth, SealedField, Sealer, UserId};

/// The purpose picks the key; the table and column are where the values live.
const TOKEN: SealedField = SealedField::new("calendar-tokens", "app.calendars", "refresh_token");
const INVITE: SealedField = SealedField::new("invite-codes", "app.invites", "code_hash");

fn example(auth: &RsAuth, owner: UserId, row: i64, token: &[u8]) -> Result<(), AuthError> {
    let encryption = auth.config().encryption().ok_or(AuthError::Unauthorized)?;
    // Build it once at startup, with a fixed name of the application.
    let sealer: Sealer = rsauth::sealer(encryption, "my-app");
    // A value opens only at its place: this account and row of this column.
    let stored = sealer.seal(&TOKEN.at(owner, row), token);
    assert_eq!(sealer.open(&TOKEN.at(owner, row), &stored)?, token);
    // An exact lookup: store `hash`, search with `WHERE code_hash = ANY($1)` and `hashes`.
    let _stored = sealer.hash(INVITE, b"K7Q2-MX4P");
    let _search = sealer.hashes(INVITE, b"K7Q2-MX4P");
    Ok(())
}
```

- **Place.** Pass the account the value belongs to (`None` for a value of no single account) and the row's primary key as text, as Postgres writes it with `::text` (`row(a, b)::text` for a key of several columns, never `a || b`, which two rows can share). A value moved to another row, column, account, purpose, or application does not open (`rsauth.sealed.unreadable`, `500`). Never change the purpose, table, or column name of stored values.
- **Lookup hashes.** Equal values in one column have equal hashes, so a database reader sees which rows share a value. Normalize the value first (case, spaces). Use them for random codes, not for names or addresses that someone could guess, and check that the row found belongs to the caller: a hash is not bound to its row.
- **Display names.** RSAuth seals `auth.users.display_name` the same way; sort, search, or join on names in the application after reading accounts through the services, or on the username. Custom storage can seal them with `rsauth::ports::Names`.
- **The key.** `build()` on a pool fails with `BuildError::MissingEncryptionKey` without it. Keep it in the secret store and back it up apart from the database: a backup restores only with the key it was written under, and losing the key loses every value sealed under it. Accounts keep working: a display name that does not open shows as the username and is logged (`rsauth.sealed.key-unknown`), and an unlocked device can give the server its copy of the data key again. What else was sealed stays lost ([ADR-028](./adr/028-server-side-encryption.md#a-lost-key)). Back up `AUTH_OPAQUE_KEY` too: without it every password fails.

#### Replace the Key

1. On every instance at once, move the current value of `AUTH_ENCRYPTION_KEY` to `AUTH_ENCRYPTION_KEY_PREVIOUS` and set a new key. New values use it; old ones still open.
2. Run `rsauth::reseal(&pool, &sealer, &COLUMNS)` from one process (a command of the application, or a background task), with every column the application seals (plain tables only, no partitions), until `finished()`. It runs beside the application, a hundred rows per transaction, and skips rows that are being changed, so run it again until nothing is left. Display names are included.

   ```rust,ignore
   use rsauth::SealedColumn;

   const COLUMNS: [SealedColumn; 2] = [
       // The row's primary key, and the `uuid` column of the account the value belongs to.
       SealedColumn::of_account(TOKEN, "id", "owner_id"),
       // Counted only: replace them as people type their codes again, or let them expire.
       SealedColumn::hashes(INVITE),
   ];
   ```

3. Remove `AUTH_ENCRYPTION_KEY_PREVIOUS` once every application that uses the key reports nothing remaining. `unreadable` values opened under neither key and were left alone; the log names their table and column.

### After Restoring a Database Backup

Before restarting the application, run `rsauth::end_restored_access(&mut transaction)` on the restored PostgreSQL database with the `migrate` feature. Run application-specific restore cleanup in the same transaction and commit before letting clients connect. The operation ends sessions, personal access tokens, password enrollment links and unfinished authentication. It expires signup approval links and keeps pending signup details for review. It also sets `User::access_ended_at` of every account to the time of the cleanup, so `User::admits` refuses the application's own lasting credentials from before it: people make them again, because the backup cannot tell which of them had ended since. It gives the sharing state a new history, so every device notices the restore at its next read of the groups (`VaultError::Restored`) and reads them again from the start; a device with end-to-end encryption asks the person first ([After Restoring a Backup](#after-restoring-a-backup)). It reports how many entries it invalidated, and a second run is safe.

A backup can contain accounts, password or MFA registrations, or permissions that have since changed. Review those separately before opening the service.

## 5. Call the Services

Build the library once at startup and keep it in the application state; it is cheap to clone.

```rust
use std::collections::HashMap;

use rsauth::{AuthConfig, RsAuth};

async fn start(pool: sqlx::PgPool) -> Result<RsAuth, Box<dyn std::error::Error>> {
    let env: HashMap<String, String> = std::env::vars().collect();
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(AuthConfig::parse(&env)?)
        .build() // checks the `auth` schema, wires the crypto and Postgres adapters
        .await?;
    Ok(auth)
}
```

`build()` needs a reachable database: it checks the `auth` schema (and counts accounts when no setup token is configured) once, without retrying. An application that starts with a lazy pool while Postgres may be down (for example to report itself not ready instead of exiting) builds `RsAuth` once the database answers, retrying with a backoff; or it fails startup and lets the orchestrator restart it.

Give the pool two limits, so that one slow query cannot hold every connection, and keep both well below the deadline of a request:

```rust,ignore
let options: PgConnectOptions = database_url.parse()?;
let pool = PgPoolOptions::new()
    .acquire_timeout(Duration::from_secs(3))
    .connect_with(options.options([("statement_timeout", "5s")]))
    .await?;
```

Without a statement timeout, PostgreSQL keeps working on a query after the server dropped its request, and the connection stays taken. Run migrations and long jobs on a pool without it. The [example server](../examples/server/src/main.rs) does both.

Every operation is a method on `auth.service()` (`AuthService`, what every sign-in method shares), the service of an enabled sign-in method (`auth.opaque()` for `OpaqueService`, password sign-in; `auth.microsoft()` for `MicrosoftService`; each `None` while `AUTH_METHODS` leaves it off), `auth.sessions()` (`SessionService`, while a method that issues sessions is on), or `auth.admin()` (`AdminService`). The application's handlers, whatever serves them, call these:

| Operation | Method | Caller |
| --- | --- | --- |
| First-run status | `service().setup_status()` | anyone; rate limited |
| Create an account and sign in | `opaque().register_start(username, request)`, then `register_finish(registration, display_name, setup_token, record, &client)` | anyone; rate limited; the first account needs the setup token |
| Sign in | `opaque().login_start(username, request, &client)`, then `login_finish(login, finalization, server_proof, &client)` | anyone; rate limited |
| Check a request | `service().verify(token)` | every signed-in request |
| Sign out | `sessions().logout(&principal)` | signed in |
| Own account | `service().me(&principal)`, `service().update_profile(&principal, display_name)` | signed in |
| Change password | `opaque().change_start(&principal, credential_request, registration_request, &client)`, then `change_finish(&principal, change, finalization, server_proof, record, &client)` | signed in; revokes the other sessions |
| Move a record to the current setup | `opaque().rekey_start(&principal, rekey, registration_request)`, then `rekey_finish(&principal, registration, record)` | signed in, right after a sign-in that answered `rekey` |
| Own sessions (devices) | `sessions().list(&principal)`, `sessions().revoke(&principal, id)`, `sessions().revoke_others(&principal)` | signed in |
| Account administration | `admin().list`, `get`, `invite`, `enroll`, `update`, `unlock`, `delete`, `opaque_records`, each with the caller's `&principal` first | administrator (the service checks) |
| Accounts for background work | `service().user(id)`, `service().users(&ids)` | the application itself |
| The account a person names, to invite or share with | `service().find_user(handle)` | the application itself |
| Cleanup | `service().purge()` | the application itself |

The requests, records, and finalizations are OPAQUE protocol messages from the client (step 16); the server never sees a password. `login_finish` returns an `OpaqueSignIn`: its `outcome` is a `SignIn`, and its `rekey` is a token while the record still uses the previous setup ([Rotate the Setup](#rotate-the-setup)). The `SignIn` is `SignIn::Session(signed)` with the session token (`signed.token.expose()`, sent to the client once and stored only as a hash), the session, and the user, or a second step while `AUTH_MFA` is on (step 15). `register_finish` returns `SignedIn`.

### Read a Request

Three things come from each request: the bearer token, the client address, and the user agent. The request helpers read them the way the axum adapter does, so the security rules are the same everywhere:

```rust
use std::net::IpAddr;

use rsauth::{AuthError, ClientInfo, OpaqueSignIn, OpaqueStep, Principal, RsAuth, bearer, client_ip};

/// Where a request came from. `peer` is the address of the connection itself, never a header;
/// `forwarded_for` holds every `X-Forwarded-For` header value in the order they arrived.
fn client(auth: &RsAuth, peer: Option<IpAddr>, forwarded_for: &[&str], user_agent: &str) -> ClientInfo {
    let ip = client_ip(peer, forwarded_for.iter().copied(), auth.config().trusted_proxies());
    ClientInfo::new(ip, user_agent)
}

/// The signed-in caller: your framework's middleware, extractor, or interceptor.
async fn caller(auth: &RsAuth, authorization: Option<&str>) -> Result<Principal, AuthError> {
    let token = authorization.and_then(bearer).ok_or(AuthError::Unauthorized)?;
    auth.service().verify(token).await
}

/// Sign-in handlers, one per round trip of OPAQUE. The public operations (setup status,
/// registration, sign-in, enrollment) check the per-IP request limit first.
async fn sign_in_start(auth: &RsAuth, client: &ClientInfo, username: &str, request: &[u8]) -> Result<OpaqueStep, AuthError> {
    auth.limiter().check(client.ip())?;
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_start(username, request, client).await // answer step.response and step.token.expose()
}

async fn sign_in_finish(auth: &RsAuth, client: &ClientInfo, login: &str, finalization: &[u8], server_proof: &str) -> Result<OpaqueSignIn, AuthError> {
    auth.limiter().check(client.ip())?;
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_finish(login, finalization, server_proof, client).await // answer signed.outcome, and signed.rekey when set
}
```

- `verify` loads the session and the user from the database on every call, so a disabled account or a revoked session loses access at once. Check roles on the principal: `principal.require(Role::Manager)?` fails with `Forbidden` below a role.
- `client_ip` trusts `X-Forwarded-For` only when the connection comes from one of `AUTH_TRUSTED_PROXIES`, and then takes the nearest hop that is not a proxy, so a client cannot fake its address to get around the per-IP limits. Without a peer address (`None`) per-IP limits do not apply.
- Keep the caller in the request (your framework's request extensions or context) instead of verifying twice.
- Send `RESPONSE_HEADERS` (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`) on every answer of the routes that call the services: they carry session tokens, recovery codes, and account data that no cache may keep.

### Answer Errors

Every service fails with `AuthError`. `status()` is the HTTP status, `public_message()` the message to show (a generic one for server errors), and `code()` the stable code to branch on:

```rust
use std::error::Error as _;

use rsauth::AuthError;
use serde_json::{Value, json};

/// Status, extra headers, and body for an `AuthError`, for your framework's response type.
fn answer(error: &AuthError) -> (u16, Vec<(&'static str, String)>, Value) {
    let status = error.status();
    if status >= 500 {
        // The dotted key and the source go to the log, never to the client.
        tracing::error!(error = %error, source = ?error.source(), "my-app.auth.failed");
    }
    let mut headers = Vec::new();
    if status == 401 {
        headers.push(("WWW-Authenticate", "Bearer".to_owned()));
    }
    if let Some(secs) = error.retry_after_secs() {
        headers.push(("Retry-After", secs.to_string()));
    }
    (status, headers, json!({ "error": error.public_message(), "code": error.code() }))
}
```

To send the same envelope as the axum adapter (which the web package parses), turn on the `contracts` feature and fill `rsauth::contracts::ErrorResponse`: `field` from `AuthError::Validation`, `details.entityName` from `AuthError::NotFound`, and `details.retryAfterSecs` from `retry_after_secs()`. `AuthError` is `#[non_exhaustive]`; `status()` and `code()` already cover variants added later.

The axum adapter logs server errors as `rsauth.http.internal-error`, and every other error answer, `401` and `403` included, as `rsauth.http.client-error` at debug level only. To watch refused requests, turn that level on for `rsauth_axum` or count statuses in the application's own request log.

### Clean Up

Delete expired sessions, and the sign-in failure records of usernames without an account that no longer count, now and then with `auth.service().purge()`:

```rust
use std::time::Duration;

use rsauth::RsAuth;

fn purge_hourly(auth: &RsAuth) {
    let service = auth.service().clone();
    tokio::spawn(async move {
        let mut hourly = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            hourly.tick().await;
            if let Err(error) = service.purge().await {
                tracing::warn!(error = %error, "my-app.sessions.purge-failed");
            }
        }
    });
}
```

## 6. Mount the axum Adapter (Optional)

With the `axum` feature, the library brings the routes, a guard layer, and extractors on top of the same services and helpers:

```rust,ignore
use rsauth::Role;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

let signed_in = OpenApiRouter::new()
    .routes(routes!(list_widgets))
    .layer(auth.guard()); // 401 unless a valid bearer token
let managers = OpenApiRouter::new()
    .routes(routes!(delete_widget))
    .layer(auth.guard().require(Role::Manager)); // and 403 below manager
let (router, openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
    .nest("/api", auth.router().merge(signed_in).merge(managers))
    .split_for_parts();
let app = router.with_state(AppState { pool, auth });

// The peer address feeds the per-IP limits and AUTH_TRUSTED_PROXIES.
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
```

- `auth.router::<S>()` works with any application state `S`: the auth routes carry their own state. Their schemas are named `rsauth.*`, their operation ids `rsauth_*`, and their tags `rsauth.auth` and `rsauth.admin` (`rsauth::AUTH_TAG`, `rsauth::ADMIN_TAG`), so they join the application's OpenAPI document without collisions. The signed-in routes use the `bearerAuth` security scheme (`rsauth::SECURITY_SCHEME`); list it on the application's guarded routes too: `security(("bearerAuth" = []))`.
- `auth.guard()` loads the session and user on every request, so a disabled account or a revoked session loses access at once (see [Requests Held Open](#requests-held-open) for a request still on its way). `auth.guard().optional()` also lets anonymous requests through, for routes that read the caller with `OptionalAuthUser`.
- Without `into_make_service_with_connect_info`, per-IP limits are off and `rsauth.client.peer-unknown` is logged once.
- Error bodies echo the `X-Request-Id` request header as `requestId`, and `rsauth.http.*` logs carry it as `request_id`. An application middleware that generates ids for requests without one must write the id into that request header (not only into a request extension or its own task-local) and run outside the auth router and the guard, for example as the outermost layer.
- A web app on another origin needs CORS that allows the `Authorization` and `Content-Type` request headers. Bodies of `429` responses repeat `Retry-After` as `details.retryAfterSecs`, so the header need not be exposed.

### Compress Large Answers

The routes send their answers uncompressed, and a page of `GET /auth/sharing/groups` can be 256 KB. Compress such lists in the reverse proxy or in a layer of the application, by path. Never compress an answer that carries a token or a secret, such as a sign-in, since its size can then leak the content. In Caddy:

```caddyfile
@lists path /api/auth/sharing/groups* /api/admin/users
encode @lists zstd gzip
```

### Requests Held Open

A client chooses when its body arrives. It can send the headers while its session is good, hold the body back, and send it after a sign-out, a password reset, or a demotion. A check of the headers alone would let that request act.

The guard therefore checks a request with a body twice: from the headers, so a stranger's body is never read, and again after the whole body has arrived. It buffers the body for this, answers `408` after 60 seconds, and keeps to the route's `DefaultBodyLimit` (2 MB by default). A larger limit must be a layer outside the guard, or the guard does not see it:

```rust,ignore
let imports = OpenApiRouter::new()
    .routes(routes!(import_widgets))
    .layer(auth.guard())
    .layer(DefaultBodyLimit::max(16 * 1024 * 1024)); // added after the guard, so outside it
```

The bodies of one account hold at most 32 MiB of memory together (`MAX_HELD_BYTES`), over all routes behind a guard, so one account cannot take what the others need. The next one gets `429 RATE_LIMITED` with `Retry-After`; a request that is the account's only one may be as large as its route allows. Lists in an application's own bodies need a maximum too, best while they are read. An application without axum calls `auth.service().hold_body(user_id)` once it knows the caller, `take(bytes)` for each part of the body, and keeps the value until the request is done.

These routes need the second check in the application's own code, with the token of the request (`auth.service().identify(token)` plus its `pending` and role checks, `auth.service().verify(token)`, or `auth.access_tokens()?.verify(token, scope)`):

- A route behind `auth.guard().stream()`, which hands the body to the handler as it arrives (large uploads). Read the body under a deadline, check, then change something.
- A route that waits long for anything else before it writes, such as a slow call to another service, and then changes what matters.
- A WebSocket or another stream: check again while it is open, at least before each change.
- Every route with a body of an application without axum: read the body first, or check again after reading it.

A sensitive write of the application is safest when it checks in its own transaction, under a lock, what it relies on, such as a membership in its own tables.

A client can also hang up right after its change is stored. Once the body of a request has arrived, the auth routes finish it also when nobody waits for its answer any more, so the change's other parts (ended sessions, notices to the person) still happen. An application that calls the services from handlers of its own does the same for changes of an address, factor, or passkey: `tokio::spawn` the call and await it.

Give the server a deadline as well, so that a request cannot stay open for as long as its client likes. The [example server](../examples/server/src/main.rs) answers `408` for a request that takes longer than 30 seconds. The deadline covers every auth route: a request whose body has not arrived by then ends, with its memory and its connection, and changes nothing. A request whose body has arrived gets the same `408` but still runs to its end, so a client that sees `408` reads the state again before it repeats a change. Without a deadline of the application the auth routes and `JsonBody` wait 60 seconds for a body. The headers are the server's own matter: limit the wait for them in the reverse proxy.

### Stop Without Losing Mail

Notices and decision mails are sent after the answer, each tried once. Stop on SIGTERM as on Ctrl+C, let the server finish its requests, then wait for the mails with a time limit before the program ends:

```rust,ignore
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
    .with_graceful_shutdown(shutdown())
    .await?;
auth.drain(Duration::from_secs(10)).await; // false, and logged, when some were not done
```

Without axum, the notices are counted all the same. Send a `Notice` or a `Delivery` of your own as `tokio::spawn(auth.background().track(notice.send()))`.

## 7. Map `AuthError` Into Your Error Type

Services and `AuthUser::require` fail with `AuthError`. It is `#[non_exhaustive]`: match with a wildcard arm and fall back on `error.code()`. Without the axum feature, map it with `status()`, `public_message()`, and `code()` as in step 5; the rest of this step uses the axum adapter's `HttpError`.

The simplest mapping wraps `HttpError`, which answers like the auth routes (status, error body, `Retry-After`, `WWW-Authenticate: Bearer`, and the `rsauth.http.*` log line). Its body echoes the request id as `requestId` in handlers behind `auth.guard()`; for application routes without a guard, add `.layer(axum::middleware::from_fn(rsauth::request_scope))` (see the request id note in step 6):

```rust,ignore
//! The application's rsauth adapter module.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use rsauth::{AuthError, AuthUser, HttpError, Role};
use uuid::Uuid;

pub enum AppError {
    /// A rsauth failure, answered exactly like the auth routes answer it.
    Auth(HttpError),
    Database(sqlx::Error),
}

impl From<AuthError> for AppError {
    fn from(error: AuthError) -> Self {
        Self::Auth(HttpError::from(error))
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::Auth(error) => error.into_response(),
            Self::Database(error) => {
                tracing::error!(error = %error, "my-app.database.failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}
```

An application with its own error body takes the status and body from `HttpError` and adds the headers itself. The body is already the shared envelope (`error`, `code`, `field`, `details`, `requestId`), and internal errors carry only a generic message, so log their key and source:

```rust,ignore
use std::error::Error as _;

use rsauth::contracts::ErrorResponse;

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        let retry_after = error.retry_after_secs(); // send as `Retry-After` on 429
        let http = HttpError::from(error);
        let status = http.status(); // 401 also needs `WWW-Authenticate: Bearer`
        if let Some(error) = http.error().filter(|_| status.is_server_error()) {
            tracing::error!(error = %error, source = ?error.source(), "my-app.auth.failed");
        }
        Self { status, body: http.body(), retry_after }
    }
}
```

## 8. Read the Caller in axum Handlers

`AuthUser` derefs to `Principal`: `user_id` (`UserId`, `.as_uuid()` for the raw `Uuid`), `username`, `role`, `session_id`, and `assurance`. It is rebuilt from the database on every request. `user.require(Role::Manager)?` answers `403` below a role.

The adapter module turns it into the application's own actor type, so handlers and services never name rsauth types:

```rust,ignore
/// The application's own view of the caller.
pub struct Actor {
    pub user_id: Uuid,
    pub role: Role,
}

impl From<&AuthUser> for Actor {
    fn from(user: &AuthUser) -> Self {
        Self { user_id: user.user_id.as_uuid(), role: user.role }
    }
}

/// Extractor for handlers: the signed-in caller as an `Actor`. Needs `auth.guard()` in front.
pub struct Caller(pub Actor);

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await.map_err(AppError::Auth)?;
        Ok(Self(Actor::from(&user)))
    }
}
```

`AuthUser`, `OptionalAuthUser`, and therefore `Caller` answer `500` and log `rsauth.guard.missing` on a route without a guard in front, so a wiring mistake shows at once instead of exposing the route.

### Browser Approval for a Device

Use the [OAuth device authorization grant](https://www.rfc-editor.org/rfc/rfc8628) when a private client can show a URL and a short code but cannot run the server's browser sign-in. This is an opt-in way to authorize a separate RSAuth session. It grants the account's ordinary session permissions, including write access. It gives the client no vault key. The vault's normal access rules apply.

Register one public client on the server with `RsAuth::builder().device_client("example", "/app/device")`. The path is on the configured `AUTH_PUBLIC_URL` origin and may include a deployment prefix. The application supplies the page. A device session cannot approve or refuse another request. Custom storage must record session provenance in the exchange transaction and enforce it on every decision. The router mounts the following endpoints under its usual prefix. Applications without axum call the corresponding operations of `auth.devices()` and apply the public request limiter, including to the decision.

1. The private client posts a form with `client_id=example` to `/auth/device/code`. The response contains `device_code`, `user_code`, `verification_uri`, `expires_in` (300 seconds) and `interval` (5 seconds). Keep the device code private to this instance. Compare the whole verification URI to the configured origin and path, and check the user code's server tag before showing the URL and code. Never follow redirects or get an API endpoint from a response.
2. On the verification page, use the application's existing sign-in flow, including any required second factor. The person types the full code from their client. Show the signed-in account, the registered client, the requested session permissions and a warning to proceed only for a request they started. Require an explicit approval or refusal. A public client identifier does not prove the identity of a particular installation. Never put a code in a link, prefill it, or approve on navigation.
3. The browser posts JSON `{ "userCode": "ABCD-EFGH-E35D", "approve": true }` to `/auth/device/decision` with its own bearer session. Use `false` to refuse. The answer is 204. Approval requires a recent sign-in or step-up. Handle `REAUTH_REQUIRED`, `STEP_UP_REQUIRED` and `MFA_ENROLLMENT_REQUIRED` as for other sensitive changes. A session that began before a password change, or before its address was confirmed, changed or removed, gets `REAUTH_REQUIRED`: sign in again and approve. Keep the browser signed in until the exchange finishes.
4. After the interval, the original client posts a form with `client_id`, `device_code` and `grant_type=urn:ietf:params:oauth:grant-type:device_code` to `/auth/device/token`. For HTTP 400 with `error` equal to `authorization_pending`, wait at least the interval before polling again. For `slow_down`, add five seconds to this and all later waits. A poll without an answer, or with HTTP 429, is not an error of the request: double the interval and poll again. Stop on any other error, expiry or cancellation. `expired_token` also answers an approval that no longer holds, such as a sign-in that grew too old, or other sessions revoked, before the exchange: start a new request. A successful answer has one `access_token`, `token_type` equal to `Bearer`, `expires_in`, `expiresAt` and `user`. Keep the session only in the initiating client's private storage. No credential goes into navigation, prompts or logs.
5. On cancellation, stop polling and post a form with `client_id` and `device_code` to `/auth/device/cancel`. Cancellation is idempotent. If a successful response arrives after the client stopped waiting, revoke that new session through `/auth/logout` on the original server. A lost successful response cannot be requested again. The person can revoke the session from the browser's session list.

The service logs `rsauth.device.approved` and `rsauth.device.refused` with the account, the browser session and its address, and the new session as `rsauth.session.created` with `approved_by`, the deciding session. Codes and tokens are never logged. An administrator's change of an account logs `rsauth.admin.role-changed` and `rsauth.admin.state-changed` with the old and the new value.

The three device forms use `application/x-www-form-urlencoded` and unwrapped OAuth JSON responses. The authenticated browser decision uses the usual RSAuth errors. The service does not implement OAuth discovery, refresh tokens or arbitrary scopes.

In Rust, enable `contracts` and `crypto`. Parse `DeviceCodeResponse` and call `DeviceAuthorization::new(origin, "example", "/app/device", codes)` with the trusted origin. Only `display()` goes to the UI. Provide elapsed whole seconds from the first request on a monotonic clock to `wait`, `poll`, `retry` and `finish`. `poll` supplies a form for the selected origin. Pass a `DeviceErrorResponse` to `retry`. When a poll gets no answer, or `429`, call `unanswered`: it doubles the interval and permits the next poll until the code expires. Pass the `DeviceTokenResponse` and actual origin to `finish` to get a `SignInResponse`. Retain the ability to revoke the new token until the host has stored it privately. `cancel` consumes the pending authorization. The client supplies networking and cancellation. In TypeScript, `@rsauth/contracts` exports the routes, types and schemas. Check the displayed code with `codeForServer`, keeping the full typed code for the decision.

The library tests exercise the API and storage. Each application must also verify the complete browser flow on its own origin with a disposable OpenID Connect provider, a virtual sign-in passkey and a WebAuthn-only second factor. Test cancellation while approval is pending and again while the client is waiting for a token response. The [RSAuth browser fixture](./device-browser-test.md) exercises the provider contract independently of any consumer app.

### Personal Access Tokens

Service clients (an MCP client, a script) use personal access tokens instead of sessions ([ADR-022](./adr/022-personal-access-tokens.md)). Set `AUTH_ACCESS_TOKENS=true`; a person then creates a token from a signed-in session with `POST /auth/tokens` (`authRoutes.accessTokens`), with a name, the scopes `read` and `write`, and `expiresInDays` (1 to `AUTH_ACCESS_TOKEN_MAX_DAYS`). The answer shows the token once; it starts with `rsauth_pat_`. Creating one needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED`). An account has at most 50 unexpired tokens (`MAX_ACCESS_TOKENS`); revoke one to create another. `GET /auth/tokens` lists them without the secret and `DELETE /auth/tokens/{id}` revokes one; both need a session.

Mount the routes for service clients behind a guard that names a scope:

```rust,ignore
let mcp = OpenApiRouter::new()
    .routes(routes!(list_widgets_for_clients))
    .layer(auth.guard().scope(Scope::Read));   // only access tokens holding `read`
let mcp_writes = OpenApiRouter::new()
    .routes(routes!(create_widget_for_clients))
    .layer(auth.guard().scope(Scope::Write));
```

A scoped guard admits only access tokens: a browser session gets `401` there, and a token without the scope `403`. Guards without a scope refuse access tokens. RSAuth accepts a read credential on its own revocation route. The token and its account are loaded on every request, so revocation, expiry, and a disabled or deleted account take effect at once, and `user.role` is the account's current role. `user.access` names the token (`token_id`) and its `scopes`; which projects or records the account may reach stays the application's rule. Without axum, call `auth.access_tokens()?.verify(token, Scope::Read)` for those routes. RSAuth's own services refuse a token caller (`401`) whichever route hands it on, so a service route cannot administer accounts or touch the vault, sessions, password, or factors with it; `Principal::require_sign_in` gives the application's own session-only code the same check.

A password change or recovery, a change or removal of the email address, an administrator's password reset or change of the account, and an administrator's reset of second factors revoke the account's tokens with its sessions; deleting the account deletes them. Signing out and revoking other sessions leave tokens alone, so a person who suspects a leak also revokes tokens from the token list.

Every added or removed second factor (an authenticator, a security key, a passkey, also one enrolled during a sign-in) ends the account's tokens too, with its other sessions. New or deleted recovery codes do not. Tell the person before the change that programs using a token need a new one. To let the person decide instead, set `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE=false`. `GET /auth/setup` then answers `accessTokenChoice: true`, and these requests must carry `accessTokens`, `"end"` or `"keep"` (`Some(AccessTokenChoice::End)` or `Keep` in Rust): `POST /auth/mfa/totp/confirm`, `DELETE /auth/mfa/totp`, `POST /auth/mfa/webauthn/register/finish` and `DELETE /auth/mfa/webauthn/{id}`. Without it they answer `422 ACCESS_TOKEN_CHOICE_REQUIRED` and change nothing. Ask with neither answer preselected. While `accessTokenChoice` is `false`, leave the field out: a request that carries it answers `400 VALIDATION_ERROR` on `accessTokens`, so nobody is told that tokens stay when they end.

An application's own lasting credentials, such as a password for another program, follow the resets above with `User::admits`; a changed second factor does not end them. Store when each was made (`jiff::Timestamp::now()` of the server, not rounded down), and check it on every use:

```rust
use rsauth::{AuthResult, RsAuth, UserId};

async fn admitted(auth: &RsAuth, owner: UserId, made: jiff::Timestamp) -> AuthResult<bool> {
    let user = auth.service().user(owner).await?;
    Ok(user.is_some_and(|user| user.admits(made)))
}
```

It is `false` for a disabled or pending account, and for a credential from before the account's access was last ended (`User::access_ended_at`), also with `AUTH_ACCESS_TOKENS` off.

### Read Credentials

Set `AUTH_READ_CREDENTIALS=true` (Rust builder: `.read_credentials(true)`). `AUTH_ACCESS_TOKENS` may stay off. Use the application's interactive sign-in, or the [browser approval flow](#browser-approval-for-a-device) for a client that cannot open its own interactive session.

1. With the new session as `Authorization: Bearer <session>`, send `POST /auth/read-credentials` with `Content-Type: application/json` and `{"name":"MCP client","scopes":["read"],"expiresInDays":7}`. Use the application's auth router prefix on every call. Issuance requires a recent sign-in and any required MFA. The `201` response contains the credential once in `data.token`. For TypeScript clients, use `authRoutes.readCredentials`, `createdReadCredentialBodySchema` and `authRoutes.revokeReadCredential` from `@rsauth/contracts`. Use only `["read"]`, and choose a lifetime within `AUTH_ACCESS_TOKEN_MAX_DAYS`.
2. End the temporary session with `POST /auth/logout` using the session bearer. Expect `204`. Discard the session and retain only the read credential in the client's private storage.
3. Send `Authorization: Bearer <credential>` for service reads. The server uses `auth.guard().scope(Scope::Read)` or `auth.service().verify_scoped(bearer, Scope::Read)` and applies its normal role and record permissions. For MCP methods on a shared HTTP endpoint, authorize each operation by what it does. Require a write scope or a session for mutations. A read credential fails write-scope and session-only authorization.
4. To log the client out, send `DELETE /auth/read-credentials/current` with the read credential as the bearer and no body, then discard it. The server returns `204` when it revokes that credential and `401` when the bearer has already expired or been revoked. The route takes no credential ID.

The read credential uses the account's current role. It shares the personal token limit and access cutoffs, including password recovery, administrative resets and post-restore revocation. When both features are on, a signed-in owner can also manage their read credentials from the existing token list. When read credentials are disabled, the issuance and revocation routes are absent and existing read credentials cannot authenticate.

## 9. Test the Application

The `testing` feature builds the real services (and, with axum, the real router and guard) on in-memory fakes, so tests need no database:

```rust
use rsauth::testing::Fakes;
use rsauth::{AuthConfig, RsAuth};

async fn on_fakes() -> Result<RsAuth, Box<dyn std::error::Error>> {
    let config = AuthConfig::builder()
        .public_url("https://app.example")
        .setup_token("a-long-enough-setup-token")
        .opaque_setup(Fakes::SETUP) // password sign-in needs an OPAQUE setup
        .build()?;
    let auth = RsAuth::builder().ports(Fakes::new().ports()).config(config).build().await?;
    // Register the first account with that setup token over OPAQUE (`auth.opaque()` with
    // `register_start` and `register_finish`, or with axum POST /api/auth/opaque/register/start
    // and /finish), with `FakeOpaque::request()` and `FakeOpaque::upload(password)` as the
    // client's messages; then send its token as `Authorization: Bearer <token>`.
    Ok(auth)
}
```

Axum handler tests that skip the guard insert a caller directly: `request.extensions_mut().insert(AuthUser::new(Principal::new(user_id, username, Role::Manager, session_id)))`. `Principal` and `Ports` are built with their constructors (`Principal::new`, `Ports::new`), never struct literals, so fields added later do not break the application.

The fakes run a transparent stand-in for OPAQUE and issue tokens insecurely on purpose: never use them outside tests. Tests that touch the application's tables use `#[sqlx::test(migrations = false)]` and the migrate function from step 2, then build `RsAuth` on the test pool.

Tests and Rust clients that run the real OPAQUE client (`rsauth::opaque`) stretch the password with Argon2id at its production costs, which runs about 17 times slower unoptimised; so does the vault's passphrase slot. Cargo ignores a dependency's profiles, so the application compiles the hashing crates optimised in its own root `Cargo.toml`:

```toml
[profile.dev.package.argon2]
opt-level = 3

[profile.dev.package.blake2]
opt-level = 3
```

## 10. Use the Web Client Package

`@rsauth/contracts` holds the TypeScript types generated from the Rust DTOs, Zod schemas that `satisfies` them, route paths, error codes, and small helpers. The route paths and bodies are those of the axum adapter (step 6); an application that writes its own endpoints can still use the types and schemas, and the route paths too if it keeps the same paths and bodies (the `contracts` feature gives the Rust DTOs). Install it from the same commit or tag as the Rust crate:

```sh
pnpm add "@rsauth/contracts@github:atb00ker/rsauth#<commit-or-tag>&path:packages/contracts"
```

```json
"dependencies": {
  "@rsauth/contracts": "github:atb00ker/rsauth#<commit-or-tag>&path:packages/contracts",
  "zod": "^4.6.7"
}
```

`zod` 4 is a peer dependency, so the schemas use the application's copy.

### Compile the Sources

The package ships TypeScript sources, not JavaScript, so the application compiles them:

- `tsconfig.json` needs `"moduleResolution": "bundler"` (the package uses `exports` and `#generated/*` subpath imports). `strict`, `verbatimModuleSyntax`, `noUnusedLocals`, `noUnusedParameters`, `noUncheckedIndexedAccess`, and `noPropertyAccessFromIndexSignature` are fine; `exactOptionalPropertyTypes` is not supported.
- Rsbuild compiles TypeScript under `node_modules` by default (checked with Rsbuild 2.3). If the application's `source.exclude` covers it, or with another bundler, include the package explicitly:

```ts
// rsbuild.config.ts
import { defineConfig } from "@rsbuild/core";

export default defineConfig({
  source: {
    include: [/[\\/]node_modules[\\/]@rsauth[\\/]contracts[\\/]/],
  },
});
```

- Node cannot run the package from `node_modules` directly (it does not strip types there); scripts that need it go through the bundler.

An application with its own contracts package can re-export the auth types and schemas from it, so its web code imports one package.

### Call the Routes

The routes are relative to where the application mounts the auth router, `/api` in these examples. A small client parses every success body with the matching schema and turns failures into an error that carries the server's body:

```ts
import { type ErrorResponse, errorResponseSchema } from "@rsauth/contracts";
import type { z } from "zod";

const API = "/api";

export class ApiError extends Error {
  readonly status: number;
  readonly body: ErrorResponse;

  constructor(status: number, body: ErrorResponse) {
    super(body.error);
    this.status = status;
    this.body = body;
  }
}

type Options = { method?: string; body?: unknown; token?: string | null };

/** Sends a request and parses the success body with `schema`; throws `ApiError` otherwise. */
export async function apiFetch<T extends z.ZodType>(
  schema: T,
  path: string,
  { method = "GET", body, token }: Options = {}
): Promise<z.output<T>> {
  const headers = new Headers();
  if (body !== undefined) headers.set("content-type", "application/json");
  if (token) headers.set("authorization", `Bearer ${token}`);
  const response = await fetch(`${API}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json: unknown =
    response.status === 204 ? undefined : await response.json().catch(() => undefined);
  if (!response.ok) {
    const error = errorResponseSchema.safeParse(json);
    throw new ApiError(response.status, error.success ? error.data : { error: response.statusText });
  }
  return schema.parse(json);
}
```

```ts
import * as opaque from "@serenity-kit/opaque";
import {
  authRoutes,
  bindToServer,
  hasRole,
  opaqueLoginStartBodySchema,
  retryAfterSecs,
  sessionListBodySchema,
  setupStatusBodySchema,
  signInBodySchema,
  type UserResponse,
} from "@rsauth/contracts";
import { z } from "zod";

// The origin the requests go to (the server's AUTH_PUBLIC_URL), from the app's own configuration.
const SERVER = "https://auth.example.com";

let token: string | null = null;

export async function needsSetup(): Promise<boolean> {
  const { data } = await apiFetch(setupStatusBodySchema, authRoutes.setup);
  return data.needsSetup;
}

/** OPAQUE sign-in (step 16): the password never leaves the browser. */
export async function signIn(username: string, password: string): Promise<UserResponse> {
  await opaque.ready;
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
  const started = await apiFetch(opaqueLoginStartBodySchema, authRoutes.opaqueLoginStart, {
    method: "POST",
    body: { username, credentialRequest: startLoginRequest },
  });
  const login = opaque.client.finishLogin({
    clientLoginState,
    loginResponse: started.data.credentialResponse,
    password,
  });
  if (!login) throw new Error("Invalid username or password.");
  const { data } = await apiFetch(signInBodySchema, authRoutes.opaqueLoginFinish, {
    method: "POST",
    body: {
      login: started.data.login,
      credentialFinalization: login.finishLoginRequest,
      serverProof: await bindToServer(SERVER, login.sessionKey),
    },
  });
  token = data.token;
  return data.user;
}

export async function signOut(): Promise<void> {
  await apiFetch(z.undefined(), authRoutes.logout, { method: "POST", token }); // 204
  token = null;
}

export async function devices() {
  return (await apiFetch(sessionListBodySchema, authRoutes.sessions, { token })).items;
}

export function canManageUsers(user: UserResponse): boolean {
  return hasRole(user.role, "administrator"); // UI only: the server checks every request
}

/** What a form shows for a failure. */
export function describe(error: unknown): { message: string; field?: string; wait?: number } {
  if (!(error instanceof ApiError)) return { message: "The server cannot be reached." };
  if (error.status === 401 && error.body.code === "UNAUTHORIZED") token = null; // sign in again
  return { message: error.body.error, field: error.body.field, wait: retryAfterSecs(error.body) };
}
```

### Screens and Errors

- **First run.** `GET /auth/setup` answers `needsSetup`. While it is true, show a registration form with a setup token field; the first account becomes the administrator. Afterwards, `registration` says whether to offer sign-up at all (`off`, `pending`, `open`); after a `pending` sign-up the session is pending, so show a "waiting for approval" screen instead of the application.
- **Forms.** The request schemas (`inviteUserRequestSchema`, `updateUserRequestSchema`, and the others) repeat the server's rules and messages, so forms can validate before sending, and `newPasswordSchema(passwordMinLength)` holds the password policy, which only the client can check under OPAQUE. The server stays the authority: a `400 VALIDATION_ERROR` names the failing request field in `field` (the same camelCase names, `current` for a wrong current password in a change, `body` for malformed JSON).
- **Messages.** Every error body has a human-readable `error` that can be shown as is, for example "Too many failed sign-in attempts. Try again in 15 minutes." Branch on `code` (`AUTH_ERROR_CODES`), never on the message, and handle unknown codes like a generic failure.
- **Waiting.** On `429` (`RATE_LIMITED` or `ACCOUNT_LOCKED`), `retryAfterSecs(body)` says how long to keep the submit button disabled.
- **Signed out.** A `401` with `UNAUTHORIZED` on any route means the session expired or was revoked: clear the token and show the sign-in screen. A wrong password answers `INVALID_CREDENTIALS` instead.
- **Devices.** `GET /auth/sessions` lists the caller's sessions with the current one flagged; `DELETE /auth/sessions/{id}` and `POST /auth/sessions/revoke-others` revoke them. Revoking the others also withdraws a [device sign-in](#browser-approval-for-a-device) that the current session approved and that has no session yet.
- **Versions.** Pin `@rsauth/contracts` to the same release as the server. Before 1.0 there is no compatibility across releases. Sign-in methods, factor kinds, and token scopes that the package does not know are left out of their lists; a single value it has to act on, such as a role, fails parsing. Unknown fields are dropped. The Rust types of `rsauth::contracts` refuse an answer with any value they do not know, so build a Rust client from the server's release.
- **Request ids.** Sending `X-Request-Id` (`REQUEST_ID_HEADER`) makes error bodies echo it as `requestId`, for support and log correlation.

### Storing the Token

The token is a bearer credential: whoever holds it acts as the user until it expires (sliding 30 days, at most 90 by default) or is revoked. Keeping it in memory loses it on reload; `sessionStorage` keeps it per tab; `localStorage` keeps it across restarts. Any script running on the page can read the two storages, so pair them with a strict Content Security Policy and no untrusted scripts. Signing out calls `POST /auth/logout`, which revokes the session on the server, not only in the browser.

## 11. Microsoft Sign-In

With `microsoft` in `AUTH_METHODS`, the web app signs people in with Microsoft Entra ID (for example with MSAL) and sends the Microsoft access token for the API as `Authorization: Bearer` on every request. The guard checks the token each time; there is no sign-in route and no RSAuth session for these callers. Password sign-in can stay on beside it or be turned off (`AUTH_METHODS=microsoft`), in which case none of its routes exist and session tokens are refused without a lookup.

### Register the Application in Entra ID

One single-tenant app registration serves both the web app and the API:

1. **App registrations, New registration**: accounts in this organizational directory only. Note the Application (client) id and the Directory (tenant) id.
2. **Authentication**: add a **Single-page application** redirect URI for each web origin. Leave implicit grant (access and ID tokens) off; MSAL uses the authorization code flow with PKCE.
3. **Expose an API**: Application ID URI `api://<client-id>`, and a scope `access_as_user` (or another name, then set `AUTH_MICROSOFT_SCOPE`).
4. **Manifest**: set `accessTokenAcceptedVersion` (or `api.requestedAccessTokenVersion`) to `2`. RSAuth accepts only v2.0 tokens (`iss` `https://login.microsoftonline.com/<tenant-id>/v2.0`); a v1.0 token is refused.
5. **Token configuration** (optional): add the `email` optional claim if `preferred_username` does not hold an address in your tenant. The username of a new account comes from the email's local part, the display name from `name`.
6. **Token configuration**: add the optional claim `auth_time` to the **access** token. It says when the person last signed in. [Starting over](#start-over), every vault created after it, and a [new key](#rotate-the-key) for an account that the server can open need it: without the claim RSAuth answers them `401 REAUTH_REQUIRED`. To sign the person in again, have MSAL ask for the password anew (`prompt: "login"`) and send the new token, not a cached one.
7. To limit who may sign in, turn on **Assignment required** on the enterprise application and assign users or groups. Everyone else gets no token for the API.
8. Set the scope's **Who can consent** to admins only, so other apps cannot get tokens for the API on a user's consent alone, and list the apps you expect in `AUTH_MICROSOFT_CLIENTS`.

### Configure the Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_MICROSOFT_TENANT_ID` | required | Directory (tenant) id, a GUID; `common` and `organizations` are refused |
| `AUTH_MICROSOFT_CLIENT_ID` | required | Application (client) id, a GUID |
| `AUTH_MICROSOFT_CLOUD` | `global` | `global` (`login.microsoftonline.com`), `us-government` (`login.microsoftonline.us`), or `china` |
| `AUTH_MICROSOFT_AUDIENCES` | empty | Extra accepted `aud` values besides the client id and `api://<client-id>` |
| `AUTH_MICROSOFT_CLIENTS` | empty | Application (client) ids of the apps allowed to call the API (the token's `azp`), for example the web app's registration; empty allows every app the tenant consented to |
| `AUTH_MICROSOFT_SCOPE` | `access_as_user` | The scope every token must list in `scp` |
| `AUTH_MICROSOFT_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval; `active`: it can use the application at once |

The server fetches the tenant's signing keys from the cloud's sign-in host on the first Microsoft token and refreshes them daily, so it needs outbound HTTPS to that host. It honours `HTTPS_PROXY` and `NO_PROXY` (an `http://` proxy) and the platform's root certificates (or `SSL_CERT_FILE`). If the application must fetch the keys with its own client, pass a `rsauth::microsoft::KeySource` to `RsAuth::builder().microsoft_keys(...)`.

The facade feature `microsoft` (opt-in, like `axum`) holds the verifier: turn it on with `features = ["microsoft", "postgres"]`. The key fetch prefers hybrid post-quantum TLS on rustls's `aws-lc-rs` provider, which needs a C compiler to build; see [TLS and Build Requirements](#tls-and-build-requirements) for that and for applications that also have ring's provider and build rustls configurations themselves. An application that never uses Microsoft sign-in leaves the feature off, and none of its code is built.

### Call the API From the Web App

```ts
import { PublicClientApplication } from "@azure/msal-browser";
import { authRoutes, setupStatusBodySchema, userBodySchema } from "@rsauth/contracts";

const msal = new PublicClientApplication({
  auth: {
    clientId: "<client-id>",
    authority: "https://login.microsoftonline.com/<tenant-id>",
    redirectUri: window.location.origin,
  },
});
await msal.initialize();
const scopes = ["api://<client-id>/access_as_user"];

async function accessToken(): Promise<string> {
  const account = msal.getActiveAccount() ?? msal.getAllAccounts()[0];
  if (!account) {
    await msal.loginRedirect({ scopes });
    throw new Error("Redirecting to Microsoft sign-in.");
  }
  return (await msal.acquireTokenSilent({ scopes, account })).accessToken;
}

const status = setupStatusBodySchema.parse(await (await fetch(`/api${authRoutes.setup}`)).json());
// status.data.methods lists the enabled methods: offer "Sign in with Microsoft" when it holds "microsoft".
const me = await fetch(`/api${authRoutes.me}`, {
  headers: { authorization: `Bearer ${await accessToken()}` },
});
const user = userBodySchema.parse(await me.json()).data;
// user.pending: the account waits for approval.
```

Get a fresh token from MSAL for each request (it caches and renews them); never store the Microsoft token in `localStorage` yourself.

### New People and Pending Accounts

The first request of someone without an account creates one (role `user`), linked to their tenant and object id, so a changed email or name never moves them to another account. With `AUTH_MICROSOFT_NEW_ACCOUNTS=pending` (the default), the account waits for approval, and the application decides what happens:

- Every route behind `auth.guard()` answers `403 ACCOUNT_PENDING`. `GET /auth/me` answers, with `pending: true`, so the web app can show "Your account is waiting for approval" (or "No account exists for you").
- Routes the application mounts behind `auth.guard().admit_pending()` answer pending accounts too (`user.pending` tells). Use them for a form that collects details the application needs, stored in its own tables that reference `auth.users (id)`, then approve in code:

  ```rust,ignore
  async fn complete_registration(user: AuthUser, /* the application's own form */) -> Result<(), AppError> {
      // ... store the extra details in the application's tables ...
      auth.service().approve(user.user_id).await?;
      Ok(())
  }
  ```

- Or an administrator approves in the admin screens: `GET /admin/users` lists accounts with `pending`, and `POST /admin/users/{id}/approve` (`authRoutes.approveUser(id)`) approves one; `POST /admin/users/{id}/reject` (`authRoutes.rejectUser(id)`) deletes one. While `AUTH_MFA` is on, both need a recent step-up (`401 STEP_UP_REQUIRED`), as every administrator write does.
- With `AUTH_MICROSOFT_NEW_ACCOUNTS=active`, new accounts can use the application at once; restrict who may sign in in Entra ID instead.

#### Self-Signup With Approval

With `AUTH_SIGNUP_LINK_URL` set and a mailer ([ADR-014](./adr/014-self-signup.md)), pending accounts of every method (password registration with `AUTH_REGISTRATION=pending`, OpenID Connect, Microsoft, and email sign-in that create pending accounts) can ask the administrators themselves:

1. After a pending sign-up, show a "waiting for approval" form. `POST authRoutes.signup` with the pending session and `{ email?, note? }` answers `202` and mails the administrators (or `AUTH_SIGNUP_NOTIFY`) the request with Approve and Reject links. Nothing is mailed until the account asks. Without `AUTH_SIGNUP_NOTIFY` the mails go to the administrators with a verified address, which only email sign-in gives: with passwords or a provider alone, set it. The start logs `rsauth.signup.nobody-to-notify` while the mails would reach nobody.
2. Host the decision page at `AUTH_SIGNUP_LINK_URL`. Read the token from `location.hash`, remove it from the address bar, and `POST authRoutes.signupReview` with `{ token }` to show the request and what the link does. Only when the administrator presses the button, `POST authRoutes.signupDecide` with `{ token }`. Send the administrator's session with both (the link alone is never enough); while `AUTH_MFA` is on, let them step up when `signupDecide` answers `401 STEP_UP_REQUIRED`, then send it again. The link works once and expires after `AUTH_SIGNUP_TTL_DAYS`.
3. The person is told the decision by mail. Approved accounts sign in as usual; rejected ones are deleted.

Without axum, call `auth.signup()` (`request`, `review`, `decide`, and `approve` and `reject` with the administrator as `actor`) and run the returned `Notice::send` after answering, wrapped in `auth.background().track(..)` so that [a stopping server waits for it](#stop-without-losing-mail).

With Authelia as the only identity provider, new people cannot create the Authelia user they need, since Authelia has no self-registration. Turn on `email` with `AUTH_EMAIL_NEW_ACCOUNTS=pending` next to `oidc`: new people sign up with a magic link and ask for approval, existing Authelia users keep signing in through Authelia.

Disabling an account (`PATCH /admin/users/{id}` with `disabled: true`) refuses its next request with `403`, even while its Microsoft token is still valid. Deleting it does not keep the person out: their next token creates a new account (pending by default), so disable instead, or remove them in Entra ID.

With password sign-in on as well and registration open, usernames are first come, first served: someone may register the username a Microsoft account would get, which then gets a suffix (`jane_doe_2`). Accounts are never matched by username, but do not identify people by username alone.

Code that authenticates a request outside the guard (a WebSocket upgrade, for example) calls `auth.service().verify(token)`, which refuses pending accounts with `ACCOUNT_PENDING`; `identify(token)` returns them for code that decides itself.

### First Administrator

While no active administrator exists, `GET /auth/setup` answers `needsSetup: true`. With Microsoft sign-in only, the operator signs in with Microsoft and calls `POST /auth/microsoft/setup` (`authRoutes.microsoftSetup`) with `{ "setupToken": "..." }` (the configured `AUTH_SETUP_TOKEN`, or the one logged at startup): their account becomes an approved administrator. With password sign-in on as well, password registration with the setup token works the same way; whichever comes first ends setup.

### Test Without Microsoft

The `testing` feature has `FakeVerifier`, which accepts tokens a test registers (give them a `.`, like real ones):

```rust,ignore
use rsauth::testing::{FAKE_TENANT, FakeVerifier, Fakes};
use rsauth::{AuthConfig, AuthMethod, MicrosoftConfig, RsAuth};

let fakes = Fakes::new();
fakes.verifier.accept("jwt.jane", FakeVerifier::identity("oid-jane", Some("jane@example.com"), None));
let config = AuthConfig::builder()
    .methods(vec![AuthMethod::Microsoft])
    .microsoft(MicrosoftConfig::builder(FAKE_TENANT, "<any client GUID>").build()?)
    .build()?;
let auth = RsAuth::builder().ports(fakes.ports()).config(config).build().await?;
// Requests with `Authorization: Bearer jwt.jane` now sign in as jane.
```

Against a real database, pass a verifier of your own to `RsAuth::builder().pool(pool).microsoft_verifier(...)`, available with the `testing` feature (enable it in `[dev-dependencies]` only), so production builds cannot skip signature checks this way.

## 12. OpenID Connect Sign-In

With `oidc` in `AUTH_METHODS`, people sign in at a standard OpenID Connect provider (Authelia, Keycloak, authentik, and others), configured by its issuer URL. The web app runs the authorization code flow with PKCE against the provider itself, then exchanges the ID token it gets for an RSAuth session at `POST /auth/oidc/session`. From then on it sends the session token as `Authorization: Bearer`, exactly like a password session: the sessions can be listed, revoked, and signed out, and the provider's tokens never reach the API again. The reasons are in [ADR-005](./adr/005-openid-connect.md).

### Register the Client at the Provider

Register a public client (no client secret) that uses the authorization code flow with PKCE `S256`, the scopes `openid profile email`, and ID tokens signed with an asymmetric algorithm. For Authelia (verify the keys against the documentation of your Authelia version):

```yaml
identity_providers:
  oidc:
    cors:
      endpoints: ['token']
      allowed_origins_from_client_redirect_uris: true
    clients:
      - client_id: 'my-app'
        client_name: 'My App'
        public: true
        token_endpoint_auth_method: 'none'
        authorization_policy: 'two_factor'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://my-app.example.com/auth/callback'
        scopes: ['openid', 'profile', 'email']
        response_types: ['code']
        grant_types: ['authorization_code']
        id_token_signed_response_alg: 'RS256'
```

The `cors` block lets the browser call the token endpoint from the web app's origin. The issuer is Authelia's own URL, for example `https://auth.example.com`. Who may sign in is decided at the provider (`authorization_policy`, access control rules) and by `AUTH_OIDC_NEW_ACCOUNTS`.

### Configure the Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_OIDC_ISSUER` | required | The provider's issuer URL, exactly as its discovery document and tokens state it (`https`; `http` only to `localhost`, `127.0.0.1`, or `[::1]`) |
| `AUTH_OIDC_CLIENT_ID` | required | The client id registered at the provider; every ID token must name it in `aud` |
| `AUTH_OIDC_CLIENTS` | empty | Other client ids, such as those of mobile apps (at most 16): an ID token must name one of the client ids in `aud` |
| `AUTH_OIDC_NAME` | `OpenID Connect` | The provider's name for sign-in buttons, returned by `GET /auth/setup` |
| `AUTH_OIDC_ALGORITHMS` | `RS256,ES256` | Accepted signature algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. `none` and `HS*` are always refused |
| `AUTH_OIDC_CLOCK_SKEW_SECS` | `60` | Allowed clock difference for `exp`, `nbf`, and `iat` (0 to 600) |
| `AUTH_OIDC_KEYS_URL` | empty | Only for providers that publish their keys on another origin than the issuer: the exact `jwks_uri` to trust |
| `AUTH_OIDC_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval; `active`: it can use the application at once |
| `AUTH_OIDC_ISSUER_ALIASES` | empty | Other `iss` values to accept, for providers that write their issuer in more than one form (at most 4); accounts stay linked under `AUTH_OIDC_ISSUER` |
| `AUTH_OIDC_HOSTED_DOMAINS` | empty | Domains the ID token's `hd` claim must name (at most 32, any letter case); set, a token without `hd` or with another domain is refused |

The server reads `<issuer>/.well-known/openid-configuration` on the first sign-in, requires its `issuer` to equal `AUTH_OIDC_ISSUER` exactly (a trailing slash counts), and fetches the signing keys from its `jwks_uri`, which must have the issuer's origin unless `AUTH_OIDC_KEYS_URL` names it. Keys refresh daily and when a token names an unknown key. The server needs outbound HTTPS to the provider and honours `HTTPS_PROXY` and `NO_PROXY` like Microsoft sign-in; to fetch with the application's own client, pass a `rsauth::oidc::DocumentSource` to `RsAuth::builder().oidc_documents(...)`. Configuration in code: `OidcConfig::builder(issuer, client_id)` and `AuthConfig::builder().oidc(...)`; the builder also sets `max_age`, how old an ID token may be at the exchange (default ten minutes).

The facade feature `oidc` (opt-in) holds the verifier: `features = ["axum", "oidc", "postgres"]`. Like `microsoft`, it fetches over hybrid post-quantum TLS on rustls's `aws-lc-rs` provider ([TLS and Build Requirements](#tls-and-build-requirements)).

While the server has no usable keys, because the first fetch failed or the stored ones are older than three days, sign-in with the provider answers `500` and the log shows `rsauth.https.keys.fetch-failed`. The next sign-in fetches again once ten seconds have passed since the last failure, so after a repaired network it works without a restart. This holds for every provider, Microsoft included.

### Sign In With Google

Google has its own method, `google`, next to `oidc`, so a deployment can offer Google and another OpenID Connect provider at once. It is off unless the build has the facade feature `google` and `AUTH_METHODS` lists `google`; until then RSAuth never contacts Google, and even with it on nothing is fetched before the first ID token arrives. Google's issuer (`https://accounts.google.com`, also written `accounts.google.com`), its key set URL, and RS256 are fixed.

Create an OAuth client of type "Web application" in the Google Cloud console with the web app's origin, plus an Android client for the mobile app, then:

```sh
AUTH_METHODS=password,google
AUTH_GOOGLE_CLIENT_ID=<web client id>.apps.googleusercontent.com
# The Android client of the same project, if its tokens name themselves in `aud`.
AUTH_GOOGLE_CLIENTS=<android client id>.apps.googleusercontent.com
# Only Google Workspace accounts of these domains; leave empty to allow every Google account.
AUTH_GOOGLE_HOSTED_DOMAINS=example.com
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_GOOGLE_CLIENT_ID` | required | The web client id; returned by `GET /auth/setup` for the sign-in button |
| `AUTH_GOOGLE_CLIENTS` | empty | Other client ids of the same project (at most 16): an ID token must name one of the client ids in `aud`, and its `azp`, when set, must be one too |
| `AUTH_GOOGLE_HOSTED_DOMAINS` | empty | Domains the `hd` claim must name (at most 32, any letter case); set, consumer accounts (no `hd`) and other domains are refused |
| `AUTH_GOOGLE_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Google sign-in creates |

The client signs the person in with Google itself and exchanges the ID token, asking Google to include `bindToServer(server, random)` as the nonce and sending `random` as `nonce`, at `POST /auth/google/session`; then it uses the session token like any other. On the web, Google Identity Services returns the ID token (`credential`) to the page directly, so no client secret or token proxy is needed. On Android, Credential Manager's Google ID option with the web client id as `serverClientId` returns a token whose `aud` is the web client and `azp` the Android client. The first administrator uses `POST /auth/google/setup` with the setup token. Accounts are linked by provider `google`, the issuer, and the `sub` claim; the email only seeds the username. Configuration in code: `OidcConfig::google(client_id)` and `AuthConfig::builder().google(...)`.

`AUTH_GOOGLE_HOSTED_DOMAINS` checks the `hd` claim, which Google sets for Workspace and Cloud Identity accounts only. The `hd` request parameter of Google's sign-in only preselects an account and is no check: the server's `hd` check is.

### Sign In With Apple

Sign in with Apple is the method `apple`. Like Google it is off unless the build has the facade feature `apple` and `AUTH_METHODS` lists `apple`; until then RSAuth never contacts Apple, and even with it on nothing is fetched before the first identity token. Apple's issuer (`https://appleid.apple.com`), its key set (on the same origin), and RS256 are fixed.

In the Apple Developer account, enable Sign in with Apple for the App ID of each app, and create a Services ID (with the web app's domain and return URL) for the web, then:

```sh
AUTH_METHODS=password,apple
AUTH_APPLE_CLIENT_ID=com.example.web
# The bundle ids of the apps on Apple platforms, whose identity tokens name them in `aud`.
AUTH_APPLE_CLIENTS=com.example.app
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_APPLE_CLIENT_ID` | required | The Services ID of the web app (or the bundle id when there is no web app); returned by `GET /auth/setup` |
| `AUTH_APPLE_CLIENTS` | empty | Other client ids (at most 16), usually the bundle ids of the apps; an identity token must name one of the client ids in `aud` |
| `AUTH_APPLE_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Apple sign-in creates |

The client signs the person in with Apple and exchanges the identity token at `POST /auth/apple/session`, with the random value the nonce was made from: give Apple `bindToServer(server, random)` as `request.nonce` (or `nonce` of Sign in with Apple JS) exactly, without hashing it again, and send `random` as `nonce`. On Apple platforms `ASAuthorizationAppleIDProvider` returns the identity token directly. On the web, Sign in with Apple JS with `response_type=code id_token` (popup mode) returns the identity token to the page, so no client secret is needed. The first administrator uses `POST /auth/apple/setup`. Accounts are linked by provider `apple`, the issuer, and `sub`. Apple's tokens carry no name, and the email may be a private relay address, so a new account's username comes from that address or the subject; the application can let the person change their display name. Configuration in code: `OidcConfig::apple(client_id)` and `AuthConfig::builder().apple(...)`.

### Sign In With Okta

Okta has its own method, `okta`, next to `oidc`. It is off unless the build has the facade feature `okta` and `AUTH_METHODS` lists `okta`; until then RSAuth never contacts Okta, and even with it on nothing is fetched before the first ID token arrives. RS256 and the key set on the issuer's origin are fixed.

In the Okta admin console, create an app integration of type OIDC, "Single-Page Application" for the web app (with its redirect URI and trusted origin) and "Native Application" for mobile apps, and assign it to the people who may sign in. Then:

```sh
AUTH_METHODS=password,okta
AUTH_OKTA_ISSUER=https://example.okta.com
AUTH_OKTA_CLIENT_ID=<web client id>
# The client ids of the mobile apps, whose ID tokens name them in `aud`.
AUTH_OKTA_CLIENTS=<native client id>
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_OKTA_ISSUER` | required | The issuer URL the client signs in with, exactly as its ID tokens write `iss`: the organization (`https://example.okta.com`, or its custom domain) or a custom authorization server (`https://example.okta.com/oauth2/default`); returned by `GET /auth/setup` |
| `AUTH_OKTA_CLIENT_ID` | required | The client id of the app integration; returned by `GET /auth/setup` |
| `AUTH_OKTA_CLIENTS` | empty | Other client ids (at most 16): an ID token must name one of the client ids in `aud` |
| `AUTH_OKTA_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Okta sign-in creates |

The client signs the person in with Okta itself (the authorization code flow with PKCE, scopes `openid profile email`, and `bindToServer(server, random)` as `nonce`, which Okta's SDKs accept) and exchanges the ID token with `random` as `nonce` at `POST /auth/okta/session`; then it uses the session token like any other. The first administrator uses `POST /auth/okta/setup` with the setup token. Accounts are linked by provider `okta`, the issuer, and `sub`; `preferred_username` and the email only seed the username. A custom authorization server puts those claims in the ID token only when they are set to be always included; without them a new account's username comes from the subject. Configuration in code: `OidcConfig::okta(issuer, client_id)` and `AuthConfig::builder().okta(...)`.

### Sign In With Auth0

Auth0 has its own method, `auth0`, next to `oidc`. It is off unless the build has the facade feature `auth0` and `AUTH_METHODS` lists `auth0`; until then RSAuth never contacts Auth0, and even with it on nothing is fetched before the first ID token arrives. The issuer (`https://<domain>/`), the key set on the same origin, and RS256 are fixed.

In the Auth0 dashboard, create an application of type "Single Page Application" for the web app (with its callback URL and web origin) and "Native" for mobile apps. Keep the application's JSON Web Token signature algorithm at RS256, the default; tokens signed with HS256 are refused. Then:

```sh
AUTH_METHODS=password,auth0
AUTH_AUTH0_DOMAIN=example.eu.auth0.com
AUTH_AUTH0_CLIENT_ID=<web client id>
# The client ids of the mobile apps, whose ID tokens name them in `aud`.
AUTH_AUTH0_CLIENTS=<native client id>
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_AUTH0_DOMAIN` | required | The domain the client signs in with, as the application's settings show it, or the tenant's custom domain; without a scheme or path |
| `AUTH_AUTH0_CLIENT_ID` | required | The client id of the application; returned by `GET /auth/setup` |
| `AUTH_AUTH0_CLIENTS` | empty | Other client ids (at most 16): an ID token must name one of the client ids in `aud` |
| `AUTH_AUTH0_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Auth0 sign-in creates |

The client signs the person in with Auth0 itself (the authorization code flow with PKCE, scopes `openid profile email`, and `bindToServer(server, random)` as `nonce`) and exchanges the ID token with `random` as `nonce` at `POST /auth/auth0/session`; then it uses the session token like any other. `Auth0.swift` (`.nonce(_:)`) and `Auth0.Android` (`withNonce`) take that nonce. `@auth0/auth0-spa-js` makes its own and ignores yours, so it cannot be used: run the flow as in [Sign In From the Web App](#sign-in-from-the-web-app), or with a library that takes a nonce. The first administrator uses `POST /auth/auth0/setup` with the setup token. Accounts are linked by provider `auth0`, the issuer, and `sub`; the email only seeds the username. Configuration in code: `OidcConfig::auth0(domain, client_id)` and `AuthConfig::builder().auth0(...)`.

An Auth0 tenant may let anyone sign up (a database connection with sign-ups on, or a social connection). Keep `AUTH_AUTH0_NEW_ACCOUNTS=pending` for such a tenant, or everyone who signs up there gets an active account here.

### Sign In From the Web App

The web app starts the flow with a fresh `state`, random value, and PKCE verifier, keeps them until the callback, gives the provider the nonce made from the random value and the server's address, and sends the random value with the ID token ([The Server's Address](#the-servers-address)). A certified OpenID Connect client library can run the redirect and token steps instead, as long as it lets the app set the nonce. Without a library:

```ts
import { authRoutes, bindToServer, oidcSessionRequestSchema, setupStatusBodySchema, signInBodySchema } from "@rsauth/contracts";

// The origin of the API the requests below go to (its AUTH_PUBLIC_URL).
const server = window.location.origin;

const status = setupStatusBodySchema.parse(await (await fetch(`/api${authRoutes.setup}`)).json()).data;
// status.oidc: { name, issuer, clientId } while the server enables "oidc".
if (!status.oidc) throw new Error("OpenID Connect sign-in is off.");
const provider = status.oidc;
const discovery = await (await fetch(`${provider.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`)).json();
const redirectUri = `${window.location.origin}/auth/callback`;

function random(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function challenge(verifier: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  return btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// 1. Send the person to the provider.
export async function signIn(): Promise<void> {
  const flow = { state: random(), nonce: random(), verifier: random() };
  sessionStorage.setItem("oidc-flow", JSON.stringify(flow));
  const query = new URLSearchParams({
    response_type: "code",
    client_id: provider.clientId,
    redirect_uri: redirectUri,
    scope: "openid profile email",
    state: flow.state,
    nonce: await bindToServer(server, flow.nonce),
    code_challenge: await challenge(flow.verifier),
    code_challenge_method: "S256",
  });
  window.location.assign(`${discovery.authorization_endpoint}?${query}`);
}

// 2. On the redirect URI: redeem the code, then exchange the ID token for a session.
export async function callback(): Promise<string> {
  const params = new URLSearchParams(window.location.search);
  const flow = JSON.parse(sessionStorage.getItem("oidc-flow") ?? "null");
  sessionStorage.removeItem("oidc-flow");
  if (!flow || params.get("state") !== flow.state) throw new Error("Unexpected sign-in response.");
  // RFC 9207: a provider that names itself in the response must be the one the person was sent to.
  const iss = params.get("iss");
  if (iss === null ? discovery.authorization_response_iss_parameter_supported : iss !== discovery.issuer) {
    throw new Error("Unexpected sign-in response.");
  }
  const tokens = await (
    await fetch(discovery.token_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: params.get("code") ?? "",
        redirect_uri: redirectUri,
        client_id: provider.clientId,
        code_verifier: flow.verifier,
      }),
    })
  ).json();
  const response = await fetch(`/api${authRoutes.oidcSession}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(oidcSessionRequestSchema.parse({ idToken: tokens.id_token, nonce: flow.nonce })),
  });
  const { data } = signInBodySchema.parse(await response.json());
  // data.token: the RSAuth session token; data.user.pending: the account waits for approval.
  return data.token;
}
```

The exchange answers `401 UNAUTHORIZED` for any token that fails a check (signature, issuer, audience, `azp`, expiry, a nonce not made for this server, a token older than `max_age`, a token already exchanged) and `403 FORBIDDEN` for a disabled account; the reason is logged at info level as `rsauth.oidc.token-rejected` (at debug level for a token that is only too old), never the token. Store the session token as in [Storing the Token](#storing-the-token); the provider's tokens can be dropped right after the exchange (each ID token is exchanged once across every instance, recorded in `auth.replays`, so a retry after a lost response needs a new sign-in at the provider; an exchange that fails on the server's side, such as a disabled account, releases the token for another try). Custom ports need `Ports::replays` for this record.

Applications without axum call the service with the same values: `auth.oidc().expect("oidc enabled").sign_in(&id_token, &nonce, &client).await?` returns the session token, its expiry, and the user.

### Accounts and First Administrator

The first sign-in of someone without an account creates one (role `user`), linked to the issuer and the token's `sub`, never to the email or username. The username comes from `preferred_username` (the part before an `@`, reduced to lowercase letters, digits, and underscores, with a numbered suffix while taken), then the email, then the subject; the display name from `name`. With `AUTH_OIDC_NEW_ACCOUNTS=pending` (the default) the account waits for approval, and everything in [New People and Pending Accounts](#new-people-and-pending-accounts) applies: `ACCOUNT_PENDING`, `admit_pending()`, `AuthService::approve`, and the admin approve route.

While no active administrator exists, the operator signs in with OpenID Connect and calls `POST /auth/oidc/setup` (`authRoutes.oidcSetup`) with the session token and `{ "setupToken": "..." }`: their account becomes an approved administrator.

Changing `AUTH_OIDC_ISSUER` changes every account link: people get new accounts on their next sign-in. Revoking someone at the provider does not end their RSAuth sessions; disable the account in RSAuth as well.

### Test Without a Provider

With the `testing` feature, `Fakes::oidc` accepts ID tokens a test registers:

```rust,ignore
use rsauth::testing::{FAKE_ISSUER, FakeVerifier, Fakes, SERVER, bind};
use rsauth::{AuthConfig, AuthMethod, OidcConfig, RsAuth};

let fakes = Fakes::new();
fakes.oidc.accept("id.jane", FakeVerifier::openid("sub-jane", Some("jane"), Some("Jane Doe"), &bind(SERVER, "nonce-1")));
let config = AuthConfig::builder()
    .public_url(SERVER)
    .methods(vec![AuthMethod::Oidc])
    .oidc(OidcConfig::builder(FAKE_ISSUER, "my-app").build()?)
    .build()?;
let auth = RsAuth::builder().ports(fakes.ports()).config(config).build().await?;
// POST /auth/oidc/session with { "idToken": "id.jane", "nonce": "nonce-1" } signs in as jane.
```

Against a real database, pass a verifier of your own to `RsAuth::builder().pool(pool).oidc_verifier(...)` (with the `testing` feature, in `[dev-dependencies]` only).

### Forward Auth Behind a Reverse Proxy

For the web app only, when a single sign-on portal such as Authelia already guards it at the reverse proxy ([ADR-021](./adr/021-forward-auth.md)). The proxy asks the portal about every request and passes the signed-in user in `Remote-User`; the web app exchanges that once for an RSAuth session at `POST /auth/forward/session` (`authRoutes.forwardSession`, a `POST` without a body) and then sends the session token like any other. Desktop, mobile, and API clients keep their own sign-in methods.

The facade feature `forward` (opt-in) holds the method: `features = ["axum", "forward", "postgres"]`, and `AUTH_METHODS` must list `forward`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_FORWARD_PROVIDER` | required | The name accounts are linked under, for example `authelia` (lowercase letters, digits, `.`, `_`, `-`); changing it gives everyone new accounts |
| `AUTH_FORWARD_PROXIES` | required | Addresses or ranges of the reverse proxy that talks to the API (1 to 16, no `/0`); only a connection from one of them may assert a user |
| `AUTH_FORWARD_USER_HEADER` | `Remote-User` | The header that names the signed-in user, the stable subject accounts are linked by |
| `AUTH_FORWARD_NAME_HEADER` | `Remote-Name` | The header with the person's display name, which seeds a new account |
| `AUTH_FORWARD_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval; `active`: it can use the application at once |

What the deployment must hold, since RSAuth can check only the connection's peer address:

- The API is reachable only through the proxy (no published port, a private network, or a firewall). `AUTH_FORWARD_PROXIES` names the proxy's own address as the API sees it, not a client range, and is separate from `AUTH_TRUSTED_PROXIES`.
- The proxy removes `Remote-User` and `Remote-Name` from every incoming request and sets them only from the portal's answer.
- The server runs with `ConnectInfo` (`into_make_service_with_connect_info::<SocketAddr>()`), or an application on another framework passes the socket's peer address to `ForwardService::sign_in`. Without a peer every exchange fails with `401`.

A Caddy example with Authelia (adapt the names and addresses; Authelia's [proxy integration](https://www.authelia.com/integration/proxies/caddy/) has the portal side):

```caddyfile
app.example.com {
  # route keeps this order. Outside it, Caddy runs request_header after forward_auth and removes the
  # headers the portal just set.
  route {
    # Never pass identity headers a client wrote.
    request_header -Remote-User
    request_header -Remote-Name
    forward_auth authelia:9091 {
      uri /api/authz/forward-auth
      copy_headers Remote-User Remote-Name
    }
    reverse_proxy app:3000
  }
}
```

```sh
AUTH_METHODS=forward
AUTH_FORWARD_PROVIDER=authelia
AUTH_FORWARD_PROXIES=172.18.0.2   # the Caddy container's address on the API's network
```

The exchange refuses (`401`, nothing created) a request from any other peer, without exactly one `Remote-User` line, or with a value that is empty, longer than 255 characters, holds a comma or control characters, or has surrounding spaces. The first sign-in creates an account (role `user`) linked to the provider name and the user, pending under the default, and [New People and Pending Accounts](#new-people-and-pending-accounts) applies. While no active administrator exists, the operator signs in this way and calls `POST /auth/forward/setup` (`authRoutes.forwardSetup`) with `{ "setupToken": "..." }`. Groups are not read: roles stay in RSAuth. Signing out of the portal does not end RSAuth sessions; disable the account in RSAuth as well.

## 13. Email Sign-In

With `email` in `AUTH_METHODS`, people sign in without a password: they enter their email address, and RSAuth mails them one challenge that they redeem in either of two ways, by typing the **code** (`ABCD-EFGH-JKMN`, on any device; the last four characters are the server tag, so send what `codeForServer(server, typed)` returns, never the typed text) or by opening the **link** (one click, on the device that opens it). Either one ends in a normal RSAuth session, the same as a password sign-in. The mail goes out through the `Mailer` port: the application implements it with whatever it already uses, or turns on the `smtp` feature ([Send Mail With the Built-In Mailer](#send-mail-with-the-built-in-mailer)). The reasons are in [ADR-006](./adr/006-email-sign-in.md).

### Implement the Mailer

`Mailer` has one method. `Mail` carries the recipient (`to()`), `subject()`, plain `text()`, and `html()` ready to send, and the `code()` and `link()` on their own for applications that render their own template `purpose()` tells the kinds apart, and an application with templates of its own renders each one:

| `purpose()` | Mail | `code()` | `link()` |
| --- | --- | --- | --- |
| `SignIn` | Sign in with the address | yes | yes |
| `Change` | Confirm a new address | yes | none |
| `Changed` | Notice to the previous address after it changed | empty | none |
| `Recover` | Set a new password | yes | yes |
| `Signup` | Asks administrators to decide on a pending account | empty | approve link, and `reject_link()` |
| `Approved` | The account was approved | empty | none |
| `Rejected` | The request was rejected | empty | none |
| `Security` | A second factor or passkey was added or removed | empty | none |

`Purpose` is `#[non_exhaustive]`: send `subject()`, `text()`, and `html()` for a kind the templates do not know. A failure is logged as `rsauth.email.delivery-failed`; the person sees the same answer either way and can ask again.

With SMTP through [`lettre`](https://crates.io/crates/lettre), in the application's own crate (RSAuth does not depend on it; check the `lettre` documentation of your version for the exact builder calls):

```rust,ignore
use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rsauth::{AuthError, AuthResult, Mail, Mailer};

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        let to = mail.to().parse().map_err(|error| AuthError::internal("my-app.mail.address", error))?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject())
            .message_id(None) // strict receivers refuse a mail without one
            .multipart(MultiPart::alternative_plain_html(mail.text().to_owned(), mail.html().to_owned()))
            .map_err(|error| AuthError::internal("my-app.mail.build", error))?;
        self.transport
            .send(message)
            .await
            .map_err(|error| AuthError::internal("my-app.mail.send", error))?;
        Ok(())
    }
}
```

Pass it to the builder; without a mailer, `build()` fails with `BuildError::MethodUnavailable` while `email` is on:

```rust,ignore
let auth = RsAuth::builder()
    .pool(pool)
    .config(config)
    .mailer(Arc::new(SmtpMailer::new(/* ... */)))
    .build()
    .await?;
```

Never log `Mail` bodies, codes, or links in production: whoever reads them can sign in. The example server's `LogMailer` logs only the masked recipient and the subject; it writes codes and links to the log only with the explicit development flag `EXAMPLE_DEV_MAIL_LOG=true`.

### Send Mail With the Built-In Mailer

Applications that do not need their own mailer turn on the `smtp` feature ([ADR-013](./adr/013-smtp-mailer.md)) instead of writing one. `SmtpMailer` implements `Mailer` with lettre over TLS or STARTTLS (rustls on aws-lc-rs, hybrid post-quantum key exchange first), sends the text and HTML alternatives, and keeps the URL's credentials and the mailed codes out of the logs. Its key exchange follows the process's default rustls provider when the application installs one; see [TLS and Build Requirements](#tls-and-build-requirements).

```toml
rsauth = { workspace = true, features = ["email", "password", "postgres", "smtp"] }
```

```rust,ignore
use std::sync::Arc;
use rsauth::smtp::{SmtpConfig, SmtpMailer};

let env: std::collections::HashMap<String, String> = std::env::vars().collect();
let mailer = match SmtpConfig::parse(&env)? {
    // Ok(None) while neither AUTH_SMTP_URL nor AUTH_SMTP_LOG is set.
    Some(config) => Some(Arc::new(SmtpMailer::start(&config).await?)),
    None => None,
};

let mut builder = RsAuth::builder().pool(pool).config(config);
if let Some(mailer) = mailer {
    builder = builder.mailer(mailer);
}
let auth = builder.build().await?;
```

`SmtpConfig::parse` reports every invalid variable in one `ConfigError`, also an `AUTH_SMTP_*` setting without `AUTH_SMTP_URL` or `AUTH_SMTP_LOG`. `SmtpMailer::start` connects once when `AUTH_SMTP_CHECK` is on, so a wrong host or wrong credentials stop the application at startup; `SmtpMailer::new` skips that check. Build a config in code with `SmtpConfig::builder(url, from)` (then `reply_to`, `timeout`, `check`, `allow_plain`, `build`).

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_SMTP_URL` | none | `smtps://user:password@mail.example.com` (TLS from the first byte, port 465) or `smtp://user:password@mail.example.com:587?tls=required` (STARTTLS, refused when the server does not offer it). Percent-encode reserved characters of the user and password (`#` as `%23`). A URL that sends in the clear is refused unless `AUTH_SMTP_ALLOW_PLAIN` is set |
| `AUTH_SMTP_FROM` | required | The sender, `My App <no-reply@example.com>` or an address |
| `AUTH_SMTP_REPLY_TO` | none | The reply address |
| `AUTH_SMTP_TIMEOUT_SECONDS` | `10` | Longest a mail or the startup check may take, 1 to 120 |
| `AUTH_SMTP_CHECK` | `false` | Connect once at startup, in `SmtpMailer::start` |
| `AUTH_SMTP_ALLOW_PLAIN` | `false` | Accept a URL without TLS, for a mail catcher on the local host; credentials and codes then cross the network unencrypted |
| `AUTH_SMTP_LOG` | `false` | Development only: log the recipient, purpose, and subject of each mail instead of sending it, never its code or link; no `AUTH_SMTP_URL` then; it warns at startup |

The mails name the product from `AUTH_PRODUCT_NAME`. The mailer installs no rustls provider: lettre builds its TLS configuration on the process's default provider when the application installed one, and on aws-lc-rs otherwise. `AUTH_SMTP_LOG` never logs codes or links, so nobody can sign in with it: use your own `Mailer` when you need them in development.

### Configure the Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_EMAIL_LINK_URL` | required | The application's page that the link opens; RSAuth appends `#token=<token>` as a fragment, so the token stays out of server and proxy logs (`https`; `http` only to `localhost`, `127.0.0.1`, or `[::1]`; no fragment) |
| `AUTH_EMAIL_SECRET` | required | Server secret that keys the HMAC-SHA256 hashes codes and link tokens are stored as, so a copy of the database alone does not reveal codes. At least 32 bytes of random text (`openssl rand -base64 32`), the same on every instance, kept in the secret store with the database password, never in the database. Weak values (short, few distinct characters, whitespace, placeholder words such as `changeme` or `secret`) fail at startup |
| `AUTH_EMAIL_SECRET_PREVIOUS` | empty | The secret before a rotation: challenges issued under it still verify, new ones use `AUTH_EMAIL_SECRET`. To rotate, move the old value here and set a new `AUTH_EMAIL_SECRET` on every instance; remove this one after `AUTH_EMAIL_TTL_MINUTES`, or after 90 days to keep the known devices |
| `AUTH_PRODUCT_NAME` | empty | Named in the subject and text of the mails ("Your sign-in code for My App"); without it the mails name no product |
| `AUTH_EMAIL_NEW_ACCOUNTS` | `off` | `off`: only addresses of existing accounts get mail; `pending`: the first sign-in creates an account that waits for approval; `open`: it creates an active account |
| `AUTH_EMAIL_TTL_MINUTES` | `15` | How long a code and its link work (1 to 60) |
| `AUTH_EMAIL_PER_HOUR` | `5` | Challenges per address per hour from unknown devices, and the same number for each [known device](#make-a-device-known), counted in the database; over it, no mail (1 to 100). Plus-addressed variants (`jane+tag@example.com`) count against their mailbox (`jane@example.com`); they stay separate addresses otherwise. The same number bounds address changes per account per hour |
| `AUTH_EMAIL_IP_PER_HOUR` | `30` | Starts per client IP per hour on this instance, `429` over it |
| `AUTH_EMAIL_CAPTCHA` | `true` | Sign-in and recovery need the [answer to a captcha](#show-the-captcha) before a mail goes out. Turn it off when every client is a native app |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | How recent the sign-in must be to start an address change (1 to 1440) |

Configuration in code: `EmailConfig::builder(link_url, secret)` (and `previous_secret` during a rotation) and `AuthConfig::builder().email(...)`; the builder also sets `max_attempts`, the wrong codes that end a challenge's code (default 5). Failed redemptions also count toward `AUTH_IP_FAILURE_LIMIT`, as wrong passwords do.

### Show the Captcha

While `emailCaptcha` of `GET /auth/setup` is `true` (`AUTH_EMAIL_CAPTCHA`, the default), asking for a sign-in or recovery mail needs the answer to a captcha. It is the proof of work of [ALTCHA](https://altcha.org/docs/v2/), which RSAuth makes and checks itself: the browser computes for a moment, and the person solves no puzzle. It makes many requests costly, and does not prove that a person is there ([ADR-006](./adr/006-email-sign-in.md#captcha)).

Install the widget (`pnpm add altcha`, version 3) and bundle it with the web app, so that nothing is loaded from another server:

```ts
import "altcha"; // registers <altcha-widget>
import { authRoutes } from "@rsauth/contracts";

const widget = document.createElement("altcha-widget");
widget.setAttribute("challenge", `/api${authRoutes.emailCaptcha}`);
let captcha: string | undefined;
widget.addEventListener("verified", (event) => {
  captcha = (event as CustomEvent<{ payload: string }>).detail.payload;
});
form.append(widget);
```

An answer works once and for ten minutes. A missing, wrong, expired, or used one answers `400 INVALID_CAPTCHA` and sends no mail: call `widget.reset()` and let it solve a new challenge, also before every resend. A strict Content Security Policy needs `altcha/external`, as the widget's documentation describes. A native client can solve the challenge with an ALTCHA library of its language.

### Sign In From the Web App

```ts
import { authRoutes, emailStartBodySchema, emailStartRequestSchema, emailVerifyRequestSchema, signInBodySchema } from "@rsauth/contracts";

// 1. Ask for a mail. The answer is 202 with the same form for every address.
const started = await fetch(`/api${authRoutes.emailStart}`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  // `device` is the token of a known device, when there is one.
  body: JSON.stringify(emailStartRequestSchema.parse({ email, captcha, device })),
});
// Keep it in memory: the code works only together with it.
const { request } = emailStartBodySchema.parse(await started.json()).data;
// Show: "If an account exists for this address, a code is on its way."

// 2a. The person types the code from the mail.
const body = emailVerifyRequestSchema.parse({ email, code, request });
// 2b. Or, on the link's page, after the person presses a button: { token }.
const response = await fetch(`/api${authRoutes.emailVerify}`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});
const { data } = signInBodySchema.parse(await response.json());
// data.token: the session token; data.user.pending: the account waits for approval.
```

Every failed redemption answers `401 INVALID_CODE` ("The code or link is invalid or has expired. Request a new one."), whatever the reason, so the answer never tells whether an address has an account. A wrong code counts only against the mail of the `request` sent with it. Earlier mails keep working when the person asks again, so keep the `request` of each: with any one that is still open, the code of every open mail to the address works. When the limit held the last mail back its `request` opens nothing, so after `INVALID_CODE` try the one before it. The link needs no `request`. After a valid code, `AUTH_EMAIL_NEW_ACCOUNTS=off` answers `403 REGISTRATION_CLOSED` for an address without an account, and a disabled account answers `403 FORBIDDEN`.

### Make a Device Known

Strangers can use up the mails that an address gets in an hour. A device that the person signed in on before has an allowance of its own, once it holds a device token:

- After a sign-in with any method, when the account has a verified address (`user.email`), call `POST /auth/email/device` (`authRoutes.emailDevice`, no body) and store `device` of the answer on the device, for each server and address. It ends at `expiresAt`, after 90 days: ask again now and then, and after the address changed. The tokens of one session share one allowance. Without a verified address the answer is `404`.
- Send it as `device` with `POST /auth/email/start` and `POST /auth/password/forgot` for that address. A token that is invalid or for another address counts as none, without an error.
- Keep it when the person signs out: it signs nobody in, and is needed exactly then. It is not the `device` token of [password sign-in](#16-opaque-password-authentication).

### Host the Link Page

RSAuth serves no HTML, so `AUTH_EMAIL_LINK_URL` points at a page of the web app. Mail security scanners open links before people do, so the page must not redeem the token on load:

- Show a button ("Continue signing in"), and POST `{ token }` to `/auth/email/verify` only when it is pressed. Never on load, not even from script.
- Send `Referrer-Policy: no-referrer` with the page, and remove the token from the address bar right away (`history.replaceState(null, "", location.pathname)`).
- Opening the link signs in the device that opens it and uses up the challenge, also its code. People who read mail on another device type the code there instead.

### Add an Address to an Account

Password, Microsoft, and OpenID Connect accounts have no email until the person confirms one. Signed in, they call `POST /auth/email/change` with `{ email }` (`202`, a mail with a code only) and then `POST /auth/email/confirm` with `{ code }`, which answers the updated user.

Because a confirmed address can then sign in, `change` needs the person's password, confirmed in the current session within `AUTH_RECENT_SIGNIN_MINUTES` (10 by default), in the same way as before a first second factor (`POST /auth/opaque/confirm`). An account without a password needs a session created within that time instead. Otherwise the answer is `401 REAUTH_REQUIRED`: ask for the password (or ask an account without one to sign in again) and retry. Callers without a session (Microsoft sign-in) cannot confirm anything and always get `REAUTH_REQUIRED` here; pending accounts get `403 ACCOUNT_PENDING`. `change` also works while `AUTH_EMAIL_NEW_ACCOUNTS=off`, since it confirms an address for an existing account, but it cannot be used to mail arbitrary addresses at volume: the per-IP start limit, the per-mailbox limit, and a per-account limit (`AUTH_EMAIL_PER_HOUR` changes an hour) all apply. It needs no captcha, and `confirm` no `request`. From then on they can also sign in by email; an account is only ever found by an address it confirmed. An address that another account confirmed fails at `confirm` with `409 EMAIL_TAKEN`. When the account had a verified address before, that address gets a notice of the change (the new address masked), so a change made from a stolen session does not go unnoticed. The notice does not wait for the request (with the facade; custom wiring without it sets `Ports::spawner`). Changing the address also ends the account's other sessions, access tokens, and open second steps, and `User::admits` refuses the application's own credentials from before it; the session that made the change stays. Without axum: `email.change(&principal, address, &client)` and `email.confirm(&principal, code, &client)`.

### Remove an Address

A reset keeps the account's address, so someone who once got into the account may have left their own there. The answers to a password change, an enrollment, and an administrator's reset carry `contentNeedsKey` (see below) and `signInEmail` when an address can still sign in by mail (`AccessLeft::sign_in_email` in Rust): show it. A person removes their own with `DELETE /auth/email` (`authRoutes.email`, `email.remove(&principal)`), which needs what `change` needs, and ends their other sessions. It answers `422 LAST_SIGN_IN` when no enabled method would sign in to the account any more; the message says what the person can do first. Removing a sign-in passkey (`DELETE /auth/mfa/webauthn/{id}`) follows the same rule. A password, a verified address, a sign-in passkey and an identity of the configured provider (its issuer, Microsoft tenant or proxy name) count, each while its method is enabled. An administrator sends `{ "removeEmail": true }` to `PATCH /admin/users/{id}` (`UserChanges::new().remove_email()`). The removed address gets a notice, and no code, link, or recovery mail for it works any more, nor an enrollment somebody already got with one. The removal ends every open enrollment, so an administrator removes the address first and resets the password after.

### First Administrator

No email sign-in creates an administrator. While no active administrator exists, the operator signs in by email (with `AUTH_EMAIL_NEW_ACCOUNTS` `pending` or `open`, so the first sign-in creates their account) and calls `POST /auth/email/setup` (`authRoutes.emailSetup`) with the session token and `{ "setupToken": "..." }`.

### Recover a Forgotten Password

With password sign-in on, the same mail setup recovers a forgotten password without an administrator ([ADR-013](./adr/013-smtp-mailer.md)). Recovery is on while `password` and `email` are in `AUTH_METHODS` and `AUTH_PASSWORD_RECOVERY_URL` names the web app's recovery page (`https`, or `http` to the loopback host, with no fragment). With the variable set and a required method off, startup fails. `GET /auth/setup` then answers `passwordRecovery: true`, so a sign-in screen can offer "Forgot password". See the [account recovery contract](./account-recovery.md) for all capabilities, proof requirements, and errors.

1. The person enters their address. `POST authRoutes.passwordForgot` with `{ email, captcha, device }`, [as for sign-in](#show-the-captcha), answers `202` with `{ data: { expiresInSecs, request } }` for every well-formed address within the client limit. Show the same message for everyone. Only an eligible account with a password whose verified address it is gets a mail with a code (`ABCD-EFGH-JKMN`) and a link (`AUTH_PASSWORD_RECOVERY_URL` with `#token=<token>` appended).
2. The person redeems the mail. `POST authRoutes.passwordReset` with `{ email, code, request }` or `{ token }` answers `200` with an `EnrollmentResponse`. The account's sessions, access tokens, open MFA challenges, and sign-in passkeys end and its lockout clears at redemption. Its old password keeps working until the new one is registered. A wrong, expired, or used code or link answers `401 INVALID_CODE`, and failed attempts count against the client's IP.
3. The page registers the new password with OPAQUE in the browser, just as for an [invitation](#invitations-and-password-resets). Call `POST authRoutes.opaqueEnrollStart` with `{ enrollment, registrationRequest }`, then `POST authRoutes.opaqueEnrollFinish` with `{ registration, registrationRecord }`. Finish answers `200` with `PasswordSetResponse`; it ends access once more, and the next sign-in applies the existing MFA policy. The enrollment works for `AUTH_EMAIL_TTL_MINUTES`. A person who loses it asks for another mail.

```ts
import * as opaque from "@serenity-kit/opaque";
import {
  codeForServer,
  enrollPassword,
  redeemPasswordRecovery,
  startPasswordRecovery,
  type RecoveryPost,
} from "@rsauth/contracts";
import { z } from "zod";

// apiFetch from Call the Routes maps errors to ApiError. It posts only to the trusted API.
const recoveryPost: RecoveryPost = (route, body) =>
  apiFetch(z.unknown(), route, { method: "POST", body });
// 202 for an eligible or unknown address
const { request } = await startPasswordRecovery(recoveryPost, { email, captcha, device });

// For code entry, `server` is the trusted origin of the API this client calls.
const code = await codeForServer(server, typed);
if (code === null) throw new Error("This code does not match this server.");
const offered = await redeemPasswordRecovery(recoveryPost, { email, code, request });
await opaque.ready;
const effects = await enrollPassword(
  recoveryPost,
  opaque.client,
  offered.enrollment,
  password,
  passwordMinLength, // of GET /auth/setup
);
// Use offered and effects for the result screen, then return to normal sign-in.
```

For a mailed link, the trusted recovery page reads `token` from `new URLSearchParams(location.hash.slice(1))` and immediately calls `history.replaceState(null, "", location.pathname)`. Hold the token in memory. After the person presses Continue, call `redeemPasswordRecovery(recoveryPost, { token })`. A clean browser can complete this flow without a pre-existing sign-in or recovery state. Keep the token out of caches, logs, analytics, and persistent storage, and send `Referrer-Policy: no-referrer` on the page.

Recovery and enrollment finish return `403 FORBIDDEN` if revoking sign-in passkeys would remove every enrolled MFA factor. Use the existing sign-in or explicitly enabled administrator MFA reset paths described in the [account recovery contract](./account-recovery.md#which-proof-is-needed).

Show `passkeysEnded`, `signInEmail`, and `contentNeedsKey` using the result from both steps. When the server can open the account, normal sign-in gives the new device access to its data ([Open It on a New Device](#open-it-on-a-new-device)). `contentNeedsKey: true` means that the server cannot open the account, because only the person's devices can or it lost its copy of the key: they need an existing unlock method. Repair a `stale` vault password slot only after unlocking with another slot ([Unlock With the Sign-In Password](#unlock-with-the-sign-in-password)).

Without axum, `auth.recovery()` is `Some` while recovery is on. `forgot(&address, captcha, &client).await?` returns a `Delivery` to spawn after answering, as `EmailService::start` does. `reset_token(&token, &client).await?` and `reset_code(&address, &code, &request, &client).await?` return the `Enrollment` to answer as `EnrollmentResponse`.

### Call It Without axum

`start` checks the input, the client's limit, and the captcha and returns a `Delivery` without touching accounts; answer the client first, then send, so the answer and its timing never depend on the address:

```rust,ignore
let email = auth.email().expect("email enabled");
// GET /auth/email/captcha: `email.captcha()?` as JSON, `None` while the captcha is off.
let client = client.with_device(device); // the known device's token, if the client sent one
let delivery = email.start(&address, captcha.as_deref(), &client).await?; // Validation, RateLimited or InvalidCaptcha only
// answer 202 { "data": { "expiresInSecs": ..., "request": ... } } (delivery.lifetime() and
// delivery.request(), read before spawning)
tokio::spawn(delivery.send()); // looks the address up, stores the challenge, calls the Mailer

// A `SignIn`: a session, or the second step the account needs (section 15).
let outcome = email.redeem_code(&address, &code, &request, &client).await?; // or redeem_token(&token, &client)

// POST /auth/email/device, for a signed-in caller: { device: known.token, expiresAt }.
let known = email.remember_device(&principal).await?;
```

`auth.service().purge()` also deletes old challenges, the records of used captcha answers and, with OpenID Connect sign-in, those of exchanged ID tokens.

### Test Without a Mail Server

With the `testing` feature, `Fakes::new().mailer` is a `FakeMailer`: `fakes.ports()` wires it, `fakes.mailer.last("jane@example.com")` returns the last mail to an address (with its `code()` and `link()`), and `FakeMailer::token(&mail)` reads the token out of the link. `solve_captcha` answers a captcha challenge. Against a real database, pass it to `RsAuth::builder().pool(pool).mailer(...)`.

## 14. Encrypting Application Data

Every account is encrypted ([ADR-029](./adr/029-server-vault-slot.md)). At its first sign-in, the account's client makes a key vault and a sharing key without asking anything, and the application's clients encrypt every record before upload. RSAuth stores keys, never records: the application keeps its encrypted records in its own tables (here `widgets`, referencing `auth.users (id)`) and asks RSAuth which key is current. The design, byte formats, and limits are in [ADR-007](./adr/007-e2ee-vault.md), [ADR-023](./adr/023-shared-record-encryption.md), and ADR-029.

Each person has one switch, **Enable End-to-End Encryption**, off by default. Every application shows it with the same words:

| Switch | Line below it |
| --- | --- |
| Off, the default | Your data is encrypted and the server can open it, so signing in is all you need on a new device. |
| On | Only your devices can open your data. The server cannot help you get it back. |

| Switch | Header | What the person sees |
| --- | --- | --- |
| Off | Has a `server` slot; the server keeps a copy of the key | Nothing: no passphrase, recovery key, code comparison, or warning. A new device and a password reset keep the data |
| On | No `server` slot | Slots they keep (passphrase, recovery key, security key, password), key comparison in sharing, and every warning of a server that lies |

### Set It Up

1. Nothing to turn on: every server has the vault, its routes, and its storage. `AUTH_ENCRYPTION_KEY` is required ([Encryption at Rest](#encryption-at-rest)): the server's key pair for its copies is derived from it. Back it up apart from the database: losing it loses what only the server could open, unless a device that still has the data key gives the server its copy again ([Open It on a New Device](#open-it-on-a-new-device)). Sign-in keeps working.
2. With the default `postgres` feature nothing else is needed: `RsAuth::builder().pool(pool)` wires the vault and sharing storage, the SHA-256 digest, and the boxes of the server's copies. Custom ports give `Ports::new` a `VaultPorts` with the same four: `vaults`, `sharing`, `digest` (`ShaDigest`), and `keys` (`VaultKeys::new(Arc::new(MfaCipher), Arc::new(VaultBoxes), &encryption)`), all in `rsauth::ports`.
3. With the `axum` feature, `auth.router()` mounts the vault routes (relative to the mount point, behind the auth guard): `GET`, `POST`, and `PATCH /auth/vault`, `POST /auth/vault/rotate`, `GET /auth/vault/next` and `/auth/vault/retired`, `GET` and `PUT /auth/vault/server`, `POST /auth/vault/open`, `POST /auth/vault/start-over`, and `POST /auth/vault/slots/{id}/used`. Without axum, call `auth.vault()`: `get`, `next`, `retired`, `create`, `change`, `rotate`, `server_key`, `restore`, `open`, `open_for`, `start_over`, `started_over`, `server_can_open`, `used`, and `status`.
4. In clients, depend on the facade with the `vault` feature:

```toml
# crates/client/Cargo.toml of a native or Tauri client. No HTTP, database, or async crates.
# `vault-os` adds `rsauth::vault::OsRandom`, which the examples below use. A WebAssembly client
# turns on `vault` alone and brings its own source of secure randomness.
rsauth = { workspace = true, default-features = false, features = ["vault-os"] }
```

The first vault needs only a sign-in, for every method. Every later write needs the proof of key possession. While only the person's devices open the account, a stolen session token therefore cannot remove slots, add its own, open the account to the server, or rotate. While the server can open the account, any full sign-in gets the key and with it the proof. The server slot then stays with every slot change, so the person keeps a way in, and replacing the key needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`401 REAUTH_REQUIRED`).

### Follow the Vault

Ask `standing` on every read of the vault, before anything is sent. A device keeps a `Memory` of each account at `Memory::place(server, username)`, from the server address and the username as the person typed them, outside of what a sign-out or the server deletes. A provider or a passkey sign-in types no name. Use the method as the name (`google`) for the first account of that method on the device, and the method, a colon, and what the person calls it (`google:work`) for each further one, so that two accounts never share a memory. Before such a sign-in, let the person pick an account that the device knows or add a new one; do not ask for the name as free text again, since another spelling starts an empty memory:

```rust
# fn example(held: Option<rsauth::vault::Keys>, memory: rsauth::vault::Memory, header: Option<rsauth::vault::Header>, retired: Vec<rsauth::vault::RetiredKey>) -> Result<(), Box<dyn std::error::Error>> {
use rsauth::vault::{Memory, Standing, VaultError, standing};

// `header`: `None` for VAULT_MISSING. `retired`: the `items` of GET /auth/vault/retired (all pages:
// after 100 items, ask again with `?after=` the last epoch). Pass them every
// time, also when `held` is the key of the header: the remembered key may be older. `memory`: what this device stored, `Memory::new()` the
// first time.
match standing(held.as_ref(), &memory, header.as_ref(), &retired) {
    Ok(Standing::Create) => { /* make the vault: Create a Vault */ }
    Ok(Standing::AskServer) => { /* the server can open it: Open It on a New Device */ }
    Ok(Standing::Locked) => { /* send nothing, ask the person to unlock */ }
    Ok(Standing::Ready(next)) => { /* store `next` as the memory, then send envelopes only */ }
    Err(VaultError::StartedOver) => { /* the person started over: stop, say so, forget the key */ }
    Err(error) => { /* the server changed, withheld, or rolled back the vault: send nothing, show it */ }
}
# Ok(())
# }
```

While the memory says that the server can open the account, or is empty, nothing here asks the person anything. Once this device saw the account closed to the server, a header without the device's key's seal, an older header, a missing vault, or a key the server offers is refused. Forget the memory only when the person says so on this device.

Keep the key in the platform's secret store, never in a file or a database. [ADR-023](./adr/023-shared-record-encryption.md#where-a-device-keeps-the-key) names the store of each platform and what to do without one.

### Create a Vault

`rsauth::vault` does everything on the client. Randomness is passed in as a closure or any `Random`; the library does no IO. Slot ids are UUIDs that the client chooses with `new_id`, so it can seal the header before sending it.

```rust
# fn example(account: &str, server: &str, next: i64, memory: rsauth::vault::Memory) -> Result<(), Box<dyn std::error::Error>> {
use rsauth::vault::{Identity, Keys, NewVault, new_id};

let mut random = rsauth::vault::OsRandom; // feature `vault-os`: the operating system's generator; never a fixed stream

// A new data key (32 bytes) and key id (16 bytes), and the sharing key, made on this device.
let keys = Keys::generate(&mut random);
let identity = Identity::generate(&mut random, account)?; // `account`: the id from GET /auth/me

// The default: only the server's slot. `server` is `publicKey` from GET /auth/vault/server.
// The start epoch is the higher of `epoch` from GET /auth/vault/next and one above `memory.epoch()`.
let start = next.max(memory.epoch() + 1);
let request: NewVault = keys.create(&mut random, &identity, Vec::new(), Some(&server), start)?;
let body = serde_json::to_string(&request)?; // POST /auth/vault, with the first sharing key and the server's copy

// Keep the keys on this device if it should stay unlocked: `kid.key` in base64url, for the secret store.
let exported = keys.export(); // Keys::import(&text) reads it back
# Ok(())
# }
```

For an account that starts with end-to-end encryption ([below](#start-new-accounts-with-end-to-end-encryption)), pass slots and `None`:

```rust
# use rsauth::vault::{OsRandom, RecoveryKey, new_id};
# fn example(keys: rsauth::vault::Keys, identity: rsauth::vault::Identity, start: i64) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = OsRandom;
let id = new_id(&mut random);
let recovery = RecoveryKey::generate(&mut random);
let slot = keys.recovery(&mut random, &id, "Recovery key", &recovery)?;
// Show `recovery.format()` once, and ask the person to store it. It cannot be shown again.
let request = keys.create(&mut random, &identity, vec![slot], None, start)?;
# Ok(())
# }
```

A passphrase slot uses Argon2id with the library's defaults (64 MiB, 10 passes, one lane, about a second in a laptop browser) and a fresh salt. Native clients that calibrate the cost to the machine pass their own parameters within the library's bounds (19 to 128 MiB, 1 to 16 passes, 1 to 4 lanes) with `keys.passphrase_with(&mut random, &id, "Passphrase", &passphrase, kdf)`, starting from `KdfParams::generate` for the fresh salt. With end-to-end encryption, encourage at least two slots of different kinds: losing every secret makes the data unreadable for everyone, and RSAuth cannot recover it. Security keys add a slot with the credential's WebAuthn PRF output, bound to the credential's relying party id: `keys.security_key(&mut random, &id, "Blue key", &prf::Target::new(&credential_id, &prf_salt)?, &output, "example.com")`, with `prf_salt` from `rsauth::vault::new_prf_salt` (see "Security Keys and Passkeys" below).

### Start New Accounts With End-to-End Encryption

`AUTH_END_TO_END_BY_DEFAULT=true` makes every new account start with end-to-end encryption, so the server never holds its key. It is off by default and changes no account that has a vault. The server refuses a first vault with a server slot (`400 VALIDATION_ERROR` on `slots`). Starting over is not covered: the person's client decides there.

1. Give every client the sign-up step. When `GET /auth/setup` says `endToEndByDefault`, the client makes the recovery key, shows it, and waits until the person confirms that they saved it, before the first vault and the first record. A client that cannot show the key makes no vault and sends the person to one that can.
2. Declare it with `RsAuth::builder().clients_show_recovery_key()`. Without it `build()` fails with `BuildError::EndToEndUnsupported`, so an operator never trusts an encryption that the clients do not make.
3. Put `AUTH_END_TO_END_BY_DEFAULT=false` into the application's example env file, with a link to [SECURITY.md](https://github.com/atb00ker/rsauth/blob/main/SECURITY.md#end-to-end-encryption) and one line on what stops in this application when it is on.

What stops working for such an account, and the limits of the setting, are in [SECURITY.md](../SECURITY.md#end-to-end-encryption).

### Open It on a New Device

While the server can open the account, a new device asks it for the key, sealed to a key pair the device makes for this one request:

```rust
# fn example(memory: rsauth::vault::Memory, header: rsauth::vault::Header, account: &str, sealed: &str) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = rsauth::vault::OsRandom;
use rsauth::vault::DeviceKey;

let device = DeviceKey::generate(&mut random);
// POST /auth/vault/open with { "deviceKey": device.public() } answers { kid, sealed }.
let keys = device.open(&memory, &header, account, &sealed)?; // checked against the header
# Ok(())
# }
```

Only a full sign-in gets the key: a personal access token (`401`), a pending account (`403 ACCOUNT_PENDING`), and a session that owes a second factor (`STEP_UP_REQUIRED`, `MFA_ENROLLMENT_REQUIRED`) do not. `409 VAULT_CLOSED` means that only the person's devices open it; `409 SERVER_KEY_LOST` that the server lost its copy (its secret was lost or replaced without the previous one): an unlocked device sends `keys.repair(&mut random, &header, &server, account)?` to `PUT /auth/vault/server`, which changes nothing that other devices check. `server_can_open` answers `false` until then. Command-line clients and plugins use the same call. `DeviceKey::open` refuses (`EndToEnd`) when the memory says that this device saw the account closed to the server.

### Unlock It

For an account that only the person's devices open:

```rust
# fn example(response_text: &str, typed: &str, seen: Option<i64>) -> Result<(), Box<dyn std::error::Error>> {
use rsauth::vault::{Header, RecoveryKey, Secret, SlotKind, unlock};

#[derive(serde::Deserialize)]
struct Envelope {
    data: Header, // GET /auth/vault answers { "data": { scheme, kid, epoch, verifier, seal, slots, ... } }
}
let header = serde_json::from_str::<Envelope>(&response_text)?.data;

// Pick the slot the person chose (or the only one of its kind), then open it.
let slot = header.slots.iter().find(|slot| slot.kind == SlotKind::Passphrase).ok_or("no passphrase slot")?;
// `seen` is `Some(memory.epoch())` once this device stored a memory: a server that serves an older,
// genuinely sealed copy fails with VaultError::Rollback. Then ask `standing` and store its memory.
let keys = unlock(&header, &slot.id, &Secret::Passphrase(&typed), seen)?;

// With a recovery key (`RecoveryKey::parse` reports a typo before any decryption):
//   let key = RecoveryKey::parse(&typed)?;
//   let keys = unlock(&header, &slot.id, &Secret::RecoveryKey(&key), seen)?;
# Ok(())
# }
```

`unlock` checks the seal with the key it opened, so a vault whose slots the server changed, dropped, or relabeled never unlocks (`VaultError::Seal`). Afterwards, `POST /auth/vault/slots/{id}/used` records that the slot was used, so a settings page can show stale keys; it needs no proof.

### Add, Replace, or Remove a Slot

```rust
# use rsauth::vault::{OsRandom, RecoveryKey, new_id};
# fn example(keys: rsauth::vault::Keys, header: rsauth::vault::Header, seen: Option<i64>, old_slot_id: &str) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = OsRandom;
let recovery = RecoveryKey::generate(&mut random);
let id = new_id(&mut random);
let spare = keys.recovery(&mut random, &id, "Spare recovery key", &recovery)?;

// `change` checks the header first. `finish` returns the PATCH body and the header the server
// will store when it accepts it.
let (change, next) = keys.change(&header, seen).insert(spare).remove(old_slot_id).finish()?;
let body = serde_json::to_string(&change)?;
// After 200, ask `standing` with `next`. On 409 VAULT_CONFLICT (another device changed it), read the vault again.
# Ok(())
# }
```

`Changes::replace` rewraps or relabels a slot (a slot keeps its kind), and the whole change is atomic under one new seal. The last slot cannot be removed (`422 LAST_SLOT`); a server slot may be the only one. Removing a slot does not revoke a copy of its wrap that someone already holds: with the old secret, that copy still opens the same data key. To revoke, rotate.

### Switch the Setting

**Turning on end-to-end encryption.** It needs a recent sign-in, as every [rotation](#rotate-the-key) of an account that the server can open. One rotation replaces the data key and the sharing key, since the server had both, and puts slots the person keeps in place of the server slot. Complete a [key ring round](#the-key-ring) first, including each individual retry. Show the new recovery key and wait until the person confirms that they stored it, before you send the request: the server replaces every slot when it accepts the rotation, so after a lost answer the new secret is the only way in.

```rust
# use rsauth::vault::{Keys, OsRandom, new_id};
# fn example(keys: rsauth::vault::Keys, header: rsauth::vault::Header, seen: Option<i64>, sharing: rsauth::vault::Sharing, account: &str, seen_revision: i64, ring: rsauth::vault::KeyRing) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = OsRandom;
use rsauth::vault::{Current, RecoveryKey, State};

let fresh = Keys::generate(&mut random);
let recovery = RecoveryKey::generate(&mut random);
let id = new_id(&mut random);
let slot = fresh.recovery(&mut random, &id, "Recovery key", &recovery)?;
let (identity, trust) = sharing.open(&keys, account, seen_revision, header.access())?;
let closing = fresh.enable_end_to_end(
    &mut random,
    Current { keys: &keys, header: &header, seen },
    vec![slot],
    State { identity: &identity, trust: &trust, revision: sharing.revision },
    &ring,
)?;
// POST /auth/vault/rotate with `closing.rotation`. Once it succeeds, keep
// `closing.identity`, `closing.trust`, and `closing.ring`.
# Ok(())
# }
```

The server deletes its copy in the same transaction and requires a new sharing key for closing. The closing device records the checked shared headers and lists the other members as uncompared. Other devices receive `OtherKey` in the next group read. After unlocking and reloading sharing, they start a full group read against the saved trust. Until every record is encrypted again, the settings page says so. Say what the switch protects: what is written from then on. The server had the old keys, so it keeps what it read and can forge records under the old key until they are encrypted again; refuse records under a retired key after that.

**Turning off end-to-end encryption.** A change adds a server slot with the server's copy, proven with the data key. Nothing is encrypted again:

```rust
# fn example(keys: rsauth::vault::Keys, header: rsauth::vault::Header, seen: Option<i64>, server: &str, account: &str) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = rsauth::vault::OsRandom;
let (change, next) = keys.change(&header, seen).open_to_server(&mut random, &server, account)?.finish()?;
# Ok(())
# }
```

A refused switch back already gave the server the key: rotate to take it back.

### Rotate the Key

Rotation makes a new data key and key id, and wraps it into a full new slot set, with the old proof. While the header has a server slot, it also needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`, by the session or, with Microsoft sign-in, by the token's [`auth_time`](#register-the-application-in-entra-id). Look at the sign-in time before the person writes down a new secret, and on `401 REAUTH_REQUIRED` sign the person in again and send the same request: nothing was stored. Complete a key ring round before building the request. The sharing key and every private group slot move to the new key in the same transaction. Every new secret, such as a recovery key or a passphrase, is stored by the person before the request is sent, as for [the switch](#switch-the-setting):

```rust
# use rsauth::vault::{Current, Keys, OsRandom, State, new_id};
# fn example(keys: rsauth::vault::Keys, header: rsauth::vault::Header, seen: Option<i64>, identity: rsauth::vault::Identity, trust: rsauth::vault::Trust, sharing: rsauth::vault::Sharing, ring: rsauth::vault::KeyRing, server: Option<&str>, passphrase: &str) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = OsRandom;
let fresh = Keys::generate(&mut random);
let id = new_id(&mut random);
let slot = fresh.passphrase(&mut random, &id, "Passphrase", &passphrase)?;
let state = State { identity: &identity, trust: &trust, revision: sharing.revision };
// `server`: `Some(&server)` while the header has a server slot (the new key goes to the server too).
let (rotation, next) = fresh.rotate(&mut random, Current { keys: &keys, header: &header, seen }, vec![slot], state, &ring, server)?;
# Ok(())
# }
```

`next` is the header the server stores when it accepts the rotation, one epoch above `header`. The server answers `409 SHARING_CONFLICT` if sharing state or the private group set, keys, or placement changed while the request was prepared. Read the vault and groups again before retrying. When another change to the vault came first, it can answer `409 VAULT_CONFLICT` instead: read again the same way. Use a slot change to add server access.

Run `ring.chores(caller, &trust)` until there are no pending group changes. The device renews private group keys and, after closing the account, replaces its old sharing key in managed groups. Send up to 2,000 group changes at a time. Work can pause and resume on any device. Private group keys become available for writing when their renewal is saved.

Then the application re-encrypts its records under the new keys. The rotation left the old key wrapped under the new one in `GET /auth/vault/retired`, so this can stop and continue on any device (read all its pages): a record of another key id is `VaultError::OtherKey`, and `fresh.open_retired(&retired)?` gives the key that opens it (repeat it to go back over several rotations).

### Start Over

Encryption cannot be turned off. A person who lost every way to unlock an account that only their devices open starts over: show them the key id of the vault, ask them to confirm that everything under it is gone for good, and send `POST /auth/vault/start-over` with `{ "kid": header.kid }`. It needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` from everybody (`401 REAUTH_REQUIRED`: sign the person in again, then retry), by the session or, with Microsoft sign-in, by the token's [`auth_time`](#register-the-application-in-entra-id), and, while two-factor authentication covers the account, a step-up. The server deletes the vault, the sharing key, the account's place in every group, and the groups nobody else is in. Records in tables that reference `auth.vaults (user_id)` with `ON DELETE CASCADE` go with it; for files and other content outside such tables, ask `VaultService::started_over(since, None)` from a job and delete what each account stored before its time. After 500 accounts, ask again with the last one's `at` and `user_id`. The next vault starts above the old epoch, and every device that holds the old key stops with `VaultError::StartedOver`: say why.

### Work on the Server

While the server can open an account, its jobs (search, exports, reminders, an assistant) open it for one job at a time:

```rust
# async fn summarize(_: &rsauth::vault::Keys) -> rsauth::AuthResult<String> {
#     Ok(String::new())
# }
# async fn example(auth: rsauth::RsAuth, user_id: rsauth::UserId) -> Result<(), Box<dyn std::error::Error>> {
let summary = auth
    .vault()
    .open_for(user_id, "weekly summary", |key| async move {
        let keys = rsauth::vault::to_keys(&key) // feature `vault`; dropped with the job
            .map_err(|error| rsauth::AuthError::internal("my-app.summary.keys", error))?;
        summarize(&keys).await
    })
    .await;
// Err(VaultClosed): only the person's devices open it. Leave the account out.
# Ok(())
# }
```

`reason` is a fixed text that names the job, logged as `rsauth.vault.opened-for-job` with the account id; it never holds content. Keep no copy of the key.

With the `postgres` and `vault-os` features, call `auth.renew_shared_groups().await?` from a job every few minutes. The job checks for departures and sharing-key changes since its last completed scan. Each due group uses one active manager who has accepted membership, whose vault the server can open, and who did not just fail. A change to a parent also makes the scan reconsider due children for inherited management. Private group renewal stays on the account's devices.

The result's `saved` counts the committed sharing batches and `failed` the accounts and groups that failed. The job logs each failed account as `rsauth.sharing.renewal.account-failed` and each failed group as `rsauth.sharing.renewal.group-failed` with its id, skips it and renews the rest. When a group does not open, the group it lies in waits with it, since a new key for a parent needs one for every group inside. In the same call another manager of its groups takes its place, when there is one. A failed account is tried again on the next two calls, where a sharing conflict counts as a try too, then the job logs `rsauth.sharing.renewal.given-up` and leaves it until its groups change again; the scan goes on either way. Only a failure to read the list of due groups ends the call with an error. An instance starts its scan at position zero. When a selected manager becomes unavailable or a sharing write conflicts, the job keeps its scan position for up to two more calls, so a fresh scan can choose another manager. The job opens keys only for eligible accounts, audits each vault open with the reason `renew shared groups`, and leaves sealed trust unchanged.

#### Commit a Vault Job With Application Rows

Use `open_for_job` when an authorized server job needs to save application rows under the account's current vault. Open the job before starting a SQLx transaction. Begin the transaction from the pool used to build this `RsAuth` instance, at PostgreSQL's default `READ COMMITTED` isolation. Use the borrowed job inside its callback. Applications still decide who may schedule the job and which records it may change.

Call `auth.check_job_on(&mut tx, opened)` before writing any application rows. It locks the active account and vault, checks that the account is still server-readable and that the key and epoch match the one opened by the job, and keeps those locks through commit or rollback. The result carries the current vault status and the retired envelopes leading to its key, newest first. Follow that sequence with the existing retired-key reader when a record needs an older key. The result excludes other accounts and generations from before a start-over. Keep the keys inside the job callback and keep the transaction short.

A disabled account returns `Unauthorized`, a closed vault returns `VaultClosed`, and a rotation or other vault change returns `VaultConflict`. Roll back on any error. Retry with a new job only while the original application authorization is still valid. If the transaction also changes groups, acquire the sharing locks through `sharing_on` before calling `check_job_on`. [Transaction-bound vault tests](../crates/rsauth/tests/facade/postgres/vault_job_transaction.rs)

### Nest Groups Three Levels Deep

Use the existing KeyRing operations to create a goal, a project under the goal, and a task under the project. Give a task-only recipient a direct grant on the task. Acceptance opens the task and any descendants within the depth limit. It does not open the project or goal. Accepted goal and project recipients inherit the task through the immediate parent slots.

Send moves and detachments as a single planned batch, including record placement changes in the application transaction. A successful move preserves direct grants and replaces the inherited audience. If the batch conflicts, refresh the ring and replan from its current placement.

When a device returns online, apply all pages in a read round and fetch the groups the ring asks to retry individually. The ring opens ancestors before children and uses the signed headers and retained keys to check history. A device with only a task grant can open it without fetching either ancestor.

### Share From a Server Job

For an action the account owner authorized, use `vault.open_for_job(owner, "share scheduled records", …)`. The fixed reason goes in the vault-open audit log. The callback borrows a `JobVault` valid for the account and RSAuth instance that opened it. Decide which requester may schedule the action and what application rows it may affect before opening the vault. Keep account keys inside the callback.

Inside the callback, use `to_keys(opened.key())` and `auth.sharing().for_job(opened)`. Read the sealed sharing state with `get`, then open `to_sharing(&stored)` using `Access::Server` and `seen = 0`. Use the job's `page` and `group` to fill a new [key ring](#the-key-ring), `people` for requested public keys, and `KeyRing::plan` for the batch. Prepare the input with `to_changes` before starting the application transaction. The server does not record header trust for a server-readable account. [Job facade test](../crates/rsauth/tests/facade/postgres.rs)

Use `sharing_on(&mut tx).change_groups_for(opened, &changes)` as the first write in the application's transaction. Save the application rows afterward and commit once. The test runs the job with a single-connection pool and verifies that saving sharing changes uses the existing transaction. [Job transaction test](../crates/rsauth/tests/facade/postgres/sharing_transaction.rs)

```rust
# use std::time::Duration;
# async fn example(auth: rsauth::RsAuth, mut tx: sqlx::Transaction<'_, sqlx::Postgres>, job: &rsauth::JobVault, changes: rsauth::ChangesInput) -> Result<(), Box<dyn std::error::Error>> {
let saved = tokio::time::timeout(
    Duration::from_secs(5),
    auth.sharing_on(&mut tx).change_groups_for(job, &changes),
)
.await
.expect("job did not take a second connection")?;
# Ok(())
# }
```

The transaction rechecks the account, server slot, opened vault key and epoch, and management rights. On `VaultClosed`, leave the account out. On `VaultConflict` or `SharingConflict`, discard the plan, read again, and retry only while the original authorization still applies. Never manufacture a signed-in principal inside a job. Invitations, leaving, deleting groups, vault changes, and sharing-key replacement belong to the account's signed-in flow: a job's batch with `delete` is refused with `VALIDATION_ERROR` on `delete`, and one that changes a group the account was invited to leaves the invitation open. The application itself removes groups with `SharingService::remove`.

Use `JobSharing::change_groups` when no application rows need to change in the same transaction. Each successful job write logs the account and fixed reason.

### Encrypt Records

`Keys::seal_value` encrypts a record as an envelope `{ kid, sealed }`, to store in place of its JSON. It is bound to a label of the application's choosing, the key id, the record's kind, and its id, so it never opens as another record, and its size is padded:

```rust
# #[derive(serde::Serialize, serde::Deserialize)]
# struct Widget;
# fn example(keys: rsauth::vault::Keys, widget_id: String, widget: Widget) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = rsauth::vault::OsRandom;
use rsauth::vault::Envelope;

let envelope: Envelope = keys.seal_value(&mut random, "my-app/record/v1", "widgets", &widget_id, &widget)?;
let widget: Widget = keys.open_value("my-app/record/v1", "widgets", &widget_id, &envelope)?;
// VaultError::OtherKey: made with another key. VaultError::Damaged: anything else that differs.
# Ok(())
# }
```

Leave outside the envelope only what the server needs, such as the id, the owner, and a version. `Keys::seal_record` and `Keys::encrypt` give the bytes without JSON or padding, for local storage and formats of the application's own. Sealed values start with their algorithm id ([ADR-018](./adr/018-crypto-baseline.md)); opening refuses one it does not know (`VaultError::UnknownAlgorithm`).

Files are sealed in chunks, so they are never whole in memory:

```rust
# #[derive(serde::Serialize, serde::Deserialize)]
# struct Attachment { name: String, size: u64, key: String }
# fn upload(_: &[u8]) -> std::io::Result<()> { Ok(()) }
# fn finish_upload() -> std::io::Result<()> { Ok(()) }
# fn save_attachment<T>(_: &str, _: &T) -> std::io::Result<()> { Ok(()) }
# fn example(keys: rsauth::vault::Keys, file_id: String, name: String, size: u64, first_chunk: Vec<u8>, last_chunk: Vec<u8>, head: Vec<u8>, sealed_size: u64, index: u64, sealed_chunk: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
#     let mut random = rsauth::vault::OsRandom;
use rsauth::vault::{FILE_CHUNK_BYTES, FILE_HEADER_BYTES, Keys, SEALED_CHUNK_BYTES};

let file_keys = Keys::generate(&mut random);
let mut sealer = file_keys.file_sealer(&mut random, "my-app/file/v1", &file_id);
upload(sealer.header())?;
upload(&sealer.seal(&first_chunk, false)?)?; // exactly FILE_CHUNK_BYTES
upload(&sealer.seal(&last_chunk, true)?)?;   // the rest
finish_upload()?;

// Attachment is an application type that derives serde::Serialize and serde::Deserialize.
let record = Attachment { name, size, key: file_keys.export().to_string() };
let envelope = keys.seal_value(&mut random, "my-app/record/v1", "attachments", &file_id, &record)?;
save_attachment(&file_id, &envelope)?;

// On read, use the decrypted record and the first FILE_HEADER_BYTES of the stored file.
let record: Attachment = keys.open_value("my-app/record/v1", "attachments", &file_id, &envelope)?;
let opener = Keys::import(&record.key)?.file_opener("my-app/file/v1", &file_id, &head, sealed_size)?;
let chunk = opener.open(index, &sealed_chunk)?; // from FILE_HEADER_BYTES + index * SEALED_CHUNK_BYTES
// The file is complete only once its last chunk (opener.chunks() - 1) opened.
# Ok(())
# }
```

Generate a fresh random key for every new file. Give a replacement its own file id and fresh key because anyone who could read the old file may still hold its key. Generate the key independently of the group key and file id. Store it only inside the sealed attachment record and keep it out of links and logs.

Finish the file upload before committing its record. Report a missing file as a read error and clean up uploads whose records were never committed. After a group key rotation or a move to another group, re-seal the attachment record with the current group key when the record next changes. Keep the existing file bytes. Delete the stored file when deleting its record.

On the application's server, check the key id of every record a client sends (`None` for plaintext, which is always refused):

```rust
# async fn example(auth: rsauth::RsAuth, principal: rsauth::Principal, envelope: Option<rsauth::vault::Envelope>) -> Result<(), Box<dyn std::error::Error>> {
let status = auth.vault().status(principal.user_id).await?;
if let Err(refusal) = rsauth::admit(status.as_ref(), envelope.as_ref().map(|envelope| envelope.kid.as_str())) {
    // 409 with refusal.code() (ENCRYPTION_REQUIRED, ENCRYPTION_KEY_REPLACED, ENCRYPTION_NOT_SET_UP): the client
    // reads the vault again. `refusal` displays a message for the person.
}
# Ok(())
# }
```

The key can change between this check and the write. Clients repair it: a device that reads a record under a retired key encrypts it again and sends it back.

Rollback of records, deletion, and metadata are outside the vault's protection: put a version and the record id into the associated data fields, and keep them in the application's format.

### Sharing Encrypted Data

#### The Idea

A collection is anything people can share, such as a list or folder. When the application creates a collection, create a group with the same ID. A standalone collection starts private. Give every collection its own group key from the start. Encrypt the collection's name and records under that key. The first share grants access to the existing key, so the device keeps the existing records. An inner collection still has its own key. The parent gives its accepted members access to the inner collection. RSAuth tracks the keys and group access. Your application decides what the collection contains and which members may edit it. [ADR-031](./adr/031-own-keys-and-slots.md)

#### Application Tables

Use the collection's primary key as its group ID. The collection row holds application state. It has neither a key column nor a foreign key to `auth.sharing_groups`. A record holds its own ID, its collection ID, and the encrypted envelope with its key ID. The record's foreign key refers to the application's collection row. The example uses those two tables and puts the collection's last sharing position on its row. [Example schema](../examples/server/sql/collections.sql)

**One ID, one collection.** RSAuth keeps nothing of a deleted group and does not tell the application about every deletion. The application is the one that keeps an ID taken:

- Create groups only through the application's own route, which saves the group and the collection row in one transaction ([Changing Groups](#changing-groups)).
- Refuse a new group whose ID already has a collection row, whatever the state of that row. Insert the row with a plain `INSERT` on the primary key, never with `ON CONFLICT`, and answer a duplicate with a sharing conflict.
- Block `POST /auth/sharing/changes`, which creates groups without the application.
- A row that you delete frees its ID, so delete its records in the same transaction, or keep the row and mark it as deleted.

The example does this, and its test covers a new group with a taken ID. [Collection handlers](../examples/server/src/collections.rs)

On account deletion or start-over, an application that needs to reclaim rows for groups nobody can access again applies its own retention policy. The groups and the associated keys are governed by RSAuth's account cleanup. [Start Over](#start-over)

#### Creating a Collection

Unlock the vault and open the account's sharing state from `GET /auth/sharing` with `Sharing::open`. Use the current account key and the last sharing revision stored by this device. Read a [key ring round](#the-key-ring) before planning changes.

Generate an ID and use `Operation::Create` with `parent: None` for a standalone collection. Supply the containing group's ID as `parent` to create a collection inside it. If that parent is already shared, the new collection starts with the parent's audience. The example below creates both in one batch. The facade test's `create` helper constructs `Operation::Create`, and `act` plans, submits, and applies the receipt. [Facade creation test](../crates/rsauth/tests/facade/ring.rs)

```rust,ignore
a.act(&auth, &[create(ROOT, None), create(CHILD, Some(ROOT))])
    .await;
```

Send the plan along with the application row writes in one transaction. If the same transaction includes an initial encrypted record, use the proposed key from `plan.group(id)`. Apply the plan to the device only after the transaction commits. [On the Application's Server](#on-the-applications-server)

#### Records

Before writing a record, use `ring.writing(&keys, &trust, id)` to get the group's current write key. If it returns `None`, show that the group needs attention and pause writes. That includes a list with somebody whose changed key is held back ([Changed Keys](#changed-keys)). A waiting group or a private group awaiting renewal after account rotation may still open existing records. Always bind the record type and stable record ID when sealing it. Seal the collection's name as a record under the same key. The first-share test writes a record while the collection is private, then reads it after sharing without resealing it. [Facade first-share test](../crates/rsauth/tests/facade/ring.rs)

For a record that is newer than the device's copy, use `ring.admit(group, kid)` to get the key. If the ring returns `OtherKey`, show the problem and skip storing the record. Use `HeldGroup::key` for records already on the device and when reading an entire collection from the beginning. A full reread may be needed after local storage was cleared or the server history changed.

Read the groups and call `ring.before_records()` before asking for the latest record position. Then read all record pages through that position. Call `ring.after_records(&before, &complete_groups)` only for groups whose complete records were served through that position. The snapshot keeps a key replaced during the round from becoming the mark. The rotation test uses a group whose key changes between those two calls. [Record mark tests](../crates/rsauth-vault/src/ring_tests.rs)

```rust
# const GROUP: &str = "0198c3d2-7890-7000-8000-000000000001";
# fn renew_in_ring(_: &mut (), _: &mut rsauth::vault::KeyRing) {}
# fn example(mut ring: rsauth::vault::KeyRing, mut shared: (), initial: String) -> Result<(), Box<dyn std::error::Error>> {
let before = ring.before_records();
renew_in_ring(&mut shared, &mut ring);
ring.after_records(&before, &[GROUP.to_owned()]);
assert!(ring.admit(GROUP, &initial).is_ok());
# Ok(())
# }
```

Every record under a group's key must be served to everybody who can read the group. When a record has a smaller audience, give it a group of its own.

For a message addressed to one account, `key.seal(&mut OsRandom, person, "my-app/inbox/v1", &[id], message)` lets that account open it with `identity.open`. The encryption does not authenticate the sender.

#### Changing Groups

Read a fresh round, then describe the change with an `Operation`. Here `collection` is the group ID, `person` is another account ID, and `destination` is the parent group ID. The facade tests demonstrate each operation and check the keys, access, and placement that result. [Facade operation tests](../crates/rsauth/tests/facade/ring.rs)

| Action | Example | Result |
| --- | --- | --- |
| Share | `Operation::Share { group: collection, people: vec![person], inside: children }` | The first share keeps the existing key. Supply the IDs of all collections inside it. |
| Add | `Operation::Add { group: collection, people: vec![person] }` | Invites the account under the current key. |
| Remove | `Operation::Remove { group: collection, people: vec![person] }` | Ends access and renews the group's key and the keys that depend on it. |
| Change managers | `Operation::Managers { group: collection, people: vec![person] }` | Updates who may manage a standalone group and carries manager changes into its inner groups. |
| Move | `Operation::Move { group: collection, parent: Some(destination) }` | Moves it into the destination. Use `None` to move it out. Losing access through the old parent requires a new key. |
| Stop sharing | `Operation::Stop { group: collection }` | Renews a standalone group for the caller alone. |
| Delete | `Operation::Delete { group: collection }` | Deletes an empty private group. An already shared group stays with its last manager when deleted from the client. |

Only managers of both places approve a move. A shared parent supplies the managers of a nested collection. When a collection is moved out, the caller becomes its standalone manager. A shared collection placed inside a private collection stays standalone in RSAuth. If the application supports that layout, store the placement on its own row and enforce both places’ permissions.

Plan with `KeyRing::plan`. `Planned::Nothing` means the state already fits. For `Planned::People`, query `POST /auth/sharing/people` with at most 100 IDs at a time. Put every requested account in `People`, with `None` for accounts absent from a successful lookup. Repeat until `Planned::Ready`. An account with end-to-end encryption compares both people's sharing codes to verify a key. Show unfamiliar keys and save the person's decision with `trust.accept`. A server-readable account uses the fetched keys. With end-to-end encryption, the plan takes a fetched key that differs from the accepted one as not compared and keeps a notice ([Changed Keys](#changed-keys)). With "Stop Sharing When a Key Changes" on, a change that grants access to that person fails with `KeyChanged`; on a removal or renewal, leave them out of the plan by recording `None` for them. They come back once their new key is accepted.

Send `plan.request()` as the batch and keep the successful receipt. Native clients can turn the request into a core input with `rsauth::vault::to_changes`. Use `ring.done` only after commit and keep the returned trust revision, when present. Keep the vault proof out of logs. On `SHARING_CONFLICT`, discard the plan and public-key lookup results, read again, and rebuild. If the reply is lost, the next read shows what committed. Use `ring.chores(caller, &trust)` to find pending renewals, with a read between batches. It leaves out a group that has to wait until somebody's changed key is compared, and the other groups go on.

A shared group and the groups inside it list at most 3,000 people together (`MAX_LISTED`), so that one request can give all of them new keys after somebody leaves. Each group counts the people it names itself and the managers of its parent. The planner and the server refuse a change that goes past this; removing somebody always works. The request for the largest tree takes about 6.3 MB beside the sealed trust. [Largest trees](../crates/rsauth/tests/facade/ring/sizes.rs) [Planner and conflict tests](../crates/rsauth/tests/facade/ring.rs)

#### On the Application's Server

Confirm the application's permissions independently. `memberships` supplies accepted group access and current key status. The application decides which members are editors or viewers and who can remove application rows. The example gives all accepted members permission to read and write records.

**Group changes with application rows.** On Postgres, begin a caller-owned SQLx transaction at the default `READ COMMITTED` isolation. Run RSAuth first, write the application rows, then commit. A group change locks one row that every group change needs, so all other group changes wait until the transaction commits. Keep only short writes in it, with one statement for each kind of write, and no call to another system. The test verifies both commit and rollback for a group and its row. [Transaction tests](../crates/rsauth/tests/facade/postgres/sharing_transaction.rs)

```rust
# async fn example(auth: rsauth::RsAuth, pool: sqlx::PgPool, principal: rsauth::Principal, input: rsauth::ChangesInput, group: rsauth::GroupId) -> Result<(), Box<dyn std::error::Error>> {
let mut tx = pool.begin().await.expect("transaction");
let done = auth
    .sharing_on(&mut tx)
    .change_groups(&principal, &input)
    .await
    .expect("group");
assert!(done.position > 0);
sqlx::query("INSERT INTO collections (group_id) VALUES ($1)")
    .bind(group.as_uuid())
    .execute(&mut *tx)
    .await
    .expect("application row");
# Ok(())
# }
```

Use the application's transaction endpoint for requests that change collection rows. Read its body as `rsauth::contracts::SharingChangesRequest` behind `auth.guard()`, as the example does: its lists end at their maximum, and `into()` gives the `ChangesInput`. The example receives a batch at `POST /api/collections/changes` and mirrors it to its application rows, including a changed sharing position after a share or move. It routes collection changes through this endpoint. For application-authorized removal of a shared collection, call `sharing_on(&mut tx).remove(&groups)` in the same transaction as the application deletion and include every descendant. Roll back on any failure. A deadlock or serialization failure is a sharing conflict that the device retries after a read. [Collection handlers](../examples/server/src/collections.rs)

**Storing records.** Lock the groups before reading `memberships`. Use the current key from the returned place to check the envelope with `rsauth::admit`. Store the record in that same transaction after these checks. A concurrent key replacement must commit before the membership read proceeds, or wait until the record write commits. The test below runs the check while another transaction replaces the key and verifies that the stale write is refused. [Transaction tests](../crates/rsauth/tests/facade/postgres/sharing_transaction.rs)

```rust
# use rsauth::admit;
# async fn example(reader: rsauth::RsAuth, mut tx: sqlx::Transaction<'_, sqlx::Postgres>, principal: rsauth::Principal, group: rsauth::GroupId, new_kid: String, old_kid: String) -> Result<(), Box<dyn std::error::Error>> {
let groups = [group];
let mut sharing = reader.sharing_on(&mut tx);
sharing.lock(&groups).await.expect("locked after renewal");
let places = sharing
    .memberships(principal.user_id, &groups)
    .await
    .expect("memberships");
assert_eq!(places[0].kid.as_str(), new_kid);
let admitted = admit(Some(&places[0].status()), Some(&old_kid));
# Ok(())
# }
```

In a handler, treat an absent membership as no access. Return the refusal code from `admit` with HTTP 409 and let the device reload the group. Apply the same read authorization to every record endpoint, import, and job. [Record endpoints](../examples/server/src/collections.rs)

#### Reading

##### The Key Ring

Keep one native `KeyRing` per signed-in account. Begin with the checked vault's access setting and current trust. Read every page of `GET /auth/sharing/groups` using `round.query()` and `round.add()`: the query carries `after` and `afterGroup` from the previous page. If the last page reports a new trust revision, reload the sealed trust with the current vault key. Call `ring.apply` once for the complete round. Retry each waiting group by reading `GET /auth/sharing/groups/{id}?from={from}`. While an answer has `rest`, read again with its `from` and `past` (`?from=…&past=…`) and add the answer with `GroupState::extend`. A page sends a group that does not fit it without headers and past keys, so that group waits too. Pass every whole group to `ring.retry`, using `None` for HTTP 404. Save updated trust and keep its revision. The device fixture implements the full round. [Device read fixture](../crates/rsauth/tests/facade/ring/device.rs)

On `OtherKey` from the group round, unlock with the current account key before starting again. On `Untrusted(account)`, show the manager's key and ask whether to accept it. On `KeyChanged(account)`, show that the key changed since it was accepted, or since a list named it, and offer to compare the codes. With "Stop Sharing When a Key Changes" off it comes for an invitation into an inner group whose manager has no place of their own there: fetch their key with `POST /auth/sharing/people`, call `trust.take` and read the group again. `Seal`, `Rollback`, and `Unproven` mean the device could not verify the state it received. Show the problem and keep writes disabled while the group is waiting. Display the members from the checked signed header. For an account with end-to-end encryption, also show members whose accounts the server can open. The server reports that access flag outside the signed header.

##### Changed Keys

When the key of somebody the account shares with changes, sharing goes on and the app shows a notice. List them with `trust.notices()` (`keyNotices` in `@rsauth/vault`): the account, the reason (`KeyChange::NotConfirmed` for another key, `KeyChange::EndToEnd` when their earlier key signed the new one as they turned on end-to-end encryption, `KeyChange::ServerCanOpen` when they turned off end-to-end encryption) and the new code. An account can have two, one about the key and one about who can open the account. A signature counts only from a key the person accepted or a key confirmed by it, and a change that is not confirmed stays so when another one follows. Remove them with `trust.dismiss` once the person saw them, and save the trust. The ring takes a changed key from a checked header or a fetched key only when the server reports its fingerprint and signing key as the current ones, and `chores` then renews the lists the account manages with it. Any other key that a checked header names gives a notice and is not taken, unless the accepted key replaced it earlier. A dismissed notice about such a key does not come back while the switch below is off. For a changed key that only `ring.changed()` reports, fetch it with `POST /auth/sharing/people` and call `trust.take`. For somebody whom another manager added and whose key was never accepted, `take` changes nothing. While the switch below is off, `chores` renews the list with their current key and leaves a notice, without accepting the key. With it on, show the new code: the list gets no new key until the person compares it and accepts the key.

Every application shows the same switch for people who want more protection:

| **Stop Sharing When a Key Changes** | Line below it |
| --- | --- |
| Off, the default | When somebody's key changes, you see a notice and sharing goes on. |
| On | When somebody's key changes, you share nothing more with them until you compare the codes. |

Set it with `trust.stop_on_change(on)` (`stopOnChange`) and save the trust: every device of the account follows it. With it on, `ring.writing` gives no key for a list with that person, a plan that creates a group in such a list, moves one into it or renews one inside it fails with `KeyChanged`, `chores` leaves those groups out, `trust.held(account)` is true, and the notice stays, also after `trust.dismiss`, until the person compares the codes and accepts the key with `trust.accept(account, key, true)`. Turned on later, it also covers every change whose notice is still open. A list that still names another key than the accepted one gets nothing until its manager renews it, even after the codes were compared. The switch helps only with end-to-end encryption on; without it the server can open the account anyway.

Offer **Accept** only after the ring opens the invited group. An invitation appears with `accepted: false`. Until acceptance, that invitation gives no access of its own. An accepted place through the parent still gives access. Send `POST /auth/sharing/groups/{id}/accept` after confirmation. Use `leave` to decline or leave and `rejoin` to become eligible for a later invitation. An account has at most 100 open invitations from one other account and 1,000 in all; offer **Decline All** with `DELETE /auth/sharing/invitations` when there are many. The last accepted manager of a standalone group must transfer that role before leaving.

#### Devices

**Store the ring.** After a successful round or change, call `ring.seal` with the current account key and account ID. Save it with the local records and their synchronization position in one storage transaction. If separate writes are necessary, store the records and their position first. A crash then only repeats a read.

**Start on a second device.** Load the sealed sharing state and use a local stored ring if this device has one. Try `KeyRing::unseal` under the current account key and any earlier keys recovered with `open_retired`. If none opens it, start with an empty ring and a full read. When rotating the account key on a device with an open ring, seal that ring under the new key after commit. [Ring storage tests](../crates/rsauth-vault/src/ring_tests.rs)

**After a device was stolen.** End its session. Read all groups and finish the individual retries. With end-to-end encryption, use `trust.replace` and rotate with a new passphrase, recovery key, and sharing key. The person stores the new passphrase and recovery key before the request is sent. Run the group chores and re-encrypt records under the renewed keys. Other managers need to accept the replacement sharing key. For a server-readable account, rotate the account key and finish the private group chores. Ask people to compare sharing codes again when the stolen device could have changed the accepted keys. [Rotate the Key](#rotate-the-key)

**Close the account to the server.** Run a complete group round and pass the ring to `Keys::enable_end_to_end`. Keep the returned ring, trust, and sharing identity once the rotation succeeds. The closing device records the checked headers. Other devices unlock again and read their groups from the start against that trust. Run the group chores and record migration, and say whether it has finished. The change protects what is written from then on. [Switch the Setting](#switch-the-setting)

##### Repair a Device's Record Cache

After a complete, verified record read, call `KeyRing::record_snapshot` with the full accepted inventory, before advancing the record admission marks. Pass a `SnapshotScope` with the account, group, feed identity, and boundary of the completed read. Use the same records the application accepted through its normal validation. A record retained under a historical key may carry forward from the prior authenticated snapshot if its identity, version, key ID, and ciphertext still match. Seal the result with the account key and store it on the device atomically with the trusted feed boundary and sealed ring. Keep that metadata separate from the record cache. Open or reseal it across account-key rotation the same way as other local vault data.

For a repair, first apply the sharing updates through the regular key ring flow and handle any restore or lost access. Open the snapshot with the scope saved on the device, then call `RecordSnapshot::repair`. Pass existing cache records to `retain` and request the remaining kind and ID pairs from the app's record feed. For each reply, pass its actual group, kind, ID, version, and encrypted envelope to `accept`. Use the returned key only with that envelope and the app's normal record decoder. Stage all decoded records. Commit them and mark the repair complete only after every decode succeeds and `finish` returns `Ok(true)`.

On an incomplete response, retain the saved cache and boundary and retry. On missing or invalid evidence, a changed history, or a rejected record, preserve the saved copy and enter the application's restore review flow. The application supplies a feed identity that distinguishes its record history, validates its record response and permissions, and controls persistence. Records outside the reviewed snapshot go through ordinary admission. A snapshot can verify a cache repair only while the device retains its trusted scope and evidence.

#### Bootstrap a Device From an Approved Checkpoint

A newly authorized native device can use the same inventory verifier with an approved portable checkpoint. The application still owns the encrypted record feed, its stable positions and access controls. Use a feed identifier that distinguishes the application's dataset and history across restores, resets and recreated feeds. A boundary identifies one completed read of that feed and is separate from RSAuth's sharing position.

1. An application-authorized publisher with current access to the shared group establishes the inventory from a complete, verified read. Call `KeyRing::record_snapshot` with the group's full live set at that boundary and any previously verified snapshot. Each entry carries its actual group, kind, stable ID, stable version and encrypted envelope. New or changed entries require the current group key. An older-key entry must match prior evidence exactly. Carrying a snapshot forward requires verifying the new inventory through the intended application boundary.
2. Call `RecordSnapshot::seal_checkpoint` with the publisher's checked key ring and current `Trust`. Publication observes the usual sharing pause for changed member or ancestor keys. Store `RecordCheckpoint::sealed` in the app-owned feed. Deliver the expected group, app feed history, boundary and `RecordCheckpoint::fingerprint` through a channel in which the receiving device authenticates a publisher authorized by the app, such as direct approval on an existing trusted device. The app supplies that approval channel independently of its record storage. Authenticate the intended boundary independently of the feed response and decline to replace an already verified position with an older one. The checkpoint is encrypted with the publisher's current group key and records its checked sharing position.
3. On the receiving device, resolve any pending direct invitation, including for a group already accessible through a parent. Finish the normal sharing sync, then call `KeyRing::open_record_checkpoint` with the receiving account's `SnapshotScope`, the trusted fingerprint and the fetched blob. Use the approved values for group, feed and boundary. RSAuth checks the exact blob, the checked sharing history and position, and the device's current accepted group access. Use `RecordSnapshot::repair` on the result. Fetch the exact live set at the approved boundary, pass each real entry to `RecordRepair::accept`, and use the returned key only to decode that envelope with the usual application decoder and permissions.
4. Stage the decoded set. Commit it only after every decode succeeds and `RecordRepair::finish` returns `Ok(true)`. Persist the scoped records, the account-sealed snapshot and verified application boundary together. Treat missing evidence or rows as incomplete. Preserve the previous state on an incomplete response or a verification error. The complete inventory represents deletions by absence within that group and feed history at that boundary. Apply no deletions from an incomplete set or from a separate unverified tombstone. During catch-up, check the current group key ID for every new or changed entry. A fresh ring can still open retained keys through ordinary admission before its first mark. If a later change is already historical, obtain an approved checkpoint covering it. Before committing a later boundary, build its next `record_snapshot` with the previous verified snapshot and the complete updated inventory, then advance the admission marks for the completed read. If catch-up cannot be verified, keep the last complete boundary. Use `KeyRing::writing` for new edits.

Existing groups need one approved checkpoint per retained feed history before the app can rely on this path. There is no RSAuth schema migration. An existing device with a verified complete snapshot can publish it for that boundary. If nobody holds trusted evidence for older-key entries, initialize from a verified current-key inventory. Keep the existing reseal and verification flow until that inventory is available.

#### Verify a Checkpoint Publisher From Checked Sharing State

For end-to-end groups, call `RecordSnapshot::approve_checkpoint` with the publisher's checked key ring, `Caller` and `Trust`. The publisher must be an accepted current manager with the signing key listed in the checked group and its governing ancestry. The app may narrow who can publish. Store the returned encrypted `RecordCheckpoint::sealed` and serialized `RecordCheckpointApproval` in app-owned storage. Reuse the same stored result if retrying publication.

The recipient syncs its sharing ring and saved trust together first, then calls `KeyRing::open_approved_record_checkpoint` with its expected `SnapshotScope`, checked `Trust`, the approval and the encrypted blob. Supply the group, app feed history and expected boundary from the application's sync state. The signature binds those values, RSAuth sharing history, the current group and ancestor header digests, the publisher and the exact fingerprint. This reuses the regular sharing trust model. An approval does not establish trust in a sharing identity by itself.

A change to the checked group or governing ancestor header requires a new approval, including after a publisher is removed, loses manager authority or replaces their signing key. A departed manager or one whose currently reported key conflicts with the signed roster is refused even before a header is renewed. For a nested group, the recipient needs the checked ancestry up to the governing group. A direct-only invitation can supply the child key while leaving its ancestors unavailable. In that case the signed approval fails closed. The independently authenticated checkpoint path above remains available.

Use an immutable record inventory at each boundary. Compare the expected boundary to the app's verified position before opening and keep the approved scope with the atomically saved inventory. On an empty device, the signed approval establishes who approved the supplied boundary. The application still needs its own freshness policy for choosing that boundary. Run the existing `RecordSnapshot::repair` flow and commit only after complete verification and decoding.

##### After Restoring a Backup

Before restarting the restored app, [end restored access](#after-restoring-a-database-backup). It gives the sharing state a new history, so devices get `Restored` at their next read. A device that knows a later position than the server's, also one that starts without a list of groups, gets it too. [PostgreSQL restore test](../crates/rsauth-postgres/tests/postgres/sharing/restore.rs)

For a server-readable account that receives `Restored`, discard the ring, begin again, and resend records still on the device that the server lacks. With end-to-end encryption, stop and ask the person before continuing: “The server has an older copy of your data. If you did not restore a backup, somebody may be trying to undo changes.” When the vault itself changed after the backup, `standing` answers `Rollback` or `Unproven` first: ask the same question. After a yes to it, forget the stored memory of the vault (in a browser, also call `forgetKept`), ask `standing` again, unlock if it asks, and store the memory it returns. Then discard the ring, use `seen = 0` when opening the server's sealed trust in `Sharing::open`, call `Trust::accept_restore`, save the trust, and read again from the start. Show the member list of each shared group once after reopening it. The restored membership may include people removed after the backup.

#### Limits

People keep records they already read. Someone who leaves retains the old key until a manager's device or an authorized server job renews it. The server stops serving records when they have no remaining accepted place. An accepted parent place survives leaving a direct invitation or membership. An accepted direct place survives leaving the parent.

The application enforces read-only access. A holder of a group key can create ciphertext even when the application refuses their writes. A dishonest server can present an older state to a device that has yet to see a newer one. A server-readable account trusts the server with its keys. [ADR-029](./adr/029-server-vault-slot.md)

The server sees the collections that records belong to, their nesting and membership, and when they change. A server can read shared content if it can open any account with access to it, including a recipient through the parent. Past keys let a new member read older versions in a backup, including deleted records and collections moved out of a parent before the member joined. [Data on the Server](./server-data.md#vault-and-sharing)

### Web Clients

`@rsauth/contracts` has the vault types and Zod schemas (`vaultBodySchema`, `createVaultRequestSchema`, `changeVaultRequestSchema`, `rotateVaultRequestSchema`, `vaultServerBodySchema`, `openVaultRequestSchema`, `openVaultBodySchema`, `restoreServerKeyRequestSchema`, `startOverRequestSchema`), the routes (`authRoutes.vault`, `rotateVault`, `vaultServer`, `openVault`, `startOver`, `vaultSlotUsed`), and the error codes `VAULT_EXISTS`, `VAULT_MISSING`, `VAULT_CONFLICT`, `VAULT_CLOSED`, `SERVER_KEY_LOST`, `PROOF_INVALID`, and `LAST_SLOT`. The cryptography is the package `@rsauth/vault` ([packages/vault](../packages/vault/README.md)): `rsauth-vault` compiled to WebAssembly with a typed wrapper (`generateKeys`, `passphraseSlot`, `recoverySlot`, `securityKeySlot`, `createVault`, `standing`, `memoryPlace`, `DeviceKey`, `deposit`, `repair`, `open`, `check`, `change`, `rotate`, `enableEndToEnd`, `encrypt`, `decrypt`, and the security key helpers below), taking randomness from `crypto.getRandomValues`. Unlike `@rsauth/contracts`, it does not install from git, because its module is built from the Rust sources: check out RSAuth at the pinned commit, run `make vault` there and depend on `file:../rsauth/packages/vault`, as [its README](../packages/vault/README.md#install) shows. An application that already ships its own WebAssembly module can call `rsauth-vault` from it instead. Request bodies refuse unknown fields, so a body that carries a passphrase or recovery key fails validation instead of reaching storage.

Handle `VAULT_CONFLICT` (read the vault again and retry), `PROOF_INVALID` (the client's key does not match: unlock again), and `REAUTH_REQUIRED` on starting over, on a vault after it, and on a rotation while the server can open the account (ask the person to sign in again).

### Open a New Device From an Unlocked Device

For a vault with **end-to-end encryption**, two different full sessions of the same account can transfer the key after a QR scan. Set `AUTH_PUBLIC_URL` to the origin both devices use and run the PostgreSQL migrations. A session issued to a device client or a provider token without an RSAuth session cannot use this flow. Keep the vault's recovery key as the way to open when no trusted device remains.

1. On the new device, read the current vault, retired keys, and local memory. Give the client the configured origin and signed-in account ID. In the browser, create a `VaultTransfer` from `@rsauth/vault`. In Rust, call `VaultTransfer::begin`. Send its public request to `authRoutes.vaultTransfer`, then show the QR code locally.
2. On an already unlocked device, scan the code locally and use `transferRequestId` (`transfer_request_id` in Rust) to find the public offer with `authRoutes.vaultTransferOffer`. Ask the person to confirm that they are opening the device in front of them. Pass the scanned value and the offer to `approveTransfer` (`approve_transfer` in Rust). Send the request ID, vault proof and sealed response to `authRoutes.approveVaultTransfer`. Keep the QR value out of requests, logs, and analytics.
3. On the new device, poll `authRoutes.collectVaultTransfer` every three seconds. A null `sealed` response means the approval is pending. Give the sealed response to the original transfer handle along with a freshly read vault and the local memory. Persist the returned memory and keep the key through the app's usual unlock path.

A new device asks for four minutes, and both devices and the server accept up to five, so clocks that differ by up to a minute still work. An offer allows five approval attempts. Ending either participating session withdraws its pending transfer. An account has one open transfer. After a reload, a failed scan or a finished transfer the same or the new session starts another one at once. While another session has a transfer open, the start answers `409 VAULT_TRANSFER_PENDING` with `retryAfterSecs`: show the wait, then start a new QR. If a vault changed, refresh it on both devices before trying again. If there is no unlocked device, offer the existing recovery-key slot. Read the design and trust conditions in [ADR-032](./adr/032-device-vault-transfer.md).

### Keep a Browser Unlocked

A browser keeps the data key until the sign-in ends, so that a reload asks nothing ([ADR-030](./adr/030-browser-stays-unlocked.md)). `@rsauth/vault/kept` stores it in IndexedDB, encrypted under a WebCrypto key that cannot be exported. Each account on a server has its own entry. Add no option for it.

```ts
import { forgetKept, keepUnlocked } from "@rsauth/vault/kept";

// Once signed in, at every start too. Keep this id available until cleanup finishes.
const account = me.id; // from GET /auth/me
const kept = await keepUnlocked(server, account, lock);

// On every read of the vault, in place of `standing`. It uses the kept key, keeps a key that is
// `ready`, and deletes one that was replaced.
let state = await kept.standing(memory, header, retired);
if (state.standing === "ask_server") {
  const keys = device.open(memory, header, me.id, sealed);
  state = await kept.standing(memory, header, retired, keys);
}
// After unlocking with a slot: `kept.standing(memory, header, retired, unlocked)`.
// After the server took a rotation or `enableEndToEnd`: `await kept.save(fresh)`.

// At sign-out, at a `401` that ends this session, or at a start without this session.
await forgetKept(server, account);
```

- Use the server address the requests go to and the verified account id for both calls. Save that pair so cleanup can run even after the session is gone. At startup call `forgetKept` for each saved pair whose session has ended. If deletion fails, still sign out and warn the person that the browser may still hold the key.
- `lock` runs in every tab watching that account on that server when the sign-in ends. Drop that account's key from memory there. Other accounts stay unlocked. A stale tab's `save` answers `false` after sign-out or if another tab replaced the key.
- Offline, take `me.id`, the header, and the retired keys from what the application cached, and ask `kept.standing` with them.
- An application with a WebAssembly module of its own uses `load`, `save`, and `drop` around its own `standing`.
- **The limit.** A script that runs in the page can use the key, and read it, while the person is signed in, as it can while the page is open. A copy of the disk may hold both keys. Keep a strict Content Security Policy. A person on a shared computer signs out.

### Security Keys and Passkeys

A hardware security key or a platform passkey can be a slot of its own, through the WebAuthn PRF extension ([ADR-012](./adr/012-vault-security-keys.md)). The server verifies no ceremony for this and never sees the PRF output: the client creates the credential, reads the output, wraps the data key, and sends the slot with `PATCH /auth/vault`. The slot stores the credential's relying party id (`rpId`, sealed), so a client offers only the slots it can use. Nothing changes on the server beyond running the migrate step.

In the browser, `@rsauth/vault` builds every option and reads every result:

1. **Add a key.** `newPrfSalt()`, then `prfCreationOptions({ rpId, rpName, account, name }, salt, header.slots)` into `PublicKeyCredential.parseCreationOptionsFromJSON` and `navigator.credentials.create`. `readCreated(credential)` throws `NoPrf` for a browser or key without PRF: refuse it and offer another. When it has no `output`, evaluate one with `prfEvaluationOptions(rpId, credentialId, salt)` and `navigator.credentials.get`, read with `readAsserted`.
2. **Unwrap before save.** `securityKeySlot(keys, id, label, { credentialId, prfSalt, output, rpId })`, then `confirmSlot(keys, slot, { kind: "security_key", output })` with the output of a fresh assertion; some platforms give another output later than at creation. Only then `change(keys, header, { insert: [slot] }, seen)`.
3. **Unlock.** `prfRequestOptions(rpId, header.slots)` allows every key with a slot for this relying party and evaluates each on its own salt; `openWithSecurityKey(header, credential, seen)` returns the keys and the slot id (for `POST /auth/vault/slots/{id}/used`).

The package README has the full snippet. Options require user verification (a PIN or biometric): CTAP2 `hmac-secret` gives another output without it, and a lost key alone then opens nothing. The vault credential's user handle is derived from the account id but differs from the second factor's, so it never replaces a sign-in passkey on the device.

**One touch for sign-in and unlock.** With security keys as a second factor (`AUTH_MFA_WEBAUTHN`) and a vault slot on the same credential, with the slot's `rpId` equal to `AUTH_WEBAUTHN_RP_ID`, the second step (or a step-up) also unlocks. At the second step there is no session, so the slots come from the header the device cached at its last unlock; nothing read from it is trusted. After sign-in, fetch the vault and open the fresh header, which checks the seal and the rollback epoch on what the server serves now:

```ts
// `begin`: the `data` of POST /auth/mfa/webauthn/begin; `cached`: this device's last header;
// `server`: the origin the requests go to.
const bound = { ...begin, challenge: await bindToServer(server, begin.challenge) };
const { options, count } = extendRequestOptions(bound, cached.slots);
const answer = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
});
const { body, prf } = splitCredential(answer); // `body` carries no PRF result
await api.post("/auth/mfa/webauthn/finish", { challenge, credential: body });
if (count > 0) {
  const fresh = await api.get("/auth/vault"); // with the new session
  const { keys, slot } = openWithSecurityKey(fresh, prf, seenEpoch); // seal and rollback checked
}
```

`extendRequestOptions` removes any `extensions.prf` the server set, whatever `count` is, so a key only evaluates the vault's own salts; `extendCreationOptions(options, salt)` replaces the whole `prf` object at the factor's registration (bind the challenge there too), so one ceremony makes both the factor and a slot's credential (post `splitCredential(made).body`, make the slot from its `prf`). Never post `credential.toJSON()` itself: the PRF output is the slot's secret, and the server answers `400 VALIDATION_ERROR` on `credential.clientExtensionResults.prf` to a body that carries it (`rsauth::check_prf` for applications that read the JSON themselves), so a leak shows in development.

Native Rust clients use the same policy through `rsauth::vault::prf` (`Setup::options`, `request_options`, `extend_request`, `extend_creation`, `split`, `Credential::created` and `asserted`, `open`) and `Keys::confirm` with a fresh assertion, passing the JSON to the platform's WebAuthn API. A client that talks CTAP2 directly must hash the salt as browsers do (`SHA-256("WebAuthn PRF" || 0x00 || salt)`, `prf::native::hmac_salt`).

A native client that wraps its platform's API in `rsauth::vault::prf::native::Authenticator` (two blocking calls, `create` and `get`, WebAuthn JSON in and out, the equivalent of `navigator.credentials.create` and `get`) gets the whole ceremony from the library: `prf::native::enroll` creates the credential, evaluates PRF with an assertion when creation returned no output, wraps the slot, and opens it with a fresh assertion before returning it (send it with `Keys::change`); `prf::native::unlock` asks for any of the vault's keys at the relying party and opens the header with the seal and rollback checks. The platform table in [ADR-012](./adr/012-vault-security-keys.md) lists the APIs.

For Linux, where WebKitGTK has no WebAuthn, the library ships that implementation for USB security keys (feature `vault-ctap`): `rsauth::vault::ctap::SecurityKeys::usb(prompt)`. Your `Prompt` asks for the PIN, shows "touch your security key" and says when the person gave up. Its `unknown_key` can say that the only key plugged in seems to hold no key for the account. The calls block, so run them off the interface's thread:

```rust
# use rsauth::vault::{OsRandom, prf};
# fn example(prompt: impl rsauth::vault::ctap::Prompt + 'static, vault_keys: rsauth::vault::Keys, setup: rsauth::vault::prf::Setup) -> Result<(), Box<dyn std::error::Error>> {
let mut keys = rsauth::vault::ctap::SecurityKeys::usb(prompt);
let slot = prf::native::enroll(&mut keys, &mut OsRandom, &vault_keys, &setup, "Blue key")?;
# Ok(())
# }
```

### Unlock With the Sign-In Password

With password sign-in on (OPAQUE, see [OPAQUE Password Authentication](#16-opaque-password-authentication)), the sign-in password can be a slot of its own ([ADR-016](./adr/016-vault-password-slots.md)). Every OPAQUE registration and sign-in gives the client a 64-byte export key that the server never sees; a `password` slot wraps the data key under `HKDF-SHA256(export_key, salt, "rsauth/vault/kek/password/v1")`. Nothing changes on the server beyond running the migrate step. While password sign-in is off, the server refuses the kind (`400 VALIDATION_ERROR` on the slot's `kind`).

A password slot is only as strong as the sign-in password against a compromise of the server: whoever holds the database and `AUTH_OPAQUE_KEY` (or `AUTH_OPAQUE_KEY_PREVIOUS` during a rotation) can test password guesses offline, each at the cost of an Argon2id run, and a right guess unwraps the slot. The database alone is not enough. Tell people who need more to keep a passphrase, recovery key, or security key slot and leave the password slot out.

- **Add it.** After a sign-in, `passwordSlot(keys, newSlotId(), label, exportKey)` (`Keys::password` in Rust) and `change(keys, header, { insert: [slot] }, seen)`. `exportKey` is the `exportKey` of `@serenity-kit/opaque`'s `finishLogin` or `finishRegistration` (`LoggedIn::export_key` and `Registered::export_key` in `rsauth::opaque`). Pass the string as it is. A vault needs another slot beside it: the server refuses a vault whose only slot is a password slot (`400 VALIDATION_ERROR` on `slots`), because a reset would lose the data for good.
- **Unlock.** After each sign-in, `findPasswordSlot(header)` and `open(header, slot.id, { kind: "password", exportKey }, seen)`. No second prompt.
- **Change the password.** The change's finish gives the new export key. Right after it, rewrap the slot under the same id: `change(keys, header, { replace: [passwordSlot(keys, slot.id, slot.label, newExportKey)] }, seen)`. The change revokes the other sessions, but the device that changed the password keeps its session and its keys.
- **Rekey.** A rekey after a sign-in under the previous setup ([Rotate the Setup](#rotate-the-setup)) gives a new export key, as a password change does: rewrap the slot under the same id in the same step, with `finishRegistration`'s `exportKey`. A rekey without the rewrap leaves the slot stale. A session from before another device's rekey cannot make a new wrap (`VALIDATION_ERROR` on `slots`): ask the person to sign in again.
- **Stale slots.** `GET /auth/vault` marks a password slot `stale: true` when its wrap no longer matches the account's password: the rewrap after a change or a rekey was lost, an administrator enrolled the account again, or the person recovered the password by email. Do not offer a stale slot; unlock with another slot, then replace it with a new wrap from the current export key. The flag is a hint (not sealed); an unwrap that fails throws `StalePassword` (`VaultError::StalePassword`), and the client handles it the same way.

```ts
// `login` is the result of `opaque.client.finishLogin` (see Browsers under OPAQUE Password Authentication).
const { exportKey } = login;
const header = (await api.get("/auth/vault")).data;
const slot = findPasswordSlot(header);
if (slot && !slot.stale) {
  try {
    const keys = open(header, slot.id, { kind: "password", exportKey }, seenEpoch);
  } catch (error) {
    if (!isVaultError(error, "StalePassword")) throw error;
    // Ask for another slot, then replace this one with passwordSlot(keys, slot.id, slot.label, exportKey).
  }
}
```

## 15. Two-Factor Authentication

With `AUTH_MFA=true`, password and email sign-in take a second step: a six-digit code from an authenticator app (TOTP), a security key or passkey (with `AUTH_MFA_WEBAUTHN=true`, see [Security Keys and Passkeys](#security-keys-and-passkeys-as-second-factors)), or a single-use recovery code. Sign-in through a provider (Microsoft, OpenID Connect, Google, Apple, Okta, Auth0) and forward auth are not affected; the provider or portal enforces its own factors. The design is in [ADR-008](./adr/008-two-factor-authentication.md) and [ADR-009](./adr/009-security-keys.md).

### Turn It On

1. Set `AUTH_MFA=true` and `AUTH_MFA_KEY` (32 random bytes as base64url, `openssl rand -base64 32 | tr '+/' '-_'`) on every instance, from the secret store. The key encrypts authenticator secrets and keys the recovery code hashes: losing it makes every authenticator unusable. To rotate it, see [Rotate the Key](#rotate-the-mfa-key).
2. Optional: `AUTH_MFA_ISSUER` (the name authenticator apps show, default `RSAuth`), `AUTH_MFA_REQUIRED_ROLES` (for example `administrator,manager`: these roles must enroll before they get a session or make a sensitive change), `AUTH_MFA_CHALLENGE_MINUTES` (5), `AUTH_MFA_TOTP_SKEW` (1, at most 2), `AUTH_MFA_MAX_FAILURES` (5, from 3 to 10), and `AUTH_MFA_LOCK_MINUTES` (15, at least 5; each consecutive lock doubles it, up to a day). Values outside those ranges fail at startup.
3. The `auth` migrations run with `rsauth::migrate`, whether or not two-factor authentication is on. With the default `postgres` and `crypto` features nothing else is needed; with custom ports, set `Ports::mfa` and `Ports::mfa_crypto`, or `build()` fails with `BuildError::MfaUnavailable`.

While `AUTH_MFA` is off (the default), `auth.mfa()` is `None`, no MFA route exists, and every sign-in answers as before.

### Sign In in Two Steps

`OpaqueService::login_finish` (its `outcome`) and `EmailService::redeem_code` / `redeem_token` return a `SignIn` outcome instead of a session:

```rust,ignore
use rsauth::SignIn;

// `login` and `finalization` come from the request body of the second OPAQUE round trip.
match auth.opaque().expect("password enabled").login_finish(&login, &finalization, &server_proof, &client).await?.outcome {
    SignIn::Session(signed) => { /* no second step: answer the token as before */ }
    SignIn::MfaRequired(step) => {
        // answer step.challenge.expose(), step.factors, and step.expires_at; then:
        let signed = auth.mfa().expect("mfa on").verify(&challenge, &code, &client).await?;
    }
    SignIn::EnrollmentRequired(step) => {
        // the role requires a factor and none is enrolled: show a QR code, then confirm
        let mfa = auth.mfa().expect("mfa on");
        let setup = mfa.enroll(&challenge, &client).await?; // setup.uri as a QR code, setup.secret to type
        let signed = mfa.finish(&challenge, &code, &client, access_tokens).await?;
    }
    _ => { /* a later release may add outcomes */ }
}
```

A challenge is single use and lasts `AUTH_MFA_CHALLENGE_MINUTES`; wrong codes count toward a lockout of their own (`429 MFA_LOCKED` with `Retry-After`) and the per-IP failure limit.

### Manage Factors

| Operation | Method | Route (axum) |
| --- | --- | --- |
| Start an authenticator | `mfa().begin(&principal)`, returns `TotpSetup` (`secret`, `uri`) | `POST /auth/mfa/totp/begin` |
| Confirm it with a code | `mfa().confirm(&principal, code, &client, access_tokens)`; revokes the other sessions | `POST /auth/mfa/totp/confirm` |
| Raise the session for sensitive changes | `mfa().step_up(&principal, code, &client)` | `POST /auth/mfa/step-up` |
| Remove the authenticator | `mfa().remove(&principal, code, &client, access_tokens)`; `LAST_FACTOR` while the role requires it, or while security keys are off and a stored key would leave a second step that nothing answers | `DELETE /auth/mfa/totp` |
| New recovery codes (10, shown once) | `mfa().generate(&principal, code, &client)` | `POST /auth/mfa/recovery-codes` |
| Delete recovery codes | `mfa().clear(&principal, code, &client)`; `LAST_FACTOR` while only they answer a stored key | `DELETE /auth/mfa/recovery-codes` |
| Current state | `mfa().summary(&user, principal.method)`; `required` is `false` for Microsoft and OpenID Connect callers | `mfa` in `GET /auth/me` |

`access_tokens` is `None` unless the person chooses what happens to their access tokens (`AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE=false`, [Personal Access Tokens](#personal-access-tokens)).

The account's first factor, and every sign-in passkey, need the person to confirm it is them in the current session, within `AUTH_RECENT_SIGNIN_MINUTES`: `begin`, `confirm`, and both halves of a key registration answer `401 REAUTH_REQUIRED` without it. Ask for the password, run the OPAQUE sign-in's first round for the person's username and send the second, with its `serverProof`, to `POST /auth/opaque/confirm` (`authRoutes.opaqueConfirm`; without axum `opaque().confirm_finish(&principal, login, finalization, server_proof, &client)`), then retry. An account without a password confirms with a mailed code instead: `email change` to the address it has, then `confirm`. While the account has a security key, `begin` also needs a step-up (`401 STEP_UP_REQUIRED`: step up with the key, then retry).

A password change, an enrollment, a recovery, and an administrator's reset delete the account's sign-in passkeys; their answers carry `passkeysEnded` (`AccessLeft` in Rust), so tell the person to register them again. With email sign-in, the account's address gets a notice when an authenticator or key is added or removed. Removing the authenticator and both recovery code operations need a step-up and a fresh code in the request (or, with security keys on, a key's assertion: the `code` parameter takes anything that converts into `MfaProof`, and the routes take `{ "credential": ... }` instead of `{ "code": ... }`). While an account has a factor, changing the password, starting an address change, administrator writes, and vault writes answer `401 STEP_UP_REQUIRED` unless the session signed in with two factors or stepped up within `AUTH_RECENT_SIGNIN_MINUTES`: ask for a code, call step-up, and retry. An account whose role is in `AUTH_MFA_REQUIRED_ROLES` and has no factor yet (it registered, or signed in before MFA was turned on) gets `401 MFA_ENROLLMENT_REQUIRED` for those operations instead: send the person to enrollment (`begin` and `confirm` stay open to it), then retry. Administrator reads (`AdminService::list` and `get`) answer the same two codes to a session that does not meet the sign-in policy (a one-factor session of an administrator with a factor, or of a required role without one), but accept an `aal2` session of any age.

A password change, an administrator's change to the account (a reset, disabling it, a role change), and signing out the other sessions also delete the account's open challenges, so a first step that passed before cannot finish after.

Right after enrollment, generate recovery codes and ask the person to store them, and make sure the account has a confirmed email address: losing the authenticator and every recovery code locks the person out, unless `AUTH_MFA_ADMIN_RESET` lets an administrator clear their factors ([Know the Trade-Offs](#know-the-trade-offs)).

### Security Keys and Passkeys as Second Factors

With `AUTH_MFA_WEBAUTHN=true`, security keys and passkeys (WebAuthn) are a second factor beside the authenticator app, up to 10 per account. The browser binds every answer to the origin of the page, and the client binds it to the server it talks to ([The Server's Address](#the-servers-address)), so neither a look-alike page nor a dishonest server can use it.

1. Turn on the facade's `webauthn` feature (`rsauth = { ..., features = ["webauthn"] }`); it brings the verifier (`rsauth-webauthn`, on aws-lc-rs, which needs a C compiler to build, without OpenSSL). Without it, `build()` fails with `BuildError::MfaUnavailable` while keys are on.
2. Set `AUTH_MFA_WEBAUTHN=true`, `AUTH_WEBAUTHN_RP_ID` (your site's domain, for example `example.com`; keys work on it and its subdomains, and changing it later makes every key unusable), and `AUTH_WEBAUTHN_ORIGINS` (the exact origins the web app runs on, for example `https://app.example.com`; `http://localhost:4000` works for development). `AUTH_WEBAUTHN_RP_NAME` defaults to `AUTH_MFA_ISSUER`.
3. The `auth` migrations run with `rsauth::migrate`. With custom ports, also set `Ports::passkeys`.

A key is a primary factor like the authenticator app: recovery codes stay valid while either exists, `LAST_FACTOR` protects the last one of a required role, and a role in `AUTH_MFA_REQUIRED_ROLES` can enroll a key instead of an authenticator. Registering or removing a key signs out the other sessions; removing one needs a step-up and a fresh factor, renaming a step-up. Failed assertions count toward the same lockout as wrong codes. Turning `AUTH_MFA_WEBAUTHN` off again removes the routes, but accounts that hold keys still need their second step (fail closed): they finish it with the authenticator or a recovery code when they have one, and an account whose only factor is a key and that has no recovery codes is locked out until keys are turned back on. While keys are off, a stored key does not count as the factor that stays, so a required role cannot remove its authenticator (`LAST_FACTOR`).

Generate recovery codes right after the first key is registered (`mfa().generate(&principal, &assertion, &client)` with a fresh assertion, or `POST /auth/mfa/recovery-codes` with `{ "credential": ... }`) and ask the person to store them: they are the way back when the keys are lost or turned off.

| Operation | Method | Route (axum) |
| --- | --- | --- |
| Start registering a key | `mfa().register_options(&principal, passkey)`, returns `CreationOptions` (`passkey`: a sign-in passkey, see below) | `POST /auth/mfa/webauthn/register/begin` |
| Finish registering | `mfa().register(&principal, &attestation, label, passkey, access_tokens)`, returns `Passkey` | `POST /auth/mfa/webauthn/register/finish` (`201`) |
| Enroll a key through an enrollment challenge | `mfa().enroll_options(&challenge, &client)` and `mfa().enroll_key(&challenge, &attestation, label, &client, access_tokens)` | the same routes with `challenge` |
| Second step of sign-in | `mfa().sign_in_options(&challenge, &client)`, then `mfa().verify(&challenge, &assertion, &client)` | `POST /auth/mfa/webauthn/begin` and `/finish` |
| Step-up, or the fresh factor of a change | `mfa().step_up_options(&principal)`, then `mfa().step_up(&principal, &assertion, &client)` or the change with `&assertion` | `POST /auth/mfa/step-up/webauthn/begin` and `/finish`, or `credential` in the change's body |
| List, rename, remove | `mfa().passkeys(&principal)`, `mfa().rename(&principal, id, label)`, `mfa().remove_key(&principal, id, proof, &client, access_tokens)` | `GET /auth/mfa/webauthn`, `PATCH` and `DELETE /auth/mfa/webauthn/{id}` |

**From the browser.** The begin routes answer WebAuthn Level 3 options JSON and the finish routes read what `credential.toJSON()` returns, so no base64 handling is needed in browsers with the Level 3 helpers (use a small polyfill for older ones). Before each browser call, replace the challenge with the one made for your server. `post` is your fetch helper that sends JSON with the bearer token:

```ts
import {
  authRoutes,
  bindToServer,
  passkeyBodySchema,
  signInBodySchema,
  webauthnCreationBodySchema,
  webauthnRequestBodySchema,
} from "@rsauth/contracts";

// Register a key while signed in.
const creation = webauthnCreationBodySchema.parse(await post(authRoutes.webauthnRegisterBegin, {}));
const bound = async <T extends { challenge: string }>(options: T) => ({
  ...options,
  challenge: await bindToServer(server, options.challenge), // the server the requests go to
});
const created = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(await bound(creation.data)),
});
if (!(created instanceof PublicKeyCredential)) throw new Error("No key was registered.");
const key = passkeyBodySchema.parse(
  await post(authRoutes.webauthnRegisterFinish, { credential: created.toJSON(), label: "Laptop" })
);

// The second step of a sign-in that answered `202` with `mfa_required` and `webauthn` in `factors`.
const request = webauthnRequestBodySchema.parse(await post(authRoutes.webauthnBegin, { challenge }));
const asserted = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(await bound(request.data)),
});
if (!(asserted instanceof PublicKeyCredential)) throw new Error("No key answered.");
const session = signInBodySchema.parse(
  await post(authRoutes.webauthnFinish, { challenge, credential: asserted.toJSON() })
);
```

For a step-up or a change, POST to `authRoutes.webauthnStepUpBegin`, run `navigator.credentials.get` the same way, and send `{ credential }` to `authRoutes.webauthnStepUpFinish` or as the body of the change (for example `DELETE authRoutes.passkey(id)`). Each begin call opens one ceremony for 5 minutes; a newer begin of the same kind replaces it, and a finish without an open ceremony answers `INVALID_CODE`. When the options were extended with the vault's PRF inputs ("One touch for sign-in and unlock" above), send `splitCredential(credential).body` instead of `toJSON()`: a credential that carries PRF results answers `VALIDATION_ERROR`.

**Without axum.** Turn on the facade's `contracts` feature: it converts the core's options into the WebAuthn Level 3 JSON the browser expects (`WebAuthnCreationOptions::from(&options)`, `WebAuthnRequestOptions::from(&options)`, with the core's policy: `attestation: "none"`, `residentKey: "preferred"` (`"required"` for a sign-in passkey), the `credProps` extension, `userVerification: "preferred"`), and the browser's JSON back into core types with `Attestation::try_from(&credential)` and `Assertion::try_from(&credential)`. Those run the same shape checks as the axum routes (`type` is `public-key`, `id` equals `rawId`, no PRF results: `check_credential` and `check_prf`) and decode the base64url fields with their size limits, failing with `VALIDATION_ERROR` on the field. `PasskeyResponse::from(&key)` lists a key.

```rust,ignore
use rsauth::contracts::{
    PasskeyResponse, WebAuthnCreationOptions, WebAuthnRegisterRequest, WebAuthnRequestOptions,
    WebAuthnVerifyRequest,
};
use rsauth::{Assertion, Attestation};

let mfa = auth.mfa().expect("mfa on");
// Registration: answer the begin request with the options JSON.
let options = mfa.register_options(&principal, false).await?;
let json = serde_json::to_value(WebAuthnCreationOptions::from(&options))?;
// The finish request: `{ "credential": credential.toJSON(), "label": "..." }`.
let body: WebAuthnRegisterRequest = serde_json::from_slice(&request_body)?;
let response = Attestation::try_from(&body.credential)?;
let passkey = body.passkey.unwrap_or(false);
// The choice about access tokens, needed while people may choose (Personal Access Tokens).
let tokens = body.access_tokens.map(rsauth::AccessTokenChoice::from);
let key = mfa.register(&principal, &response, body.label.as_deref(), passkey, tokens).await?;
let listed = PasskeyResponse::from(&key);

// Second step of sign-in.
let options = mfa.sign_in_options(&challenge, &client).await?;
let json = serde_json::to_value(WebAuthnRequestOptions::from(&options))?;
let body: WebAuthnVerifyRequest = serde_json::from_slice(&request_body)?;
let assertion = Assertion::try_from(&body.credential)?;
let signed = mfa.verify(&body.challenge, &assertion, &client).await?;
```

Without the `contracts` feature, read the JSON yourself, call `rsauth::check_credential(kind, id, raw_id)` first, then `Attestation::decode` or `Assertion::decode` with the base64url text fields, and build the options JSON from `CreationOptions` and `RequestOptions` with `rsauth::base64url::encode` for the binary fields and the policy constants `CreationOptions::ATTESTATION`, `CreationOptions::CRED_PROPS`, `options.resident()`, `options.resident_key`, and `options.verification()`.

In tests, `rsauth::testing::FakeKeys` stands in for the verifier (it is what `Fakes::new().ports()` wires): `FakeKeys::attestation` and `FakeKeys::assertion` build responses for a challenge, and `RsAuthBuilder::webauthn_verifier` (feature `testing`) uses it against a real database.

### Passkey Sign-In

With `passkey` in `AUTH_METHODS`, a passkey that verifies the user signs in on its own, without a username, for a session with `methods` `{passkey}` at `aal2` (no second step) ([ADR-015](./adr/015-passkey-sign-in.md)). It needs the security keys above (`AUTH_MFA=true`, `AUTH_MFA_WEBAUTHN=true`); configuration names `AUTH_MFA_WEBAUTHN` otherwise. The `auth` migrations run with `rsauth::migrate`.

```sh
AUTH_METHODS=password,passkey
AUTH_MFA=true
AUTH_MFA_WEBAUTHN=true
```

1. **Register.** While signed in, register a key with `passkey: true` (`mfa().register_options(&principal, true)` and `mfa().register(&principal, &attestation, label, true, body.access_tokens.map(rsauth::AccessTokenChoice::from))`, or `{ "passkey": true }` in both register bodies). The options then require a discoverable credential and user verification. The key is also a second factor for password sign-in. Keys registered without the flag stay second factors; to sign in with one, remove it and register it again with the flag.
2. **Sign in.** `passkey().begin(&client)` (`POST /auth/passkey/begin`) returns a token and request options without `allowCredentials`; pass them to `navigator.credentials.get` with `mediation: "conditional"` for autofill. `passkey().finish(&token, &assertion, &client)` (`POST /auth/passkey/finish` with `{ token, credential }`) answers like a sign-in, or `401 PASSKEY_REJECTED`. A ceremony lasts 5 minutes and is used once.

```ts
import { authRoutes, bindToServer, passkeyBeginBodySchema, signInBodySchema } from "@rsauth/contracts";

const begin = passkeyBeginBodySchema.parse(await post(authRoutes.passkeyBegin, {}));
const asserted = await navigator.credentials.get({
  mediation: "conditional",
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON({
    ...begin.data.options,
    challenge: await bindToServer(server, begin.data.options.challenge),
  }),
});
if (!(asserted instanceof PublicKeyCredential)) throw new Error("No passkey answered.");
const session = signInBodySchema.parse(
  await post(authRoutes.passkeyFinish, { token: begin.data.token, credential: asserted.toJSON() })
);
```

**Without axum** (facade features `contracts` and `webauthn`): rate limit both calls with `auth.limiter().check` first, as for every public operation.

```rust,ignore
use rsauth::contracts::{PasskeyBeginResponse, PasskeyFinishRequest};
use rsauth::Assertion;

let passkey = auth.passkey().expect("passkey sign-in on");
// POST begin: answer with the token and the options JSON.
let start = passkey.begin(&client).await?;
let json = serde_json::to_value(PasskeyBeginResponse::from(&start))?;
// POST finish: `{ "token": ..., "credential": credential.toJSON() }`.
let body: PasskeyFinishRequest = serde_json::from_slice(&request_body)?;
let assertion = Assertion::try_from(&body.credential)?;
let signed = passkey.finish(&body.token, &assertion, &client).await?;
// `signed.token` is a session token like a password sign-in's.
```

Every failure answers `PASSKEY_REJECTED` (never `MFA_LOCKED`) and counts against the client IP. Only an assertion whose signature verifies but that breaks a rule (user verification, the user handle, a counter that does not rise, a changed backup eligibility) also counts toward the account's second-step lockout; a forged signature or an unknown credential does not, and the lockout never refuses a passkey that passes. Registration requires user verification from the authenticator's signed flags, but "resident key required" rests on the browser's unsigned `credProps.rk` report (a missing report passes), so a key that is not discoverable can be registered and then is never offered for sign-in; it stays a second factor. A disabled account is refused with `FORBIDDEN`, a pending one signs in pending. The vault's PRF results are refused here as everywhere: a client that adds `extensions.prf.eval` to the options must send `splitCredential(credential).body`. `auth.service().purge()` deletes expired ceremonies.

### Know the Trade-Offs

- **Enrollment-required sign-in trusts the first factor once.** For a role in `AUTH_MFA_REQUIRED_ROLES`, the first sign-in after MFA is on answers an enrollment challenge to whoever knows the password. Someone who stole the password before the owner enrolled can enroll their own authenticator first. Have those accounts enroll soon after you turn MFA on, and watch `rsauth.mfa.enrolled`.
- **The first enrollment trusts the password.** An account without a factor enrolls after the password (or a mailed code) was confirmed in the session; script injected into the web app can act in that window. Keep the window short and the web app free of injection.
- **Anyone with a session can hold the second step locked.** Wrong step-up codes count toward the account's lockout like wrong sign-in codes, so whoever holds any session of the account (or knows its password, and so gets challenges) can keep the owner's second step locked, each lock longer than the one before. The owner cannot step up while it lasts, so an administrator's password reset (which revokes every session and challenge of the account) is the way out; the last lock then runs out.
- **Administrator reset is opt-in.** With `AUTH_MFA_ADMIN_RESET=true`, an administrator with step-up clears another account's second factors (`mfa().reset(&actor, id)`, `DELETE /admin/users/{id}/mfa` with `authRoutes.resetUserMfa(id)`, `204`): its authenticator, keys and passkeys, recovery codes, and open challenges go, every session of the account is revoked, and the server logs `rsauth.mfa.admin-reset` with both account ids. Vault slots stay. Off (the default), recovery codes are the only way back for a person who loses every factor. Confirm who is asking before a reset: afterwards the account is only as strong as its password.

### Rotate the MFA Key

1. Note the id of the current key, which every stored secret names: `SELECT DISTINCT encode(substring(secret FROM 2 FOR 8), 'hex') FROM auth.totp_factors`. Then move the current value to `AUTH_MFA_KEY_PREVIOUS` and set a new `AUTH_MFA_KEY`, on every instance. New secrets and recovery codes use the new key; the previous one still opens secrets and verifies recovery codes.
2. Each authenticator secret is sealed again under the new key the next time it accepts a code. Keep the previous key until every secret has been: this query counts the authenticators that still need it (replace the id with the one from step 1): `SELECT count(*) FROM auth.totp_factors WHERE confirmed_at IS NOT NULL AND substring(secret FROM 2 FOR 8) = decode('0011223344556677', 'hex')`. Unconfirmed secrets expire within a day.
3. Recovery codes are not hashed again on use: codes generated before the rotation (`SELECT count(*) FROM auth.recovery_codes WHERE used_at IS NULL AND created_at < '2026-12-01 00:00:00Z'`) stop working once the previous key is gone. Ask those people to generate new ones first.
4. Then remove `AUTH_MFA_KEY_PREVIOUS`. If it was removed too early, the affected people's codes answer `500` and the server logs `rsauth.mfa.secret-key-unknown` with their `user_id` (each stored secret names the key that sealed it); such a request does not count as a wrong code. Put the previous key back and they sign in again at once.

### Web Clients

`POST /auth/opaque/login/finish` and `POST /auth/email/verify` answer `202` with `{ status, challenge, factors, expiresAt }` while a second step is due; parse it with `mfaChallengeBodySchema` (or tell the two answers apart with `isMfaChallenge(body.data)`) and keep the challenge in memory only. For `mfa_required`, POST `{ challenge, code }` to `authRoutes.mfaVerify`; for `mfa_enrollment_required`, POST `{ challenge }` to `authRoutes.totpBegin`, show the `uri` as a QR code, then POST `{ challenge, code }` to `authRoutes.totpConfirm`. Both answer like a sign-in (`signInBodySchema`). Handle `INVALID_CODE` (a wrong code or a spent challenge: start over after the challenge expires), `MFA_LOCKED` (`retryAfterSecs`), `STEP_UP_REQUIRED`, and `MFA_ENROLLMENT_REQUIRED` (send the person to enrollment).

### Clean Up and Test

`auth.service().purge()` also deletes expired challenges and unconfirmed authenticators older than a day. With the `testing` feature, `Fakes::new()` wires an in-memory MFA store and a deterministic cipher, and `fakes.tokens` implements `MfaCrypto` with real HMAC-SHA1, so tests compute current codes from the secret `begin` returns (or use `rsauth::ports::MfaCipher` against a real database).

## 16. OPAQUE Password Authentication

Password sign-in is OPAQUE (RFC 9807, [ADR-011](./adr/011-opaque-password-authentication.md)); no request ever carries the password. The password never leaves the client: the client proves it through an oblivious PRF and a key exchange, and the server stores a record it cannot open. Sign-in, registration, and a password change each take two round trips (`start`, then `finish`), and everything else (sessions, lockouts, rate limits, roles, two-factor authentication) stays as it is.

### Set It Up

The facade's `password` feature (with `opaque`) is a default feature; the workspace line of [step 1](#1-add-the-rust-dependency) turns the defaults off, so name it there. Password sign-in (the default `AUTH_METHODS`) needs one more variable:

```sh
AUTH_OPAQUE_KEY=opaque-v1:...  # cargo run -p rsauth --example opaque-setup
```

Without it, a server with password sign-in on does not start (`build()` fails with `rsauth.opaque.setup-missing`). Administrators invite and enroll instead of choosing passwords (see below); unlock clears a lockout.

`AUTH_OPAQUE_KEY` holds the OPRF seed, the server's private key, and the public key of fake records (128 bytes, base64url), after the name of the suite it is for and a colon: `opaque-v1:...`. A value without the suite is refused, and one of another suite stops the server at startup (`rsauth.opaque.suite-mismatch`), so a later suite never reads this one's setup. Generate it once with the example above or `rsauth::opaque::generate_setup()` (both write the prefix), or with `npx @serenity-kit/opaque create-server-setup` and `opaque-v1:` in front, keep it in the secret store, give every instance the same value, and back it up: every OPAQUE record depends on it, and replacing it outright makes every OPAQUE password fail; to replace it, see [Rotate the Setup](#rotate-the-setup). The `auth` migrations run with `rsauth::migrate`. With custom ports, also set `Ports::opaque_records`.

### Browsers

Use [`@serenity-kit/opaque`](https://github.com/serenity-kit/opaque) 1.x with its **defaults**: no custom identifiers, and the default `keyStretching` (`"memory-constrained"`: Argon2id with `t = 3`, `m = 64 MiB`, `p = 4`). These match RSAuth's suite exactly (ristretto255, 3DH, SHA-512; base64url messages), and a test opens a record the package made. Other key stretching settings or identifiers make records the server cannot open. The server never sees the password, so check a new one in the client before registering: `newPasswordSchema(passwordMinLength)` in `@rsauth/contracts`, with the `passwordMinLength` that `GET /auth/setup` answers. It asks for that many characters, never fewer than 8, and at most 256 UTF-8 bytes.

Also refuse known passwords, with a list that ships with the application, so that no password or hash of one goes to another service. A changed client can still register a shorter or known password: under OPAQUE the server cannot check it.

```ts
import * as opaque from "@serenity-kit/opaque";
import { authRoutes, bindToServer, opaqueLoginStartBodySchema } from "@rsauth/contracts";

await opaque.ready;
const post = (route: string, body: unknown) =>
  fetch(`/api${route}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

// Sign in.
const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
const started = opaqueLoginStartBodySchema.parse(
  await (await post(authRoutes.opaqueLoginStart, { username, credentialRequest: startLoginRequest })).json()
);
const login = opaque.client.finishLogin({
  clientLoginState,
  loginResponse: started.data.credentialResponse,
  password,
});
if (!login) throw new Error("Invalid username or password."); // wrong password: stop here
const response = await post(authRoutes.opaqueLoginFinish, {
  login: started.data.login,
  credentialFinalization: login.finishLoginRequest,
  serverProof: await bindToServer(server, login.sessionKey), // the server the requests go to
});
// 200: signInBodySchema; 202: a second step (mfaChallengeBodySchema, step 15).
```

**Device tokens.** An account keeps 20 of them (`MAX_DEVICES`); remembering another drops the one used longest ago. The finish answers `data.device` when the start sent no device token of this account (`200` and `202` alike). Keep it in the browser's storage for this username, also after signing out, and send it as `device` with every later `opaqueLoginStart` and `opaquePasswordStart`:

```ts
const device = localStorage.getItem(`device:${username.toLowerCase()}`) ?? undefined;
// body of opaqueLoginStart: { username, credentialRequest: startLoginRequest, device }
if (data.device) localStorage.setItem(`device:${username.toLowerCase()}`, data.device);
```

Attempts with a known token have their own lockout, so a stranger who keeps guessing cannot lock this device out. A new password makes the tokens void, except the one sent with `opaquePasswordStart`; the next sign-in answers a new one. Without axum, pass it with `ClientInfo::with_device` and keep `OpaqueSignIn::device` on the client.

After 100 wrong passwords in a row, only a device with a known token can try the password. A new device gets `INVALID_CREDENTIALS` even for the right one, so say so beside that error: use a device you have signed in on, reset the password by mail, or ask an administrator. A password change from such a device answers `VALIDATION_ERROR` on `current` with a message that says this. A sign-in on a known device, a new password, a reset, and an unlock start the count again. Keeping the device token is what lets an owner in while somebody else is guessing.

**A locked-out administrator.** Whoever can reach the database unlocks an account and its devices with:

```sql
SELECT auth.unlock_account(id) FROM auth.users WHERE lower(username) = lower('root');
```

`finishLogin` returns `undefined` for a wrong password, and for an unknown username (the server answers those with a fake record). The start already counted as a failed attempt, so a client that stops there loses nothing; the account locks after `AUTH_LOCKOUT_THRESHOLD` starts that are not proven, as with wrong passwords. A finish answers `401 INVALID_CREDENTIALS` for a wrong finalization or a `login` token that expired (after about a minute) or was used.

Registration is the same shape: `opaque.client.startRegistration({ password })`, `POST authRoutes.opaqueRegisterStart` with `{ username, registrationRequest }`, `opaque.client.finishRegistration({ clientRegistrationState, registrationResponse, password })`, then `POST authRoutes.opaqueRegisterFinish` with `{ registration, displayName, setupToken?, registrationRecord }` (`201`, a session; the first account needs the setup token, later ones open registration). A taken username shows at the finish (`409 USERNAME_TAKEN`).

A password change runs a login and a registration at once: `POST authRoutes.opaquePasswordStart` with `{ credentialRequest, registrationRequest }` (from `startLogin` with the current password and `startRegistration` with the new one), then `finishLogin` and `finishRegistration` on the answer's `credentialResponse` and `registrationResponse`, then `POST authRoutes.opaquePasswordFinish` with `{ change, credentialFinalization, serverProof, registrationRecord }` (`serverProof` from `finishLogin`'s `sessionKey`) (`204`; the other sessions end). A wrong current password fails as `400 VALIDATION_ERROR` on `current` and counts toward the lockout; an account without an OPAQUE record (an invited account that has not enrolled) fails at the start with the same error, before anything counts; with a second factor, the change needs a recent step-up (`STEP_UP_REQUIRED`).

`exportKey` from `finishLogin` and `finishRegistration` is a 64-byte key that only this password and this server's record give back. It can unlock the vault ([Unlock With the Sign-In Password](#unlock-with-the-sign-in-password)); never send it to the server. After a password change, rewrap the vault's password slot with the new one right away.

### Invitations and Password Resets

The person chooses their password on their own device. `POST authRoutes.inviteUser` with `{ username, displayName, role }` creates an account without a credential (`201`). `POST authRoutes.enrollUser(id)` resets an account (`200`): the old OPAQUE record and any earlier enrollment go, the account unlocks, and its sessions, access tokens, open MFA challenges, and sign-in passkeys end. If removing sign-in passkeys would clear all enrolled MFA, the reset returns `403 FORBIDDEN`. Administrator MFA reset is a separate, opt-in action. Both invitation and enrollment require the administrator role and the configured step-up policy and return `enrollmentBodySchema`, including `user`, `enrollment`, and `expiresAt`. The single-use enrollment is valid for `AUTH_OPAQUE_ENROLL_HOURS` (72 by default). A new one replaces an older one. Before issuing one for recovery, verify who is asking through the operator's trusted process and deliver it on a trusted channel.

Show the token once, as a link the administrator hands over on a channel they trust, with the token in the fragment so it never reaches a server log or a `Referer` header: `https://app.example/enroll#<enrollment>`. Do not store it, log it, or put it in a query string. The enrollment page reads `location.hash`, clears it with `history.replaceState`, and registers the person's password:

```ts
import { authRoutes, opaqueEnrollStartBodySchema, passwordSetBodySchema } from "@rsauth/contracts";

const enrollment = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
const started = opaqueEnrollStartBodySchema.parse(
  await (await post(authRoutes.opaqueEnrollStart, { enrollment, registrationRequest })).json()
);
// started.data.username: show it, so the person knows which account they set a password for.
const { registrationRecord } = opaque.client.finishRegistration({
  clientRegistrationState,
  registrationResponse: started.data.registrationResponse,
  password,
});
const finished = await post(authRoutes.opaqueEnrollFinish, {
  registration: started.data.registration,
  registrationRecord,
});
// After handling errors, HTTP 200 carries the effects of setting the password.
const { data: effects } = passwordSetBodySchema.parse(await finished.json());
// Show the effects and sign in with OPAQUE as above.
```

Use `enrollPassword` to run the same browser calls through the shared client helper. An unknown, expired, spent, or replaced token answers `400 VALIDATION_ERROR` on `enrollment`. The finish spends it atomically, so a client still holding the token can restart enrollment after an interrupted start. Both routes are rate limited like registration.

### Rust Clients and Calls Without axum

Rust clients (native apps, tools, tests) use `rsauth::opaque::{Registration, Login}`, the same suite on the same wire format (feature `opaque`):

```rust,ignore
use rsauth::base64url::{decode, encode};
use rsauth::opaque::{ClientError, Login};

let (login, request) = Login::start(password)?;
// POST /auth/opaque/login/start { username, credentialRequest: encode(&request) }
let finished = match login.finish(password, &decode(&credential_response).ok_or("base64url")?) {
    Ok(finished) => finished,
    Err(ClientError::Rejected) => return Err("Invalid username or password.".into()),
    Err(error) => return Err(error.into()),
};
// let proof = rsauth::bind_to_server(server, &encode(&finished.session_key))?; // facade feature `crypto`
// POST /auth/opaque/login/finish { login, credentialFinalization: encode(&finished.finalization), serverProof: proof }
```

On the server without axum, `auth.opaque()` is `Some` while password sign-in is on; `rsauth::contracts::opaque::decode(field, value)` reads a message with the field's name in its error, and the `From` conversions build the answers:

```rust,ignore
let opaque = auth.opaque().expect("password sign-in on");
auth.limiter().check(client.ip())?;
let step = opaque.login_start(&body.username, &decode("credentialRequest", &body.credential_request)?, &client).await?;
// answer { "data": OpaqueLoginStartResponse::from(&step) }
let signed = opaque.login_finish(&body.login, &decode("credentialFinalization", &body.credential_finalization)?, &body.server_proof, &client).await?;
// signed.outcome: SignIn::Session, or a second step while AUTH_MFA is on (step 15);
// signed.rekey: answer it as `rekey` while the record uses the previous setup
```

The core has no rate limit on `register_start` and `enroll_start` (they prove nothing, so no failure counts): call `auth.limiter().check(client.ip())?` (or your own limit) before them, as before `login_start`. Administrators call `auth.admin().invite(&actor, Invitee::new(username, display_name, role)?)` and `auth.admin().enroll(&actor, id)`; answer the `Enrollment` they return as `EnrollmentResponse` (`user`, `enrollment` from `token.expose()`, `expiresAt`), and never log it.

`auth.service().purge()` also deletes expired OPAQUE states and expired enrollments; run it on a schedule as for sessions. With the `testing` feature, `Fakes::new().ports()` wires `FakeOpaque`, a transparent stand-in (`FakeOpaque::request()`, `upload(password)`, `finalization(password)`); set `ports.opaque` to `rsauth::opaque::Server::new()` to run the real protocol in tests.

### Rotate the Setup

One previous setup can stay readable while records move to a new one ([ADR-017](./adr/017-opaque-setup-rotation.md)). Each record keeps the public key of the setup it was made under: a record under the current setup gets the current setup's answer, one under `AUTH_OPAQUE_KEY_PREVIOUS` gets the previous setup's answer, and an unknown username or a record under any other setup gets the fake record of the current setup. The answers look alike either way.

1. Generate a new setup (`cargo run -p rsauth --example opaque-setup`).
2. On every instance at once, move the current value of `AUTH_OPAQUE_KEY` to `AUTH_OPAQUE_KEY_PREVIOUS` and set the new one as `AUTH_OPAQUE_KEY`. The server refuses to start while the previous setup is unreadable, names another suite, equals the current one, or is set while password sign-in is off.
3. Watch `GET authRoutes.opaqueRecords` (`auth.admin().opaque_records(&actor)`, administrators, a recent step-up while `AUTH_MFA` is on): `{ current, previous }` counts the records under each setup (`previous` is absent without a previous setup). `previous` falls as people sign in.
4. Remove `AUTH_OPAQUE_KEY_PREVIOUS` once `previous` reaches `0`, or when the remaining accounts may recover their passwords. Their records then get the fake answer (logged as `rsauth.opaque.setup-changed`) and need a recovery by email or an administrator's enrollment.

After a rotation after a suspected leak of the setup, keep step 3 short: until a record moves, a holder of the old setup and of the record table can still attack it offline.

A sign-in whose record uses the previous setup answers as usual, plus a `rekey` token (`signInBodySchema` and `mfaChallengeBodySchema` both carry it as `data.rekey`; with a second step it is the same token, usable once the step finishes). The client then registers the same password again, with the new session, before it forgets the password. Nothing counts toward the lockout (the sign-in proved the password), and the other sessions stay. The token is single use, belongs to that sign-in's account and session (or a later one of the same account), and expires after `AUTH_RECENT_SIGNIN_MINUTES`:

```ts
import { authRoutes, opaqueRegisterStartBodySchema } from "@rsauth/contracts";

// `signedIn` is the parsed sign-in body; `session` its token; `password` still in memory.
if (signedIn.data.rekey) {
  const authorized = (route: string, body: unknown) =>
    fetch(`/api${route}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session}` },
      body: JSON.stringify(body),
    });
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
  const started = opaqueRegisterStartBodySchema.parse(
    await (await authorized(authRoutes.opaqueRekeyStart, { rekey: signedIn.data.rekey, registrationRequest })).json()
  );
  const { registrationRecord, exportKey } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: started.data.registrationResponse,
    password,
  });
  await authorized(authRoutes.opaqueRekeyFinish, { registration: started.data.registration, registrationRecord });
  // 204: the record uses the current setup. Rewrap a vault password slot with `exportKey` now.
}
```

Rust clients read `SignInResponse::rekey` (or `MfaChallengeResponse::rekey`) and run `rsauth::opaque::Registration::again(password)` and `finish` the same way. `again` applies no password policy, so a raised minimum never keeps a person on the old setup. In a browser, do not call `newPasswordSchema` before a rekey. The new record's `Registered::export_key` replaces the old export key. The export key changes with the setup, so a vault password slot must be rewrapped in the same step ([Unlock With the Sign-In Password](#unlock-with-the-sign-in-password)); without it, the slot reads `stale: true`. A client that ignores `rekey` keeps working until the previous setup goes.

A start fails with `400 VALIDATION_ERROR` on `rekey` for an unknown, expired, or spent token, one from another account or an older session, or a record already on the current setup; a finish fails the same way when the record changed meanwhile (a password change, an enrollment). A password change of a record under the previous setup works too and puts the new record under the current setup. Without axum, call `auth.opaque().rekey_start(&principal, &rekey, &request)` and `rekey_finish(&principal, &registration, &record)` behind your session check, and answer `OpaqueSignIn::rekey` (`token.expose()`) beside the sign-in.

## 17. Upgrade

1. Bump the `rev` or `tag` of `rsauth` in `Cargo.toml` and of `@rsauth/contracts` in `package.json` together, in one commit.
2. Read the "Upgrade Notes" of every release in between in [CHANGELOG.md](../CHANGELOG.md), which also spells out deploy and rollback; before `1.0`, a minor release may break and lists the exact steps.
3. Run the migrate step: new auth migrations apply automatically. Until 1.0.0 there is no backward compatibility: a release may squash or change migrations, and its upgrade notes say when the `auth` schema must be recreated.
4. Run the full test suite, including the database tests.

## Checklist

This list covers the adoption. Once it runs, and again when its sign-in, tokens, or streams change, check the result with the [integration review](./integration-review.md) and `scripts/check-integration.sh`.

- [ ] `rsauth` from git, pinned by `rev` or `tag`, with only the needed features (`axum` only for axum applications); one copy of `sqlx` (and of `axum` and `utoipa`) in `cargo tree -d`.
- [ ] Migrate step runs `rsauth::migrate` before the application's migrations, in deployments and in database tests.
- [ ] The pool that serves requests has an acquire timeout of at most 5 seconds and a `statement_timeout`, both well below the deadline of a request.
- [ ] Application tables use only the database contract (step 3) and never read or write other `auth` tables.
- [ ] Each use of an application's own lasting credential checks `User::admits`.
- [ ] `AUTH_ENCRYPTION_KEY` from the secret store, the same on every instance and backed up apart from the database; nothing reads `auth.users.display_name` in SQL; secrets the server must read are sealed with `rsauth::sealer`.
- [ ] `AUTH_*` variables documented; `AUTH_METHODS` lists only the sign-in methods the deployment uses; `AUTH_SETUP_TOKEN` set when several instances run; proxies listed in `AUTH_TRUSTED_PROXIES`.
- [ ] With security keys, passkeys, Microsoft, or ID token sign-in (OpenID Connect, Google, Apple, Okta, Auth0): a C compiler in the build image (aws-lc-rs). With Microsoft or ID token sign-in: one rustls provider installed at startup if the application builds rustls configurations without `builder_with_provider`.
- [ ] The reverse proxy offers `X25519MLKEM768` (Caddy 2.10 or later, nginx with OpenSSL 3.5 or later); the Postgres connection uses `tls-rustls-aws-lc-rs` where TLS is on.
- [ ] With Microsoft sign-in: a single-tenant registration with v2 access tokens and the API scope; "Assignment required" or `AUTH_MICROSOFT_NEW_ACCOUNTS=pending` decides who gets in; outbound HTTPS to the sign-in host; the web app handles `pending` and `ACCOUNT_PENDING`.
- [ ] With email sign-in: a `Mailer` that sends real mail (never the example's `LogMailer`, never `AUTH_SMTP_LOG` outside development), either the `smtp` feature with `AUTH_SMTP_URL` over TLS or STARTTLS, `AUTH_SMTP_FROM`, and `AUTH_SMTP_CHECK=true`, or your own; a random `AUTH_EMAIL_SECRET` from the secret store, the same on every instance; the web app handles `REAUTH_REQUIRED` on address changes; `AUTH_EMAIL_LINK_URL` pointing at a page that redeems the token only when a button is pressed, with `Referrer-Policy: no-referrer`; the sign-in screen says the same thing for every address.
- [ ] With password recovery (`AUTH_PASSWORD_RECOVERY_URL`): OPAQUE on, a recovery page that reads the token from the fragment, removes it from the address bar, and registers the new password with the enrollment; a way back for vault users (a recovery key or another slot).
- [ ] With OpenID Connect sign-in: a public client with PKCE `S256` and an asymmetric ID token algorithm; `AUTH_OIDC_ISSUER` exactly as the provider states it; outbound HTTPS to the provider; the web app checks `state` and `iss`, sends the random value of the nonce with the ID token, and handles `pending` and `ACCOUNT_PENDING`.
- [ ] With personal access tokens (`AUTH_ACCESS_TOKENS=true`): service routes use `auth.guard().scope(...)` (or `AccessTokenService::verify`), browser routes a guard without a scope, and the application checks project access itself. The screens for second factors say that a change ends the tokens, or ask when `GET /auth/setup` answers `accessTokenChoice`.
- [ ] Encryption ([ADR-029](./adr/029-server-vault-slot.md)): clients make the vault and the sharing key at the first sign-in without a question, keep a `Memory` per server address and typed username (for a sign-in without one, a name of the device for each account), and ask `standing` before they send anything; nothing asks or warns while the server can open the account; with end-to-end encryption they urge two slots of different kinds; the application's server refuses plaintext and other key ids (`admit`), opens accounts only through `open_for` with a fixed reason, and deletes content kept outside cascading tables after a start over (`started_over`); `AUTH_ENCRYPTION_KEY` is backed up apart from the database; `VAULT_CONFLICT`, `VAULT_CLOSED`, `SERVER_KEY_LOST`, `PROOF_INVALID`, and `REAUTH_REQUIRED` are handled; removing a slot is not treated as revoking it (rotate instead).
- [ ] With two-factor authentication (`AUTH_MFA=true`): a random `AUTH_MFA_KEY` from the secret store, the same on every instance and backed up; sign-in code handles the `SignIn` outcome (or the `202` answer); the web app handles `MFA_LOCKED`, `STEP_UP_REQUIRED`, `LAST_FACTOR`, and `LAST_SIGN_IN`, and urges people to keep their recovery codes.
- [ ] With password sign-in (OPAQUE only): the facade's `password` feature (default); `AUTH_OPAQUE_KEY` from the secret store, the same on every instance and backed up; browsers on `@serenity-kit/opaque` with its default key stretching and no custom identifiers; the client checks the password policy (`newPasswordSchema` with `passwordMinLength`) and refuses known passwords; invitation and reset links carry the enrollment token in the fragment and are never logged; without axum, `register_start` and `enroll_start` run behind a rate limit. Clients act on `rekey` after a sign-in (register the same password again and rewrap a vault password slot), so a setup rotation moves records without lockouts.
- [ ] With security keys (`AUTH_MFA_WEBAUTHN=true`): the facade's `webauthn` feature; `AUTH_WEBAUTHN_RP_ID` set to the domain you will keep and `AUTH_WEBAUTHN_ORIGINS` to the web app's exact origins; the web app offers `webauthn` when the challenge lists it and sends `credential.toJSON()` back.
- [ ] Without axum: every protected request goes through `bearer` and `verify`; the public operations run `auth.limiter().check` first; a request with a body is verified again after the body has arrived; the client address comes from `client_ip` with the connection's own peer address; errors answer with `status()`, `public_message()`, `code()`, and the `WWW-Authenticate` and `Retry-After` headers; every answer carries `RESPONSE_HEADERS`.
- [ ] With axum: `auth.router()` merged into the API router and its OpenAPI document; `auth.guard()` in front of every other protected route, with larger body limits outside it; routes behind `.stream()` check the token again after the body ([requests held open](#requests-held-open)); the server has a request deadline; served with `into_make_service_with_connect_info`.
- [ ] `AUTH_PUBLIC_URL` is the address clients use, and every client makes its sign-in for the address it sends to ([The Server's Address](#the-servers-address)).
- [ ] One adapter module maps `AuthError` and the caller (`Principal` or `AuthUser`) into the application's own types.
- [ ] Expired sessions and stale failure records purged periodically (`auth.service().purge()`).
- [ ] `argon2` and `blake2` compiled with `opt-level = 3` in the application's `[profile.dev]` (step 9).
- [ ] Web app installs `@rsauth/contracts` at the same ref, compiles its sources, and parses responses with its schemas.
