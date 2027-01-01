# Reference

What RSAuth covers in detail, a compiled first integration on any framework and on axum, the HTTP routes of the axum adapter, the configuration variables, and the example server. The [integration guide](./integration.md) walks through each step at length, and the [design](./design/rsauth.md) holds the rules behind them.

## What It Covers

- Sign-in methods chosen at build time, one Cargo feature each (`password`, `email`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `passkey`, `forward`; only `password` and `email` are on by default), and at startup among those (`AUTH_METHODS`). A method left out of the build has no code in the binary; one that is off has no routes, no service, and no token checks.
- Microsoft Entra ID sign-in: the access token a web app gets with MSAL is checked on every request (RS256 with the tenant's published keys, issuer, tenant, audience, scope, lifetime). The first sign-in of a person creates a pending account that the application or an administrator approves.
- OpenID Connect sign-in with any standards-compliant provider (Authelia and others), configured by issuer URL: the web app runs the code flow with PKCE and exchanges the ID token once for an RSAuth session. Accounts are linked by issuer and subject, pending until approved like Microsoft ones.
- Google sign-in (`google`): the web app (Google Identity Services) or mobile app (Credential Manager, Google Sign-In) exchanges a Google ID token once for an RSAuth session, checked like an OpenID Connect token with Google's issuer, keys, and RS256 fixed. It can run next to `oidc`.
- Sign in with Apple (`apple`): apps on Apple platforms (`AuthenticationServices`) or the web (Sign in with Apple JS) exchange an Apple identity token once for an RSAuth session, checked the same way with Apple's issuer and RS256 fixed.
- Okta sign-in (`okta`) and Auth0 sign-in (`auth0`): the web or mobile app signs the person in with Okta or Auth0 (authorization code flow with PKCE) and exchanges the ID token once for an RSAuth session, checked like an OpenID Connect token with RS256 fixed. They can run next to `oidc` and next to each other.
- Provider sign-in never contacts a provider (Microsoft, an OpenID Connect provider, Google, Apple, Okta, Auth0) unless its feature is built and its method is in `AUTH_METHODS`, and even then nothing is fetched before the first token.
- Passwordless email sign-in: one mail holds a one-time code and a link, either of which signs in once. The mail goes through a `Mailer`: the application's own, or the built-in SMTP mailer of the opt-in `smtp` feature (`rsauth::smtp`, configured with `AUTH_SMTP_*`; see [ADR-013](./adr/013-smtp-mailer.md)).
- Password recovery by email (`AUTH_PASSWORD_RECOVERY_URL`, with `password` and `email` enabled): redeem a mailed code or link for an OPAQUE enrollment through `POST /auth/password/forgot` and `/auth/password/reset`. See the [account recovery contract](./account-recovery.md).
- An end-to-end encryption key vault for every account: clients wrap a data key they made into slots (passphrase, recovery key, security key, password) and the server stores only opaque wraps; a `server` slot, the default, lets the server keep a copy and open the account, and each person can turn on "Enable End-to-End Encryption"; applications encrypt their own records, with the client side in `rsauth::vault` (feature `vault`). See [ADR-007](./adr/007-e2ee-vault.md) and [ADR-029](./adr/029-server-vault-slot.md).
- Username and password sign-in over OPAQUE, the only password protocol: the server never sees the password and stores no password hash; the server side and a Rust client are in `rsauth::opaque` (feature `opaque`, which the default `password` feature turns on), and browsers use `@serenity-kit/opaque`. See [ADR-011](./adr/011-opaque-password-authentication.md).
- Opaque bearer session tokens, stored only as SHA-256 hashes, so they are revocable immediately and need no signing keys.
- Optional personal access tokens for service clients (`AUTH_ACCESS_TOKENS=true`, off by default): shown once, stored as SHA-256 hashes, with `read` and `write` scopes and a fixed expiry; the application's service routes admit them with `auth.guard().scope(...)`, and sessions never pass those routes. See [ADR-022](./adr/022-personal-access-tokens.md).
- First-run setup: the first account becomes an administrator and needs a setup token.
- Roles for authorization: `administrator`, `manager`, `user`.
- Account administration: invite (the account sets its own password with a single-use enrollment token), disable, reset password (a fresh enrollment token), change role, unlock, delete. An administrator who can sign in always remains: one who was only invited counts once they have a password.
- Session management: list your own sessions, revoke one, revoke all others.
- Brute-force protection: temporary account lockout with device tokens so that known devices stay in, per-IP failure limits, and rate limits on the public routes, with trusted-proxy handling.
- Postgres storage (PostgreSQL 16 or later) in its own schema, `auth`, with its own migration history and a schema check at startup.
- Two-factor authentication (`AUTH_MFA`): TOTP, recovery codes, security keys and passkeys as a second factor (`AUTH_MFA_WEBAUTHN`), and step-up for sensitive operations. See [ADR-008](./adr/008-two-factor-authentication.md) and [ADR-009](./adr/009-security-keys.md).
- Usernameless passkey sign-in (the opt-in `passkey` feature and method). See [ADR-015](./adr/015-passkey-sign-in.md).
- Forward-auth sign-in for the web app behind a trusted reverse proxy such as Authelia (the opt-in `forward` feature and method): the user the proxy asserts in `Remote-User` is exchanged once for a session, only from a peer in `AUTH_FORWARD_PROXIES`. See [ADR-021](./adr/021-forward-auth.md).

## Quick Integration

The [integration guide](./integration.md) walks through every step: dependency, migrate order, `auth.users` references, configuration, calling the services, the optional axum adapter, error mapping, tests, and the web client. In short, pin a release tag (or a `rev` before the first tag):

```toml
[dependencies]
rsauth = { git = "https://github.com/atb00ker/rsauth", rev = "<commit>" } # tag once released
```

### On Any Framework

The default features give the services and Postgres storage, with no HTTP crate. Run the auth migrations before your own, build the library from your pool and configuration, and call its services from your handlers. `bearer` and `client_ip` read the request the same way the axum adapter does (these examples are compiled as tests of the `rsauth` crate, so they stay in step with the API):

```rust
use std::collections::HashMap;
use std::net::IpAddr;

use rsauth::{
    AuthConfig, AuthError, ClientInfo, OpaqueSignIn, OpaqueStep, Principal, Role, RsAuth, bearer,
    client_ip,
};

async fn start(pool: sqlx::PgPool) -> Result<RsAuth, Box<dyn std::error::Error>> {
    // In your migrate step: the `auth` schema first, then your own migrations.
    rsauth::migrate(&pool).await?;

    let env: HashMap<String, String> = std::env::vars().collect();
    let auth = RsAuth::builder()
        .pool(pool)
        .config(AuthConfig::parse(&env)?) // or AuthConfig::builder()
        .build() // checks the `auth` schema, wires the crypto and Postgres adapters
        .await?;
    Ok(auth)
}

/// The caller's client. `peer` is the connection's own address; `forwarded_for` holds every
/// `X-Forwarded-For` header line in order, trusted only from `AUTH_TRUSTED_PROXIES`.
fn client(auth: &RsAuth, peer: Option<IpAddr>, forwarded_for: &[&str], agent: &str) -> ClientInfo {
    let proxies = auth.config().trusted_proxies();
    ClientInfo::new(client_ip(peer, forwarded_for.iter().copied(), proxies), agent)
}

/// Password sign-in is OPAQUE, in two round trips, so the server never sees the password. The
/// first handler answers the client's credential request (send `step.response` and
/// `step.token.expose()` back).
async fn sign_in_start(
    auth: &RsAuth,
    client: &ClientInfo,
    (username, request): (&str, &[u8]),
) -> Result<OpaqueStep, AuthError> {
    auth.limiter().check(client.ip())?; // per-IP request limit of the public operations
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_start(username, request, client).await
}

/// The second handler checks the client's finalization: a session (send `token.expose()` to the
/// client), or a second step while `AUTH_MFA` is on. While a setup rotation runs, a record under
/// the previous setup also gets a `rekey` token: send it too, so the client moves the record.
async fn sign_in_finish(
    auth: &RsAuth,
    client: &ClientInfo,
    (login, finalization, server_proof): (&str, &[u8], &str),
) -> Result<OpaqueSignIn, AuthError> {
    auth.limiter().check(client.ip())?;
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_finish(login, finalization, server_proof, client).await
}

/// Every protected request: the caller from the `Authorization` header, then a role check.
async fn manager(auth: &RsAuth, authorization: Option<&str>) -> Result<Principal, AuthError> {
    let token = authorization.and_then(bearer).ok_or(AuthError::Unauthorized)?;
    let principal = auth.service().verify(token).await?;
    principal.require(Role::Manager)?; // `Forbidden` below manager
    Ok(principal)
}
```

Answer a failure with `error.status()`, `error.public_message()` (a generic message for server errors), and `error.code()`, plus `WWW-Authenticate: Bearer` on `401` and `Retry-After` (`error.retry_after_secs()`) on `429`.

### With axum

Turn on the `axum` feature (`features = ["axum", "postgres"]`), merge the library's routes into your `OpenApiRouter`, and guard your own routes:

```rust
use std::collections::HashMap;
use std::net::SocketAddr;

use axum::http::StatusCode;
use rsauth::{AuthConfig, AuthUser, HttpError, Role, RsAuth};
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;

#[derive(Clone)]
struct AppState;

#[derive(OpenApi)]
#[openapi(info(title = "my-app", version = "1.0.0"))]
struct ApiDoc;

async fn serve(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    // In your migrate step: the `auth` schema first, then your own migrations.
    rsauth::migrate(&pool).await?;

    let env: HashMap<String, String> = std::env::vars().collect();
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(AuthConfig::parse(&env)?) // or AuthConfig::builder()
        .build() // checks the `auth` schema, wires the crypto and Postgres adapters
        .await?;

    let widgets = OpenApiRouter::<AppState>::new()
        .route("/widgets/{id}", axum::routing::delete(delete_widget))
        .layer(auth.guard()); // 401 unless a valid bearer token
    let (router, _openapi) = OpenApiRouter::<AppState>::with_openapi(ApiDoc::openapi())
        .nest("/api", auth.router().merge(widgets)) // auth routes join your OpenAPI document
        .split_for_parts();
    let app = router.with_state(AppState);

    // Serve with the peer address, so per-IP limits and AUTH_TRUSTED_PROXIES work.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

async fn delete_widget(user: AuthUser) -> Result<StatusCode, HttpError> {
    user.require(Role::Manager)?; // 403 below manager
    // user.user_id, user.username, user.role, user.session_id ...
    Ok(StatusCode::NO_CONTENT)
}
```

- `auth.router::<S>()` works with any application state `S`; the auth routes carry their own. Schemas are named `rsauth.*`, operation ids `rsauth_*`, tags `rsauth.auth` and `rsauth.admin`, and signed-in routes use the `bearerAuth` security scheme, which your guarded routes can list too.
- `auth.guard()` loads the session and user on every request, so a disabled user or revoked session loses access at once. A request with a body is checked again after the body arrived ([requests held open](./integration.md#requests-held-open)). `auth.guard().require(Role::Manager)` answers `403` below a role, and `auth.guard().optional()` also lets anonymous requests through (read the caller with `OptionalAuthUser`).
- `AuthUser` used on a route without a guard answers `500` and logs `rsauth.guard.missing`, so a wiring mistake shows at once.
- `build()` refuses to start when `auth` migrations are pending ("Auth schema is out of date: run migrations"), or when the database is newer than the library.
- While no active administrator exists and no `AUTH_SETUP_TOKEN` is set, `build()` logs a generated setup token once (`rsauth.setup.token-issued`). Set `AUTH_SETUP_TOKEN` when several instances run.
- `auth.service()` and `auth.admin()` are the core services, also behind the routes (for example `auth.service().purge()` to delete expired sessions and stale sign-in failure records).

Your own tables may reference `auth.users (id)`, for example `user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE`. Keep all rsauth usage in one adapter module of your application, which maps `AuthError` into your error type and the caller (`Principal`, or `AuthUser` with axum) into your own actor type; an upgrade then touches one module.

For tests without a database, enable the `testing` feature and build on the in-memory fakes: `RsAuth::builder().ports(rsauth::testing::Fakes::new().ports())`.

Web apps install `@rsauth/contracts` (generated TypeScript types, Zod schemas, route paths, error codes) from this repository at the same ref, and compile its TypeScript sources with their bundler:

```sh
pnpm add "@rsauth/contracts@github:atb00ker/rsauth#<commit-or-tag>&path:packages/contracts"
```

## HTTP API (axum Adapter)

With the `axum` feature, relative to where you mount the router (for example `/api`). Full request and response shapes are in the OpenAPI document; the rules of the adapter are in the [design](./design/rsauth.md#http-rsauth-axum).

Only the routes of the enabled sign-in methods exist (the Method column).

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `GET /auth/setup` | any | public | `{ needsSetup, registration, methods, passwordMinLength, oidc?, google?, apple?, okta?, auth0?, passwordRecovery, administratorPasswordEnrollment, administratorMfaReset, endToEndByDefault, accessTokenChoice }` |
| `GET /auth/me` | any | user, pending too | The caller's account (`pending` says whether it waits for approval) |
| `PATCH /auth/me` | any | user | Change the display name |
| `GET /admin/users` | any | administrator | List (paged) |
| `GET`, `PATCH`, `DELETE /admin/users/{id}` | any | administrator | Read, change (role, disabled, display name, `removeEmail`), delete. Deleting also deletes the account's vault and every shared group that nobody else can open |
| `DELETE /admin/users/{id}/mfa` | `AUTH_MFA_ADMIN_RESET` | administrator, step-up | Clear the account's second factors and end its sessions |
| `GET /admin/opaque/records` | password | administrator | Count password records by the current and previous server setup |
| `POST /admin/users/{id}/approve` | any | administrator | Approve a pending account |
| `POST /admin/users/{id}/reject` | any | administrator | Reject (delete) a pending account |
| `POST /auth/signup` | signup | pending | A pending account's request for approval (`email?`, `note?`); mails the administrators |
| `POST /auth/signup/review`, `POST /auth/signup/decide` | signup | the token of an approval link, or a signed-in administrator | The decision page: show the request, then approve or reject |
| `DELETE /auth/email` | email | user | Remove the own address, which then no longer signs in; not the last way to sign in (`LAST_SIGN_IN`) |
| `POST /auth/device/code`, `POST /auth/device/token`, `POST /auth/device/cancel` | `device_client` opt-in | public, rate limited | [Start, poll or cancel browser approval](./integration.md#browser-approval-for-a-device) |
| `POST /auth/device/decision` | `device_client` opt-in | user, rate limited | Approve after recent sign-in and any required step-up, or refuse |
| `POST /auth/logout` | a method with sessions | user, pending too | Revokes the current session |
| `GET /auth/sessions` | a method with sessions | user | Own sessions, the current one flagged |
| `DELETE /auth/sessions/{id}` | a method with sessions | user | Revoke one |
| `POST /auth/sessions/revoke-others` | a method with sessions | user | Revoke all but the current one |
| `POST /auth/opaque/login/start`, `POST /auth/opaque/login/finish` | password | public | Sign-in in two round trips; `finish` returns token, expiry, and user |
| `POST /auth/opaque/register/start`, `POST /auth/opaque/register/finish` | password | public | Registration (first account with `setupToken`; later ones while registration is open) |
| `POST /auth/opaque/confirm` | password | user | Confirms the password (after `login/start`) before the first second factor and every sign-in passkey |
| `POST /auth/opaque/password/start`, `POST /auth/opaque/password/finish` | password | user | Password change with the current password; revokes other sessions and sign-in passkeys |
| `POST /auth/opaque/enroll/start`, `POST /auth/opaque/enroll/finish` | password | public | Sets a password with a single-use token from self-service recovery or administrator enrollment. Finish returns `200` with `PasswordSetResponse` |
| `POST /auth/password/forgot`, `POST /auth/password/reset` | password and email, recovery URL set | public | Recovery: mails a code and link (with a captcha answer as for sign-in); `reset` returns an enrollment token for `/auth/opaque/enroll/*` |
| `POST /admin/users/invite` | password | administrator | Creates an account without a credential; returns an enrollment token |
| `POST /admin/users/{id}/enroll` | password | administrator | Resets the password to a fresh enrollment token; unlocks, revokes sessions |
| `POST /admin/users/{id}/unlock` | password | administrator | Clear a lockout |
| `POST /auth/opaque/rekey/start`, `POST /auth/opaque/rekey/finish` | password | user | Move the password record to the current server setup |
| `POST /auth/email/start`, `POST /auth/email/verify` | email | public, rate limited | Mail a sign-in code and link; redeem one for a session. `start` takes the captcha answer and a device token, and answers the `request` that goes with the code |
| `GET /auth/email/captcha` | email, `AUTH_EMAIL_CAPTCHA` on | public, rate limited | A challenge for the ALTCHA widget, as the widget reads it (no `data` around it) |
| `POST /auth/email/device` | email | user | A token that makes the device known for the account's verified address, for the limit on mails |
| `POST /auth/email/change`, `POST /auth/email/confirm` | email | user, confirmed password or recent sign-in for `change` | Mail a code to a new address; confirm it |
| `POST /auth/email/setup` | email | user, pending too | First administrator with `setupToken` |
| `POST /auth/passkey/begin`, `POST /auth/passkey/finish` | passkey | public, rate limited | Sign in with a passkey alone |
| `POST /auth/mfa/verify` | `AUTH_MFA` | challenge, rate limited | Second step of a sign-in with a code |
| `POST /auth/mfa/step-up` | `AUTH_MFA` | user | Raise the session to `aal2` |
| `POST /auth/mfa/totp/begin`, `POST /auth/mfa/totp/confirm` | `AUTH_MFA` | user or enrollment challenge, rate limited | Enroll an authenticator (`accessTokens` to confirm, while the setup status says `accessTokenChoice`) |
| `DELETE /auth/mfa/totp` | `AUTH_MFA` | user, step-up, a fresh factor | Remove the authenticator (`accessTokens` as above) |
| `POST /auth/mfa/recovery-codes`, `DELETE /auth/mfa/recovery-codes` | `AUTH_MFA` | user, step-up, a fresh factor | Generate or delete recovery codes |
| `POST /auth/mfa/webauthn/begin`, `POST /auth/mfa/webauthn/finish` | `AUTH_MFA_WEBAUTHN` | challenge, rate limited | Second step of a sign-in with a security key |
| `POST /auth/mfa/step-up/webauthn/begin`, `POST /auth/mfa/step-up/webauthn/finish` | `AUTH_MFA_WEBAUTHN` | user | Step up with a security key |
| `POST /auth/mfa/webauthn/register/begin`, `POST /auth/mfa/webauthn/register/finish` | `AUTH_MFA_WEBAUTHN` | user or enrollment challenge, rate limited | Register a security key or passkey (`accessTokens` as above) |
| `GET /auth/mfa/webauthn` | `AUTH_MFA_WEBAUTHN` | user | List the own security keys |
| `PATCH /auth/mfa/webauthn/{id}`, `DELETE /auth/mfa/webauthn/{id}` | `AUTH_MFA_WEBAUTHN` | user, step-up; a fresh factor to remove | Rename or remove one (`accessTokens` as above to remove); not the last way to sign in (`LAST_SIGN_IN`) |
| `POST /auth/microsoft/setup` | microsoft | Microsoft user, pending too | First administrator with `setupToken` |
| `POST /auth/oidc/session` | oidc | public | `idToken`, `nonce`; returns token, expiry, and user |
| `POST /auth/oidc/setup` | oidc | OpenID Connect user, pending too | First administrator with `setupToken` |
| `POST /auth/google/session` | google | public | `idToken`, `nonce`; returns token, expiry, and user |
| `POST /auth/google/setup` | google | Google user, pending too | First administrator with `setupToken` |
| `POST /auth/apple/session` | apple | public | `idToken`, `nonce`; returns token, expiry, and user |
| `POST /auth/apple/setup` | apple | Apple user, pending too | First administrator with `setupToken` |
| `POST /auth/okta/session` | okta | public | `idToken`, `nonce`; returns token, expiry, and user |
| `POST /auth/okta/setup` | okta | Okta user, pending too | First administrator with `setupToken` |
| `POST /auth/auth0/session` | auth0 | public | `idToken`, `nonce`; returns token, expiry, and user |
| `POST /auth/auth0/setup` | auth0 | Auth0 user, pending too | First administrator with `setupToken` |
| `POST /auth/forward/session` | forward | public, from a peer in `AUTH_FORWARD_PROXIES` | No body; the user in `Remote-User`; returns token, expiry, and user |
| `POST /auth/forward/setup` | forward | forward-auth user, pending too | First administrator with `setupToken` |
| `GET /auth/vault` | vault | user | The caller's key vault (opaque header and slots) |
| `POST /auth/vault` | vault | user; recent sign-in after starting over | Create the vault with its first slots and the sharing key, and the server's copy with a server slot |
| `PATCH /auth/vault` | vault | user, proof | Add, replace, and remove slots in one step |
| `GET /auth/vault/next` | vault | user | The epoch a new vault of the caller starts at |
| `POST /auth/vault/transfer`, `POST /auth/vault/transfer/offer`, `POST /auth/vault/transfer/approve`, `POST /auth/vault/transfer/collect` | vault | user | Relay the key from an unlocked device to a waiting new one ([ADR-032](./adr/032-device-vault-transfer.md)) |
| `GET /auth/vault/retired` | vault | user | The keys the account no longer uses, with the proof of their end. Up to 100 by epoch; after a full answer, ask with `after`, its last epoch. |
| `POST /auth/vault/rotate` | vault | user, proof, a recent sign-in while the server can open the account | Replace the data key and all slots |
| `GET /auth/vault/server` | vault | user | The server's public key, which devices seal its copy of the key to |
| `PUT /auth/vault/server` | vault | user, proof | Give the server its copy again for a `stale` server slot |
| `POST /auth/vault/open` | vault | full session (no access token, pending account, or owed second factor) | The key, sealed to a key the device made for this request; only with a server slot |
| `POST /auth/vault/start-over` | vault | user, recent sign-in | Delete the confirmed vault, the sharing key, and the account's groups, for a person who lost every way to unlock |
| `POST /auth/vault/slots/{id}/used` | vault | user | Record that a slot was used |
| `GET /auth/sharing` | vault | user | The caller's sharing key and trust, sealed |
| `PUT /auth/sharing` | vault | user, proof | Store the next revision of the sharing key |
| `POST /auth/sharing/changes` | vault | user, proof | Save group changes, private group deletions, and optional trust in one batch. Returns the history, committed position, and next trust revision when supplied |
| `POST /auth/sharing/people` | vault | user | Public sharing keys for 1 to 100 canonical lowercase, non-nil account UUIDs, sorted and deduplicated. Omits accounts without an active key |
| `GET /auth/sharing/groups` | vault | user | A page of changed groups, including invitations, and groups the caller lost. Query with `since`, `after`, `afterGroup`, and `seen`. |
| `GET /auth/sharing/groups/{id}` | vault | group owner or member | One group in the same form as a page entry, with the headers from the optional `from` epoch and the past keys after the optional `past` position, all of them without it. Accepted members of the parent can also read it. |
| `POST /auth/sharing/groups/{id}/accept` | vault | invited | Accept the invitation |
| `POST /auth/sharing/groups/{id}/leave` | vault | member or invited | Leave the group, or decline the invitation |
| `POST /auth/sharing/groups/{id}/rejoin` | vault | user who left | Allow being invited again |
| `DELETE /auth/sharing/invitations` | vault | user | Decline every open invitation |
| `GET /auth/tokens` | tokens | user, session | The caller's unexpired personal access tokens, without the secret |
| `POST /auth/tokens` | tokens | user, session, recent sign-in | Create a token with a name, scopes, and `expiresInDays`; returns the token once |
| `DELETE /auth/tokens/{id}` | tokens | user, session | Revoke one of the caller's tokens |
| `POST /auth/read-credentials` | read credentials | user, recent session | Issue a credential with exactly the `read` scope. The response shows the bearer once |
| `DELETE /auth/read-credentials/current` | read credentials | read credential | Revoke the credential in the bearer header |

With Microsoft sign-in, clients send the Microsoft access token as `Authorization: Bearer` on every request; there is no sign-in route. [Starting over](./integration.md#start-over) needs their token to carry `auth_time`. With OpenID Connect, Google, Apple, Okta, and Auth0 sign-in, clients exchange the provider's ID token once at `POST /auth/oidc/session`, `POST /auth/google/session`, `POST /auth/apple/session`, `POST /auth/okta/session`, or `POST /auth/auth0/session` and then send the session token. With forward auth, the web client exchanges the identity the reverse proxy asserts once at `POST /auth/forward/session`. The methods with sessions are `password`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, and `forward`.

Bodies use the RustInit template envelopes: `{ "data": ... }`, `{ "items": [...], "total": n }` (`GET /auth/vault/retired` has no `total`), and on failure `{ "error", "code", "field"?, "details"?, "requestId"? }`. `429` responses carry `Retry-After` (and `details.retryAfterSecs`); `requestId` echoes the `X-Request-Id` request header. Every answer of the router carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` (`RESPONSE_HEADERS`).

A vault rotation includes `own`, an array of up to 20,000 private group slots. Each entry supplies the group's `id`, its current `kid`, its `parent` ID if nested, and the `sealed` slot under the new account key. Send an empty array or omit the field when the account has no private groups. A missing or extra group, outdated key, or changed parent returns `409 SHARING_CONFLICT` and leaves the vault and group slots unchanged.

Group batches contain 1 to 2,000 group changes and deletions combined. Sealed trust may be up to 4 MiB before base64url encoding. The router accepts bodies up to 12 MiB for `POST /auth/sharing/changes` and `PUT /auth/sharing`, and up to 15 MiB for `POST /auth/vault/rotate`, which takes the slots of 20,000 private groups with the largest trust. The bodies of one account hold at most 32 MiB together (`MAX_HELD_BYTES`), and the next one gets `429 RATE_LIMITED`. A list in a body ends at its maximum, which the API description names (`maxItems`): 2,000 group changes and as many deletions, 100 accounts or grants, 24 vault slots, 20,000 own slots of a rotation. Routes that need no sign-in take bodies up to 64 KiB, and the others the 2 MB default of axum. Oversized bodies return `413 PAYLOAD_TOO_LARGE`. Every route answers `408 REQUEST_TIMEOUT` when a body does not arrive within 60 seconds, or ends earlier with the application's own [deadline](./integration.md#requests-held-open).

With the `postgres` feature, `RsAuth::check_job_on(&mut tx, opened)` accepts the borrowed capability from `VaultService::open_for_job` and an application-owned transaction on the same instance's pool database. It locks the active account and current vault until the transaction ends, and returns `(VaultStatus, Vec<RetiredKey>)`. The envelopes belong to the checked account's live key lineage and are ordered newest first. The signed-in retired-key endpoint still returns the complete history. [Commit a Vault Job With Application Rows](./integration.md#commit-a-vault-job-with-application-rows)

## Limits of Lists

Every list the server reads for one request has a limit. A full list never refuses a sign-in.

| List | Limit | Past the limit |
| --- | --- | --- |
| Sessions of an account | 100 (`MAX_SESSIONS`) | Another sign-in ends the session unused for longest |
| Groups and lost groups in one page of `GET /auth/sharing/groups` | 500 (`GROUPS_PAGE`), in an answer of at most 256 KB (`SHARING_ANSWER_BYTES`); a group that does not fit comes without headers and past keys, with `rest` | `more`; send `position` as `after` and `afterGroup` when present. Read a group with `rest` alone |
| Headers and past keys in `GET /auth/sharing/groups/{id}` | An answer of at most 256 KB (`SHARING_ANSWER_BYTES`), headers first and at least one of either | `rest`; send its `from` and `past` |
| Earlier keys in `GET /auth/vault/retired` and `VaultService::retired` | 100 (`RETIRED_KEYS_PAGE`) | Ask with `after`, the last epoch |
| `VaultService::started_over` | 500 (`STARTED_OVER_PAGE`) | Ask with the last `at` as `since` and its `user_id` as `after` |
| `SharingService::due` | 500 (`MANAGERS_PAGE`) | Ask with `after`, the last account |
| Records in the example server | 500 | Ask with `after`, the last id |

## Configuration

`AuthConfig::parse` reads `AUTH_METHODS` (default `password`), `AUTH_PUBLIC_URL` (the server's own address, which sign-ins are made for, [ADR-027](./adr/027-sign-in-bound-to-the-server.md); required unless the only methods are `microsoft` and `forward`, without security keys and self-signup), the Microsoft settings while `microsoft` is enabled (`AUTH_MICROSOFT_TENANT_ID`, `AUTH_MICROSOFT_CLIENT_ID`, `AUTH_MICROSOFT_CLOUD`, `AUTH_MICROSOFT_AUDIENCES`, `AUTH_MICROSOFT_CLIENTS`, `AUTH_MICROSOFT_SCOPE`, `AUTH_MICROSOFT_NEW_ACCOUNTS`), the OpenID Connect settings while `oidc` is enabled (`AUTH_OIDC_ISSUER`, `AUTH_OIDC_CLIENT_ID`, `AUTH_OIDC_NAME`, `AUTH_OIDC_ALGORITHMS`, `AUTH_OIDC_CLOCK_SKEW_SECS`, `AUTH_OIDC_KEYS_URL`, `AUTH_OIDC_NEW_ACCOUNTS`, `AUTH_OIDC_ISSUER_ALIASES`, `AUTH_OIDC_HOSTED_DOMAINS`, `AUTH_OIDC_CLIENTS`), the Google settings while `google` is enabled (`AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENTS`, `AUTH_GOOGLE_HOSTED_DOMAINS`, `AUTH_GOOGLE_NEW_ACCOUNTS`), the Apple settings while `apple` is enabled (`AUTH_APPLE_CLIENT_ID`, `AUTH_APPLE_CLIENTS`, `AUTH_APPLE_NEW_ACCOUNTS`), the Okta settings while `okta` is enabled (`AUTH_OKTA_ISSUER`, `AUTH_OKTA_CLIENT_ID`, `AUTH_OKTA_CLIENTS`, `AUTH_OKTA_NEW_ACCOUNTS`), the Auth0 settings while `auth0` is enabled (`AUTH_AUTH0_DOMAIN`, `AUTH_AUTH0_CLIENT_ID`, `AUTH_AUTH0_CLIENTS`, `AUTH_AUTH0_NEW_ACCOUNTS`), the forward-auth settings while `forward` is enabled (`AUTH_FORWARD_PROVIDER`, `AUTH_FORWARD_PROXIES`, `AUTH_FORWARD_USER_HEADER`, `AUTH_FORWARD_NAME_HEADER`, `AUTH_FORWARD_NEW_ACCOUNTS`), the email settings while `email` is enabled (`AUTH_EMAIL_LINK_URL`, `AUTH_EMAIL_SECRET`, `AUTH_EMAIL_SECRET_PREVIOUS`, `AUTH_PRODUCT_NAME`, `AUTH_EMAIL_NEW_ACCOUNTS`, `AUTH_EMAIL_TTL_MINUTES`, `AUTH_EMAIL_PER_HOUR`, `AUTH_EMAIL_IP_PER_HOUR`, `AUTH_EMAIL_CAPTCHA` (default `true`), `AUTH_PASSWORD_RECOVERY_URL`), `AUTH_OPAQUE_KEY` (required), `AUTH_OPAQUE_KEY_PREVIOUS`, `AUTH_OPAQUE_ENROLL_HOURS`, and `AUTH_PASSWORD_MIN_LENGTH` (8 to 64, default 15) while password sign-in is on, `AUTH_ACCESS_TOKENS` and `AUTH_READ_CREDENTIALS` (both default `false`), `AUTH_ACCESS_TOKEN_MAX_DAYS` (default 365) while either is on, `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` (default `true`) while personal tokens are on, the two-factor settings while `AUTH_MFA` is on (`AUTH_MFA_KEY`, `AUTH_MFA_KEY_PREVIOUS`, `AUTH_MFA_ISSUER`, `AUTH_MFA_REQUIRED_ROLES`, `AUTH_MFA_CHALLENGE_MINUTES`, `AUTH_MFA_MAX_FAILURES`, `AUTH_MFA_LOCK_MINUTES`, `AUTH_MFA_TOTP_SKEW`, `AUTH_MFA_WEBAUTHN`, `AUTH_MFA_ADMIN_RESET`), the WebAuthn settings of security keys and passkeys (`AUTH_WEBAUTHN_RP_ID`, `AUTH_WEBAUTHN_RP_NAME`, `AUTH_WEBAUTHN_ORIGINS`), `AUTH_ENCRYPTION_KEY` (the server key for encryption at rest, which seals display names and the server's copies of data keys; required unless the ports bring their own boxes), `AUTH_ENCRYPTION_KEY_PREVIOUS` (during its replacement), `AUTH_REGISTRATION` (`off`, `pending`, `open`; while password sign-in is on), the self-signup settings (`AUTH_SIGNUP_LINK_URL`, `AUTH_SIGNUP_NOTIFY`, `AUTH_SIGNUP_TTL_DAYS`, `AUTH_SIGNUP_PER_HOUR`, `AUTH_SIGNUP_IP_PER_HOUR`), `AUTH_SETUP_TOKEN`, `AUTH_SESSION_TTL_DAYS`, `AUTH_SESSION_MAX_DAYS`, `AUTH_TRUSTED_PROXIES`, `AUTH_LOCKOUT_THRESHOLD`, `AUTH_LOCKOUT_MINUTES`, `AUTH_LOCKOUT_MAX_MINUTES`, `AUTH_IP_FAILURE_LIMIT`, `AUTH_RATE_LIMIT_PER_MINUTE`, `AUTH_RECENT_SIGNIN_MINUTES`, and `AUTH_END_TO_END_BY_DEFAULT` (default `false`; new accounts start with end-to-end encryption, and `build()` needs `clients_show_recovery_key()`). The opt-in `smtp` feature adds `rsauth::smtp::SmtpConfig::parse`, which reads `AUTH_SMTP_URL`, `AUTH_SMTP_FROM`, `AUTH_SMTP_REPLY_TO`, `AUTH_SMTP_TIMEOUT_SECONDS`, `AUTH_SMTP_CHECK`, `AUTH_SMTP_ALLOW_PLAIN`, and `AUTH_SMTP_LOG`. `AUTH_TLS_HYBRID_ONLY` (default `false`) is read while `microsoft`, `oidc`, `google`, `apple`, `okta`, or `auth0` is enabled; their fetches also honor the proxy variables. It refuses an `AUTH_*` variable that would do nothing (nothing enabled uses it, or no setting has that name); `AuthConfig::parse_with` takes the names of the application's own. Defaults are in the [integration guide](./integration.md#4-configure), validation rules in the [design](./design/rsauth.md#configuration).

## Example Server

[`examples/server`](../examples/server/src/main.rs) is a small axum application that uses the facade the way an application should: it reads `DATABASE_URL` and the `AUTH_*` variables, runs `rsauth::migrate`, builds `RsAuth`, mounts the auth routes, a guarded `GET /api/widgets`, and `GET /api/welcome` (which pending accounts may call) under `/api`, serves the merged OpenAPI document at `/api/openapi.json`, and listens with `ConnectInfo` on `EXAMPLE_ADDR` (default `127.0.0.1:3100`).

The Postgres example also mounts `POST /api/collections/changes` for batches that include application rows, plus `GET /api/collections/{collection}/records` and `PUT /api/collections/{collection}/records/{record}`. It uses application-owned collection IDs and stores ciphertext envelopes. The generic sharing batch URL stays unavailable in this example so those writes go through the collection transaction. [Encrypted collections guide](./integration.md#sharing-encrypted-data)

```sh
pnpm db:start   # local Postgres on port 5433 (or point EXAMPLE_DATABASE_URL elsewhere)
make example    # DATABASE_URL=$(EXAMPLE_DATABASE_URL) cargo run -p example-server
```

It needs `AUTH_ENCRYPTION_KEY` (32 random bytes as base64url), `AUTH_PUBLIC_URL` (`http://localhost:3100` here) and, with password sign-in on (the default), `AUTH_OPAQUE_KEY`, the server's OPAQUE setup (see the [integration guide](./integration.md)). On first start it logs `rsauth.setup.token-issued setup_token="..."`. Registration and sign-in run the OPAQUE protocol, so they need an OPAQUE client (`@serenity-kit/opaque` in a browser, `rsauth::opaque` in Rust) rather than plain `curl`; the first account registers at `POST /auth/opaque/register/start` and `/finish` with the setup token. Then:

```sh
API=http://127.0.0.1:3100/api
curl -s $API/auth/setup
curl -s $API/widgets -H "authorization: Bearer <token from the sign-in>"
```

The example's tests (`cargo test -p example-server`) run the same application on the in-memory fakes, so the documented integration keeps compiling against the facade.
