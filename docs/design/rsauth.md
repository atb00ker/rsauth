# RSAuth Design

Status: working spec for `0.1.0`. The decisions behind it are the [ADRs](../adr/README.md).

## Goal

A reusable authentication and authorization library for the owner's Rust applications on sqlx and Postgres. An application adds the library, runs its migrations, and calls its services from whatever serves its requests: any HTTP framework, or none. Axum applications can instead turn on the axum adapter, mount its router, and put its guard in front of protected routes. Every application becomes a client of this library, so security fixes and new sign-in methods land once.

The library is functions first ([ADR-004](../adr/004-functions-first.md)): the services hold every operation, the core reads and answers requests on plain strings, and the axum adapter is an opt-in feature on top.

### Generic by Design

RSAuth knows nothing about the applications that use it. Code, docs, examples, tests, table and column names, error codes, and configuration must not mention any particular application or its features. Anything application-specific (profile fields, settings, per-app permissions, product names) stays in the application, which keeps its own tables that reference `auth.users (id)`. When an application needs something new from the library, it is added here only as a general capability that any application could use. Examples use neutral names (`example`, `my-app`, `widgets`).

The design follows the same clean/DDD layering as the RustInit template (`atb00ker/template-rust-init`): domain logic in a pure core crate, adapters in their own crates, and dependency rules checked by a script.

### Scope

- Sign-in methods chosen at startup (`AUTH_METHODS`): any of `password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, and `forward`. A method that is off has no service, no routes, and no token checks. See [Sign-In Methods](#sign-in-methods).
- Microsoft Entra ID sign-in: access tokens checked on every request against the tenant's signing keys; accounts linked by tenant and object id; the first sign-in creates a pending account that the application or an administrator approves.
- OpenID Connect sign-in with any standards-compliant provider (Authelia and others), configured by issuer URL: the client runs the code flow with PKCE and exchanges the ID token once for an RSAuth session; accounts linked by issuer and subject, with the same pending accounts.
- Passwordless email sign-in ([ADR-006](../adr/006-email-sign-in.md)): one mailed challenge redeemed by an 8-character code or a link, through a `Mailer` port that the application implements or the opt-in `smtp` feature fills ([ADR-013](../adr/013-smtp-mailer.md)); accounts selected only by a verified address.
- Built-in SMTP mailer ([ADR-013](../adr/013-smtp-mailer.md)): the opt-in facade feature `smtp` (crate `rsauth-smtp`, `rsauth::smtp`) implements `Mailer` over SMTP with lettre, configured by the `AUTH_SMTP_*` variables.
- Password recovery by email ([ADR-013](../adr/013-smtp-mailer.md)): while `password` and `email` are enabled and `AUTH_PASSWORD_RECOVERY_URL` is set, `RecoveryService` mails a code and a link to the verified address and resets the account to an OPAQUE enrollment; the server never sees the new password.
- An end-to-end encryption key vault for every account ([ADR-007](../adr/007-e2ee-vault.md), [ADR-029](../adr/029-server-vault-slot.md)): clients wrap a data key they made into slots (passphrase, recovery key, security key, password, server) and the server stores only opaque wraps; with a server slot, the default, the server also keeps a copy of the key sealed under `AUTH_ENCRYPTION_KEY`; without one, with "Enable End-to-End Encryption" on, it cannot open the account. Applications encrypt their own records with the data key. A browser keeps that key until the sign-in ends ([ADR-030](../adr/030-browser-stays-unlocked.md)). See [Key Vault](#key-vault).
- Optional two-factor authentication ([ADR-008](../adr/008-two-factor-authentication.md)), chosen at startup with `AUTH_MFA` (off by default): authenticator app codes (TOTP) and single-use recovery codes as the second step of password and email sign-in, per-role enforcement, step-up for sensitive changes, and a lockout of its own; security keys and passkeys (WebAuthn) as a further second factor with `AUTH_MFA_WEBAUTHN` ([ADR-009](../adr/009-security-keys.md)). See [Two-Factor Authentication](#two-factor-authentication).
- Username and password sign-in over OPAQUE (RFC 9807, [ADR-011](../adr/011-opaque-password-authentication.md)), the only password protocol: the server never sees the password and stores no password hash. See [OPAQUE Password Authentication](#opaque-password-authentication).
- Opaque bearer session tokens stored as SHA-256 hashes (immediately revocable, no signing keys to manage).
- First-run setup: the first account becomes an administrator and needs a setup token.
- Roles for authorization: `administrator`, `manager`, `user`.
- Account administration: invite (the person sets a password with a single-use enrollment token), disable, reset password (a fresh enrollment), change role, delete, with a last-administrator guard.
- Session management: list own sessions (devices), revoke one, revoke all others.
- Brute-force protection: temporary account lockout after repeated wrong passwords (even the correct password is refused until the lock ends), per-IP failure limits, and request rate limits on the public auth routes, with trusted-proxy handling.
- Upgrades: the library is maintained and released separately from the apps that use it; until 1.0.0 it keeps no backward compatibility, and each release says what to change ([Upgrades and Compatibility](#upgrades-and-compatibility)).
- Postgres storage in its own schema, `auth`, with its own migrations.

### Later (Designed For, Not Built)

| Feature | Extension point |
| --- | --- |
| Passkey sign-in | A `passkey` method in `AUTH_METHODS` over the same `auth.passkeys` and verifier: discoverable credentials found by the user handle (the account id), user verification required, `aal2` sessions ([ADR-009](../adr/009-security-keys.md)) |
| Second factor for provider sign-in | RSAuth's factor on top of Microsoft or OpenID Connect sign-in, or the provider's `amr` / `acr` claims read as `aal2` ([ADR-008](../adr/008-two-factor-authentication.md)) |
| Administrator reset of factors | Opt-in `AUTH_MFA_ADMIN_RESET`: clears another account's factors, revokes its sessions, logged as `rsauth.mfa.admin-reset` |
| Several OpenID Connect providers at once | A list of `OidcConfig`s keyed by issuer; `auth.identities` already keys by (provider, issuer, subject) |
| Microsoft sign-in with RSAuth sessions | A route that exchanges a verified Microsoft token for a session (`methods` `{microsoft}`) through `SessionService`, as OpenID Connect does |
| Vault slot from OPAQUE's export key | A `password` slot kind whose wrap key derives from the export key, so the sign-in password also unlocks the vault ([ADR-011](../adr/011-opaque-password-authentication.md)) |
| Hybrid post-quantum aPAKE | A second suite beside `opaque-v1` (records carry their suite), accounts moving one at a time at their next sign-in (issue #13) |
| Approve another device from a link | A challenge state that a waiting device polls |
| Fine-grained permissions | `Permission` values checked through `Policy`; roles map to permission sets |
| JWT access tokens for other services | A token issuer port beside opaque sessions (the owner's GoAuth uses Ed25519 JWTs + JWKS) |

Each later feature adds tables and services; none changes the existing tables except by adding columns.

## Repository Layout

```text
rsauth/
  Cargo.toml                  workspace (resolver 3, edition 2024)
  crates/
    rsauth-core/              domain: entities, value objects, ports, services, AuthError, request helpers
    rsauth-crypto/            token issuer, HMAC keyed hasher, digest, MFA cipher (implements core ports)
    rsauth-https/             internal: the HTTPS fetch of the two provider adapters (hyper, rustls on aws-lc-rs, hybrid post-quantum key exchange, proxy support) and their shared signing key cache
    rsauth-microsoft/         opt-in: Microsoft access token verifier + its key source on `rsauth-https`
    rsauth-oidc/              opt-in: OpenID Connect ID token verifier + its document source on `rsauth-https`
    rsauth-smtp/              opt-in: SMTP `Mailer` on lettre (rustls on aws-lc-rs, `AUTH_SMTP_*` settings, development log mode)
    rsauth-opaque/            opt-in: OPAQUE server on opaque-ke (ristretto255, 3DH, SHA-512) + a Rust client of the same suite (pure, no IO)
    rsauth-webauthn/          opt-in: WebAuthn verifier of security keys and passkeys on aws-lc-rs (CBOR, COSE, attestation `none` and `packed`; pure, no IO)
    rsauth-vault-ctap/        opt-in: USB security keys for vault slots in native Linux clients (CTAP2 over HID)
    rsauth-vault/             opt-in client crate of the key vault: data key, slots, seal, proof, recovery keys, record encryption, sharing keys and groups (pure, no IO, builds for wasm32)
    rsauth-postgres/          sqlx repositories + migrations in schema `auth`
    rsauth-contracts/         DTOs (serde + utoipa; optional ts-rs under the `ts` feature) + the WebAuthn conversions to and from core types
    rsauth-axum/              opt-in: router, guard layer, extractors, HTTP error responses
    rsauth/                   facade: re-exports + `RsAuth::builder()`; features `postgres` (default), `axum`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `opaque`, `smtp`, `webauthn`, `vault`, `migrate`, `contracts`, `crypto`, `testing`, `ts`
  packages/contracts/         npm package `@rsauth/contracts`: generated TS types + Zod schemas
  examples/server/            minimal axum app using the facade (docs and smoke tests)
  docs/                       design, ADRs, integration guide
```

Dependency rules (checked by `scripts/boundaries.mjs`, like the template):

| Crate | Must not depend on |
| --- | --- |
| `rsauth-core` | `axum`, `http`, `hyper`, `tower`, `sqlx`, `utoipa`, `ts-rs`, `argon2`, `aws-lc-rs`, `chacha20poly1305`, `hmac`, `opaque-ke`, `ring`, `rustls`, `sha1`, `sha2`, any other rsauth crate |
| `rsauth-crypto` | `axum`, `sqlx`, `rsauth-postgres`, `rsauth-axum` |
| `rsauth-microsoft` | `axum`, `sqlx`, `argon2`, `rsauth-postgres`, `rsauth-axum`, `rsauth-crypto` |
| `rsauth-oidc` | `axum`, `sqlx`, `argon2`, `rsauth-postgres`, `rsauth-axum`, `rsauth-crypto`, `rsauth-microsoft` |
| `rsauth-postgres` | `axum`, `utoipa`, `rsauth-axum`, `rsauth-crypto`, `rsauth-microsoft`, `rsauth-oidc`, `rsauth-opaque` |
| `rsauth-webauthn` | `axum`, `http`, `hyper`, `rustls`, `sqlx`, `tokio`, `utoipa`, every rsauth crate but `rsauth-core` (pure checks on bytes) |
| `rsauth-opaque` | `axum`, `http`, `hyper`, `reqwest`, `rustls`, `sqlx`, `tokio`, `utoipa`, every rsauth crate but `rsauth-core` (pure protocol on bytes) |
| `rsauth-smtp` | `axum`, `hyper`, `native-tls`, `openssl`, `sqlx`, `utoipa`, every rsauth crate but `rsauth-core` (rule `smtp-no-infrastructure`: the core `Mailer` port over SMTP, no database, HTTP, or OpenAPI) |
| `rsauth-vault` | every other rsauth crate, `aws-lc-rs`, `axum`, `http`, `hyper`, `reqwest`, `ring`, `rustls`, `sqlx`, `tokio`, `utoipa` (the pure client of the vault; it builds for `wasm32-unknown-unknown`) |
| `rsauth-vault-ctap` | everything but `rsauth-vault` and the crates CTAP2 needs (`aes`, `cbc`, `ciborium`, `libc`, `ring`, `serde_json`, `sha2`, `unicode-normalization`, `zeroize`) |
| `rsauth-contracts` | `sqlx`, `axum`, `rsauth-postgres` |
| `rsauth-axum` | `sqlx`, `rsauth-postgres`, `rsauth-microsoft`, `rsauth-oidc`, `rsauth-opaque`, `rsauth-smtp` (it talks to core services only) |
| `rsauth-https` | any other rsauth crate, `axum`, `sqlx`, `utoipa` |
| every library crate but `rsauth-https` | HTTP clients (`hyper-util`, `hyper-rustls`, `reqwest`, `rustls-native-certs`) |
| every library crate but `rsauth-microsoft`, `rsauth-oidc`, and the facade | `rsauth-https` |

Versions match the RustInit template so applications get one copy of each crate: `axum` 0.8.9, `sqlx` 0.9.1 (Postgres, rustls with ring), `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48, `argon2` 0.6, `sha2`, `getrandom`, `jiff` 0.2 (with `jiff-sqlx` for Postgres; `chrono` is unmaintained, RUSTSEC-2026-0543), `uuid`. Keep `reqwest`-free: the only outbound HTTP calls are `rsauth-microsoft`'s fetch of the tenant's signing keys and `rsauth-oidc`'s fetch of the provider's discovery document and keys, with hyper, hyper-util, hyper-rustls, and rustls on its aws-lc-rs provider with hybrid post-quantum key exchange ([ADR-010](../adr/010-post-quantum-tls.md)). Token and authenticator signatures are checked with aws-lc-rs too. The one other outbound connection is the SMTP client of `rsauth-smtp` (lettre, rustls on aws-lc-rs with the same key exchange, [ADR-013](../adr/013-smtp-mailer.md)), only under the opt-in `smtp` feature; `pnpm boundaries` keeps lettre out of every other crate and `scripts/check-defaults.sh` out of the facade's default features.

## Domain Model (`rsauth-core`)

### Value Objects

| Type | Rules |
| --- | --- |
| `UserId` | `Uuid` (v7, generated in Rust) |
| `Username` | 3 to 32 characters: ASCII letters, digits, underscore. Unique case-insensitively; stored as typed, compared lowercased |
| `DisplayName` | 1 to 80 characters after trimming |
| `Password` | at least `AUTH_PASSWORD_MIN_LENGTH` characters (8 to 64, default 15) and at most 256 bytes; never logged (`Debug` prints `***`); the policy an OPAQUE client checks, since the server never sees the password |
| `Role` | `administrator`, `manager`, `user`; ordered so `administrator > manager > user` |
| `SessionToken` | 32 random bytes, base64url without padding; shown once; `Debug` redacted |
| `TokenHash` | SHA-256 of the token string |
| `ClientInfo` | client IP (after trusted-proxy resolution), the first 256 characters of the user agent, and the device token the client sent with a password check |
| `Email` | ASCII email address, stored lowercase, at most 254 characters; `Debug` and `Display` mask it (`j***@example.com`) |
| `AuthMethod` | Sign-in methods `password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, `forward` (the enabled ones come from `AUTH_METHODS`), and the second factors `totp` and `recovery_code`, which appear only in a session's `methods` after the sign-in method (`AuthMethod::is_factor`; never accepted in `AUTH_METHODS`) |
| `Provider` | Identity provider of a linked identity: `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `forward` |
| `IdentityKey` | (provider, tenant, subject): for Microsoft the tenant id (`tid`) and object id (`oid`); for OpenID Connect the issuer URL and `sub`; never the email |
| `Assurance` | `aal1` (one factor) or `aal2` (a second factor verified at sign-in or by step-up) |
| `FactorKind` | `totp`, `recovery_code`; `webauthn` later (`#[non_exhaustive]`) |
| Vault values (`Kid`, `SlotId`, `Label`, `Scheme`, `VaultScheme`, `Wrap`, `Seal`, `Verifier`, `Proof`, `Salt`, `PrfSalt`, `RetiredWrap`, `CredentialId`, `KdfParams`) | Binary values are base64url without padding and checked for size: `Kid` 16 bytes, `Verifier` and `Proof` 32, `Wrap` a 24-byte nonce then 16 to 256 bytes, `RetiredWrap` 16 to 256, `Seal` 16 to 64, salts 16 to 64, `CredentialId` 1 to 1023. `SlotId` is a lowercase hyphenated UUID chosen by the client; `Label` at most 64 characters, trimmed, no control characters (refused, never trimmed, since the seal covers it); `Scheme` 1 to 64 characters of `a-z 0-9 . _ / -`. `KdfParams`: `argon2id`, m 19456 to 131072 KiB, t 1 to 16, p 1 to 4 |

### Entities

```rust
struct User {
    id: UserId, username: Username, display_name: DisplayName, role: Role,
    disabled_at: Option<DateTime<Utc>>, created_at, updated_at,
    lockout: Lockout,
    pending_since: Option<DateTime<Utc>>,   // created by a provider sign-in, waits for approval
    email: Option<Email>, email_verified_at: Option<DateTime<Utc>>, // only a verified email selects the account
}
struct Lockout { failed_count: u32, lockouts: u32, last_failed_at: Option<DateTime<Utc>>, locked_until: Option<DateTime<Utc>> }
struct PasswordCredential { user_id: UserId, hash: String, changed_at: DateTime<Utc> }
struct Session {
    id: SessionId, user_id: UserId, token_hash: TokenHash,
    methods: Vec<AuthMethod>, assurance: Assurance,
    created_at, last_used_at, expires_at, user_agent: String, ip: Option<IpAddr>,
    stepped_up_at: Option<DateTime<Utc>>, // the last step-up to aal2 on this session
}
struct TotpFactor { user_id: UserId, secret: Vec<u8> /* sealed */, last_step: i64, created_at, confirmed_at: Option<DateTime<Utc>> }
struct MfaChallenge { token_hash: TokenHash, user_id: UserId, purpose: MfaPurpose /* verify, enroll */, method: AuthMethod, created_at, expires_at }
struct Factors { totp: bool, recovery_codes: u32 } // what an account has enrolled
struct Challenge {   // a mailed email sign-in or address confirmation
    id: ChallengeId, email: Email, purpose: Purpose /* sign_in, change */, user_id: Option<UserId>,
    code_hash: TokenHash, token_hash: TokenHash, attempts: u32,
    created_at, expires_at, consumed_at: Option<DateTime<Utc>>,
}
```

```rust
struct Vault { user_id: UserId, kid: Kid, epoch: i64, verifier: Verifier, seal: Seal, slots: Vec<KeySlot>, created_at, updated_at } // one per account; all opaque
struct KeySlot {
    id: SlotId, kind: SlotKind /* passphrase, recovery_key, security_key, password */, scheme: Scheme, label: Label,
    kdf: Option<KdfParams>, prf_salt: Option<PrfSalt>, credential_id: Option<CredentialId>, rp_id: Option<RpId>, wrap: Wrap,
    salt: Option<Salt>, password_record: Option<Vec<u8>>, // password slots only: HKDF salt, SHA-256 of the record's credential identifier
    stale: bool,                                          // worked out on read, never stored (ADR-016)
    last_used_at: Option<DateTime<Utc>>, created_at, updated_at,
}
struct VaultStatus { kid: Kid, epoch: i64 }
struct RetiredKey { user_id: UserId, kid: Kid, epoch: i64, seal: Seal, next: Option<(Kid, RetiredWrap)>, retired_at }        // a replaced key, or one that was deleted to start over (ADR-023, ADR-029)
```

`Challenge::attempt(code_hashes, now, max_attempts)` is the redemption rule every repository applies inside its transaction: an open challenge (not consumed, not expired, fewer than `max_attempts` wrong codes) whose code hash matches one of the presented hashes (one per accepted secret, each compared in constant time) is redeemed; otherwise the wrong code counts once.

### Principal

What a verified request carries, built from the database on every request (never from a cached claim):

```rust
struct Principal {
    user_id: UserId, username: Username, role: Role,
    session_id: Option<SessionId>,   // None for a caller verified by a provider token
    assurance: Assurance, method: AuthMethod, pending: bool,
    signed_in_at: Option<DateTime<Utc>>, // the session's creation, or a Microsoft token's `auth_time`
    stepped_up_at: Option<DateTime<Utc>>, // the session's last step-up, while MFA is on
    access: Option<Access>,              // the personal access token and its scopes (ADR-022)
}
impl Principal {
    fn signed_in_within(&self, window: TimeDelta, now) -> bool; // signed in or stepped up within; false without a sign-in time
    fn has_role(&self, minimum: Role) -> bool;   // role >= minimum
    fn require(&self, minimum: Role) -> Result<(), AuthError>; // Forbidden otherwise
    fn require_scope(&self, scope: Scope) -> Result<(), AuthError>; // Unauthorized without a token, Forbidden without the scope
}
```

### Ports

Every async method returns `Result<_, AuthError>`; traits are `Send + Sync` and used as `Arc<dyn Trait>`.

```rust
trait Clock { fn now(&self) -> DateTime<Utc>; }
trait TokenIssuer { fn issue(&self) -> (SessionToken, TokenHash); fn hash(&self, token: &str) -> TokenHash; }

trait UserRepository {
    async fn get(&self, id: UserId) -> Result<Option<User>>;
    async fn get_many(&self, ids: &[UserId]) -> Result<Vec<User>>; // missing ids are left out
    async fn find_by_username(&self, username: &Username) -> Result<Option<User>>;
    async fn find_by_email(&self, email: &Email) -> Result<Option<User>>;   // by verified address only
    async fn list(&self, page: Page) -> Result<(Vec<User>, u64)>;
    /// Applies only the fields set in `patch` (display name, role, disabled), so concurrent changes to
    /// different fields cannot overwrite each other; fails LastAdministrator in the same tx when no
    /// enabled admin would remain.
    async fn update(&self, id: UserId, patch: &UserPatch, at: DateTime<Utc>) -> Result<User>;
    async fn delete(&self, id: UserId) -> Result<bool>;  // same guard; UserInUse while referenced
    async fn reject(&self, id: UserId) -> Result<bool>;  // delete, only while the account is pending
    async fn count(&self) -> Result<u64>;
    async fn administrators(&self) -> Result<u64>; // active: approved, enabled; first-run setup while 0
    // Lockout state (see Brute-Force Protection). `Subject` is an account (`User(UserId)`) or a
    // username without one (`Name(Username)`, stored by its lowercase form), or a known device
    // (`Device(UserId, TokenHash)`); `reserve` applies `Lockout::forget` first.
    async fn reserve(&self, subject: &Subject, at, since, threshold: u32) -> Result<Reservation>; // one atomic statement
    async fn lock(&self, subject: &Subject, seen: Lockout, until) -> Result<bool>; // only while the state still holds `seen`
    async fn clear(&self, subject: &Subject, at) -> Result<Option<Lockout>>; // unless locked at `at`
    async fn forgive(&self, user: UserId) -> Result<()>;  // the streak only
    async fn unlock(&self, user: UserId) -> Result<()>;   // the account and its devices
    async fn prune(&self, since, at) -> Result<u64>; // stale states kept apart from accounts
}
trait SessionRepository {
    async fn insert(&self, session: &Session) -> Result<()>;
    async fn find(&self, hash: &TokenHash) -> Result<Option<(Session, User)>>;     // joins users
    async fn touch(&self, id: SessionId, last_used_at, expires_at) -> Result<()>;
    async fn list(&self, user: UserId) -> Result<Vec<Session>>;
    async fn delete(&self, user: UserId, id: SessionId) -> Result<bool>;
    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> Result<u64>;
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64>;
}
// Provider sign-in only (optional fields of `Ports`: `microsoft` and `oidc` verifiers, each required
// while its method is enabled, and `identities` while either is).
trait IdentityVerifier { async fn verify(&self, token: &str, now) -> Result<Identity>; } // Unauthorized for any invalid token; OpenID Connect identities carry the `nonce` claim
trait IdentityRepository {
    async fn find(&self, key: &IdentityKey) -> Result<Option<User>>;
    /// One transaction under an advisory lock on the identity: a link that exists by then is
    /// returned with `false`; otherwise insert the user (pending when asked) and the link.
    async fn link(&self, key: &IdentityKey, user: NewUser, pending: bool) -> Result<(User, bool)>;
    /// First-run setup: under the `register` lock, while no active administrator exists, the
    /// user becomes an approved administrator; Forbidden otherwise.
    async fn claim(&self, user: UserId, at) -> Result<User>;
}
// OpenID Connect sign-in only (optional field `replays` of `Ports`, required while `oidc` is enabled).
trait ReplayRepository {
    /// Atomically records `hash` until `until`; false while another live record holds it.
    async fn take(&self, hash: &TokenHash, until, now) -> Result<bool>;
    async fn release(&self, hash: &TokenHash) -> Result<()>;                          // after a failed exchange
    async fn purge(&self, before) -> Result<u64>;
}
// Email sign-in only (optional fields of `Ports`, all required while `email` is enabled; the
// facade fills `keyed` with `HmacHasher` under its `crypto` feature).
trait Mailer { async fn send(&self, mail: &Mail) -> Result<()>; } // `rsauth::smtp::SmtpMailer` (feature `smtp`), or the application's own: a provider API, a queue
trait KeyedHasher { fn hash(&self, key: &[u8], message: &str) -> TokenHash; }    // HMAC-SHA256 in rsauth-crypto
trait EmailRepository {
    /// Under advisory locks on the account (a change) and the mailbox: unless `limit`
    /// challenges of the mailbox (`Email::mailbox`, without `+tag`), or for a change `limit`
    /// changes of the account, were created after `since`, supersede the open challenges of the
    /// same key and insert this one (`true`).
    async fn issue(&self, challenge: &Challenge, since, limit: u32) -> Result<bool>;
    async fn redeem(&self, key: &ChallengeKey, codes: &[TokenHash], at, max: u32) -> Result<Option<Challenge>>; // Challenge::attempt in one transaction
    async fn redeem_link(&self, purpose: Purpose, tokens: &[TokenHash], at, max: u32) -> Result<Option<Challenge>>; // the link token of a sign_in or recover challenge; another purpose never matches
    async fn enroll(&self, user: NewUser, email: &Email, pending: bool) -> Result<(User, bool)>; // account with a verified address; an existing one wins
    async fn verify(&self, user: UserId, email: &Email, at) -> Result<User>;          // EmailTaken when another account verified it
    async fn promote(&self, user: UserId, at) -> Result<User>;                        // first-run setup, as `IdentityRepository::claim`
    async fn purge(&self, before) -> Result<u64>;
}
// Key vault (fields `vaults`, `sharing`, `digest`, and `vault_keys` of `Ports`, all required: `BuildError::VaultUnavailable` otherwise; the facade fills them under its `postgres` and `crypto` features, `vault_keys` from `AUTH_ENCRYPTION_KEY`).
trait VaultRepository {
    async fn relay_transfer(&self, session: VaultTransferSession, operation: VaultTransferOp) -> Result<VaultTransferReply>; // locks the vault, the transfer and its sessions, applies `StoredTransfer`, saves it
    async fn find(&self, user: UserId) -> Result<Option<Vault>>;                       // slots sorted by id
    async fn status(&self, user: UserId) -> Result<Option<VaultStatus>>;               // key id and epoch, no slots
    async fn insert(&self, vault: &Vault, sharing: &SharingKey, server_key: Option<&[u8]>) -> Result<bool>; // one transaction with the sharing key and the server's copy; false when the user has a vault
    async fn save(&self, vault: &Vault, epoch: i64, replaced: Option<Replaced>, server_key: Option<&[u8]>) -> Result<bool>; // header and whole slot set, only while the stored epoch is `epoch`; a rotation stores the retired key and the next sharing key with it; no server slot deletes the server's copy
    async fn server_copy(&self, user: UserId) -> Result<Option<ServerCopy>>;          // sealed copy with key id and verifier, one snapshot; None without a server slot
    async fn restore_server_copy(&self, user: UserId, kid: &Kid, sealed: &[u8]) -> Result<bool>; // only while the vault has `kid` and a server slot
    async fn delete(&self, retired: &RetiredKey, created_at) -> Result<bool>;         // start over: vault, slots, server's copy, sharing key, groups; stores the key; `VaultInUse` from a foreign key without cascade
    async fn started_over(&self, since, after) -> Result<Vec<StartedOver>>;           // oldest first, 500 at most
    async fn retired(&self, user: UserId) -> Result<Vec<RetiredKey>>;                 // oldest first
    async fn touch(&self, user: UserId, slot: SlotId, at: DateTime<Utc>) -> Result<bool>; // last_used_at; the epoch stays
}
trait SharingRepository {
    // A snapshot of the account's visible changes, including the clock, vault key, and trust revision.
    // More than the limit only to include every group at the last change position. None without a vault.
    async fn page(&self, user: UserId, since: Since, limit: i64) -> Result<Option<GroupPage>>;
    // The same group item as a page, with all past keys and headers from the requested epoch.
    async fn view(&self, id: GroupId, user: UserId, from: Option<i64>) -> Result<Option<GroupItem>>;
    // Lock accounts and groups before validating the batch. Take one clock position before writing.
    async fn change_groups(&self, changes: &GroupChanges) -> Result<Changed>;
    async fn memberships(&self, user: UserId, groups: &[GroupId]) -> Result<Vec<Membership>>;
    async fn remove(&self, groups: &[GroupId]) -> Result<usize>;
    // Other sharing operations described in ADR-024.
}
trait Digest { fn sha256(&self, data: &[u8]) -> [u8; 32]; }                           // SHA-256 in rsauth-crypto (`ShaDigest`); the core compares the proof's hash with the verifier in constant time
trait KeyBoxes { fn public_key(..); fn receive(..); fn hand_over(..); fn verifier(..); } // X-Wing boxes of data keys between devices and the server (rsauth-crypto `VaultBoxes`, on rsauth-vault's format); `VaultKeys` adds the sealing at rest under `AUTH_ENCRYPTION_KEY`
// Two-factor authentication only (optional fields `mfa` and `mfa_crypto` of `Ports`, both required while `AUTH_MFA` is on; the facade fills them with `SqlxMfaRepository` and `MfaCipher`).
trait MfaRepository {
    async fn factors(&self, user) -> Result<Factors>;                                 // confirmed authenticator, unused recovery codes
    async fn totp(&self, user) -> Result<Option<TotpFactor>>;                          // confirmed or not
    async fn begin(&self, factor: &TotpFactor) -> Result<bool>;                       // insert or replace an unconfirmed one; false while one is confirmed
    async fn confirm(&self, seen: &TotpFactor, step: i64, secret: Option<&[u8]>, at) -> Result<bool>; // only while `seen` is unchanged, unconfirmed, and `last_step < step`
    async fn advance(&self, user, step: i64, secret: Option<&[u8]>) -> Result<bool>;  // only while confirmed and `last_step < step` (one statement: no replay)
    async fn remove(&self, user, keep: bool) -> Result<Removal>;                      // the authenticator, and the recovery codes when no key remains; `keep` refuses the last primary factor
    async fn replace_codes(&self, user, hashes: &[TokenHash], at) -> Result<bool>;    // only while a primary factor (authenticator or key) exists
    async fn redeem_code(&self, user, hashes: &[TokenHash], at) -> Result<bool>;      // one unused match, only while a primary factor exists
    async fn delete_codes(&self, user) -> Result<u64>;
    async fn issue(&self, challenge: &MfaChallenge) -> Result<()>;
    async fn challenge(&self, hash: &TokenHash, at) -> Result<Option<MfaChallenge>>;  // unexpired only
    async fn consume(&self, hash: &TokenHash, at) -> Result<bool>;                    // deletes an unexpired challenge; false if gone
    async fn reserve(&self, user, at, since, threshold) -> Result<Reservation>;       // the lockout steps of `UserRepository`, in `auth.mfa_failures`
    async fn lock(&self, user, seen: Lockout, until) -> Result<bool>;
    async fn clear(&self, user, at) -> Result<Option<Lockout>>;
    async fn step_up(&self, user, session: SessionId, method: AuthMethod, at) -> Result<bool>; // aal2, stepped_up_at, the factor added to methods
    async fn purge(&self, expired, stale) -> Result<u64>;                             // challenges expired before `expired`, unconfirmed authenticators created before `stale`
}
trait MfaCrypto {                                                                     // `MfaCipher` in rsauth-crypto
    fn seal(&self, key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8>;          // XChaCha20-Poly1305, random nonce first
    fn open(&self, key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>>;
    fn hmac_sha1(&self, key: &[u8], message: &[u8]) -> [u8; 20];                       // TOTP; the core truncates (RFC 4226)
    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> [u8; 32];                     // recovery code hashes
    fn random(&self) -> [u8; 32];
}
// Security keys only (optional fields `passkeys` and `webauthn` of `Ports`, both required while `AUTH_MFA_WEBAUTHN` is on; the facade fills them with `SqlxPasskeyRepository` and, with its `webauthn` feature, `WebAuthnVerifier`).
trait PasskeyRepository {
    async fn list(&self, user) -> Result<Vec<Passkey>>;                               // oldest first
    async fn add(&self, key: &Passkey, max: usize, enrollment: Option<&TokenHash>) -> Result<Added>; // one transaction under the account lock: count, unique credential id, and with `enrollment` the challenge consumed and no primary factor yet
    async fn rename(&self, user, id: PasskeyId, label: &str) -> Result<bool>;
    async fn remove(&self, user, id: PasskeyId, keep: bool) -> Result<Removal>;       // and the recovery codes when no primary factor remains
    async fn used(&self, seen: &Passkey, sign_count: u32, backup_state: bool, at) -> Result<bool>; // only while the stored counter is `seen.sign_count`
    async fn start(&self, ceremony: &Ceremony) -> Result<()>;                         // one open ceremony per account and purpose: replaces an older one
    async fn take(&self, user, purpose: CeremonyPurpose, binding: &[u8], at) -> Result<Option<Ceremony>>; // deletes and returns an open matching ceremony
}
// Password sign-in only (optional fields `opaque_records` and `opaque` of `Ports`, both required while `password` is enabled; the facade fills them with `SqlxOpaqueRepository` and, with its `opaque` feature, `rsauth_opaque::Server`).
trait OpaqueServer {                                                                  // stateless; every call gets the setup (`AUTH_OPAQUE_SETUP`)
    fn suite(&self) -> &'static str;                                                  // `opaque-v1`, stored in every record
    fn public_key(&self, setup: &[u8]) -> Result<Vec<u8>>;
    fn register(&self, setup: &[u8], request: &[u8], identifier: &[u8]) -> Result<Option<Vec<u8>>>; // None: the request does not parse
    fn record(&self, upload: &[u8]) -> Option<Vec<u8>>;
    fn start(&self, setup: &[u8], record: Option<&[u8]>, request: &[u8], identifier: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>>; // (state, response); a fake record without one
    fn finish(&self, state: &[u8], finalization: &[u8]) -> Option<Vec<u8>>;           // the session key, when proven
}
trait OpaqueRepository {
    async fn find(&self, username: &Username) -> Result<Option<(User, Option<OpaqueRecord>)>>;
    /// One transaction: pg_advisory_xact_lock(<fixed key>), count active administrators, insert the
    /// user and its record. With none the new user becomes `administrator` (only if
    /// `policy.setup_token_ok`); otherwise `policy.registration` must not be `off`, the role is
    /// `user`, and the account is pending under `pending`. Decided inside the lock, so two
    /// concurrent first registrations produce exactly one administrator.
    async fn sign_up(&self, user: NewUser, record: NewRecord, policy: RegisterPolicy) -> Result<User>;
    async fn save(&self, user: UserId, record: NewRecord) -> Result<()>;               // insert or replace, delete any enrollment, in one transaction under the user row lock
    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> Result<User>; // an account without a credential, with its enrollment
    async fn reset(&self, enrollment: &OpaqueEnrollment) -> Result<()>;               // delete record and old enrollment, store the new one, one transaction under the row lock
    async fn offer(&self, enrollment: &OpaqueEnrollment) -> Result<()>;               // store the new enrollment in place of an old one, keep the record (password recovery)
    async fn enrollment(&self, hash: &TokenHash, at) -> Result<Option<(User, OpaqueEnrollment)>>; // an unexpired enrollment, not spent
    async fn enroll(&self, user: UserId, hash: &TokenHash, record: NewRecord) -> Result<bool>; // spends the enrollment and stores the record atomically; false when spent, replaced, or expired
    async fn start(&self, state: &OpaqueState) -> Result<()>;
    async fn take(&self, hash: &TokenHash, purpose: OpaquePurpose, at) -> Result<Option<OpaqueState>>; // deletes and returns an unexpired state of that purpose
    async fn purge(&self, before) -> Result<u64>;                                     // expired states and expired enrollments
    async fn identifier(&self, user: UserId, suite: &str, keys: &[String]) -> Result<Option<Vec<u8>>>; // the credential identifier of a record of this suite under one of these server keys; the vault binds password slots to its digest (ADR-016)
    async fn count(&self, suite: &str, server_key: &str) -> Result<u64>;            // records of this suite under this server key (ADR-017)
    async fn rekey(&self, user: UserId, from: &str, record: NewRecord) -> Result<bool>; // replace the record only while it is still under `from`, under the row lock; false otherwise
}
trait PasskeyVerifier {                                                               // `WebAuthnVerifier` in rsauth-webauthn
    fn register(&self, expected: &Expectation, response: &Attestation) -> Result<NewCredential, Rejection>;
    fn authenticate(&self, expected: &Expectation, response: &Assertion, public_key: &[u8]) -> Result<Verified, Rejection>;
}
```

`RegisterPolicy` holds what the service decided before the lock (`registration`, the setup token check result) and `decide` returns an `Admission` (role, and whether the account is pending); the repository repeats the count of active administrators inside the lock and returns `SetupRequired` or `RegistrationClosed` when the state changed. `UserPatch::approve` clears `pending_since`. `administrators()` has a default (any account counts as one) so implementations written for 0.1 keep compiling.

The rules the repositories apply inside their transactions are defined in core so every implementation shares them: `RegisterPolicy::decide(count)` (first administrator), `User::ensure_admin_remains(next, others)` (last-administrator guard), `Lockout::reserve` / `Lockout::lock` / `Lockout::holds` / `Lockout::is_stale` (the lockout steps), `check_setup_open(count)` (first-run setup without a password), `Leaving::check` (the last manager of a group), `DeviceTiming::advance` (device sign-in polls), and `VaultTransferSession::admit` with `StoredTransfer::begin` and `StoredTransfer::advance` (a vault transfer's sessions, polls, attempts and single delivery). The services receive their adapters bundled as `Ports`.

### Services

| Service | Operations |
| --- | --- |
| `AuthService` | Holds the services of the enabled methods (`opaque()`, `microsoft()`, `oidc()`, `google()`, `apple()`, `okta()`, `auth0()`, `email()`, and `session_service()` while a method with sessions is on) and what they share: `setup_status()` (needs setup, who may register, methods, password recovery), `identify(bearer)` (a token with `.` goes to Microsoft sign-in, any other to the session lookup, each only while its method is on; pending accounts included) and `verify(bearer)` (the same, refusing pending accounts), `me`, `update_profile(display_name)`, `approve(id)` and `reject(id)` (the application's decision on a pending account; reject deletes it), `recovery()` and `signup()` (while they are on), `user(id)` and `users(ids)` (account reads without a caller, for background work), `purge` |
| `SessionService` | Built while `password`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, or `forward` is enabled; the sessions these methods issue: `verify(token)` (hash, load session plus user, reject expired, disabled, or deleted, and sessions established with a method that is now off; slide `last_used_at` at most hourly), `logout(principal)`, `list`, `revoke(session_id)`, `revoke_others`, `purge` (expired sessions) |
| `OpaqueService` | Password sign-in, built only while `password` is enabled ([OPAQUE Password Authentication](#opaque-password-authentication)): `login_start(username, request, client)` and `login_finish(login, finalization, server_proof, client)` (a `SignIn` outcome: a session, or the second step while `AUTH_MFA` is on), `register_start(username, request)` and `register_finish(registration, display_name, setup_token, record, client)`, `change_start(principal, credential_request, registration_request, client)` and `change_finish(principal, change, finalization, server_proof, record, client)` (revokes other sessions; a wrong current password counts toward the lockout and fails as a validation error on `current`), `enroll_start(enrollment, request)` and `enroll_finish(registration, record)` (an administrator's or a recovery's enrollment token; the finish revokes the account's sessions, access tokens, and challenges), `server_key()`, `suite()`, `purge` (expired states and enrollments, and the failure records of unknown usernames that no longer count). `register_start` and `enroll_start` have no rate limit of their own: run `auth.limiter().check` first without axum |
| `MicrosoftService` | Built only while `microsoft` is enabled: `verify(token)` (the verifier checks the token; the linked account is loaded, or created on the first sign-in; a disabled account is refused), `setup(principal, setup_token)` (first administrator) |
| `OidcService` | One instance per ID token method, each built only while its method is enabled: `oidc`, `google`, `apple`, `okta`, and `auth0` (the same rules with the provider's settings, a verifier port each such as `Ports::google`, and sessions with the method's own `methods`, such as `{google}`): `sign_in(id_token, nonce, client)` (the verifier checks the ID token; its `nonce` must be the one made from the value given and `AUTH_PUBLIC_URL`; the token's hash is recorded in `ReplayRepository`, refused if already there; the linked account is loaded, or created on the first sign-in; a disabled account is refused; then a session with `methods` `{oidc}`; a failed exchange releases the record), `setup(principal, setup_token)` (first administrator, for callers signed in with `oidc`), `purge` (records of exchanged tokens past their lifetime), `config()` |
| `EmailService` | Built only while `email` is enabled: `start(email, client)` and `change(principal, email, client)` (validate and check the per-IP start limit, then return a `Delivery` whose `send()` stores the challenge and calls the `Mailer` after the client got its answer; `change` also needs the password confirmed in the session, or for an account without one a recent sign-in, `REAUTH_REQUIRED` otherwise, and an approved account), `redeem_code(email, code, client)` and `redeem_token(token, client)` (redeem a sign-in challenge, for a `SignIn` outcome; the account with the verified address, or a new one by `AUTH_EMAIL_NEW_ACCOUNTS`; then a session with `methods` `{email}`), `confirm(principal, code, client)` (the address becomes the caller's verified email), `setup(principal, setup_token)` (first administrator), `purge` |
| `AccessTokenService` | Built only while `AUTH_ACCESS_TOKENS` is on ([ADR-022](../adr/022-personal-access-tokens.md)); needs `Ports::access_tokens`: `create(principal, input)` (a session of an approved account, signed in within `AUTH_RECENT_SIGNIN_MINUTES`, `REAUTH_REQUIRED` otherwise, past the step-up check; a name, at least one scope, and 1 to `AUTH_ACCESS_TOKEN_MAX_DAYS` days; at most 50 per account; the token once), `list(principal)` and `revoke(principal, id)` (sessions only), `verify(bearer, scope)` (only `rsauth_pat_` tokens; unknown, expired, revoked, or of a disabled or deleted account is `UNAUTHORIZED`, pending `ACCOUNT_PENDING`, without the scope `FORBIDDEN`; `last_used_at` at most hourly), `purge` |
| `VaultService` | Always built ([Key Vault](#key-vault)): `status(user)` (key id and epoch, for application servers), `get(principal)`, `create(principal, input)` (with the sharing key, and the server's copy with a server slot; the first vault needs only the sign-in, one after starting over, and starting over itself, a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` from every caller), `change(principal, change)` (adds, replaces, removes slots; a new server slot brings the server's copy), `rotate(principal, rotation)` (with the sharing key sealed under the new key, stored in the same transaction; without a server slot it ends the server's copy), `open(principal, device_key)` (the key sealed to a device, full sessions only), `open_for(user, reason, job)` (the key for a server job, logged with its reason), `open_for_job(user, reason, job)` (a borrowed account capability for server jobs that share), `restore(principal, proof, sealed)` (the server's copy again for a stale server slot), `start_over(principal, kid)`, `started_over(since)`, `server_key()`, `server_can_open(user)`, `next(principal)`, `retired(principal)` (the keys no longer used, ADR-023), `used(principal, id)`; every write but `used` and `start_over` checks the proof, then the epoch; pending accounts are refused |
| `SharingService` | Built with `VaultService` ([ADR-024](../adr/024-sharing-between-encrypted-accounts.md)): `get`, `save` (needs the vault's proof, and a step-up for a new public key), `person(principal, user)`, `people(principal, accounts)`, `groups`, `page(principal, since)`, `group(principal, id, from)`, `create`, `change`, `accept`, `leave`, `rejoin`, and `delete` for signed-in callers (`create`, `change`, and `delete` with the vault's proof); `membership(group, user)` (accepted members only) and `remove(group)` for application servers |
| `RecoveryService` | Built only while `password` and `email` are enabled, `AUTH_PASSWORD_RECOVERY_URL` is set ([Sign-In Methods](#sign-in-methods)): `forgot(email, client)` (validates, counts the start against the client IP, returns a `Delivery` that mails a `recover` challenge only to an enabled account with a password whose verified address it is), `reset_token(token, client)` and `reset_code(email, code, client)` (redeem the challenge once and offer the account an OPAQUE enrollment, keeping the old password until the enrollment replaces it; the answer is an `Enrollment`), reached through `RsAuth::recovery()` and `AuthService::recovery()` |
| `MfaService` | Built only while `AUTH_MFA` is on ([Two-Factor Authentication](#two-factor-authentication)): `verify(challenge, code, client)` (second step of a sign-in: a session with `aal2`), `step_up(principal, code, client)`, `begin(principal)` and `confirm(principal, code, client)` (enroll an authenticator), `enroll(challenge)` and `finish(challenge, code, client)` (enrollment a required role must do before its session), `remove(principal, code, client)`, `generate(principal, code, client)` and `clear(principal, code, client)` (recovery codes), `summary(user)`, `purge`; while `AUTH_MFA_WEBAUTHN` is on also `sign_in_options(challenge, client)`, `step_up_options(principal)`, `register_options(principal, passkey)` and `register(principal, attestation, label, passkey)` (with `passkey`, a discoverable key that verifies the user, stored as a sign-in passkey; `METHOD_DISABLED` while `passkey` is off), `enroll_options(challenge, client)` and `enroll_key(challenge, attestation, label, client)`, `passkeys(principal)`, `rename(principal, id, label)`, and `remove_key(principal, id, proof, client)`, and while `AUTH_MFA_ADMIN_RESET` is on `reset(actor, id)` (an administrator with step-up clears another account's second factors and revokes its sessions), and `verify`, `step_up`, and the changes take a code or an assertion (`impl Into<MfaProof>`); `OpaqueService::login_finish` and `EmailService::redeem_code` / `redeem_token` return the `SignIn` outcome (`Session`, `MfaRequired`, `EnrollmentRequired`) |
| `PasskeyService` | Built only while `passkey` is enabled ([ADR-015](../adr/015-passkey-sign-in.md)); needs `AUTH_MFA` and `AUTH_MFA_WEBAUTHN`: `begin(client)` (a ceremony in `auth.passkey_challenges` for 5 minutes, bound to no account; a `PasskeyStart` with its token and request options without `allowCredentials`, user verification required) and `finish(token, assertion, client)` (takes the ceremony once, finds the sign-in passkey by credential id, checks the signature, then user verification from the signed flags, the stored user handle, a rising counter, and unchanged backup eligibility, where only a verified assertion that breaks one of these rules counts toward the second-step lockout, which never refuses one that passes; every failure answers `PASSKEY_REJECTED`; a disabled account is refused after a valid assertion; then a session with `methods` `{passkey}` at `aal2`), `purge`, reached through `RsAuth::passkey()` and `AuthService::passkey()` |
| `ForwardService` | Built only while `forward` is enabled ([ADR-021](../adr/021-forward-auth.md)); needs `Ports::identities`: `sign_in(peer, users, names, client)` (believes the asserted user only when `peer`, the connection's own address, lies in `AUTH_FORWARD_PROXIES` and there is exactly one user value and at most one name value, each UTF-8, 1 to 255 characters, without control characters, commas, or surrounding spaces; anything else is `UNAUTHORIZED`; the account linked to (`forward`, provider name, user) is loaded or created on the first sign-in; a disabled account is refused; then a session with `methods` `{forward}`), `setup(principal, setup_token)` (first administrator, for callers signed in with `forward`), `config()`, reached through `RsAuth::forward()` and `AuthService::forward()` |
| `AdminService` | `list`, `get`, `update` (role, disabled, display name; every change ends that user's sessions, access tokens, and challenges in the same transaction), `approve`, `reject`, `delete`, and while password sign-in is on `invite` (an account without a credential), `enroll` (a password reset to an enrollment), both returning an `Enrollment` token, and `unlock`; refuses to remove, disable, or demote the last active administrator; caller must be `administrator` |
| `SignupService` | Built only while `AUTH_SIGNUP_LINK_URL` is set ([ADR-014](../adr/014-self-signup.md)); needs `Ports::signups` and `Ports::mailer`: `request(principal, input, client)` (a pending account's contact address and note; stores the request with two fresh single-use tokens and returns a `Notice` that mails the administrators, or `AUTH_SIGNUP_NOTIFY`, the Approve and Reject links), `review(token, caller)` (the request a token belongs to; spends nothing), `decide(token, caller)` (approves or deletes the account; one decision per request), `approve(actor, id)` and `reject(actor, id)` (the administration API's, with the mail to the person); all of them need a signed-in active administrator, with a recent step-up for decisions while `AUTH_MFA` is on |
| `LoginGuard` | Brute-force protection; see [Brute-Force Protection](#brute-force-protection) |
| `RateLimiter` | In-memory token buckets per client IP for the public routes |

Rules:

- Unknown usernames get a fake OPAQUE record and the same "Invalid username or password." error, so answers, timing, and messages do not reveal accounts.
- Disabled users cannot sign in and their sessions stop verifying immediately.
- A request cannot outlive the access it started with. The axum guard checks a request with a body from its headers and again after the body arrived (within 60 seconds). The writes of an administrator, a new password or address, a new access token, and a new authenticator or key check the session, role, and proven password again inside their transaction (`Caller`). A new password, a password reset or recovery, and an administrator's change of the account or reset of its second factors end the old access in that same transaction.
- Sessions slide for `session_ttl` (30 days) up to `session_max` (90 days) from creation.
- While no active administrator exists (approved and enabled), the first one needs the setup token (configured, or 32 random bytes generated at startup and logged once), with password registration or the Microsoft, OpenID Connect, or email setup route. Comparison is constant-time. After that, registration follows `AUTH_REGISTRATION` and creates `user` accounts only: refused (`off`), pending until approved (`pending`), or active (`open`). Pending accounts do not end setup.

### Sign-In Methods

`AUTH_METHODS` (default `password`) decides at startup which methods run; [ADR-003](../adr/003-sign-in-methods.md) records why.

- **Build time.** Each method is a Cargo feature (`password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, `forward`) of the core, the axum adapter, and the facade. A build without a method has none of its service, routes, or storage wiring, and none of its dependencies; `AUTH_METHODS` naming it is a configuration error. `scripts/check-methods.sh` (CI) builds the facade with each method alone and checks that it compiles without warnings and pulls in no crate of another method.
- **Isolation.** A method that is off has no service object (so no OPAQUE setup, no verifier, no key fetch), no routes (its paths answer like any unknown path), and no token checks: `AuthService::identify` refuses its kind of token before reading it. A session verifies only while every method it was established with is on (it verifies again if that method is turned back on within its lifetime), and while password sign-in is off administration touches no password: invite, enroll, and unlock are not mounted and fail with `METHOD_DISABLED`. Core tests seal the ports of a disabled method and fail if any is called.
- **Token kinds.** Session tokens are base64url without `.`; Microsoft access tokens are JSON Web Tokens (`header.payload.signature`). The guard reads up to 16 KiB. OpenID Connect, Google, Apple, Okta, and Auth0 ID tokens are never bearer tokens: they are exchanged once at `POST /auth/oidc/session`, `POST /auth/google/session`, `POST /auth/apple/session`, `POST /auth/okta/session`, or `POST /auth/auth0/session`.
- **Microsoft tokens** are checked on every request by `rsauth-microsoft`: RS256 only, a key from the tenant's key set by `kid` (keys fresh for a day, then answering while one refresh runs behind them; an unknown `kid` refreshes at most once per five minutes with one fetch for concurrent requests, in a task a cancelled request cannot abort; stored keys are used up to three days while refreshes fail; with no usable keys stored, the next fetch starts after ten seconds instead of five minutes), then `ver` `2.0`, `iss` `https://<host>/<tenant-id>/v2.0`, `tid`, `aud` (client id, `api://<client-id>`, extras), `azp` among `AUTH_MICROSOFT_CLIENTS` when that list is set, `exp` and `nbf` with 60 seconds of skew, `scp` containing the configured scope (app-only tokens fail), and a GUID `oid`. The optional claim `auth_time` is the caller's sign-in time, which only the vault uses. Claims are read only after the signature checks out. Any failure is `Unauthorized`, logged at debug level as `rsauth.microsoft.token-rejected` with a reason. Keys that cannot be fetched at all are an internal error (`rsauth.microsoft.keys.unavailable`).
- **OpenID Connect ID tokens** ([ADR-005](../adr/005-openid-connect.md)) are checked once, at the exchange, by `rsauth-oidc`. The verifier reads `<issuer>/.well-known/openid-configuration`, requires its `issuer` to equal the configured one exactly, and fetches the key set from its `jwks_uri` only on the issuer's origin (or the URL pinned in `AUTH_OIDC_KEYS_URL`), with the same caching, refresh, size, and timeout rules as Microsoft. The header's `alg` must be in `AUTH_OIDC_ALGORITHMS` (default `RS256`, `ES256`; `none` and `HS*` are refused at configuration and again at parsing), the key is the one `kid` names and must fit the algorithm, and claims are read only after the signature checks out: `iss` exactly (the issuer or one of `AUTH_OIDC_ISSUER_ALIASES`), `aud` containing the client id, `azp` required with several audiences and equal to the client id when present, `exp`, `nbf`, and `iat` with `AUTH_OIDC_CLOCK_SKEW_SECS` (60), `iat` no older than `max_age` (ten minutes), `sub` of 1 to 255 characters, and `hd` one of `AUTH_OIDC_HOSTED_DOMAINS` when any are set. `OidcService` then requires the identity to belong to the configured issuer (also from a custom verifier), compares the `nonce` claim with the hash of `AUTH_PUBLIC_URL` and the value the client sent ([ADR-027](../adr/027-sign-in-bound-to-the-server.md)), in constant time, and refuses a token any instance already exchanged (`auth.oidc_exchanges`, inserted if absent before the session is created and deleted again when the exchange fails). Any failure is `Unauthorized`, logged at debug level as `rsauth.oidc.token-rejected`; keys that cannot be fetched are `rsauth.oidc.keys.unavailable`. Only `https` issuers, or `http` to the loopback host. `AUTH_OIDC_CLIENTS` adds client ids: `aud` must then contain one of them and `azp`, when present, be one of them.
- **Google ID tokens** ([ADR-019](../adr/019-google-and-apple-sign-in.md)) go through the same verifier with fixed settings: issuer `https://accounts.google.com` (alias `accounts.google.com`), key set `https://www.googleapis.com/oauth2/v3/certs` (pinned, since it is on another origin), RS256 only, ten minutes of age, and the client ids `AUTH_GOOGLE_CLIENT_ID` plus `AUTH_GOOGLE_CLIENTS` (Android tokens name the web client in `aud` and the Android client in `azp`), with `AUTH_GOOGLE_HOSTED_DOMAINS` for `hd`. The identity must be of provider `google`; a token the `oidc` verifier accepts never signs in at Google, and the reverse.
- **Apple identity tokens** ([ADR-019](../adr/019-google-and-apple-sign-in.md)) likewise: issuer `https://appleid.apple.com` (no alias), its key set on the same origin, RS256 only, ten minutes of age, and the client ids `AUTH_APPLE_CLIENT_ID` (a Services ID) plus `AUTH_APPLE_CLIENTS` (bundle ids). Apple's string-valued claims (`email_verified`, `is_private_email`) are not read. The identity must be of provider `apple`.
- **Okta ID tokens** ([ADR-026](../adr/026-okta-and-auth0-sign-in.md)) likewise: the configured issuer (an organization or one of its custom authorization servers, compared exactly), its key set on the same origin, RS256 only, ten minutes of age, and the client ids `AUTH_OKTA_CLIENT_ID` plus `AUTH_OKTA_CLIENTS`. The identity must be of provider `okta`.
- **Auth0 ID tokens** ([ADR-026](../adr/026-okta-and-auth0-sign-in.md)) likewise: issuer `https://<AUTH_AUTH0_DOMAIN>/`, its key set on the same origin, RS256 only (an application set to HS256 is refused), ten minutes of age, and the client ids `AUTH_AUTH0_CLIENT_ID` plus `AUTH_AUTH0_CLIENTS`. The identity must be of provider `auth0`.
- **No provider contact unless enabled.** The Microsoft key fetch, the OpenID Connect documents, and Google's, Apple's, Okta's, and Auth0's documents are fetched only by a verifier the facade builds for a method that is compiled in and listed in `AUTH_METHODS`, and only once the first token of that method arrives.
- **Accounts.** `auth.identities` links (provider, tenant, subject) to an account: (`microsoft`, tenant id, object id), (`oidc`, issuer, `sub`), (`google`, issuer, `sub`), (`apple`, issuer, `sub`), (`okta`, issuer, `sub`), (`auth0`, issuer, `sub`), or (`forward`, `AUTH_FORWARD_PROVIDER`, the asserted user). The first token of a person without one creates an account with role `user`: the username from `preferred_username` (OpenID Connect, Okta; its local part when it holds an `@`) or the email's local part (`jane.doe@...` becomes `jane_doe`, then `jane_doe_2` and so on, then random suffixes while taken) and the display name from `name`. It is pending unless `AUTH_MICROSOFT_NEW_ACCOUNTS=active` (or `AUTH_OIDC_NEW_ACCOUNTS=active`, `AUTH_GOOGLE_NEW_ACCOUNTS=active`, `AUTH_APPLE_NEW_ACCOUNTS=active`, `AUTH_OKTA_NEW_ACCOUNTS=active`, `AUTH_AUTH0_NEW_ACCOUNTS=active`). Email and name never select an account.
- **Email** ([ADR-006](../adr/006-email-sign-in.md)). One challenge per start: an 8-character Crockford base32 code (40 bits, read leniently, shown with a 4-character server tag the client checks, `ABCD-EFGH-JKMN`, [ADR-027](../adr/027-sign-in-bound-to-the-server.md)) and a 256-bit link token, stored as HMAC-SHA256 hashes keyed by `AUTH_EMAIL_SECRET` (the code's with its address or account id; `AUTH_EMAIL_SECRET_PREVIOUS` still verifies during a rotation), valid for `AUTH_EMAIL_TTL_MINUTES` (15) and once. Five wrong codes end the challenge's code, but not its link (a 256-bit token, so guesses cannot cancel the mail); a new challenge supersedes the address's earlier ones. `start` answers the same `202` for every address before anything depends on the address, and a challenge row is stored for every address, mailed or not. Every failed redemption is `401 INVALID_CODE`. The link opens a page of the application, which POSTs the token only when the person presses a button, so mail scanners consume nothing. Sign-in finds the account by its verified `email` only; any account with one (password accounts too) can sign in by email, and signed-in people confirm an address with `change` and `confirm`. `change` needs a session created within `AUTH_RECENT_SIGNIN_MINUTES` (10) (`401 REAUTH_REQUIRED`; callers without a session, as with Microsoft sign-in, always get it) and an approved account, and is limited per client IP, per mailbox, and per account (`AUTH_EMAIL_PER_HOUR` changes an hour), so it cannot mail arbitrary addresses at volume, also while new accounts are `off`. The per-address limit counts by mailbox: `jane+tag@example.com` counts as `jane@example.com` (for the limit only; identity keeps the address as given). New accounts follow `AUTH_EMAIL_NEW_ACCOUNTS` (`off`, `pending`, `open`), with the username from the address's local part. The password lockout is not touched. Codes, tokens, links, and full addresses are never logged.
- **Password recovery** ([ADR-013](../adr/013-smtp-mailer.md)). `RecoveryService` shares email sign-in's challenges (`auth.email_challenges`, purpose `recover`, bound to the account), delivery slots, per-IP and per-mailbox limits, and failure counts. `forgot` mails a code and a link (`AUTH_PASSWORD_RECOVERY_URL` with `#token=<token>`) only to an enabled account with a password whose verified address it is. `reset_token` or `reset_code` redeems the challenge once, checks that the address is still the account's verified one, and offers the account an OPAQUE enrollment (`OpaqueRepository::offer`): the old password stays until the enrollment is used, every session is revoked, the lockout is cleared, and open second-step challenges end; using the enrollment revokes sessions, access tokens, and challenges again (and ends the application's own credentials, `User::admits`), so nothing opened with the old password in between survives it. The answer is an `Enrollment` valid for `AUTH_EMAIL_TTL_MINUTES`; the client registers the new password with it at `/auth/opaque/enroll/start` and `/finish`. Second factors stay, so the next sign-in still asks for one.
- **Pending accounts.** The guard answers them `403 ACCOUNT_PENDING`, except `GET /auth/me`, `POST /auth/logout`, the Microsoft and OpenID Connect setup routes, and application routes behind `guard().admit_pending()` (`AuthUser::pending` tells). `guard().optional()` treats them, and disabled accounts, as anonymous. `AuthService::verify` refuses them too (`ACCOUNT_PENDING`); `AuthService::identify` returns them, for code that decides itself. The application approves with `AuthService::approve` (or rejects with `AuthService::reject`); an administrator with `POST /admin/users/{id}/approve` or `/reject`. With self-signup on ([ADR-014](../adr/014-self-signup.md)), a pending account of any method tells the administrators who it is with `POST /auth/signup`, and they decide from the mailed links. Approving an account that is not pending changes nothing. Pending administrators do not count as administrators.
- **Delete versus disable.** Deleting a provider-linked account removes its link, so the person's next sign-in creates a new account (pending by default). To keep someone out, disable the account or remove them at the provider. Removing someone at an OpenID Connect provider does not end their RSAuth sessions.
- **Usernames** are first come, first served across methods: with open password registration, someone can take the username a Microsoft account would derive, which then gets a suffix. Accounts are never matched by username, so this cannot hand over an account, but administrators should not identify people by username alone.
- **First administrator with a provider.** `POST /auth/microsoft/setup`, `POST /auth/oidc/setup`, `POST /auth/google/setup`, `POST /auth/apple/setup`, `POST /auth/okta/setup`, `POST /auth/auth0/setup`, or `POST /auth/forward/setup` with the setup token, while no active administrator exists, makes the caller an approved administrator (`IdentityRepository::claim`, under the same advisory lock as registration).

### Brute-Force Protection

Three layers, all on by default:

1. **Account lockout (persisted).** Every password check is reserved before it runs, in one atomic statement (`UPDATE ... WHERE <not locked and the window is not full> RETURNING`): the reservation counts the attempt as a failure and is refused while the account is locked or while `lockout_threshold` (default 5) failures, finished or still running, already fall inside the failure window (15 minutes). Concurrent attempts queue on the row, so a burst gets no more password checks than the threshold allows, and no OPAQUE work is spent on a refused one. A wrong password whose reservation reached the threshold locks the account until `now + lockout_duration`, but only while the stored state still holds the failures it saw (so concurrent failures lock once, and a correct password that finished first is not undone). The duration doubles with each consecutive lockout (`lockouts` counter): 15 minutes, 30, 60, and so on, capped at `lockout_max` (default 1 hour). The `lockouts` counter starts over once the last lock ended 72 hours ago (`Lockout::MEMORY`). While locked, login is refused **before** the password is checked, so even the correct password fails. A correct password clears `failed_count` and `lockouts` with a statement that leaves a locked account alone, so a lock that a concurrent failure set during the check still wins. Failures older than the window start a new count. An administrator can unlock an account, and an administrator password reset also unlocks it; an operator does the same in the database with `auth.unlock_account`.

   **Limit of wrong passwords in a row.** The account also counts wrong passwords since the last right one (`failed_streak`, however far apart). Past 100 (`Lockout::LIMIT`, after NIST SP 800-63B), a sign-in start from anything but a known device is answered with the fake record of an unknown username, so it fails as `InvalidCredentials` even with the right password and tells nothing about the account. A sign-in on a known device, a password recovery, an administrator's password reset or unlock, and `auth.unlock_account` start the count again. Somebody who knows a username can reach the limit, so tell people who cannot sign in on a new device to use one they know, reset the password by mail, or ask an administrator.

   A sign-in that proves the password gets a random **device token** (stored hashed in `auth.devices` with the record's credential identifier, the 20 used last per account). A login or password change start that carries a token of its account counts in that device's own state (`Subject::Device`, kept in `auth.login_failures`) instead of the account's, so strangers cannot lock a known device out. A new password voids the tokens, except the one of the device that made a change; a rekey keeps them. A token is looked up for unknown usernames too, so timing reveals nothing.

   Existing sessions stay valid during a lockout (the lock is about guessing, not compromise).
2. **Unknown usernames behave the same.** A username without an account goes through the same steps, with the same columns, in `auth.login_failures` (keyed by the lowercase username), so it locks after the same number of attempts on every instance and across restarts, with the same storage work per attempt, and lockout cannot be used to discover which usernames exist. Input that is not a valid username is never tracked by name (no account can have it, and it could only collide with a valid one); it still costs the dummy check. `AuthService::purge` deletes rows that no longer count: no failure inside the window and no lock within the last 72 hours.
3. **Per-IP limits (in memory, per instance).** Failed logins per client IP: 30 per 15 minutes, counted from the moment an attempt is admitted (running attempts count) and given back when its password proves right or it is refused before a check. Requests to the public routes (the OPAQUE sign-in, registration, and enrollment steps, `/auth/setup`, and the other methods' public routes) per client IP: 60 per minute (token bucket). Over either limit: `429` with `Retry-After`. These stop one client from locking out many accounts quickly.

A sign-in therefore costs, for a known and an unknown username alike: one lookup, one reservation statement, one password check, and on the threshold failure one lock statement.

The locked response is `429` with `Retry-After` and the code `ACCOUNT_LOCKED`, message "Too many failed sign-in attempts. Try again in N minutes." Logs: `rsauth.login.failed` (user id or `unknown`, client IP, count), `rsauth.login.locked` (user id, until), `rsauth.login.unlocked` (by administrator). Passwords and tokens are never logged.

Tradeoff: lockout lets an attacker who knows a username lock that person out temporarily. Device tokens keep the owner's own devices out of it; for any other device the capped duration, the per-IP limits, and the administrator unlock keep this bounded; the alternative (no lockout) allows unlimited slow guessing.

While `AUTH_MFA` is on, the second step has a lockout of its own (`auth.mfa_failures`, `AUTH_MFA_MAX_FAILURES` within the failure window lock it for `AUTH_MFA_LOCK_MINUTES`, doubled per consecutive lock up to a day, `429 MFA_LOCKED`), with the same atomic reservation. The password lockout does not slow the second step, since a correct password clears it; see [Two-Factor Authentication](#two-factor-authentication).

### Errors

`AuthError` variants carry human-readable messages and stable codes (dotted keys only for `Internal`). `AuthError::status` gives the HTTP status as a plain number, and `AuthError::public_message` the message clients see (the generic "An unexpected error occurred." for `Internal`, whose key and source belong in the log only), so applications on any framework answer the way the axum adapter does. The core depends on no HTTP crate for this:

| Variant | HTTP | Code |
| --- | --- | --- |
| `InvalidCredentials` | 401 | `INVALID_CREDENTIALS` |
| `Unauthorized` (missing, expired, or revoked token) | 401 | `UNAUTHORIZED` |
| `Forbidden` | 403 | `FORBIDDEN` |
| `Validation { field, message }` | 400 | `VALIDATION_ERROR` |
| `NotFound` | 404 | `ENTITY_NOT_FOUND` |
| `UsernameTaken` | 409 | `USERNAME_TAKEN` |
| `UserInUse` (an application row still references the account being deleted) | 409 | `USER_IN_USE` |
| `SetupRequired`, `RegistrationClosed` | 403 | same names, upper snake case |
| `LastAdministrator` | 422 | `LAST_ADMINISTRATOR` |
| `RateLimited { retry_after_secs }` | 429 + `Retry-After` | `RATE_LIMITED` |
| `AccountLocked { retry_after_secs }` | 429 + `Retry-After` | `ACCOUNT_LOCKED` |
| `AccountPending` (waits for approval) | 403 | `ACCOUNT_PENDING` |
| `InvalidCode` (an email code or link that is wrong, expired, used, or superseded) | 401 | `INVALID_CODE` |
| `EmailTaken` (another account verified the address) | 409 | `EMAIL_TAKEN` |
| `ReauthRequired` (the operation needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`) | 401 | `REAUTH_REQUIRED` |
| `MfaEnrollmentRequired` (an account whose role requires a second factor enrolls before a sensitive operation) | 401 | `MFA_ENROLLMENT_REQUIRED` |
| `MfaLocked { retry_after_secs }` (too many wrong second factors) | 429 + `Retry-After` | `MFA_LOCKED` |
| `StepUpRequired` (a sensitive operation needs a recent `aal2` session) | 401 | `STEP_UP_REQUIRED` |
| `LastFactor` (the role requires two-factor authentication) | 422 | `LAST_FACTOR` |
| `FactorExists` (an authenticator is already confirmed) | 409 | `FACTOR_EXISTS` |
| `MethodDisabled { method }` (Rust calls into a method that is off) | 403 | `METHOD_DISABLED` |
| `VaultExists` (the account already has a vault) | 409 | `VAULT_EXISTS` |
| `VaultMissing` (the account has no vault) | 404 | `VAULT_MISSING` |
| `VaultConflict` (the vault's epoch moved on since the client read it) | 409 | `VAULT_CONFLICT` |
| `ProofInvalid` (the proof of key possession does not match) | 403 | `PROOF_INVALID` |
| `LastSlot` (the change would remove the last key slot) | 422 | `LAST_SLOT` |
| `SharingMissing` (the account has no sharing key) | 404 | `SHARING_MISSING` |
| `SharingConflict` (the sharing key or group changed since the client read it, or a group id or key id was used before) | 409 | `SHARING_CONFLICT` |
| `LeftGroup` (a former member has to ask to rejoin before another invitation) | 400 | `LEFT_GROUP` |
| `VaultClosed` (only the person's devices can open the account) | 409 | `VAULT_CLOSED` |
| `ServerKeyLost` (the server cannot open its copy of the key, for example after losing `AUTH_ENCRYPTION_KEY`) | 409 | `SERVER_KEY_LOST` |
| `VaultInUse` (the person cannot start over while the application's records reference the vault without `ON DELETE CASCADE`) | 409 | `VAULT_IN_USE` |
| `LastManager` (the caller is the only accepted manager of a standalone group) | 422 | `LAST_MANAGER` |
| `PasskeyRejected` (a passkey sign-in with an unknown, expired, or spent ceremony, a credential that is not a sign-in passkey, or an assertion that does not pass) | 401 | `PASSKEY_REJECTED` |
| `Internal { key, source }` | 500 | `INTERNAL_ERROR` |

Applications that have their own error type map `AuthError` with a `From` impl in their adapter layer. `401` answers also carry `WWW-Authenticate: Bearer`, and `429` answers `Retry-After` (`AuthError::retry_after_secs`).

### Request Helpers

What any HTTP framework needs from a request, as functions on plain strings and addresses in the core (re-exported by the facade), so no application rewrites security-relevant parsing:

- `bearer(authorization)` reads the token of an `Authorization` header value `Bearer <token>`: scheme in any letter case, at most 16 KiB, no whitespace inside; anything else is `None`. The caller passes the token to `AuthService::verify`, which rebuilds the `Principal` from the database.
- `client_ip(peer, forwarded_for, trusted_proxies)` resolves the client address: the peer address of the connection, or, when the peer is a trusted proxy, the nearest `X-Forwarded-For` hop that is not one (see Client IP under [HTTP](#http-rsauth-axum)). The result feeds `ClientInfo::new` and `RateLimiter::check`.
- The public operations (`setup_status`, `register`, `login`, `OidcService::sign_in`, `EmailService::start`, `redeem_code`, `redeem_token`) are rate limited per client IP by `RateLimiter::check` (`auth.limiter()`), which the caller runs first; the axum adapter does this in a layer over the public routes.

## Storage (`rsauth-postgres`)

All tables live in the Postgres schema `auth`. The library's migrations are embedded in the crate and tracked in `auth._sqlx_migrations` (`Migrator::dangerous_set_table_name` plus `create_schema("auth")`), so they never collide with the application's own `_sqlx_migrations`. Applications call `rsauth_postgres::migrate(&pool)` before their own migrations and may use the [database contract](#schema-ownership) from their tables.

The library takes a `PgPool`. It can be the application's pool (same database, separate schema, foreign keys possible) or a pool to another database (no cross-database foreign keys).

Column order follows the template's `postgres-column-alignment` rule. Constraints use `text` plus `CHECK` rather than enum types, so adding values later is a plain migration.

The repositories (`SqlxUserRepository`, `SqlxSessionRepository`) use runtime-checked queries, never the `query!` macros, so building needs no database. `register`, `update`, and `delete` run in one transaction that first takes `pg_advisory_xact_lock` on a fixed key (the ASCII bytes of `rsauth`, padded with two zero bytes) and then locks the row, so the first-administrator decision and the last-administrator guard are serialized across connections and processes. `reserve`, `lock`, `clear`, `unlock`, and `prune` are single statements (`reserve` and `clear` read the stored state afterwards only when they refuse). Driver errors become `AuthError::Internal` with `rsauth.<table>.<operation>.failed` keys; a violation of the `lower(username)` unique index becomes `UsernameTaken`. Client IPs are bound as text and cast to `inet` (read back with `host(ip)`), so the crate needs no sqlx `ipnet` feature.

### `auth.users`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `updated_at` | `timestamptz` | not null |
| `disabled_at` | `timestamptz` | null; set means the account cannot sign in |
| `access_ended_at` | `timestamptz` | null; when the account's lasting credentials last ended ([ADR-025](../adr/025-what-applications-may-rely-on.md)) |
| `last_failed_login_at` | `timestamptz` | null |
| `locked_until` | `timestamptz` | null; set and in the future means login is refused |
| `failed_login_count` | `integer` | not null, default 0 |
| `lockout_count` | `integer` | not null, default 0 |
| `failed_streak` | `integer` | not null, default 0; wrong passwords since the last right one |
| `id` | `uuid` | primary key |
| `username` | `text` | not null; unique index on `lower(username)` |
| `display_name` | `bytea` | not null, `CHECK (octet_length(display_name) > 9)`; sealed by the `Sealer` ([ADR-020](../adr/020-sealed-display-names.md), [ADR-028](../adr/028-server-side-encryption.md)): a format version byte (`1`), the 8-byte id of the server key, then the XChaCha20-Poly1305 nonce and ciphertext under a key derived for display names and the account, bound to `auth.users.display_name` of the account's row. No query sorts or filters by it |
| `role` | `text` | not null, `CHECK (role IN ('administrator','manager','user'))` |
| `pending_since` | `timestamptz` | null; set while an account a provider sign-in created waits for approval (added later, so it follows the other columns) |
| `email_verified_at` | `timestamptz` | null; when the owner proved they read mail sent to `email` (added later) |
| `email` | `text` | null, lowercase; unique index on `lower(email)` where verified (added later) |

### `auth.login_failures`

The lockout state of usernames without an account and of known devices (keyed `device:<hex of the token hash>`, see [Brute-Force Protection](#brute-force-protection)), with the same columns as on `auth.users`.

| Column | Type | Notes |
| --- | --- | --- |
| `last_failed_login_at` | `timestamptz` | null |
| `locked_until` | `timestamptz` | null |
| `failed_login_count` | `integer` | not null, default 0 |
| `lockout_count` | `integer` | not null, default 0 |
| `failed_streak` | `integer` | not null, default 0 |
| `username` | `text` | primary key; the lowercase username |

### `auth.identities`

Links between identity provider accounts and `auth.users`, by the provider's stable ids.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `provider` | `text` | `CHECK (provider IN ('microsoft','oidc','google','apple','okta','auth0','forward'))`; primary key with `tenant` and `subject` |
| `tenant` | `text` | Microsoft tenant id (`tid`), or the OpenID Connect issuer URL |
| `subject` | `text` | Microsoft object id (`oid`), or the OpenID Connect `sub` |

### `auth.email_challenges`

Mailed email sign-in, address confirmation, and password recovery challenges ([ADR-006](../adr/006-email-sign-in.md)). Only hashes are stored.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null; index with `mailbox` for the per-address limit, and with `user_id` for the per-account limit |
| `expires_at` | `timestamptz` | not null; index for purging |
| `consumed_at` | `timestamptz` | null; set when redeemed or superseded |
| `attempts` | `integer` | not null, default 0; wrong codes |
| `id` | `uuid` | primary key |
| `user_id` | `uuid` | null, references `auth.users` on delete cascade; set exactly for `change` and `recover` |
| `code_hash` | `bytea` | not null; HMAC-SHA256 (key `AUTH_EMAIL_SECRET`) of the code with its address or account id |
| `token_hash` | `bytea` | not null, unique; HMAC-SHA256 (key `AUTH_EMAIL_SECRET`) of the link token |
| `purpose` | `text` | not null, `CHECK (purpose IN ('sign_in','change','recover'))` |
| `email` | `text` | not null; the lowercase address mailed |
| `mailbox` | `text` | not null; the address without a `+tag`, which the per-address limit counts by |

### `auth.oidc_exchanges`

The OpenID Connect ID tokens already exchanged for a session, shared by every instance ([ADR-005](../adr/005-openid-connect.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `expires_at` | `timestamptz` | not null; when the verifier could no longer accept the token (`iat` limit plus twice the clock skew); index for purging |
| `token_hash` | `bytea` | primary key; SHA-256 of the ID token |

### `auth.sessions`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `last_used_at` | `timestamptz` | not null; written at most once per hour |
| `expires_at` | `timestamptz` | not null; index for purging |
| `id` | `uuid` | primary key |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `token_hash` | `bytea` | not null, unique |
| `assurance` | `text` | not null, `CHECK (assurance IN ('aal1','aal2'))` |
| `ip` | `inet` | null |
| `user_agent` | `text` | not null, default `''` |
| `methods` | `text[]` | not null; for example `{password}`, `{oidc}`, or `{email}` |
| `via_device` | `boolean` | true for sessions issued by device authorization. Only other sessions can decide a grant. |

### `auth.device_requests`

[Browser approval for a device](../integration.md#browser-approval-for-a-device) uses one short-lived row per request. The primary key is the hash of a random 256-bit device code. A separate unique index holds the server-bound hash of the eight-symbol user code (40 random bits). The display includes the four-symbol server tag from [ADR-027](../adr/027-sign-in-bound-to-the-server.md). Each lookup also checks the registered client and verification URI. Expiry is indexed for cleanup on issuance.

Polling advances the next allowed time under a row lock. The browser can make one decision. Refusal is terminal and approval references the browser session with cascading deletion. A successful exchange locks and rechecks the caller, consumes the unexpired approval and inserts a separate session in one transaction. It preserves the browser's sign-in methods, assurance and authentication times. The two sessions may be revoked independently after exchange.

### `auth.access_tokens`

Personal access tokens of service clients ([ADR-022](../adr/022-personal-access-tokens.md)); the tables exist whether or not `AUTH_ACCESS_TOKENS` is on.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null, fixed at creation; index for purging |
| `last_used_at` | `timestamptz` | null before first use; written at most once per hour |
| `id` | `uuid` | primary key |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `token_hash` | `bytea` | not null, unique; SHA-256 of the whole token (`rsauth_pat_` and 32 random bytes) |
| `name` | `text` | not null, 1 to 64 characters |
| `scopes` | `text[]` | not null, at least one, each `read` or `write` |

### `auth.totp_factors`

One authenticator per account ([ADR-008](../adr/008-two-factor-authentication.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `confirmed_at` | `timestamptz` | null until a code confirms it; only confirmed rows are factors |
| `last_step` | `bigint` | not null, default 0; the newest accepted time step (no replay) |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `secret` | `bytea` | not null; a format version byte (`1`), the 8-byte id of the key that sealed it (`HMAC-SHA256(key, "rsauth.mfa.key-id")`), then the XChaCha20-Poly1305 nonce and ciphertext under that key (`AUTH_MFA_KEY`, or `AUTH_MFA_KEY_PREVIOUS` during a rotation), with the header and the account id as associated data; unknown versions and key ids are refused ([ADR-018](../adr/018-crypto-baseline.md)) |

### `auth.recovery_codes`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `used_at` | `timestamptz` | null until redeemed |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; primary key with `code_hash` |
| `code_hash` | `bytea` | HMAC-SHA256 of the code under a key derived from `AUTH_MFA_KEY` |

### `auth.mfa_challenges`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; index for purging |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade |
| `token_hash` | `bytea` | primary key; SHA-256 of the challenge token |
| `proof` | `bytea` | not null, 32 bytes; keyed hash of what the first factor proved: the password record's credential identifier or the mailed address |
| `purpose` | `text` | not null, `CHECK (purpose IN ('verify','enroll'))` |
| `method` | `text` | not null; the first factor (`password`, `email`) |

### `auth.mfa_failures`

The lockout of the second step, with the columns of `auth.login_failures`.

| Column | Type | Notes |
| --- | --- | --- |
| `last_failed_at` | `timestamptz` | null |
| `locked_until` | `timestamptz` | null |
| `failed_count` | `integer` | not null, default 0 |
| `lockout_count` | `integer` | not null, default 0 |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |

The same migration adds `auth.sessions.stepped_up_at` (`timestamptz`, null). All four tables and the column exist whether or not `AUTH_MFA` is on; the migration is expand only.

### `auth.passkeys`

Security keys and passkeys, at most 10 per account ([ADR-009](../adr/009-security-keys.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `last_used_at` | `timestamptz` | null until the first accepted assertion |
| `sign_count` | `bigint` | not null, default 0, `CHECK` 0 to 4294967295; never goes back |
| `id` | `uuid` | primary key (`PasskeyId`, UUID v7) |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `backup_eligible` | `boolean` | not null; fixed at registration |
| `backup_state` | `boolean` | not null; as of the last use |
| `discoverable` | `boolean` | null when the browser did not report `credProps` |
| `credential_id` | `bytea` | not null, unique across accounts (`passkeys_credential_id_key`), 1 to 1023 bytes |
| `public_key` | `bytea` | not null; the COSE key as received |
| `aaguid` | `bytea` | not null, 16 bytes |
| `user_handle` | `bytea` | not null, 1 to 64 bytes; the 32-byte HMAC handle of the account (keys from before passkey sign-in: the account id's 16 bytes) |
| `label` | `text` | not null, 1 to 64 characters |
| `transports` | `text[]` | not null, default `{}` |
| `sign_in` | `boolean` | not null, default `false`; a passkey registered for sign-in |

### `auth.webauthn_challenges`

Open WebAuthn ceremonies, one per account and purpose, single use, 5 minutes.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; index for purging |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; primary key with `purpose` |
| `purpose` | `text` | not null, `CHECK (purpose IN ('verify','step_up','register'))` |
| `binding` | `bytea` | not null; the challenge token hash or the session id the ceremony belongs to |
| `challenge` | `bytea` | not null; 32 random bytes |

Both tables exist whether or not `AUTH_MFA_WEBAUTHN` is on; the migration is expand only.

### `auth.passkey_challenges`

Open passkey sign-in ceremonies ([ADR-015](../adr/015-passkey-sign-in.md)), bound to no account, single use (`DELETE ... RETURNING`), 5 minutes. Exists whether or not `passkey` is enabled.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; index for purging |
| `token_hash` | `bytea` | primary key, 32 bytes; SHA-256 of the ceremony token |
| `challenge` | `bytea` | not null, 16 to 64 bytes |

### `auth.opaque_credentials`

One OPAQUE record per account, the only password credential ([ADR-011](../adr/011-opaque-password-authentication.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null; kept when the record is replaced |
| `changed_at` | `timestamptz` | not null; the last password change (the second factor's reuse window reads it) |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `suite` | `text` | not null, `CHECK (suite IN ('opaque-v1'))`; a record of a suite the server does not run answers like a missing one |
| `server_key` | `text` | not null; the server's public key (base64url) when the record was made; indexed for the counts of a setup rotation |
| `identifier` | `bytea` | not null, 1 to 255 bytes; the random credential identifier the OPRF key derives from |
| `record` | `bytea` | not null, at most 4096 bytes; the client's registration upload, which the server cannot open |

### `auth.opaque_states`

The server's side of an OPAQUE exchange between its round trips, under the SHA-256 hash of the token the client got; taken (deleted) once, 60 seconds, purged when expired.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at`, `expires_at` | `timestamptz` | not null; index on `expires_at` |
| `locked_until` | `timestamptz` | a lock this sign-in start set (its own proven finish lifts it) |
| `failures` | `integer` | not null, `>= 0`; the failures the start's reservation saw |
| `user_id` | `uuid` | references `auth.users` on delete cascade; null for an unknown username or a registration |
| `token_hash` | `bytea` | primary key, 32 bytes |
| `ip_counted_at` | `timestamptz` | when the start counted a failure of the client IP; set with `ip` |
| `purpose` | `text` | not null, `CHECK (purpose IN ('login','register','change','enroll','rekey-grant','rekey'))`; a `rekey-grant` state is a sign-in's grant to move its record (`AUTH_RECENT_SIGNIN_MINUTES`), a `rekey` state the registration that the grant started (60 seconds); each step takes only its own purpose |
| `username` | `text` | the username of a sign-in or registration |
| `identifier` | `bytea` | the credential identifier the finish stores or checks |
| `proved` | `bytea` | a rekey grant's or rekey's: the credential identifier of the record the sign-in proved, which the move replaces only while the account still has it |
| `state` | `bytea` | the OPAQUE server state of a sign-in or change |
| `enrollment` | `bytea` | 32 bytes; the enrollment hash an enrollment's finish spends |
| `ip` | `inet` | the client address whose failure the start counted; `CHECK ((ip IS NULL) = (ip_counted_at IS NULL))` |
| `device` | `bytea` | 32 bytes; the hash of the device token the start counts against, when it belongs to the account |

### `auth.devices`

The devices that signed in to an account with its password (see [Brute-Force Protection](#brute-force-protection)); an account keeps the 20 used last.

| Column | Type | Notes |
| --- | --- | --- |
| `used_at` | `timestamptz` | not null; the last sign-in of the device |
| `user_id` | `uuid` | references `auth.users` on delete cascade; index |
| `token_hash` | `bytea` | primary key, 32 bytes; the SHA-256 hash of the device token |
| `identifier` | `bytea` | not null; the credential identifier of the record the sign-in proved |

### `auth.opaque_enrollments`

An administrator's enrollment token for an account without a usable password ([ADR-011](../adr/011-opaque-password-authentication.md)); one per account (a new one replaces the old), spent once, deleted by any credential write, purged when expired.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; `AUTH_OPAQUE_ENROLL_HOURS` after `created_at`; index |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `token_hash` | `bytea` | not null, unique, 32 bytes; SHA-256 of the token |

### `auth.signup_requests`

A pending account's request for approval ([ADR-014](../adr/014-self-signup.md)); one per account (a new request replaces it and its tokens), deleted with the account, and in the transaction that approves or rejects it.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null; the first request |
| `updated_at` | `timestamptz` | not null; the latest request |
| `expires_at` | `timestamptz` | not null; `AUTH_SIGNUP_TTL_DAYS` after `updated_at` |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `verified` | `boolean` | not null; whether the sign-in method proved `email` |
| `method` | `text` | not null; `password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, or `forward` |
| `email` | `text` | where the person is told the decision |
| `note` | `text` | at most 1000 characters |
| `approve_hash` | `bytea` | not null, unique, 32 bytes; SHA-256 of the approve token |
| `reject_hash` | `bytea` | not null, unique, 32 bytes; SHA-256 of the reject token |

### `auth.vaults`

One row per account that has a vault ([ADR-007](../adr/007-e2ee-vault.md)); binary values are stored as the base64url text clients send, and the server never reads them.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `updated_at` | `timestamptz` | not null |
| `epoch` | `bigint` | not null, `CHECK (epoch >= 1)`; guards every change |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `kid` | `text` | not null; key id of the data key |
| `verifier` | `text` | not null; SHA-256 of the proof of key possession |
| `seal` | `text` | not null; the client's MAC over the header and slots |
| `scheme` | `text` | not null, `CHECK (scheme IN ('rsauth/v1'))`; how the client derives the key id, verifier, and seal ([ADR-018](../adr/018-crypto-baseline.md)) |

### `auth.vault_slots`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `updated_at` | `timestamptz` | not null |
| `last_used_at` | `timestamptz` | null; not sealed |
| `kdf_memory` | `integer` | null; KiB, passphrase slots only |
| `kdf_passes` | `integer` | null; passphrase slots only |
| `kdf_lanes` | `integer` | null; passphrase slots only |
| `id` | `uuid` | not null; chosen by the client, so unique per vault only (primary key with `user_id`) |
| `user_id` | `uuid` | not null, references `auth.vaults (user_id)` on delete cascade |
| `kind` | `text` | not null, `CHECK (kind IN ('passphrase','recovery_key','security_key','password'))` |
| `scheme` | `text` | not null |
| `label` | `text` | not null, default `''` |
| `kdf_alg` | `text` | null; with the other `kdf_*` columns, all set for a passphrase slot and all null otherwise (`CHECK`) |
| `kdf_salt` | `text` | null |
| `prf_salt` | `text` | null; with `credential_id`, both set for a security key slot and both null otherwise (`CHECK`) |
| `credential_id` | `text` | null; unique per vault where set |
| `wrap` | `text` | not null; `nonce.ciphertext` |
| `rp_id` | `text` | null; the relying party id of a security key slot's credential, never set on other kinds (`CHECK`) ([ADR-012](../adr/012-vault-security-keys.md)) |
| `salt` | `text` | null; the HKDF salt of a password slot; with `password_record`, both set for a password slot and both null otherwise (`CHECK`) ([ADR-016](../adr/016-vault-password-slots.md)) |
| `password_record` | `bytea` | null; 32 bytes (`CHECK`), SHA-256 of the account's OPAQUE credential identifier when the slot was wrapped; not sealed |

Partial unique indexes allow one `passphrase` slot (`vault_slots_passphrase_key`) and one `password` slot (`vault_slots_password_key`) per account, and another keeps a security key credential to one slot (`vault_slots_credential_key`). `auth.vault_server_keys` (`user_id` primary key, cascading from `auth.vaults`, `sealed`, `created_at`) holds the server's copy of the key of an account with a server slot, sealed at rest under `AUTH_ENCRYPTION_KEY` ([ADR-029](../adr/029-server-vault-slot.md)). `auth.vault_retired_keys` (`user_id` and `kid` primary key, `epoch`, `seal` (null for a key that ended by starting over), `next_kid` and `wrap` both set after a rotation and both null after starting over, `retired_at`) keeps the keys the account no longer uses ([ADR-023](../adr/023-shared-record-encryption.md)), written in the transaction that replaces or deletes the vault, so a new vault starts above them.

### `auth.sharing_*`

Sharing between encrypted accounts ([ADR-024](../adr/024-sharing-between-encrypted-accounts.md)). `auth.sharing_keys` references the vault and `auth.sharing_members` the sharing key, both with `ON DELETE CASCADE`, so an account's memberships and invitations go with its encryption.

| Table | Holds | Key |
| --- | --- | --- |
| `auth.sharing_keys` | the public keys, the sealed private key and trust, `kid`, and the `revision` that guards every change | `user_id` |
| `auth.sharing_clock` | one commit-ordered change `position` and the database history id | singleton `id` |
| `auth.sharing_groups` | current `kid`, `epoch`, change `position`, and initial `placed` position. Columns for private groups and parent slots are reserved for later use | `id` (chosen by the client) |
| `auth.sharing_headers` | every signed header and its change position | `group_id, epoch` |
| `auth.sharing_members` | who is in the group now or invited, since which epoch, their join or acceptance position, `manager`, `accepted`, and their grant | `group_id, user_id` |
| `auth.sharing_departures` | who left or declined, and is not invited again until they ask | `group_id, user_id` |
| `auth.sharing_past_keys` | earlier keys, each wrapped under its successor, ordered by replacement position | `group_id, kid` |
| `auth.sharing_gone` | the position at which an account lost access to a group, including deleted groups | `user_id, group_id` |

Group creation, updates, acceptance, departures, and deletion record changes under one counter lock per transaction. An already accepted invitation does not advance the counter. Group reads still use epochs.

Replacing a public sharing key or changing server access gives all groups of the account the same next position. Saving only trust or an unrelated slot leaves group positions alone. Starting over or deleting the account stamps its groups before the membership rows disappear and removes shared groups that become unreachable.

## HTTP (`rsauth-axum`)

The axum adapter is the opt-in `axum` feature of the facade. It turns the services and the request helpers into routes, a guard layer, and extractors; applications on another framework build the same on the [request helpers](#request-helpers).

### Integration Shape

```rust
rsauth::migrate(&pool).await?;          // in the migrate step, before the application's migrations

let auth = RsAuth::builder()
    .pool(pool.clone())
    .config(AuthConfig::parse(&env)?)   // or build AuthConfig by hand
    .build()                            // checks the schema, wires crypto + postgres into core services
    .await?;                            // async: needs the database (schema check) and prepares the dummy hash

let (router, openapi) = OpenApiRouter::<AppState>::new()
    .nest("/api", auth.router()         // public + self-protected auth routes, OpenAPI documented
        .merge(app_routes.layer(auth.guard())))   // guard: 401 unless a valid bearer token
    .split_for_parts();
let app = router.with_state(app_state);
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

async fn handler(user: AuthUser) -> ... { user.require(Role::Administrator)?; ... }
```

- `auth.router::<S>()` returns a `utoipa_axum::router::OpenApiRouter<S>` for any application state `S`: the routes run on their own state (applied with `with_state`), so applications merge them into their own router and OpenAPI document without adding the auth services to their state. Schemas are named `rsauth.*` and operation ids `rsauth_*`, so they cannot collide with the application's; the signed-in routes use the `bearerAuth` security scheme.
- `auth.guard()` is a `tower` layer: it reads `Authorization: Bearer`, calls `AuthService::identify`, and inserts `AuthUser` (wrapping `Principal`) into request extensions; otherwise it answers `401` with the error body. A pending account gets `403 ACCOUNT_PENDING` unless `auth.guard().admit_pending()`. `auth.guard().require(Role::Manager)` answers `403` below a role; `auth.guard().optional()` also admits anonymous requests and stale tokens (but not storage failures), and treats pending and disabled accounts as anonymous. A request an outer guard verified is not verified again.
- `AuthUser` and `OptionalAuthUser` are extractors; `AuthUser::require(role)` checks a role in a handler. Used on a route without a guard in front, they answer `500` and log `rsauth.guard.missing`. (`RequireRole<const R>` would need const generics over an enum, which stable Rust lacks; the guard's `require` covers it.)
- Client IP: `client_ip` on the peer address from `ConnectInfo<SocketAddr>` (so the server must run with `into_make_service_with_connect_info`; without it per-IP limits are off and `rsauth.client.peer-unknown` is logged once). When the peer is in `trusted_proxies`, the `X-Forwarded-For` hops are read from the right (nearest proxy first) while they are trusted proxies too; the first untrusted hop is the client, or the left-most hop when all are trusted. Hops left of the first untrusted one are ignored, because the client could have written them.

### Routes

Relative to where the application mounts the router (for example `/api`):

Only the routes of the enabled methods are mounted (the Method column; `any` and `vault` are always mounted; `tokens` means `AUTH_ACCESS_TOKENS=true`, `mfa` means `AUTH_MFA=true`, `webauthn` means `AUTH_MFA_WEBAUTHN=true` as well, `passkey` means `passkey` in `AUTH_METHODS` (which needs `webauthn`), `mfa-reset` means `AUTH_MFA_ADMIN_RESET=true` as well, `recovery` means password recovery is on, `signup` means self-signup is on, and `password` is password sign-in, always over OPAQUE). There is no route that takes a password: the OPAQUE routes carry only protocol messages.

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `GET /auth/setup` | any | public | Setup, sign-in methods, provider settings, and deployment-wide `passwordRecovery`, `administratorPasswordEnrollment`, `administratorMfaReset`, and `endToEndByDefault` flags. See the [account recovery contract](../account-recovery.md) |
| `GET /auth/me` | any | user, pending too | current user (`pending` tells) |
| `PATCH /auth/me` | any | user | `displayName` |
| `GET /admin/users` | any | administrator | paginated list |
| `GET /admin/users/{id}` | any | administrator | one account |
| `PATCH /admin/users/{id}` | any | administrator | `displayName`, `role`, `disabled`, `removeEmail` (a password reset is `POST /admin/users/{id}/enroll`) |
| `POST /admin/users/{id}/approve` | any | administrator | approves a pending account; returns it; while self-signup is on, the person is told by mail |
| `POST /admin/users/{id}/reject` | any | administrator | deletes a pending account (`403` for others); `204`; while self-signup is on, the person is told by mail |
| `POST /auth/signup` | signup | user, pending too | `email`, `note` (both optional); stores the request and mails the administrators after the answer; `202`; `403` unless the account is pending |
| `POST /auth/signup/review` | signup | public, rate limited; signed-in administrator | `token`; returns `user`, `verdict` (`approve`, `reject`), `method`, `email`, `emailVerified`, `note`, `requestedAt`, `expiresAt`; spends nothing |
| `POST /auth/signup/decide` | signup | public, rate limited; signed-in administrator | `token`; approves or deletes the account and tells the person; returns `user` and `verdict`; `401 INVALID_CODE` for an unknown, expired, or spent token, `401 STEP_UP_REQUIRED` without a recent step-up |
| `DELETE /admin/users/{id}` | any | administrator | `204` |
| `POST /auth/logout` | password, oidc, or email | user, pending too | revokes the current session; `204` (`403` for a caller without a session) |
| `POST /auth/opaque/login/start` | password | public | `username`, `credentialRequest`; returns `login`, `credentialResponse`, `expiresAt` for every username; counts as a failure until the finish proves the password |
| `POST /auth/opaque/login/finish` | password | public | `login`, `credentialFinalization`, `serverProof`; returns token, expiry, and user (`202` with a challenge while a second step is due); `rekey` while the record uses the previous setup |
| `POST /auth/opaque/register/start` | password | public | `username`, `registrationRequest`; returns `registration`, `registrationResponse`, `expiresAt` |
| `POST /auth/opaque/register/finish` | password | public | `registration`, `displayName`, `setupToken`, `registrationRecord`; `201` with token, expiry, and user |
| `POST /auth/opaque/confirm` | password | user | `login` (of a `login/start` for the caller's username), `credentialFinalization`, `serverProof`; `204`; confirms the password in this session |
| `POST /auth/opaque/password/start` | password | user, step-up | `credentialRequest`, `registrationRequest`; returns `change`, `credentialResponse`, `registrationResponse`, `expiresAt` |
| `POST /auth/opaque/password/finish` | password | user, step-up | `change`, `credentialFinalization`, `serverProof`, `registrationRecord`; `200` with `passkeysEnded`; revokes other sessions and sign-in passkeys |
| `POST /auth/opaque/rekey/start` | password | user, password sign-in, step-up | `rekey`, `registrationRequest`; returns `registration`, `registrationResponse`, `expiresAt`; the session must be the sign-in's or a later one |
| `POST /auth/opaque/rekey/finish` | password | user, step-up | `registration`, `registrationRecord`; `204`; replaces the record only while it is still under the previous setup; sessions stay |
| `POST /auth/opaque/enroll/start` | password | public, rate limited | `enrollment`, `registrationRequest`; returns `registration`, `registrationResponse`, `username`, `expiresAt` |
| `POST /auth/opaque/enroll/finish` | password | public, rate limited | `registration`, `registrationRecord`; `200` with `passkeysEnded`; spends the enrollment |
| `POST /admin/users/invite` | password | administrator, step-up | `username`, `displayName`, `role`; `201` with `user`, `enrollment`, `expiresAt` |
| `POST /admin/users/{id}/enroll` | password | administrator, step-up | `200` with `user`, `enrollment`, `expiresAt`, `passkeysEnded`; deletes the record and any earlier enrollment, unlocks, revokes sessions and sign-in passkeys |
| `GET /admin/opaque/records` | password | administrator, step-up | `current`, `previous` (absent without a previous setup): OPAQUE records under each setup |
| `GET /auth/sessions` | password, oidc, or email | user | own sessions (current one flagged) |
| `DELETE /auth/sessions/{id}` | password, oidc, or email | user | revoke one; `204` |
| `POST /auth/sessions/revoke-others` | password, oidc, or email | user | `204` |
| `POST /admin/users/{id}/unlock` | password | administrator | clears the lockout; `204` |
| `POST /auth/microsoft/setup` | microsoft | Microsoft user, pending too; rate limited | `setupToken`; the caller becomes the first administrator |
| `POST /auth/oidc/session` | oidc | public; rate limited | `idToken`, `nonce`; returns token, expiry, and user like login |
| `POST /auth/oidc/setup` | oidc | OpenID Connect session, pending too; rate limited | `setupToken`; the caller becomes the first administrator |
| `POST /auth/email/start` | email | public; rate limited | `email`; `202` `{ expiresInSecs }` for every address, then mails a code and a link |
| `POST /auth/email/verify` | email | public; rate limited | `email` and `code`, or `token`; returns token, expiry, and user like login |
| `POST /auth/email/change` | email | user | `email`; `202` `{ expiresInSecs }`, then mails a code to confirm the address |
| `POST /auth/email/confirm` | email | user | `code`; the address becomes the caller's verified email; a changed one ends the other sessions and access tokens and mails the old one a notice; returns the user |
| `POST /auth/password/forgot` | recovery | public; rate limited | `email`; `202` `{ expiresInSecs }` for every address, then mails a recovery code and link to an account with a password whose verified address it is |
| `POST /auth/password/reset` | recovery | public; rate limited | `email` and `code`, or `token`; revokes every session, clears the lockout, and offers an enrollment (the old password works until it is used); returns `user`, `enrollment`, `expiresAt` for `/auth/opaque/enroll/start` and `/finish` |
| `DELETE /auth/email` | email | user | removes the caller's address, spends its codes and links, ends the other sessions, and mails it a notice; returns the user |
| `POST /auth/email/setup` | email | email session, pending too; rate limited | `setupToken`; the caller becomes the first administrator |
| `GET /auth/vault` | vault | user | the vault: `{ kid, epoch, verifier, seal, slots, createdAt, updatedAt }`; `404 VAULT_MISSING` |
| `GET /auth/vault/next` | vault | user | `{ epoch }`: the start epoch of a new vault, above the current and every deleted vault's |
| `GET /auth/vault/retired` | vault | user | a list of `{ kid, epoch, nextKid?, seal, wrap?, retiredAt }`, oldest first, up to 100 after the epoch `after` ([ADR-023](../adr/023-shared-record-encryption.md)) |
| `POST /auth/vault` | vault | user; recent sign-in after starting over | `scheme` (`rsauth/v1`), `kid`, `verifier`, `seal` (for `epoch`), `slots`, `epoch` (above the last deleted vault's), `sharing` (the body of `PUT /auth/sharing` at revision 0), `serverKey` (the key sealed to `GET /auth/vault/server`, exactly with a server slot); `201` with the vault; `REAUTH_REQUIRED`, `VAULT_EXISTS`, `VAULT_CONFLICT` |
| `PATCH /auth/vault` | vault | user, proof | `epoch`, `proof`, `seal`, `add`, `replace`, `remove`; returns the vault; `PROOF_INVALID`, `VAULT_CONFLICT`, `LAST_SLOT` |
| `POST /auth/vault/rotate` | vault | user, proof | `epoch`, `proof`, new `scheme`, `kid`, `verifier`, `seal`, `slots`, `retiredSeal`, `retiredWrap`, `sharing` (the body of `PUT /auth/sharing` under the new key), `own` (every private group slot resealed under the new key), `serverKey` (with a server slot); returns the vault under the new key; `SHARING_CONFLICT` |
| `GET /auth/vault/server` | vault | user | `{ publicKey }`: the X-Wing key that devices seal the server's copy to |
| `PUT /auth/vault/server` | vault | user, proof | `proof`, `serverKey`; stores the server's copy again for a stale server slot; `204`; `VAULT_CLOSED` |
| `POST /auth/vault/open` | vault | full session | `deviceKey` (an X-Wing key the device made for this request); `{ kid, sealed }`; refuses access tokens, pending accounts, and owed second factors; `VAULT_CLOSED`, `SERVER_KEY_LOST` |
| `POST /auth/vault/start-over` | vault | user, recent sign-in | `kid` (the one the person confirmed); deletes the vault, the sharing key, and the account's groups; `204`; `VAULT_CONFLICT`, `VAULT_IN_USE` |
| `POST /auth/vault/slots/{id}/used` | vault | user | sets the slot's `last_used_at`; `204`; no proof |
| `GET /auth/sharing` | vault | user | `{ revision, kid, publicKey, sealed, trust }` ([ADR-024](../adr/024-sharing-between-encrypted-accounts.md)); `404 SHARING_MISSING` |
| `PUT /auth/sharing` | vault | user, proof (step-up for a new public key) | `revision` (the stored one, 0 for none), `proof`, `kid` (the vault's current one), `publicKey`, `sealed`, `trust`; returns the sharing key; `SHARING_CONFLICT`, `VAULT_CONFLICT` |
| `POST /auth/sharing/changes` | vault | user, proof | `proof`, `groups`, `delete`, optional `trust`. Saves 1 to 2,000 group changes and deletions combined. Returns `history`, the committed `position`, and `revision` when trust is updated. Errors include `VALIDATION_ERROR`, `LEFT_GROUP`, `PROOF_INVALID`, `FORBIDDEN`, `ENTITY_NOT_FOUND`, `VAULT_MISSING`, `SHARING_CONFLICT`, and `PAYLOAD_TOO_LARGE` |
| `POST /auth/sharing/people` | vault | user | Public sharing keys for 1 to 100 canonical lowercase, non-nil account UUIDs, sorted and deduplicated. Omits accounts without an active key |
| `GET /auth/sharing/groups` | vault | user | `since`, `after`, `afterGroup`, `seen`; one page of group changes and lost access, at most 500 entries or 256 KB; `VALIDATION_ERROR`, `VAULT_MISSING` |
| `GET /auth/sharing/groups/{id}` | vault | group owner, member, or accepted member of its parent | One `SharingGroup` with all past keys and headers from `?from=<epoch>`; `404` outside those groups |
| `POST /auth/sharing/groups/{id}/accept` | vault | invited | `204`; `404` without an invitation |
| `POST /auth/sharing/groups/{id}/leave` | vault | member or invited | `204`, also declines an invitation; `LAST_MANAGER` |
| `POST /auth/sharing/groups/{id}/rejoin` | vault | user who left | `204`, a manager may invite again; `404` for a group the caller did not leave |
| `GET /auth/tokens` | tokens | user, session | the caller's unexpired personal access tokens, without the secret |
| `POST /auth/tokens` | tokens | user, session, recent sign-in | `name`, `scopes`, `expiresInDays`; `201` with the token once |
| `DELETE /auth/tokens/{id}` | tokens | user, session | revoke one; `204` |
| `POST /auth/mfa/verify` | mfa | public; rate limited | `challenge`, `code` (authenticator or recovery code); returns token, expiry, and user like login |
| `POST /auth/mfa/step-up` | mfa | user | `code` (or `credential` with keys on); raises the current session to `aal2`; `204` |
| `POST /auth/mfa/totp/begin` | mfa | user, or public with `challenge`; rate limited | `{}` or `{ challenge }`; `{ secret, uri }` |
| `POST /auth/mfa/totp/confirm` | mfa | user, or public with `challenge`; rate limited | `code` (and `challenge`); `204` signed in, or token, expiry, and user with a challenge |
| `DELETE /auth/mfa/totp` | mfa | user, step-up | `code` or `credential`; `204`; `LAST_FACTOR` |
| `POST /auth/mfa/recovery-codes` | mfa | user, step-up | `code` or `credential`; `{ codes }`, replacing earlier ones |
| `DELETE /auth/mfa/recovery-codes` | mfa | user, step-up | `code` or `credential`; `204` |
| `POST /auth/mfa/webauthn/begin` | webauthn | public; rate limited | `challenge`; WebAuthn Level 3 request options, limited to the account's keys |
| `POST /auth/mfa/webauthn/finish` | webauthn | public; rate limited | `challenge`, `credential` (`AuthenticationResponseJSON`); token, expiry, and user like login |
| `POST /auth/mfa/step-up/webauthn/begin` | webauthn | user | request options for a step-up or a fresh factor |
| `POST /auth/mfa/step-up/webauthn/finish` | webauthn | user | `credential`; raises the current session to `aal2`; `204` |
| `POST /auth/mfa/webauthn/register/begin` | webauthn | user, or public with `challenge`; rate limited | `{}` or `{ challenge }`, optional `passkey` (a sign-in passkey: resident key and user verification required; refused with `challenge`); WebAuthn Level 3 creation options |
| `POST /auth/mfa/webauthn/register/finish` | webauthn | user, or public with `challenge`; rate limited | `credential` (`RegistrationResponseJSON`), optional `label` and `passkey` (and `challenge`); `201` with the key signed in, or token, expiry, and user with a challenge |
| `GET /auth/mfa/webauthn` | webauthn | user | the caller's keys (`ListResponse`), each with `signIn` |
| `POST /auth/passkey/begin` | passkey | public; rate limited | `{}`; `token`, `options` (request options without `allowCredentials`, for `mediation: "conditional"`), `expiresAt` |
| `POST /auth/passkey/finish` | passkey | public; rate limited | `token`, `credential` (`AuthenticationResponseJSON`); token, expiry, and user like login, at `aal2`; `401 PASSKEY_REJECTED` |
| `DELETE /admin/users/{id}/mfa` | mfa-reset | administrator, step-up | clears the account's second factors and revokes its sessions; `204`; `403` for the caller's own account |
| `PATCH /auth/mfa/webauthn/{id}` | webauthn | user, step-up | `label`; `204` |
| `DELETE /auth/mfa/webauthn/{id}` | webauthn | user, step-up | `code` or `credential`; `204`; `LAST_FACTOR` |

While `AUTH_MFA` is on, `POST /auth/opaque/login/finish` and `POST /auth/email/verify` answer `202` `{ status, challenge, factors, expiresAt }` for an account that needs a second step (`mfa_required`) or must enroll first (`mfa_enrollment_required`), and `GET /auth/me` carries `mfa` `{ factors, recoveryCodes, required }`.

Bodies use the same envelopes as the RustInit template so applications parse one shape: `{ "data": ... }` for single results (`201` for register and admin create), `{ "items": [...], "total": n }` for lists, an empty `204` for revocations, unlock, and delete. Error bodies: `{ "error": "<message>", "code": "<CODE>", "field": "<name>", "details": {...}, "requestId": "<id>" }`, where `field` names the invalid input on `400`, `details.retryAfterSecs` repeats `Retry-After` on `429` (browsers cannot read that header across origins unless it is exposed), `details.entityName` names what was not found on `404`, and `401` responses carry `WWW-Authenticate: Bearer`. `requestId` comes from the `X-Request-Id` request header when present, in the auth routes, the guard, and the handlers behind the guard (and behind `rsauth::request_scope`); an application middleware that generates ids writes them into that header. Tags are `rsauth.auth` and `rsauth.admin`, so they never merge with an application's own tags. Malformed JSON answers `400 VALIDATION_ERROR` (field `body`), an oversized body `413 PAYLOAD_TOO_LARGE`, and a missing JSON content type `415 UNSUPPORTED_MEDIA_TYPE`.

### Configuration

`AuthConfig::parse(env)` reads these variables (applications may also build the struct directly). A variable that begins with `AUTH_` and is not read stops the start (`ConfigError::ignored`): nothing enabled uses it, or no setting has that name, and then the error names the closest one. The names Kubernetes sets for a service called `auth` or `auth-...` are left alone. `parse_with` takes the application's own names; the variables of `rsauth-smtp` are known. The builder refuses the case that would leave accounts unprotected, `mfa` without a method a second factor covers. It accepts the settings objects of methods that are off, so that an application can build them all and choose the methods at startup.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_METHODS` | `password` | Comma-separated enabled sign-in methods: `password`, `microsoft`, `oidc`, `email`, `passkey` (needs `AUTH_MFA` and `AUTH_MFA_WEBAUTHN`, [ADR-015](../adr/015-passkey-sign-in.md)) |
| `AUTH_OPAQUE_SETUP` | required while `password` is enabled | The OPAQUE server setup: the suite's name, a colon, and the setup in base64url (`opaque-v1:` and 128 bytes: OPRF seed, server private key, fake public key); refused when it names no suite, and at startup when it names another suite than the server runs ([ADR-018](../adr/018-crypto-baseline.md)); from `rsauth::opaque::generate_setup()` or `cargo run -p rsauth --example opaque-setup` (the facade's `opaque` feature, which the default `password` feature turns on); every record depends on it, so keep it like a signing key |
| `AUTH_OPAQUE_SETUP_PREVIOUS` | empty | The setup before a rotation ([ADR-017](../adr/017-opaque-setup-rotation.md)): answers records made under it until they move; never makes new ones; refused at startup when unreadable, of another suite, equal to `AUTH_OPAQUE_SETUP`, or set while `password` is off |
| `AUTH_MICROSOFT_TENANT_ID` | required for `microsoft` | Directory (tenant) id, a GUID (single tenant only) |
| `AUTH_MICROSOFT_CLIENT_ID` | required for `microsoft` | Application (client) id of the API's registration, a GUID |
| `AUTH_MICROSOFT_CLOUD` | `global` | `global`, `us-government`, or `china`: the sign-in host keys are fetched from |
| `AUTH_MICROSOFT_AUDIENCES` | empty | Extra accepted `aud` values besides the client id and `api://<client-id>` |
| `AUTH_MICROSOFT_CLIENTS` | empty | Application (client) ids allowed to call the API (`azp`); empty allows every app the tenant consented to |
| `AUTH_MICROSOFT_SCOPE` | `access_as_user` | The scope every token must list in `scp` |
| `AUTH_MICROSOFT_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Microsoft sign-in creates |
| `AUTH_OIDC_ISSUER` | required for `oidc` | The provider's issuer URL (`https`, or `http` to the loopback host; no query, fragment, or user info) |
| `AUTH_OIDC_CLIENT_ID` | required for `oidc` | The client id at the provider; ID tokens must name it in `aud` |
| `AUTH_OIDC_NAME` | `OpenID Connect` | The provider's name for sign-in screens |
| `AUTH_OIDC_ALGORITHMS` | `RS256,ES256` | Accepted ID token algorithms among `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| `AUTH_OIDC_CLOCK_SKEW_SECS` | `60` | Allowed clock difference, 0 to 600 |
| `AUTH_OIDC_KEYS_URL` | empty | A `jwks_uri` on another origin than the issuer to trust; the discovery document must name exactly it |
| `AUTH_OIDC_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first OpenID Connect sign-in creates |
| `AUTH_OIDC_ISSUER_ALIASES` | empty | Other `iss` values to accept (at most 4, no whitespace or commas); the discovery document must still name `AUTH_OIDC_ISSUER`, and accounts are linked under it |
| `AUTH_OIDC_HOSTED_DOMAINS` | empty | Domain names (at most 32, compared in any letter case) the `hd` claim must name; empty does not read `hd` |
| `AUTH_OIDC_CLIENTS` | empty | Other client ids to accept besides `AUTH_OIDC_CLIENT_ID` (at most 16) |
| `AUTH_GOOGLE_CLIENT_ID` | required for `google` | The web client id of the Google Cloud project |
| `AUTH_GOOGLE_CLIENTS` | empty | Other client ids of the project, such as the Android client (at most 16) |
| `AUTH_GOOGLE_HOSTED_DOMAINS` | empty | Like `AUTH_OIDC_HOSTED_DOMAINS`, for Google Workspace domains |
| `AUTH_GOOGLE_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Google sign-in creates |
| `AUTH_APPLE_CLIENT_ID` | required for `apple` | The Services ID (or bundle id) that identity tokens name in `aud` |
| `AUTH_APPLE_CLIENTS` | empty | Other client ids, such as the bundle ids of the apps (at most 16) |
| `AUTH_APPLE_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Apple sign-in creates |
| `AUTH_OKTA_ISSUER` | required for `okta` | The issuer URL the client signs in with: the Okta organization or one of its custom authorization servers |
| `AUTH_OKTA_CLIENT_ID` | required for `okta` | The client id of the Okta application |
| `AUTH_OKTA_CLIENTS` | empty | Other client ids to accept, such as the mobile apps (at most 16) |
| `AUTH_OKTA_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Okta sign-in creates |
| `AUTH_AUTH0_DOMAIN` | required for `auth0` | The Auth0 domain the client signs in with, without a scheme or path; the issuer is `https://<domain>/` |
| `AUTH_AUTH0_CLIENT_ID` | required for `auth0` | The client id of the Auth0 application |
| `AUTH_AUTH0_CLIENTS` | empty | Other client ids to accept, such as the mobile apps (at most 16) |
| `AUTH_AUTH0_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Auth0 sign-in creates |
| `AUTH_TLS_HYBRID_ONLY` | `false` | `true` limits the Microsoft, OpenID Connect, Google, Apple, Okta, and Auth0 fetches to TLS 1.3 with `X25519MLKEM768`, refusing providers without it ([ADR-010](../adr/010-post-quantum-tls.md)); read by `AuthConfig::parse` while one of these methods is enabled, any other value than `true` or `false` stops startup |
| `AUTH_EMAIL_LINK_URL` | required for `email` | The application's page the link opens; `#token=<token>` is appended as a fragment (`https`, or `http` to the loopback host; no fragment or user info) |
| `AUTH_EMAIL_SECRET` | required for `email` | Server secret that keys the HMAC-SHA256 hashes of codes and link tokens: 32 to 512 bytes, at least 10 distinct characters, no whitespace, no placeholder words (`changeme`, `example`, `secret`, ...); the same on every instance |
| `AUTH_EMAIL_SECRET_PREVIOUS` | empty | The secret before a rotation: verifies challenges issued under it, never keys new ones; same rules, and different from `AUTH_EMAIL_SECRET` |
| `AUTH_PRODUCT_NAME` | empty | Named in the mails' subject and text |
| `AUTH_PASSWORD_RECOVERY_URL` | empty | Turns on password recovery by email ([ADR-013](../adr/013-smtp-mailer.md)): the application's page the recovery link opens, with the same rules as `AUTH_EMAIL_LINK_URL`; `#token=<token>` is appended as a fragment. Needs `password` and `email` in `AUTH_METHODS`, otherwise it fails at startup |
| `AUTH_EMAIL_NEW_ACCOUNTS` | `off` | `off`, `pending`, or `open`: what an email sign-in of an address without an account does |
| `AUTH_EMAIL_TTL_MINUTES` | `15` | Lifetime of a code and its link, 1 to 60 |
| `AUTH_EMAIL_PER_HOUR` | `5` | Challenges per mailbox (plus-addressed variants together) per hour, and address changes and recoveries per account per hour (each its own budget), 1 to 100 |
| `AUTH_EMAIL_IP_PER_HOUR` | `30` | Starts per client IP per hour |
| `AUTH_ACCESS_TOKENS` | `false` | Turns on personal access tokens for service clients ([ADR-022](../adr/022-personal-access-tokens.md)): `AccessTokenService`, the `/auth/tokens` routes, and storage access. Off means none of them exist and a presented token is refused unread |
| `AUTH_ACCESS_TOKEN_MAX_DAYS` | `365` | 1 to 3650; the longest lifetime a new personal access token may ask for |
| `AUTH_MFA` | `false` | Turns on two-factor authentication ([Two-Factor Authentication](#two-factor-authentication)): `MfaService`, the `/auth/mfa` routes, the second sign-in step, step-up, and storage access. Off means none of them exist |
| `AUTH_MFA_KEY` | required for `AUTH_MFA` | 32 random bytes, base64url (with or without padding): encrypts authenticator secrets and keys recovery code hashes; the same on every instance |
| `AUTH_MFA_KEY_PREVIOUS` | empty | The key before a rotation: still opens secrets and verifies recovery codes; different from `AUTH_MFA_KEY` |
| `AUTH_MFA_ISSUER` | `RSAuth` | The issuer name authenticator apps show: 1 to 64 characters, no `:` or control characters |
| `AUTH_MFA_REQUIRED_ROLES` | empty | Comma-separated roles that must use a second factor (`administrator`, `manager`, `user`) |
| `AUTH_MFA_CHALLENGE_MINUTES` | `5` | Lifetime of a sign-in challenge, 1 to 30 |
| `AUTH_MFA_TOTP_SKEW` | `1` | Time steps accepted either side of now, 0 to 2 |
| `AUTH_MFA_MAX_FAILURES` | `5` | Wrong second factors within the failure window before the second step locks, 3 to 10 |
| `AUTH_MFA_LOCK_MINUTES` | `15` | Length of the first lock, 5 to 1440; each consecutive lock doubles it, up to 1440 |
| `AUTH_MFA_WEBAUTHN` | `false` | With `AUTH_MFA`, turns on security keys and passkeys as a second factor ([ADR-009](../adr/009-security-keys.md)); needs the facade's `webauthn` feature |
| `AUTH_MFA_ADMIN_RESET` | `false` | With `AUTH_MFA`, lets an administrator with step-up clear another account's second factors (`MfaService::reset`, `DELETE /admin/users/{id}/mfa`); revokes that account's sessions and logs `rsauth.mfa.admin-reset` |
| `AUTH_WEBAUTHN_RP_ID` | required for `AUTH_MFA_WEBAUTHN` | The relying party id: a lowercase domain with at least one dot, or `localhost`; not an IP address; changing it makes every key unusable |
| `AUTH_WEBAUTHN_RP_NAME` | `AUTH_MFA_ISSUER` | The name browsers show, 1 to 64 characters |
| `AUTH_WEBAUTHN_ORIGINS` | required for `AUTH_MFA_WEBAUTHN` | Comma-separated origins the browser may answer from (at most 16): `https://` on the relying party id or a subdomain, or `http://localhost` with an optional port; no path and no default port (`:443`, `:80`), which browsers leave out of the origin |
| `AUTH_REGISTRATION` | `off` | Password sign-ups after the first (administrator) account: `off`, `pending` (the account waits for approval), or `open` |
| `AUTH_PUBLIC_URL` | required unless only `microsoft` and `forward`, without security keys and self-signup | The server's own address as an origin; a sign-in is made for it ([ADR-027](../adr/027-sign-in-bound-to-the-server.md)) |
| `AUTH_SETUP_TOKEN` | random, logged once at startup | Token required for the first registration |
| `AUTH_PASSWORD_MIN_LENGTH` | `15` | The fewest characters of a new password, 8 to 64, answered by `GET /auth/setup`; read only while password sign-in is on |
| `AUTH_ENCRYPTION_KEY` | required with Postgres storage | 32 random bytes, base64url (with or without padding): the server key for encryption at rest; each application, purpose, and account gets its own key from it: display names and what applications seal with a `Sealer` ([ADR-028](../adr/028-server-side-encryption.md)); the same on every instance. Without it `build()` on a pool fails with `BuildError::MissingEncryptionKey`. With a lost key accounts keep working: a display name that does not open shows as the username ([ADR-028](../adr/028-server-side-encryption.md#a-lost-key)) |
| `AUTH_ENCRYPTION_KEY_PREVIOUS` | unset | The server key before a replacement: opens values, never seals new ones, until `rsauth::reseal` reports nothing left ([ADR-028](../adr/028-server-side-encryption.md)); refused when unreadable, equal to the current key, or set without it |
| `AUTH_SESSION_TTL_DAYS` | `30` | Sliding session lifetime |
| `AUTH_SESSION_MAX_DAYS` | `90` | Absolute session lifetime |
| `AUTH_TRUSTED_PROXIES` | empty | Comma-separated IPs or CIDRs whose `X-Forwarded-For` is trusted |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | Wrong passwords in a row before the account locks |
| `AUTH_LOCKOUT_MINUTES` | `15` | First lockout length (doubles each time) |
| `AUTH_LOCKOUT_MAX_MINUTES` | `60` | Longest lockout |
| `AUTH_IP_FAILURE_LIMIT` | `30` | Failed logins per client IP per 15 minutes |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | Requests per client IP per minute to the public auth routes |
| `AUTH_SIGNUP_LINK_URL` | none | Turns on self-signup notifications ([ADR-014](../adr/014-self-signup.md)): the application's decision page the Approve and Reject links open (`#token=...` appended); needs a mailer |
| `AUTH_SIGNUP_NOTIFY` | active administrators with a verified address | Comma-separated addresses that get the approval mail instead, at most 20 |
| `AUTH_SIGNUP_TTL_DAYS` | `7` | How long the approval links work, 1 to 30 |
| `AUTH_SIGNUP_PER_HOUR` | `20` | Approval mails per hour in all; over it requests are stored but not mailed |
| `AUTH_SIGNUP_IP_PER_HOUR` | `3` | Signup requests per client IP per hour |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | How recent a sign-in (or, while `AUTH_MFA` is on, a step-up) (or a confirmed password) must be for an address change (`POST /auth/email/change`), to create a vault (`POST /auth/vault`), and for the step-up window of sensitive operations, 1 to 1440 |
| `AUTH_END_TO_END_BY_DEFAULT` | `false` | `true` starts new accounts with end-to-end encryption: `VaultService::create` refuses a first vault with a server slot. A vault after starting over is not covered. The facade refuses it unless the application calls `clients_show_recovery_key()` (`BuildError::EndToEndUnsupported`) |

Validation: numbers are whole and at least 1; session lifetimes are at most 3650 days and lockout lengths at most one year; `AUTH_SESSION_MAX_DAYS` must be at least `AUTH_SESSION_TTL_DAYS` and `AUTH_LOCKOUT_MAX_MINUTES` at least `AUTH_LOCKOUT_MINUTES`; `AUTH_SETUP_TOKEN` needs 16 or more characters without whitespace; `AUTH_REGISTRATION` is `off`, `pending`, or `open` (any letter case); `AUTH_METHODS` lists at least one known method; the Microsoft ids are GUIDs, and the scope and audiences hold no whitespace or commas; blank values count as unset. The `AUTH_MICROSOFT_*` variables are read only while `microsoft` is enabled, the `AUTH_OIDC_*` variables only while `oidc` is, `AUTH_REGISTRATION` and `AUTH_LOCKOUT_*` only while `password` is, `AUTH_SESSION_*` only while a method other than `microsoft` is, `AUTH_ACCESS_TOKEN_MAX_DAYS` only while `AUTH_ACCESS_TOKENS` is, and the `AUTH_EMAIL_*` variables only while `email` is (`max_attempts`, five wrong codes per challenge, exists only on `EmailConfig::builder`); `max_age` (ten minutes, how old an ID token may be at the exchange) exists only on `OidcConfig::builder`. One `ConfigError` (`rsauth.config.invalid AUTH_...`) names every invalid variable. Two settings exist only on the builder: `failure_window` (15 minutes, the account and per-IP failure window) and `touch_interval` (1 hour). Per-IP limits count IPv6 clients under their /64, their /56 (4 times the limit), and their /48 (16 times); see [ADR-002](../adr/002-lockout-and-upgrades.md).

### SMTP Settings

The built-in mailer (the opt-in facade feature `smtp`, [ADR-013](../adr/013-smtp-mailer.md)) has its own configuration. `rsauth::smtp::SmtpConfig::parse(env)` reads these variables and is independent of `AuthConfig::parse`: it returns `Ok(None)` while neither `AUTH_SMTP_URL` nor `AUTH_SMTP_LOG` is set (another `AUTH_SMTP_*` setting is then refused), and one `ConfigError` names every invalid variable. Blank values count as unset.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_SMTP_URL` | none | The server and credentials: `smtps://user:password@host` (TLS from the first byte, port 465) or `smtp://user:password@host:587?tls=required` (STARTTLS, refused when the server does not offer it); percent-encode reserved characters of the user and password. A URL that sends in the clear fails unless `AUTH_SMTP_ALLOW_PLAIN` is set |
| `AUTH_SMTP_FROM` | required | The sender, `Name <address>` or an address |
| `AUTH_SMTP_REPLY_TO` | none | The reply address |
| `AUTH_SMTP_TIMEOUT_SECONDS` | `10` | Longest a mail or the startup check may take, 1 to 120 |
| `AUTH_SMTP_CHECK` | `false` | Connect once in `SmtpMailer::start`, so a wrong host or credentials stop the application at startup |
| `AUTH_SMTP_ALLOW_PLAIN` | `false` | Accept a URL without TLS, for a local mail catcher |
| `AUTH_SMTP_LOG` | `false` | **Development only**: log each mail's recipient, purpose, and subject instead of sending it, never its code or link; no `AUTH_SMTP_URL` then |

Booleans are `true`, `false`, `1`, `0`, `yes`, `no`, `on`, or `off`. The URL's credentials are never logged (`Debug` prints the scheme and host only), and send failures log `rsauth.mail.send.failed` with the masked recipient.

## Key Vault

Every account is encrypted in one format ([ADR-007](../adr/007-e2ee-vault.md), [ADR-029](../adr/029-server-vault-slot.md)). Who can open it is the person's setting, read from the sealed header: a `server` slot means "Enable End-to-End Encryption" is off (the default), none means it is on.

- **Always on.** `RsAuth::vault()` and `RsAuth::sharing()` always exist, and `build()` needs `Ports::vaults`, `Ports::sharing`, `Ports::digest`, and `Ports::vault_keys` (`BuildError::VaultUnavailable`, or `MissingEncryptionKey` without `AUTH_ENCRYPTION_KEY`).
- **Server slot.** Its seal holds only its id and kind, so replacing `AUTH_ENCRYPTION_KEY` changes no header. The copy of the key lives outside the seal in `auth.vault_server_keys`: a device seals it to the server's X-Wing public key (`GET /auth/vault/server`), and the server checks it against the verifier and seals it at rest with the ADR-028 module, bound to the account and key id. `open` hands it to a full session sealed to a key the device made for the request; `open_for` hands it to a server job and logs the reason. Neither ever sends or logs the key in clear. A sharing job borrows the account capability through `SharingService::for_job`. It can read the account’s key and groups and create or update groups, with the same checks as a device. Group writes validate the active account, current server-readable vault, and manager authorization in their transaction. See [Share From a Server Job](../integration.md#share-from-a-server-job).
- **Device memory.** A device remembers, per server address and typed username, which key it last saw and whether the account was only its devices'. `standing` refuses a server that offers less (no vault, a server slot that was not there, an older epoch): `Rollback` or `EndToEnd`, never a new vault.
- **Switching.** Turning on end-to-end encryption: a rotation without a server slot, which replaces the data key and the sharing key, renews every group the account manages, and ends the server's copy; protection holds from then on. Back: a `change` that adds a server slot with the copy, without encrypting again.
- **Starting over.** A person who lost every way to unlock deletes the confirmed vault after a recent sign-in (`start_over`). The vault, the sharing key, and the account's groups go; records that reference `auth.vaults (user_id)` with `ON DELETE CASCADE` go with them, and `started_over` lists the accounts for content kept elsewhere.
- **Keys.** A client makes a 32-byte data key and a 16-byte key id (`kid`), wraps the key into one slot per secret (`passphrase` through Argon2id, `recovery_key`, `security_key` from a WebAuthn PRF output, `password` from the OPAQUE export key) with XChaCha20-Poly1305, and seals the header (`kid`, `epoch`, `verifier`, slots) with an HMAC under the data key. The header names its scheme (`rsauth/v1`, `VaultScheme`): the server refuses others, and the client library refuses a header of a scheme it does not know. Records the application encrypts carry an algorithm id byte in front of the nonce, which the client checks before it decrypts. The server stores the opaque result and never sees a key or a secret.
- **Proof.** Writes after creation carry `proof`, an HKDF output of the data key; the server hashes it with `Digest` and compares it with the stored `verifier` in constant time (`PROOF_INVALID`). A stolen session token cannot remove slots, add its own, or rotate.
- **Epoch.** Every change carries the epoch it read and the server stores `epoch + 1` only while that still holds (`VAULT_CONFLICT`). Clients also remember the highest epoch they saw and refuse an older header (`Keys::current`), since the server cannot be trusted with epochs.
- **Limits.** One to 24 slots; at most one `passphrase`, 10 `recovery_key`, 10 `security_key`, and one `password` slot, one slot per security key credential, and never a `password` slot alone. Removing a slot does not revoke a wrap someone already copied; only rotation does.
- **Records and the end of a key** ([ADR-023](../adr/023-shared-record-encryption.md)). Records are envelopes `{ kid, sealed }` of padded JSON and files are sealed in chunks of 64 KiB. Rotating and starting over leave a retired key record with a MAC of the old key, and after a rotation the old key wrapped under the new one. Clients ask `standing` what to send, and application servers check each record with `admit`.
- **Sharing** ([ADR-024](../adr/024-sharing-between-encrypted-accounts.md)). Each account that shares has a sharing key (X-Wing and Ed25519) sealed under its data key. A group has a key of its own, encrypted for each member, and a chain of headers signed by its managers. Clients check signatures and accepted keys; the server checks who may change a group, the proof of their data key, the epoch, and that a removal replaces the key. `SharingService` at `auth.sharing()`. `SharingService::page` and `JobSharing::page` return groups changed for the caller and groups they lost. Each page reads the clock and the account's visible changes in one repeatable-read snapshot. Keep `Since::since` fixed across pages, pass the previous `position` as `after` and `after_group` as it is, and advance `since` when `more` is false. A page holds at most 500 groups and lost groups, or 256 KB, and may end inside one change. Pass `seen` to receive the relevant header chain. Without it, each shared group includes only its current header. The server can open a group while it can open every member (`members[].open` in the group's state, unsigned); the code comparison and key acceptance are only for accounts that only their devices open.
- **Atomic group changes** ([#227](https://github.com/atb00ker/rsauth/issues/227)). `SharingService::prepare` validates the request shape for a signed-in account. `SharingService::change_groups` and `JobSharing::change_groups` check a locked snapshot and save the whole batch under one position. They return the database history, position, and any new trust revision. The PostgreSQL adapter writes sets of rows and reports deadlocks and serialization failures as `SHARING_CONFLICT`. A successful batch logs `rsauth.sharing.groups-changed` or `rsauth.sharing.job-groups-changed`.
- **Application transactions** ([#229](https://github.com/atb00ker/rsauth/issues/229)). A Postgres-backed façade exposes `RsAuth::sharing_on` on an existing SQLx transaction. Use `READ COMMITTED`. It can apply a batch for a principal or an instance-bound job, change a membership, or remove a list of groups with their descendants. Record writes lock groups in parent-first order before reading their accepted membership and key in a separate statement. The application owns the commit and rolls back on errors. Custom-port instances refuse these operations.
- **Group headers** ([ADR-031](../adr/031-own-keys-and-slots.md)). The signed `rsauth/group/v1` text may include `parent: { group, kid }`, naming the containing group and its key at signing. Every member includes `inherited`. Only a manager in a group with a parent may have `inherited: true`, which means they have no direct membership. The vault refuses older signed headers that omit this field.
- **Own slots.** An account key seals the private group's 32-byte key, its 16-byte account key id at creation, and the 16-byte parent id (all zeros if absent). The seal uses `rsauth/group/own-slot/v1` and binds the group id and group key id. The slot is 105 bytes before base64url encoding. The parent in the plaintext must agree with the slot's JSON metadata.
- **Parent slots.** The parent's group key seals the child's 32-byte group key with `rsauth/group/parent-slot/v1`. The seal binds both group ids and both key ids, ordered parent first, and is 73 bytes before base64url encoding.
- **Sharing trust position.** The trust state records the highest change position through which the group list is complete, starting at zero.
- **Key ring.** Native clients use `KeyRing` to combine all pages of a read before checking group state. It opens parent groups first, checks private own slots and shared header continuity, and retries waiting groups through individual reads that include their past keys. With end-to-end encryption, it advances sealed trust for checked headers and clears its cached groups when switching from server access. A changed history, a lower page position, or a last page below the position the trust reached returns `Restored`. `end_restored_access` gives the history a new id. Devices can seal the ring under the account key with the account ID bound to the ciphertext. The ring stores a key ID per group after a complete record read and uses it to reject arrivals under older keys. See [The Key Ring](../integration.md#the-key-ring).
- **Group planning.** The key ring drafts a batch of `Operation` values, requests public keys needed for new grants, and emits parent changes before child changes. With end-to-end encryption, a fetched key that differs from the accepted one is taken as not compared with a notice, or, with "Stop Sharing When a Key Changes" on, refused (`KeyChanged`) while nothing more is written to lists with that person. A disabled account cannot be added and drops out of changes that affect its group. A successful receipt installs the planned keys and trust. The ring can advance its marker when the receipt is the next position in the same history. It keeps reading from the previous position when it needs the server’s access flags for new members. See [Changing Groups](../integration.md#changing-groups).
- **Client crate.** `rsauth-vault` (facade feature `vault`, `rsauth::vault`) holds everything a client does, on plain types with randomness passed in. The byte formats, seal layout, and trust limits are in the ADR.
- **Security keys.** A `security_key` slot stores its credential's relying party id (`rpId`, required and sealed). The server verifies no WebAuthn ceremony for the vault: `rsauth_vault::prf` builds the creation and request options (PRF salt per slot, user verification required), reads the PRF output, and extends the second factor's options so one touch signs in and unlocks, dropping any PRF input the server set ([ADR-012](../adr/012-vault-security-keys.md)). The client refuses a header whose slots carry optional fields of another kind (`Seal`). WebAuthn finish bodies that carry PRF results answer `VALIDATION_ERROR` (`check_prf`), so a client that leaks the output fails in development.
- **Password slots** ([ADR-016](../adr/016-vault-password-slots.md)). The key is HKDF-SHA256 of the OPAQUE export key with the slot's `salt` (info `rsauth/vault/kek/password/v1`); only the client derives it. Against a server compromise (the database and `AUTH_OPAQUE_SETUP`, or the previous setup during a rotation) a password slot is only as strong as the sign-in password: offline guessing then costs one Argon2id run per guess. The kind exists only while password sign-in is enabled too (`VALIDATION_ERROR` on `kind` otherwise; the vault service holds `Ports::opaque_records` and the suite and server key of `Ports::opaque` only then, and a sealed-port test keeps the OPAQUE ports untouched otherwise). The server binds each new wrap to the SHA-256 (`Digest`) of the account's record credential identifier (`OpaqueRepository::identifier`, a record of another suite or `AUTH_OPAQUE_SETUP` counting as none) and answers `stale: true` on every read once the record changed (a change without the rewrap, an enrollment, a recovery reset), the account has none, or password sign-in is off. After a change the client rewraps the slot in one `PATCH`; the unwrap fails with `VaultError::StalePassword` for a stale slot.
- Logs: `rsauth.vault.created`, `rsauth.vault.changed`, `rsauth.vault.rotated`, `rsauth.vault.started-over`, `rsauth.vault.opened-for-device`, `rsauth.vault.opened-for-job` (with its reason), `rsauth.vault.server-key-restored`, `rsauth.vault.reauth-required`, `rsauth.vault.proof-invalid`; infrastructure keys `rsauth.vault.ports-missing`, `rsauth.vault.epoch-overflow`, `rsauth.vault.kind-unknown`, and `rsauth.vaults.*` in storage. Proofs, wraps, and keys are never logged.
- **Server renewal job.** A scan of recently changed shared groups compares signed membership with current direct seats and signing keys. It chooses one accepted manager with a server slot per due group and opens each selected account once. The scan records the counter before selecting managers and retries conflicts from its prior position. The planner renews shared groups while leaving private slots and sealed trust unchanged.

### Group Change Validation

A vault rotation locks the account's sharing key and its groups before comparing the submitted private group, key, and parent IDs with storage. The new vault, retired key, sharing key, and private slots commit together. Resealing keeps each private group's key and synchronization position.

Sealed trust may be up to 4 MiB before base64url encoding. The guard buffers bodies up to 8 MiB on `POST /auth/sharing/changes`, `PUT /auth/sharing`, and `POST /auth/vault/rotate`. It authenticates before reading the body and checks the caller again before invoking the handler. Other routes retain the default body limit.

The group change validator prepares writes from a parsed batch and one stored snapshot. The server reads authorization fields in the signed text. Devices verify signatures and sealed values. Submitted headers must use the vault's JSON fields, member ordering and signer rules so devices can read every saved header. A stale snapshot yields `SHARING_CONFLICT` and the device reads the latest state before planning another change.

| Rule | Check | Error |
| --- | --- | --- |
| 1 | Change or delete 1 to 2,000 distinct group ids. | `VALIDATION_ERROR` |
| 2 | Supply an own slot or signed headers. A private group has no grants or parent slot. No group can be its own parent. | `VALIDATION_ERROR` |
| 3 | Supply one or two headers with the request's group and signer, at most 100 distinct members in account order, and inherited entries only for managers in an inner group. Each header lists its signer as a manager. Two headers must agree on their key and parent and have consecutive epochs. | `VALIDATION_ERROR` |
| 4 | The last standalone header lists the caller as manager. Grant recipients are distinct. | `VALIDATION_ERROR` |
| 5 | The proof matches the current vault. A job also needs the same open server vault it started with. | `PROOF_INVALID`, `VAULT_MISSING`, `VAULT_CLOSED`, `VAULT_CONFLICT` |
| 6 | `new` agrees with whether the group exists. | `SHARING_CONFLICT` |
| 7 | The caller owns the group or has accepted a manager's place in the group that governs it. | `FORBIDDEN` for readers, `ENTITY_NOT_FOUND` for other accounts |
| 8 | The parent exists after the batch. Groups have at most two levels. | `SHARING_CONFLICT` |
| 9 | A new group or move into a parent requires the caller to manage the parent or create it in the same batch. | `FORBIDDEN` |
| 10 | A shared group stays shared. A private group can only sit inside a private group of the same owner. | `SHARING_CONFLICT` |
| 11 | A changed private key must wrap the stored key. A retired key cannot come back. | `SHARING_CONFLICT` |
| 12 | Headers continue the stored epoch, starting at 1 for a new group or first share. | `SHARING_CONFLICT` |
| 13 | An inner group's final header names the parent's current key and matches its managers and their keys. Everyone listed in the parent's current header still belongs to it. | `SHARING_CONFLICT` |
| 14 | A group that loses readers or leaves a shared parent changes keys. Past readers include invitees and people from the stored group and parent headers. | `SHARING_CONFLICT` |
| 15 | A shared group wraps the stored key exactly when replacing it. The next key must never have been retired for that group. | `SHARING_CONFLICT` |
| 16 | Grants are for new own members, or all own members when the key changes. | `SHARING_CONFLICT` |
| 17 | A former member must ask to rejoin before they can be invited again. | `LEFT_GROUP` |
| 18 | A parent slot is required when the group first has a parent or changes its group key or signed parent entry. | `SHARING_CONFLICT` |
| 19 | A first share, new key or change in manager accounts or keys requires all remaining children to follow. When an already shared parent gets a new key, the remaining children change keys too. | `SHARING_CONFLICT` |
| 20 | Delete only empty private groups that belong to the caller. | `SHARING_CONFLICT`, `ENTITY_NOT_FOUND` for another owner's private group |
| 21 | Each new member has an active account with a sharing key. | `VALIDATION_ERROR` |
| 22 | A batch cannot increase a count past 20,000 owned groups, 20,000 managed groups or 1,000 children in one group. | `VALIDATION_ERROR` |
| 23 | A trust update carries the current stored revision. | `SHARING_CONFLICT` |

Deleting a parent can clear a child's stored parent id while preserving its last signed header. Its own members keep their place. Any later change to that child requires a new key.

The write plan preserves existing memberships and grants where applicable and accepts the caller's own place. The gone list tracks visibility through own invitations and accepted parent memberships, including affected children.

## OPAQUE Password Authentication

The only password protocol: password sign-in (`password` in `AUTH_METHODS`) always runs it ([ADR-011](../adr/011-opaque-password-authentication.md)). The suite: OPAQUE-3DH (RFC 9807) on opaque-ke 4 with ristretto255, SHA-512, and client-side Argon2id (`t = 3`, `m = 64 MiB`, `p = 4`, zero salt), default identifiers, no context, base64url on the wire: the defaults of `@serenity-kit/opaque`. Each finish also carries `serverProof`, the hash of `AUTH_PUBLIC_URL` and the session key ([ADR-027](../adr/027-sign-in-bound-to-the-server.md)).

- **Isolation.** While `password` is off, `RsAuth::opaque()` is `None`, no OPAQUE route is mounted, and the OPAQUE ports are never called (a sealed-port test keeps it so). While it is on, the server needs `AUTH_OPAQUE_SETUP`, `Ports::opaque_records`, and `Ports::opaque` (`build()` fails with `BuildError::OpaqueUnavailable` otherwise; the facade supplies both ports with its `postgres` and `opaque` features). There is no classic sign-in, registration, change, or administrator-set password: administrators invite and enroll (see Changes), and unlock. The tables exist either way.
- **States.** Each start stores the server's state under the hash of a random 256-bit token with its purpose, account or username, the IP slot it reserved, and a 60-second expiry; its finish takes it once. `purge` deletes expired states and enrollments. A change is bound to the caller's account.
- **Brute force.** A sign-in start reserves a failure for the account (or unknown username) and the client IP with the shared `LoginGuard` before answering, since the client can test a guess against the answer offline; a finish that proves the password gives both back, exactly the IP slot and window its start reserved. A change start checks first that the caller has an OPAQUE record (`VALIDATION_ERROR` on `current` otherwise, nothing counted). The start that fills the window locks the account at once and only its own correct finish lifts the lock, so abandoned starts lock like wrong passwords. The counters are those of [Brute-Force Protection](#brute-force-protection).
- **Unknown usernames.** Usernames without an account, accounts without a record, and records of another suite or of a setup the server no longer has get opaque-ke's fake record of the current setup: the setup's fake public key, a masking key random per call, and an OPRF key derived from the seed, a fixed prefix, and the canonical username. Only the OPRF key is stable across starts (as for a real record, whose masked answer also differs per call); the size and cost match, and no password opens it.
- **Credential identifiers.** Each record gets a fresh random identifier from which the OPRF key derives, so the registration start is no oracle for an existing account's key and nothing can be computed for a record before it exists.
- **Outcome.** A proven password gives a `SignIn`: a session with method `password`, or the second step while `AUTH_MFA` is on. The second factor's reuse window and the superseded-sign-in check read the record's `changed_at`, and the finish checks that the record's identifier is unchanged since the start before it opens a second step.
- **Changes.** A change proves the current password and registers the new one in one exchange, then revokes the caller's other sessions and challenges (step-up while `AUTH_MFA` is on and the account has a factor). Every credential write locks the `auth.users` row and runs in one transaction. Administrators `invite` (an account without a credential) and `enroll` (a reset: record and old enrollment deleted, account unlocked, sessions and challenges revoked); both return a single-use 256-bit enrollment token, stored hashed, valid `AUTH_OPAQUE_ENROLL_HOURS`, which the person spends at `enroll/start` and `enroll/finish`.
- **Setup rotation** ([ADR-017](../adr/017-opaque-setup-rotation.md)). With `AUTH_OPAQUE_SETUP_PREVIOUS` set, a record under the previous setup's public key gets that setup's answer, so the answer of a start still tells nothing about the record or its setup. Its proven sign-in carries a `rekey` token: a `rekey-grant` state for the account with the proved record's credential identifier, created at the start's time and valid `AUTH_RECENT_SIGNIN_MINUTES` (stored before the answer; if that fails, the new session is withdrawn). `rekey_start` takes it from a `password` session of the same account created at or after that time, checks that the record is still the proved one under the previous setup, and answers a registration under the current setup with a `rekey` state; `rekey_finish` takes only that `rekey` state (never a grant), checks the session again, replaces the record only while it is still the proved one under the previous key (`OpaqueRepository::rekey`), keeps the sessions, and logs `rsauth.password.rekeyed`. Only a proven password registers a new one, as for a change. A change of such a record proves it under the previous setup and stores the new one under the current setup. `AdminService::opaque_records` counts the records under each setup. The export key changes with the setup, so the client rewraps a vault password slot in the same step.
- **Clients.** Browsers use `@serenity-kit/opaque` with its defaults; Rust clients use `rsauth::opaque::{Registration, Login}`. The client checks the password policy with the minimum from `GET /auth/setup`, since the server never sees the password. A rekey applies no policy. The export key stays with the client (it can unlock a vault password slot, see [Key Vault](#key-vault)).
- Logs: `rsauth.login.succeeded` (with `protocol = "opaque"`), `rsauth.login.failed`, `rsauth.user.registered`, `rsauth.password.changed`, `rsauth.password.enrolled`, `rsauth.admin.password-reset`, `rsauth.login.superseded`, `rsauth.opaque.setup-changed`, `rsauth.opaque.suite-unknown`, `rsauth.opaque.rekey-offered`, `rsauth.password.rekeyed`; infrastructure keys (`rsauth.opaque.setup-invalid`, `rsauth.opaque.setup-repeated`, and `rsauth.opaque.suite-mismatch` at startup) `rsauth.opaque.*` and `rsauth.opaque-credentials.*`, `rsauth.opaque-states.*`, `rsauth.opaque-enrollments.*` in storage. Passwords, OPAQUE messages, states, records, enrollment tokens, and export keys are never logged.

## Two-Factor Authentication

Optional second factor for password and email sign-in ([ADR-008](../adr/008-two-factor-authentication.md)); `AUTH_MFA=true` turns it on (default off).

- **Isolation.** While it is off, `RsAuth::mfa()` is `None`, the router has no MFA routes, `GET /auth/me` has no `mfa` field, the sign-in calls answer as before, and the MFA ports are never called (a sealed-port test keeps it so). Turning it on needs `Ports::mfa` and `Ports::mfa_crypto` (`build()` fails with `BuildError::MfaUnavailable` otherwise; the facade supplies both with its `postgres` and `crypto` features) and `AUTH_MFA_KEY`.
- **Factors.** An authenticator app (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 seconds, `AUTH_MFA_TOTP_SKEW` steps either side, a step at or below `last_step` refused in one atomic statement) with its 20-byte secret encrypted under `AUTH_MFA_KEY`, and 10 single-use recovery codes (10 Crockford base32 characters, `ABCDE-FGHJK`, read leniently; HMAC-SHA256 under a key derived from `AUTH_MFA_KEY`) that work only while the authenticator exists.
- **Sign-in states.** After a correct password or email code, an account with a confirmed factor gets `MfaRequired` (a 256-bit challenge token, stored hashed, single use, `AUTH_MFA_CHALLENGE_MINUTES`) and no session; one whose role is in `AUTH_MFA_REQUIRED_ROLES` with nothing enrolled gets `EnrollmentRequired` (a challenge that only allows authenticator enrollment, then the session). The second step answers a session with `methods` `{password, totp}` (or `recovery_code`) and `aal2`. Microsoft and OpenID Connect sign-in are not affected.
- **Lockout.** `AUTH_MFA_MAX_FAILURES` wrong factors within the failure window lock the second step for `AUTH_MFA_LOCK_MINUTES` (`429 MFA_LOCKED`), doubled per consecutive lock up to a day until a correct factor, counted per account in `auth.mfa_failures` with the atomic reservation of the password lockout; failures also count per client IP. An authenticator secret of an unknown format version, sealed with neither configured key, or that does not open is an internal error (`rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`, `rsauth.mfa.secret-unreadable`) that counts as no failure.
- **Step-up.** While an account has a factor, changing the password, starting an address change, every MFA change, administrator writes, and vault change, rotate, and start over need an `aal2` session that signed in or stepped up within `AUTH_RECENT_SIGNIN_MINUTES` (`401 STEP_UP_REQUIRED`). An account of a role in `AUTH_MFA_REQUIRED_ROLES` without a factor gets `401 MFA_ENROLLMENT_REQUIRED` for them until it enrolls (enrollment itself stays open). Administrator reads need a session that meets the sign-in policy: `aal2` of any age while the administrator has a factor (`STEP_UP_REQUIRED`), and enrollment first for a required role without one (`MFA_ENROLLMENT_REQUIRED`). `MfaService::step_up` raises the current session. MFA changes also need a fresh code in the request.
- **Enrollment.** The account's first factor, and every sign-in passkey, need the person's password (or, without one, a mailed code) confirmed in the caller's session within `AUTH_RECENT_SIGNIN_MINUTES` (`401 REAUTH_REQUIRED`, logged as `rsauth.mfa.reauth-required`), so a stolen session cannot add its own way in ([ADR-015](../adr/015-passkey-sign-in.md#adding-factors-and-passkeys)). `begin`, `confirm`, and both halves of a key registration check it. Unconfirmed authenticators expire after a day.
- **Changes.** Confirming or removing an authenticator revokes the account's other sessions; removing it deletes the recovery codes and is refused (`LAST_FACTOR`) while the role requires MFA. A password change or reset, an administrator's change, and signing out the other sessions also delete the account's open challenges. An enrollment challenge confirms its authenticator and is consumed in one transaction, after the sign-in checks. No administrator reset yet; the trade-offs are listed in ADR-008.
- **Security keys** ([ADR-009](../adr/009-security-keys.md)). With `AUTH_MFA_WEBAUTHN=true`, security keys and passkeys are a primary factor (`webauthn`, up to 10 per account) beside the authenticator app: the second sign-in step, step-up, and the fresh factor of changes take an assertion instead of a code, failed assertions count toward the lockout, and recovery codes stay valid while any primary factor exists. `rsauth-webauthn` checks the challenge, the origin, the relying party id hash, user presence (user verification is preferred, logged, not required), and the signature; the core keeps single-use ceremonies bound to the account, purpose, and challenge or session, the account's own keys, the user handle, and the signature counter (refused when the stored counter is nonzero and the new one is not higher, a drop to 0 included, `rsauth.mfa.webauthn.counter`). Registering or removing a key revokes the other sessions and challenges; removing needs a step-up and a fresh factor. While it is off, no key route or port runs, and stored keys still count as factors (fail closed).
- **Passkey sign-in** ([ADR-015](../adr/015-passkey-sign-in.md)). With `passkey` in `AUTH_METHODS`, a key registered with `passkey` (a discoverable credential that verifies the user, flagged `sign_in`; user verification is checked from signed flags, while "resident key required" rests on the browser's unsigned `credProps.rk`, and a missing report passes) signs in on its own and without a username: `begin` and `finish` give a session with `methods` `{passkey}` at `aal2`, which never needs a second step and counts as covered by two-factor authentication. Its user handle is HMAC-SHA256 of the account id under a key derived from `AUTH_MFA_KEY`, never the account id or username. Every failure answers `401 PASSKEY_REJECTED`, counts per client IP, and is logged `rsauth.passkey.rejected` with a reason; a bad signature or an unknown credential counts per IP only, so a stranger who knows a credential id cannot lock the account. Only an assertion whose signature verifies but that breaks a rule (user verification, user handle, counter, backup eligibility) also counts toward the second-step lockout, and that lockout never refuses an assertion that passes. A session stored after the key was removed (an administrator's reset) is withdrawn. A sign-in passkey is also a second factor for password sign-in. The server adds no PRF extension and refuses PRF results, as for every assertion.
- **Administrator reset.** With `AUTH_MFA_ADMIN_RESET=true`, `MfaService::reset(actor, id)` lets an active administrator with step-up clear another account's authenticator, keys, recovery codes, open challenges, and failure counts in one transaction, then revokes its sessions; logged `rsauth.mfa.admin-reset` at warning level with the actor, the account, and counts. Vault slots stay.
- Logs: `rsauth.mfa.challenge-issued`, `rsauth.mfa.verified`, `rsauth.mfa.enrolled`, `rsauth.mfa.removed`, `rsauth.mfa.stepped-up`, `rsauth.mfa.recovery-generated`, `rsauth.mfa.recovery-cleared`, `rsauth.mfa.recovery-used`, `rsauth.mfa.code-rejected`, `rsauth.mfa.locked`, `rsauth.mfa.step-up-required`, `rsauth.mfa.enrollment-required`, `rsauth.mfa.reauth-required`, `rsauth.mfa.challenges-revoked`, `rsauth.mfa.webauthn.attested`, `rsauth.mfa.webauthn.asserted`, `rsauth.mfa.webauthn.rejected`, `rsauth.mfa.webauthn.counter`; infrastructure keys `rsauth.mfa.ports-missing`, `rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`, `rsauth.mfa.secret-unreadable`, and `rsauth.mfa.*` in storage. Secrets, codes, and challenge tokens are never logged.

## Contracts

`rsauth-contracts` holds the request and response DTOs (camelCase JSON, RFC 3339 timestamps, UUID ids) with `utoipa::ToSchema`, the template's `DetailsResponse<T>` and `ListResponse<T>` envelopes, and `ErrorResponse`. OpenAPI schema names carry a `rsauth.` prefix. Types that hold a password or token print `***` in `Debug`. Under the `ts` feature they derive `ts_rs::TS` so applications can export them into their own generated TypeScript; the facade re-exports them as `rsauth::contracts::*`. It depends on `rsauth-core` for one purpose: the conversions between the core's WebAuthn types and their JSON (`WebAuthnCreationOptions::from(&options)`, `Attestation::try_from(&credential)`, ...), so the axum routes and applications on other frameworks send the same options and run the same shape checks. The repository also ships `packages/contracts` (`@rsauth/contracts`): the generated types plus Zod schemas that `satisfies` them, the envelope helpers, route paths, error codes, and small helpers (`hasRole`, `retryAfterSecs`, `isMfaChallenge`), for web apps that install it from git (`github:atb00ker/rsauth#<ref>&path:packages/contracts`). It ships TypeScript sources that the application's bundler compiles, with `zod` 4 as a peer dependency. Request schemas repeat the server's input rules and messages; response schemas match the server of the same release (unknown fields are dropped; an unknown role, factor kind, or sign-in method fails parsing). [The integration guide](../integration.md) covers both the Rust and the web side.

## Security Notes

The cryptography baseline ([ADR-018](../adr/018-crypto-baseline.md)) lists every primitive, its key size, and its quantum exposure, and sets the rules new code follows: every stored format carries a scheme or algorithm id, symmetric first (256-bit keys, XChaCha20-Poly1305, HKDF-SHA256, Argon2id, HMAC-SHA256), public-key cryptography only where unavoidable, hybrid post-quantum during the transition, audited libraries only, and a hybrid option for everything quantum-vulnerable the library controls before 2030 (NIST IR 8547).

- No password reaches the server and no password hash is stored: password sign-in is OPAQUE only, with Argon2id key stretching on the client (see [OPAQUE Password Authentication](#opaque-password-authentication)).
- Tokens: 256 bits from the OS RNG; only the SHA-256 is stored; lookups are by hash.
- Secrets the core compares itself (token and code hashes, vault proofs, authenticator codes, passkey user handles) go through one constant-time helper on `subtle` (`rsauth_core::values::same`), never `==`; lookups by hash in storage need none, since a hash reveals nothing about its input.
- Every admin change to a user and every password change revokes that user's sessions (password change keeps the current session). A sign-in that verified a password which was changed or reset while it ran re-reads the credential after storing its session and withdraws it (`rsauth.login.superseded`, answered `INVALID_CREDENTIALS`), so no session made with a replaced password survives the revocation.
- Logs use dotted keys (`rsauth.login.failed`, `rsauth.setup.token-issued`) and never include passwords, tokens, or hashes.
- No `unsafe`; Clippy denies `print_*` and `dbg!`.
- Microsoft sign-in: RS256 only with keys from the tenant's key set (2048 to 8192-bit), fetched only from the configured cloud's sign-in host over TLS (platform roots, `HTTPS_PROXY` honoured, no redirects, at most 256 KiB); every claim check in [Sign-In Methods](#sign-in-methods); accounts selected by tenant and object id only; tokens never logged.
- Outbound TLS (the Microsoft and OpenID Connect fetches): rustls on its aws-lc-rs provider with `prefer-post-quantum`, so the client offers the hybrid group `X25519MLKEM768` first (its key share in the first hello) and falls back to `X25519`, `P-256`, or `P-384` for servers without it; a recorded session cannot be decrypted later by a quantum computer when the server supports the hybrid group. The provider goes into each client configuration explicitly and is never installed process-wide. Inbound TLS is the reverse proxy's job; the integration guide asks for `X25519MLKEM768` there too. Token and authenticator signatures (on aws-lc-rs) are checked live, so they cannot be harvested for later; ML-DSA ([RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)) is accepted beside RSA, ECDSA, and Ed25519 ([ADR-018](../adr/018-crypto-baseline.md)).
- OpenID Connect sign-in: the algorithm allow list never holds `none` or an HMAC algorithm; keys fetched from the issuer's origin only (or the pinned `AUTH_OIDC_KEYS_URL`) after an exact issuer match in the discovery document, with the Microsoft fetch limits; ID tokens are accepted once across every instance (recorded by hash in `auth.oidc_exchanges` for `max_age` plus twice the clock skew, atomically before the session is created), within ten minutes of `iat`, and only with the nonce the client sent; accounts selected by issuer and subject only; tokens and nonces never logged.
- Password recovery ([ADR-013](../adr/013-smtp-mailer.md)): `POST /auth/password/forgot` answers `202` the same for every address; challenges, limits, and keyed hashes are email sign-in's (purpose `recover`, bound to the account); a redeemed challenge revokes every session, clears the lockout, ends second-step challenges, and offers an enrollment; the old password works until the new one is registered with OPAQUE (the server never sees it), which revokes sessions and challenges again; failed redemptions count against the client IP; second factors stay. A reset cannot recover a vault.
- Email sign-in: codes of 40 bits and link tokens of 256 bits, stored as HMAC-SHA256 hashes keyed by a server secret that is not in the database (so a database copy alone does not reveal codes) and compared in constant time; five wrong codes, one redemption, and 15 minutes per challenge; per-mailbox, per-account (address changes), and per-IP sending limits; address changes only after the password was confirmed (without one, within a recent sign-in); the same answer and timing for every address at `start` and the same error for every failed redemption; links redeemed only by `POST`; codes, tokens, links, and full addresses never logged. Whoever controls a mailbox controls the accounts verified with it.
- A disabled sign-in method's code never runs: no service, no routes, no token parsing, and its sessions do not verify.
- OPAQUE: the server never receives the password; records cannot be opened without the password and `AUTH_OPAQUE_SETUP`, and allow no precomputation (random credential identifiers); single-use 60-second states under token hashes; failures counted at the start; unknown usernames answered with fake records; a password change needs the current password, so a stolen session cannot set one; a rekey needs the token of a sign-in that proved the password, bound to that sign-in's account and session, and a previous setup kept during a rotation keeps the records under it open to an offline attack by a holder of it and the record table until they move.
- Two-factor authentication: authenticator secrets encrypted with XChaCha20-Poly1305 under a key outside the database (bound to the account id), with a format version and key id in front; recovery codes and challenge tokens stored only as hashes; authenticator codes compared in constant time (every step of the window computed and compared, `rsauth_core::values::same`); replayed time steps refused atomically; second-step lockout per account and failures per client IP; challenges single use and short-lived; secrets, codes, and tokens never logged. Security keys: origins and the relying party id checked on every answer, single-use server-side ceremonies, credential ids unique across accounts, signature counters compared and stored atomically, attestation not trusted, and credentials, challenges, and signatures never logged.

## Testing

- Core: unit tests with in-memory fakes (behind a `testing` feature) for every service rule: setup token, first-admin, closed registration, throttling windows, sliding and absolute expiry, disabled users, last-administrator guard, session revocation on changes, pending accounts and approval, and method isolation (the ports of a disabled method are sealed: any call fails the test), and every two-factor rule (replayed steps, skew edges, parallel use of one code, lockout and unlock, last factor, recovery codes, challenge expiry and single use, enrollment-required sign-in, step-up, session revocation, and MFA off), and every security key rule (single-use ceremonies, keys of other accounts, forged signatures, user handles, counter regressions, the key limit, duplicate credentials, the enrollment race, and keys off with sealed ports). The fakes include `FakeKeys` for WebAuthn and `FakeOpaque`, a transparent stand-in for OPAQUE, for every OPAQUE rule (unknown usernames, failures at the start, the lock of abandoned starts, single-use and expiring states, the second factor, changes, enrollments, recovery offers, and password sign-in off sealing the OPAQUE ports). The fakes include `FakeVerifier` for Microsoft tokens and OpenID Connect ID tokens (`Fakes::oidc`).
- Microsoft: the verifier against tokens signed with a test key (every claim rule, the pinned algorithm, tampering), the key cache with paused time (refresh, cooldown, single fetch, stale keys), and an ignored live test of the key fetch.
- OpenID Connect: the verifier against a local hyper provider (discovery and key set) with RSA and P-256 test keys: every claim rule, `alg` `none`, HMAC with the public key as secret, pinned algorithms, foreign `jwks_uri`, issuer mismatch, an unknown `kid` refetching once, and oversized documents.
- WebAuthn: the verifier against a software authenticator (aws-lc-rs keys, a CBOR writer and a DER writer): `none` and `packed` attestation with ES256, EdDSA, and ML-DSA, the RFC 9964 examples, and a refusal for every check (challenge, origin, cross-origin frame, relying party id hash, presence, verification, signature, malformed CBOR).
- OPAQUE: `rsauth-opaque`'s client against its server (wrong passwords, other identifiers and setups, fake records of equal size, malformed messages) and a record made by `@serenity-kit/opaque` in Node.js that the Rust client must open; the facade runs the real client and server through the service and over HTTP on Postgres.
- Postgres: `#[sqlx::test]` tests (ignored unless Postgres is available, `cargo test --workspace --all-features -- --ignored`) for the repositories, including two concurrent first registrations where exactly one becomes administrator.
- Axum: route tests with `tower::ServiceExt::oneshot` against an in-memory service stack, and end-to-end tests against Postgres through the facade.
- Applications: the facade's `testing` feature re-exports the in-memory fakes, so `RsAuth::builder().ports(Fakes::new().ports())` builds the real router and guard without a database.
- CI: a slim lint job (`ubuntu-slim`), a Rust plus Postgres job (`ubuntu-latest`).

## Upgrades and Compatibility

Until `1.0.0`, RSAuth keeps **no backward compatibility**: old protocols, formats, deprecated APIs, migration shims, and upgrade guarantees are removed instead of carried, and new ones are not added. Each release's changelog says what an application must change. The upgrade policy of [ADR-002](../adr/002-lockout-and-upgrades.md) (expand then contract, deprecation periods, rollbacks across releases, upgrade testing in CI) is deferred until then, and [Decided for 1.0.0](../adr/002-lockout-and-upgrades.md#decided-for-100) says what was settled about it.

### Versions and Releases

- Semantic version tags `vMAJOR.MINOR.PATCH`. Before 1.0, any release may break; every break is listed in [`CHANGELOG.md`](../../CHANGELOG.md) under "Upgrade Notes" with the exact steps.
- Applications pin a tag: `rsauth = { git = "https://github.com/atb00ker/rsauth", tag = "<release>" }` (a `rev` until a release tag is on GitHub; versions stay `0.1.0` until the owner names the next one). The npm package `@rsauth/contracts` carries the same version.
- The facade crate `rsauth` is the only supported Rust surface. The inner crates may change in any release.

### Schema Ownership

- The library owns the whole `auth` schema. Applications never write to `auth` tables and never read them directly; they use the library's services and HTTP routes.
- The stable database contract ([ADR-025](../adr/025-what-applications-may-rely-on.md)) is `auth.users (id uuid primary key)`, so application tables can declare `REFERENCES auth.users (id) ON DELETE CASCADE`, with `auth.sessions (id)` and `auth.vaults (user_id)` for references and the function `auth.accounts_named(text[])`. No release renames, retypes, or drops them.

### Migrations

- Embedded in the crate and tracked in `auth._sqlx_migrations`, separate from the application's own history. Applications call `rsauth::migrate(&pool)` first, then their own migrations, in their single migrate step. Upgrading the library and running that step applies the new auth migrations automatically.
- Before 1.0 there is one baseline migration, edited in place; a database made by an earlier commit then fails to migrate and must recreate the `auth` schema. After 1.0, a released migration file never changes (sqlx checksums it).
- Readers are strict with stored values: the `CHECK` constraints admit only the roles, methods, assurance levels, and purposes the release knows, and any other value fails the read as a corrupt row (`rsauth.*.decode.failed`). Usernames, display names, and addresses are trusted as written, since only the input rules put them there. One instance version runs against a schema at a time: there are no mixed-version deploys or rollbacks before 1.0.
- **Schema check at startup.** `RsAuth::build()` compares the applied `auth` migrations with the embedded ones (`rsauth::schema_status`). Pending migrations fail it with "Auth schema is out of date: run migrations"; applied migrations the library does not know (the database is newer than the code) with "Auth schema is newer than this version of rsauth"; an applied migration whose checksum differs from the embedded file with "Auth schema does not match this version of rsauth". `rsauth::migrate` itself fails on unknown applied migrations too.

### Rust API

- Public enums that may grow (`AuthError`, `Role`, `AuthMethod`, `Assurance`) are `#[non_exhaustive]`; applications keep a wildcard arm.
- Configuration and inputs use builders or constructors, never public struct literals, so new options are additive.
- Dependency ranges (`axum`, `sqlx`, `utoipa`) match the RustInit template; bumping a major of one of them is called out in the changelog.
- A compatibility test keeps the documented integration example compiling against the facade.

### HTTP API and Contracts

- Error codes are stable strings; new codes may appear, so clients handle unknown codes generically.
- Before 1.0, routes and fields may change or go in any release; the changelog lists them.

### Consumer Checklist (Applications)

1. Keep all rsauth usage in one adapter module of the application, which maps `AuthError` into the application's error type and `AuthUser` into the application's own actor type. An upgrade then touches one module.
2. Run `rsauth::migrate` before the application's migrations in the same migrate step and in CI.
3. Upgrade by bumping the tag, reading the changelog's upgrade notes, running the migrate step, and running the full test suite.
