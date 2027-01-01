//! RSAuth: reusable authentication and authorization for Rust applications on sqlx and Postgres.
//!
//! This facade is the only supported Rust surface; the inner `rsauth-*` crates may change in any
//! release. [`RsAuth::builder()`] wires the adapters into the core services, and
//! [`migrate`](fn@migrate) creates the `auth` schema.
//!
//! The library is functions first: services hold every operation, on plain Rust types, so any HTTP
//! framework (or none) can call them. [`RsAuth`] hands them out:
//!
//! | Service | From | Built while |
//! | --- | --- | --- |
//! | [`AuthService`] | `auth.service()` | always |
//! | [`AdminService`] | `auth.admin()` | always |
//! | [`SessionService`] | `auth.sessions()` | a method that issues sessions is enabled |
//! | [`OpaqueService`] | `auth.opaque()` | `password` is enabled |
//! | [`EmailService`] | `auth.email()` | `email` is enabled |
//! | [`MicrosoftService`] | `auth.microsoft()` | `microsoft` is enabled |
//! | [`OidcService`] | `auth.oidc()`, `auth.google()`, `auth.apple()`, `auth.okta()`, `auth.auth0()` | that method is enabled |
//! | [`PasskeyService`] | `auth.passkey()` | `passkey` is enabled |
//! | [`ForwardService`] | `auth.forward()` | `forward` is enabled |
//! | [`RecoveryService`] | `auth.recovery()` | `AUTH_PASSWORD_RECOVERY_URL` is set |
//! | [`SignupService`] | `auth.signup()` | `AUTH_SIGNUP_LINK_URL` is set |
//! | [`MfaService`] | `auth.mfa()` | `AUTH_MFA` is on |
//! | [`VaultService`] | `auth.vault()` | always |
//! | [`SharingService`] | `auth.sharing()` | always |
//! | [`AccessTokenService`] | `auth.access_tokens()` | `AUTH_ACCESS_TOKENS` is on |
//!
//! [`bearer`] and [`client_ip`] read a request, and [`AuthError::status`],
//! [`AuthError::public_message`], and [`RESPONSE_HEADERS`] answer it.
//!
//! ```no_run
//! use std::collections::HashMap;
//! use std::net::IpAddr;
//!
//! use rsauth::{AuthConfig, AuthError, ClientInfo, Principal, RsAuth, SignIn, bearer, client_ip};
//!
//! /// Your framework's middleware: the caller of a request, from its `Authorization` header.
//! async fn caller(auth: &RsAuth, authorization: Option<&str>) -> Result<Principal, AuthError> {
//!     let token = authorization.and_then(bearer).ok_or(AuthError::Unauthorized)?;
//!     auth.service().verify(token).await
//! }
//!
//! /// Your framework's error response: the status, a message safe to show, and the stable code.
//! /// `401` answers add `WWW-Authenticate: Bearer`, and `429` answers `Retry-After`.
//! fn answer(error: &AuthError) -> (u16, String, &'static str) {
//!     (error.status(), error.public_message(), error.code())
//! }
//!
//! # async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
//! // In the migrate step: the `auth` schema first, then the application's own migrations.
//! rsauth::migrate(&pool).await?;
//!
//! let env: HashMap<String, String> = std::env::vars().collect();
//! let auth = RsAuth::builder()
//!     .pool(pool.clone())
//!     .config(AuthConfig::parse(&env)?)
//!     .build()
//!     .await?;
//!
//! // Sign in. A handler reads these from its request: the connection's own address, every
//! // `X-Forwarded-For` header line in order, and the `User-Agent`.
//! let peer: Option<IpAddr> = Some("203.0.113.9".parse()?);
//! let ip = client_ip(peer, Vec::<&str>::new(), auth.config().trusted_proxies());
//! let client = ClientInfo::new(ip, "example-agent/1.0");
//! auth.limiter().check(client.ip())?; // per-IP request limit of the public operations
//! // Passwords use OPAQUE: the client sends its credential request, then its finalization, and
//! // the server never sees the password (`rsauth::opaque::Login` is a Rust client). With the
//! // finalization it sends a proof made for this server (`rsauth::bind_to_server`).
//! # let (request, finalization, server_proof) = (vec![0_u8], vec![0_u8], String::new());
//! let opaque = auth.opaque().ok_or("password sign-in is off")?; // `AUTH_METHODS`
//! let step = opaque.login_start("alice", &request, &client).await?;
//! // ... the client finishes its half with `step.response` ...
//! let proven = opaque
//!     .login_finish(step.token.expose(), &finalization, &server_proof, &client)
//!     .await?;
//! // `proven.rekey`: the record predates a setup rotation; register it again (ADR-017).
//! let signed = match proven.outcome {
//!     SignIn::Session(signed) => signed,
//!     _ => return Err("a second step follows (`AUTH_MFA`)".into()),
//! };
//! let header = format!("Bearer {}", signed.token.expose()); // what the client sends back
//!
//! // Every later request: verify the token (`principal.require(Role::Manager)` checks a role),
//! // and answer a failure with `answer(&error)`.
//! let principal = caller(&auth, Some(&header)).await?;
//! let sessions = auth.sessions().ok_or("no session sign-in")?;
//! sessions.logout(&principal).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Features
//!
//! Sign-in methods, one feature each. A build has only the methods it names, and `AUTH_METHODS`
//! picks among those at startup; a method that is not enabled gets no service, no routes, and no
//! token checks.
//!
//! - `password` (default): passwords over OPAQUE; turns on `opaque`.
//! - `email` (default): a mailed code and link, sent through a [`Mailer`].
//! - `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`: provider sign-in, with the HTTPS
//!   client that fetches the provider's signing keys.
//! - `passkey`: passkeys without a username; turns on `webauthn`.
//! - `forward`: the identity a trusted reverse proxy asserts.
//!
//! Storage, HTTP, and mail:
//!
//! - `postgres` (default): Postgres storage and the schema check at startup; turns on `migrate`
//!   and `crypto`.
//! - `migrate`: only [`migrate`](fn@migrate) and [`schema_status`], for a crate that runs the
//!   migrate step.
//! - `axum`: routes, guard layer, and extractors for axum; turns on `contracts`.
//! - `contracts`: the request and response DTOs ([`contracts`]).
//! - `ts`: `ts_rs::TS` derives on the DTOs; turns on `contracts`.
//! - `smtp`: the built-in SMTP mailer ([`smtp`]).
//!
//! Parts to use on their own:
//!
//! - `opaque`: the OPAQUE server and a Rust client ([`opaque`]).
//! - `webauthn`: the verifier of security keys and passkeys ([`webauthn`]), which
//!   `AUTH_MFA_WEBAUTHN` needs.
//! - `vault`: the client side of the end-to-end encryption vault ([`vault`]), also for
//!   WebAssembly; `vault-os` adds the operating system's random source.
//! - `vault-ctap`: USB security keys for vault slots in native Linux clients
//!   (`vault::ctap`).
//! - `crypto`: the default crypto adapters in [`ports`], for custom storage.
//! - `testing`: in-memory fakes of every port ([`testing`]), for application tests.
//!
//! See `docs/integration.md` for the integration guide and `docs/design/rsauth.md` for the design.

#![warn(missing_docs)]

mod builder;
#[cfg(all(feature = "contracts", feature = "crypto"))]
mod device;
#[cfg(all(feature = "contracts", feature = "crypto"))]
pub use crate::device::DeviceAuthorization;
mod notices;
#[cfg(all(feature = "postgres", feature = "vault-os"))]
mod sharing_renewal;
#[cfg(all(feature = "postgres", feature = "vault-os"))]
pub use crate::sharing_renewal::SharingRenewal;
#[cfg(feature = "postgres")]
mod sharing_transaction;
#[cfg(feature = "postgres")]
pub use crate::sharing_transaction::SharingTransaction;

pub use crate::builder::{BuildError, RsAuth, RsAuthBuilder};
/// The tasks that run on after an answer, such as notices, and the wait for them at shutdown.
pub use rsauth_core::Background;
/// Forward-auth sign-in behind a trusted reverse proxy (ADR-021): [`ForwardService`] at
/// `auth.forward()` while `forward` is enabled (feature `forward`).
#[cfg(feature = "forward")]
pub use rsauth_core::ForwardService;
/// Microsoft sign-in: [`MicrosoftService`] at `auth.microsoft()` while `microsoft` is enabled
/// (feature `microsoft`).
#[cfg(feature = "microsoft")]
pub use rsauth_core::MicrosoftService;
/// Sign-in with an ID token: [`OidcService`] at `auth.oidc()` while `oidc` is enabled (feature
/// `oidc`), at `auth.google()` while `google` is (feature `google`), and in the same
/// way at `auth.apple()`, `auth.okta()`, and `auth.auth0()`.
#[cfg(any(
    feature = "apple",
    feature = "auth0",
    feature = "google",
    feature = "oidc",
    feature = "okta"
))]
pub use rsauth_core::OidcService;
/// Passkey sign-in (ADR-015): [`PasskeyService`] at `auth.passkey()` while `passkey` is enabled
/// (feature `passkey`), and the start of a sign-in it returns.
#[cfg(feature = "passkey")]
pub use rsauth_core::PasskeyService;
pub use rsauth_core::PasskeyStart;
/// Password recovery by email: [`RecoveryService`] at `auth.recovery()` (features `email` and
/// `password`).
#[cfg(all(feature = "email", feature = "password"))]
pub use rsauth_core::RecoveryService;
/// Personal access tokens for service clients (ADR-022): [`AccessTokenService`] at
/// `auth.access_tokens()` while `AUTH_ACCESS_TOKENS` is on, its input, what it returns, the
/// scopes a service route requires, and what a changed second factor does with the tokens.
pub use rsauth_core::{
    ACCESS_TOKEN_PREFIX, Access, AccessToken, AccessTokenChoice, AccessTokenId, AccessTokenService,
    CreatedAccessToken, MAX_ACCESS_TOKENS, MAX_TOKEN_NAME_CHARS, NewAccessToken, Scope,
};
pub use rsauth_core::{
    APPLE_ISSUER, AdminService, Assurance, AuthConfig, AuthConfigBuilder, AuthError, AuthMethod,
    AuthResult, AuthService, Caller, ClientInfo, ConfigError, DeviceCode, DevicePoll,
    DeviceService, DisplayName, Email, EmailBuilder, EmailConfig, ForwardBuilder, ForwardConfig,
    GOOGLE_ISSUER, GOOGLE_KEYS_URL, HeldBody, Ignored, IpRange, Lockout, MAX_HELD_BYTES,
    MAX_SESSIONS, Mail, Mailer, MicrosoftBuilder, MicrosoftCloud, MicrosoftConfig, NewAccounts,
    OIDC_ALGORITHMS, OidcBuilder, OidcConfig, OidcProvider, Page, Password, Principal, Purpose,
    RESPONSE_HEADERS, RateLimiter, Role, Session, SessionId, SessionService, SessionToken,
    SetupStatus, SignedIn, Signups, User, UserChanges, UserId, Username, bearer, client_ip,
};
/// Security keys and passkeys as a second factor (ADR-009), while `AUTH_MFA_WEBAUTHN` is on:
/// the relying party, the options for the browser, the browser's responses
/// ([`check_credential`] and [`check_prf`], then [`Attestation::decode`] or
/// [`Assertion::decode`]; with the `contracts` feature, `Attestation::try_from(&credential)` does
/// all three), and the stored keys.
pub use rsauth_core::{
    Assertion, Attestation, CreationOptions, KeyDescriptor, MAX_PASSKEYS, Passkey, PasskeyId,
    RequestOptions, WebAuthnBuilder, WebAuthnConfig, check_credential, check_prf,
};
/// Email sign-in: [`EmailService`] at `auth.email()` while `email` is enabled (feature `email`).
#[cfg(feature = "email")]
pub use rsauth_core::{CaptchaChallenge, CaptchaParameters, Delivery, EmailService, KnownDevice};
/// Self-signup with administrator approval (ADR-014), while `AUTH_SIGNUP_LINK_URL` is set.
pub use rsauth_core::{
    Decided, MAX_NOTE_CHARS, Notice, Review, SignupBuilder, SignupConfig, SignupInput,
    SignupRequest, SignupService, Verdict,
};

/// What a Rust client sends for the server it talks to (ADR-027): provider nonces, passkey and
/// security key challenges, and the OPAQUE server proof.
#[cfg(feature = "crypto")]
pub use rsauth_crypto::bind_to_server;
/// The code to send for a code typed from a mail, checked against the server the client talks
/// to (ADR-027).
#[cfg(feature = "crypto")]
pub use rsauth_crypto::code_for_server;
/// base64url without padding (RFC 4648, section 5), the text form of every binary WebAuthn and
/// vault value: `encode`, and a strict `decode` that accepts only the canonical form.
pub mod base64url {
    pub use rsauth_core::values::base64::{decode, encode};
}
/// Password sign-in over OPAQUE (ADR-011): [`OpaqueService`] at `auth.opaque()` while `password`
/// is enabled, what the round trips return (a sign-in's [`OpaqueSignIn`] carries the rekey token
/// of a rotation, ADR-017), the enrollments administrators hand out ([`AdminService::invite`],
/// [`AdminService::enroll`]), and the records per server setup
/// ([`AdminService::opaque_records`]).
#[cfg(feature = "password")]
pub use rsauth_core::OpaqueService;
pub use rsauth_core::{
    AccessLeft, Enrollment, Invitee, OpaqueChange, OpaqueSignIn, OpaqueStep, RecordCounts,
};
/// The encryption vault that every account has (ADR-007, ADR-029): [`VaultService`] at
/// `auth.vault()`, its inputs, and what it returns. [`VaultService::open_for`] opens an account
/// that the server can open for one job, with an [`AccountKey`].
pub use rsauth_core::{
    AccountKey, JobVault, KdfInput, KeySlot, NewVault, RETIRED_KEYS_PAGE, Refusal, RekeyedSlot,
    RetiredKey, Rotation, STARTED_OVER_PAGE, SlotInput, SlotKind, StartedOver, Successor, Vault,
    VaultChange, VaultScheme, VaultService, VaultStatus, VaultTransferOffer,
    VaultTransferOfferInput, admit,
};
/// Sharing between encrypted accounts (ADR-024): [`SharingService`] at `auth.sharing()`, its
/// inputs, and what it returns. An application's server asks
/// [`SharingService::membership`] who is in a group, and checks each shared record with [`admit`]
/// and [`Membership::status`].
pub use rsauth_core::{
    Changed, ChangesInput, GROUPS_PAGE, GrantInput, GroupAccess, GroupChangeInput, GroupChanges,
    GroupId, GroupItem, GroupPage, GroupPerson, GroupRest, HeaderInput, JobSharing, MANAGERS_PAGE,
    MAX_MEMBERS, Membership, OwnSlot, OwnSlotInput, PastInput, PastKey, PersonKey, PublicKey,
    PublicKeyInput, SHARING_ANSWER_BYTES, SHARING_GROUPS_BYTES, SHARING_SCHEME, SharingInput,
    SharingKey, SharingService, SignedHeader, Since, TrustInput,
};
/// Encryption at rest (ADR-028) for what the server has to read: the server key
/// (`AUTH_ENCRYPTION_KEY`, which Postgres storage needs), and the [`Sealer`] that seals an
/// application's own values and display names under it. [`sealer`] makes one.
pub use rsauth_core::{EncryptionConfig, Place, SealedField, Sealer};
/// Two-factor authentication (ADR-008): [`MfaService`] at `auth.mfa()` while `AUTH_MFA` is on,
/// its configuration, the sign-in outcome with a second step, and what it returns.
pub use rsauth_core::{
    FactorKind, MfaBuilder, MfaConfig, MfaProof, MfaService, MfaStep, MfaSummary, SignIn, TotpSetup,
};

#[cfg(feature = "axum")]
pub use rsauth_axum::{
    ADMIN_TAG, AUTH_TAG, AuthUser, Guard, GuardService, HttpError, JsonBody, OptionalAuthUser,
    QueryParams, REQUEST_ID_HEADER, SECURITY_SCHEME, request_scope,
};

/// After the server key was replaced: [`reseal`](fn@reseal) encrypts display names and the
/// application's columns again, and tells when the previous key can go.
#[cfg(feature = "postgres")]
pub use rsauth_postgres::{Resealed, SealedColumn, reseal};
#[cfg(feature = "migrate")]
pub use rsauth_postgres::{
    RestoredAccess, SchemaStatus, end_restored_access, migrate, schema_status,
};

/// The sealer of `application`'s own values, with the default cipher.
///
/// ```
/// use rsauth::{EncryptionConfig, SealedField, UserId, sealer};
///
/// const TOKEN: SealedField =
///     SealedField::new("calendar-tokens", "app.calendars", "refresh_token");
///
/// # fn example(encryption: &EncryptionConfig, user: UserId) -> Result<(), rsauth::AuthError> {
/// let sealer = sealer(encryption, "my-app"); // `encryption` from `AuthConfig::encryption`
/// let place = TOKEN.at(user, 7); // the account, and the primary key of the row
/// let stored = sealer.seal(&place, b"the token");
/// assert_eq!(sealer.open(&place, &stored)?, b"the token");
/// # Ok(())
/// # }
/// # let key = EncryptionConfig::new("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
/// # example(&key, UserId::generate()).unwrap();
/// ```
#[cfg(feature = "crypto")]
pub fn sealer(encryption: &EncryptionConfig, application: impl Into<String>) -> Sealer {
    Sealer::new(
        std::sync::Arc::new(rsauth_crypto::MfaCipher),
        encryption,
        application,
    )
}

/// The version of this library, from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Request and response DTOs of the auth routes (camelCase JSON, `utoipa::ToSchema`, and
/// `ts_rs::TS` under the `ts` feature), for clients and for applications that export them.
#[cfg(feature = "contracts")]
#[doc(inline)]
pub use rsauth_contracts as contracts;

/// The ports the services run on, for [`RsAuthBuilder::ports`]: custom storage, or the fakes
/// from [`testing`]. The default crypto adapters are here too, to combine with custom storage.
pub mod ports {
    /// Seals display names for storage (ADR-020), for custom storage that wants the same.
    pub use rsauth_core::Names;
    /// The rule of [`UserRepository::claim`], for custom storage.
    pub use rsauth_core::check_setup_open;
    pub use rsauth_core::{
        ALGORITHMS, Added, Ceremony, CeremonyPurpose, EDDSA, ES256, Enrolling, Expectation,
        ML_DSA_44, ML_DSA_65, ML_DSA_87, MustRemain, NewCredential, PasskeyChallenge,
        PasskeyRepository, PasskeyVerifier, RS256, Rejection, Removal, Verified,
    };
    pub use rsauth_core::{
        AcceptedWays, AccessTokenRepository, Admission, Attempt, Challenge, ChallengeId,
        ChallengeKey, Clock, DeviceClient, DeviceId, DeviceRepository, DeviceTiming,
        EmailRepository, Guess, Identity, IdentityKey, IdentityRepository, IdentityVerifier,
        KeyedHasher, NewUser, Ports, Provider, RegisterPolicy, ReplayRepository, Reservation,
        SessionRepository, SignInWays, SignupRepository, Spawner, Subject, SystemClock, TokenHash,
        TokenIssuer, UserPatch, UserRepository, Work,
    };
    pub use rsauth_core::{
        CredentialId, Digest, KdfParams, Kid, Label, PrfSalt, Proof, Replaced, RetiredWrap, RpId,
        Salt, Seal, ServerCopy, SlotId, VaultPorts, VaultRepository, Verifier, Wrap,
    };
    pub use rsauth_core::{
        EncryptionKey, Fingerprint, SealedGrant, SealedIdentity, SealedOwnSlot, SealedParentSlot,
        SealedTrust, SharingRepository, Signature, SigningKey,
    };
    pub use rsauth_core::{
        Ended, NewRecord, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueRepository,
        OpaqueServer, OpaqueState,
    };
    pub use rsauth_core::{
        Factors, MfaChallenge, MfaCrypto, MfaPurpose, MfaRepository, TotpFactor,
    };
    /// What [`SharingRepository`] reads for [`GroupChanges::check`](crate::GroupChanges) and
    /// writes after it, and the rules of the other sharing calls.
    pub use rsauth_core::{
        GroupRow, GroupWrites, Leaving, MemberAction, MemberRow, PageEntry, StoredGroup,
        StoredGroups, StoredVault,
    };
    /// What the other methods of [`VaultRepository`] take and answer, and the rules of a vault
    /// transfer.
    pub use rsauth_core::{
        HeldSession, RetiredSummary, StoredTransfer, TRANSFER_ATTEMPTS, TRANSFER_POLL,
        TransferVault, VaultTransferOp, VaultTransferReply, VaultTransferSession,
    };
    /// The server's copies of data keys (ADR-029), for custom ports.
    pub use rsauth_core::{KeyBoxes, VaultKeys};
    #[cfg(feature = "crypto")]
    pub use rsauth_crypto::{HmacHasher, MfaCipher, RandomTokens, ShaDigest, VaultBoxes};
}

/// In-memory fakes of every port, for tests without Postgres:
/// `RsAuth::builder().ports(Fakes::new().ports())`. Never use them in production: the OPAQUE
/// fake keeps passwords in the clear and the tokens are predictable.
#[cfg(feature = "testing")]
pub mod testing {
    #[cfg(feature = "email")]
    pub use rsauth_core::testing::solve_captcha;
    pub use rsauth_core::testing::{
        FAKE_AUTH0_DOMAIN, FAKE_ISSUER, FAKE_OKTA_ISSUER, FAKE_PRESENT, FAKE_TENANT, FakeClock,
        FakeKeys, FakeMailer, FakeOpaque, FakeTokens, FakeVerifier, Fakes, MemoryStore, SERVER,
        bind, bind_challenge,
    };
}

/// Microsoft sign-in's token verifier and the sources of the tenant's signing keys, for
/// [`RsAuthBuilder::microsoft_keys`] or custom ports. The builder makes the default verifier
/// from the configuration.
#[cfg(feature = "microsoft")]
pub mod microsoft {
    pub use rsauth_microsoft::{HttpsKeys, KeySource, MicrosoftVerifier};
}

/// The ID token verifier of OpenID Connect, Google, Apple, Okta, and Auth0 sign-in and the sources
/// of the provider's documents, for [`RsAuthBuilder::oidc_documents`] or custom ports. The builder
/// makes the default verifiers from the configuration.
#[cfg(any(
    feature = "apple",
    feature = "auth0",
    feature = "google",
    feature = "oidc",
    feature = "okta"
))]
pub mod oidc {
    pub use rsauth_oidc::{DocumentSource, HttpsDocuments, OidcVerifier};
}

/// The built-in SMTP mailer (ADR-013): [`smtp::SmtpConfig`] reads the `AUTH_SMTP_*` variables,
/// and [`smtp::SmtpMailer`] implements [`Mailer`] for [`RsAuthBuilder::mailer`].
#[cfg(feature = "smtp")]
pub mod smtp {
    pub use rsauth_smtp::{SmtpBuilder, SmtpConfig, SmtpMailer};
}

/// The WebAuthn verifier of security keys and passkeys (ADR-009), for custom ports. The builder
/// sets it while `AUTH_MFA_WEBAUTHN` is on.
#[cfg(feature = "webauthn")]
pub mod webauthn {
    pub use rsauth_webauthn::WebAuthnVerifier;
}

/// OPAQUE (ADR-011): the server the builder sets while password sign-in is on,
/// [`generate_setup`](opaque::generate_setup) for `AUTH_OPAQUE_KEY`, and a Rust client of the
/// same suite ([`Registration`](opaque::Registration), [`Login`](opaque::Login)) for native
/// clients, tools, and tests. Browsers use `@serenity-kit/opaque` with its defaults: see
/// `docs/integration.md`, "OPAQUE Password Authentication".
#[cfg(feature = "opaque")]
pub mod opaque {
    pub use rsauth_opaque::{
        ClientError, LoggedIn, Login, Registered, Registration, SUITE, Server, generate_setup,
    };
}

/// The client side of the encryption vault (ADR-007, ADR-029), for applications' clients
/// (native, Tauri, WebAssembly): see `docs/integration.md`, "Encrypting Application Data" and
/// "Sharing Encrypted Data".
#[cfg(feature = "vault")]
pub mod vault {
    pub use rsauth_vault::{
        Access, Change, Changes, Closing, Current, DataKey, DeviceKey, Envelope, FILE_CHUNK_BYTES,
        FILE_HEADER_BYTES, FileOpener, FileSealer, Header, KdfParams, Keys, Kid, Memory, NewVault,
        RECORD_ALGORITHM, RECORD_PADDING, Random, RecoveryKey, Repair, RetiredKey, Rotation,
        SCHEME, SEALED_CHUNK_BYTES, Secret, Slot, SlotKind, Standing, State, TransferContext,
        TransferRequest, VAULT_SCHEME, VaultError, VaultTransfer, approve_transfer, check_rp_id,
        encoding, frame, new_id, new_prf_salt, password, prf, sealed_size, standing,
        transfer_request_id, unlock,
    };

    pub use rsauth_vault::{
        BOX_ALGORITHM, Caller, Changed, Familiarity, GROUP_SCHEME, Grant, GroupEdit, GroupHeader,
        GroupPage, GroupRest, GroupState, HeldGroup, Identity, KeyChange, KeyRing, MAX_LISTED,
        MAX_MEMBERS, Member, Notice, Operation, OwnSlot, Parent, PastKey, People, Person, Plan,
        Planned, PublicKey, RecordCheckpoint, RecordCheckpointApproval, RecordRepair,
        RecordSnapshot, ReplacedKey, Round, SHARING_SCHEME, SaveSharing, SealedTrust, Sharing,
        SharingChanges, SignedHeader, SnapshotRecord, SnapshotScope, Trust,
    };

    #[cfg(feature = "vault-os")]
    pub use rsauth_vault::OsRandom;

    /// USB security keys as the `prf::native::Authenticator` of vault slots, for native
    /// clients without a WebAuthn API (ADR-012).
    #[cfg(feature = "vault-ctap")]
    pub mod ctap {
        pub use rsauth_vault_ctap::{Prompt, REPORT_BYTES, SecurityKeys, Transport};
    }

    /// The key that [`crate::VaultService::open_for`] gives a job, as this library holds it, to
    /// open the account's records on the server.
    pub fn to_keys(key: &crate::AccountKey) -> Result<Keys, VaultError> {
        let kid = Kid::parse(key.kid().as_str())?;
        Ok(Keys::new(DataKey::new(*key.bytes()), kid))
    }

    /// A sharing page as the client key ring reads it.
    pub fn to_page(page: &crate::GroupPage) -> GroupPage {
        GroupPage {
            history: page.history.to_string(),
            kid: page.kid.to_string(),
            position: page.position,
            revision: page.revision,
            more: page.more,
            after_group: page.after_group.map(|id| id.to_string()),
            groups: page.groups.iter().map(to_group).collect(),
            gone: page.gone.iter().map(ToString::to_string).collect(),
        }
    }

    /// The client representation of a group fetched for one account.
    pub fn to_group(item: &crate::GroupItem) -> GroupState {
        GroupState {
            id: item.id.to_string(),
            own: item.own.as_ref().map(|own| OwnSlot {
                kid: own.kid.to_string(),
                sealed: own.sealed.to_string(),
                parent: own.parent.as_ref().map(ToString::to_string),
            }),
            headers: item
                .headers
                .iter()
                .map(|header| SignedHeader {
                    header: header.header.clone(),
                    signature: header.signature.to_string(),
                })
                .collect(),
            grant: item.grant.as_ref().map(ToString::to_string),
            slot: item.slot.as_ref().map(ToString::to_string),
            past: item
                .past
                .iter()
                .map(|past| PastKey {
                    kid: past.kid.to_string(),
                    next_kid: past.next_kid.to_string(),
                    wrap: past.wrap.to_string(),
                })
                .collect(),
            accepted: item.accepted,
            members: item
                .members
                .iter()
                .map(|person| Person {
                    account: person.account.to_string(),
                    accepted: person.accepted,
                    open: person.open,
                    fingerprint: person.fingerprint.to_string(),
                    signing: person.signing.to_string(),
                    vouch: person.vouch.as_ref().map(|vouch| vouch.as_str().to_owned()),
                })
                .collect(),
            rest: item.rest.map(|rest| GroupRest {
                from: rest.from,
                past: rest.past,
            }),
        }
    }

    /// The sealed sharing key and trust as the client opens them.
    pub fn to_sharing(key: &crate::SharingKey) -> Sharing {
        Sharing {
            revision: key.revision,
            kid: key.kid.to_string(),
            public_key: to_public_key(&key.public_key, key.vouch.as_ref()),
            sealed: key.sealed.to_string(),
            trust: key.trust.to_string(),
        }
    }

    /// A public key from the sharing service, with the earlier key's signature for it, in the planner lookup format.
    pub fn to_public_key(
        key: &crate::PublicKey,
        vouch: Option<&crate::ports::Signature>,
    ) -> PublicKey {
        PublicKey {
            scheme: key.scheme.clone(),
            encryption: key.encryption.to_string(),
            signing: key.signing.to_string(),
            vouch: vouch.map(ToString::to_string),
        }
    }

    /// Converts the client's batch into input for the sharing service.
    pub fn to_changes(changes: SharingChanges) -> crate::ChangesInput {
        let groups = changes
            .groups
            .into_iter()
            .map(|edit| {
                let mut input = crate::GroupChangeInput::new(edit.id, edit.new);
                input.own = edit.own.map(|own| crate::OwnSlotInput {
                    kid: own.kid,
                    sealed: own.sealed,
                    parent: own.parent,
                });
                input.headers = edit
                    .headers
                    .into_iter()
                    .map(|header| crate::HeaderInput {
                        header: header.header,
                        signature: header.signature,
                    })
                    .collect();
                input.grants = edit
                    .grants
                    .into_iter()
                    .map(|grant| crate::GrantInput {
                        account: grant.account,
                        sealed: grant.sealed,
                    })
                    .collect();
                input.slot = edit.slot;
                input.past = edit.past.map(|past| crate::PastInput {
                    kid: past.kid,
                    wrap: past.wrap,
                });
                input
            })
            .collect();
        let mut input = crate::ChangesInput::new(changes.proof.as_str(), groups, changes.delete);
        input.trust = changes.trust.map(|trust| crate::TrustInput {
            revision: trust.revision,
            sealed: trust.sealed,
        });
        input
    }

    /// The committed receipt passed to [`KeyRing::done`].
    pub fn to_changed(changed: &crate::Changed) -> Changed {
        Changed {
            history: changed.history.to_string(),
            position: changed.position,
            revision: changed.revision,
        }
    }
}

/// The Rust examples of `docs/reference.md`, compiled as doctests so they cannot drift from the facade. One of
/// them uses the axum adapter.
#[cfg(all(doctest, feature = "axum"))]
#[doc = include_str!("../../../docs/reference.md")]
struct ReferenceExample;

/// The Rust examples of `docs/integration.md`. A block marked `rust,ignore` is a fragment of a
/// larger program; the others are compiled and run. The vault and sharing examples compile inside
/// hidden functions, so this needs every feature they use (`cargo test -p rsauth --all-features
/// --doc`).
#[cfg(all(
    doctest,
    feature = "axum",
    feature = "testing",
    feature = "vault-ctap",
    feature = "vault-os"
))]
#[doc = include_str!("../../../docs/integration.md")]
struct GuideExamples;
