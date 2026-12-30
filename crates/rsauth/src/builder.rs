//! `RsAuth::builder()`: the composition root. Wires the crypto and Postgres adapters (or the
//! ports a caller supplies) into the core services, and the Microsoft, OpenID Connect, Google,
//! Apple, Okta, and Auth0 verifiers only while their sign-in method is enabled.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::notices::Tasks;

#[cfg(feature = "email")]
use rsauth_core::EmailService;
#[cfg(feature = "forward")]
use rsauth_core::ForwardService;
#[cfg(feature = "microsoft")]
use rsauth_core::MicrosoftService;
#[cfg(any(
    feature = "apple",
    feature = "auth0",
    feature = "google",
    feature = "oidc",
    feature = "okta"
))]
use rsauth_core::OidcService;
#[cfg(feature = "password")]
use rsauth_core::OpaqueService;
#[cfg(feature = "passkey")]
use rsauth_core::PasskeyService;
#[cfg(all(feature = "email", feature = "password"))]
use rsauth_core::RecoveryService;
use rsauth_core::{
    AccessTokenService, AdminService, AuthConfig, AuthError, AuthMethod, AuthService, Background,
    DeviceService, Mailer, MfaService, Ports, RateLimiter, SessionService, SharingService,
    SignupService, VaultService,
};

/// Why [`RsAuthBuilder::build`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// Neither `pool()` nor `ports()` was called.
    #[error("RsAuth needs storage: call pool() or ports() on the builder before build()")]
    MissingStorage,

    /// Embedded migrations are not applied yet: run `rsauth::migrate` first.
    #[error("Auth schema is out of date: run migrations")]
    SchemaOutdated {
        /// Versions of the migrations to apply.
        pending: Vec<i64>,
    },

    /// The database holds migrations this version does not know (a newer version migrated it).
    #[error("Auth schema is newer than this version of rsauth")]
    SchemaNewer {
        /// Versions this build does not know.
        unknown: Vec<i64>,
    },

    /// Applied migrations differ from the embedded files, which a release never does.
    #[error("Auth schema does not match this version of rsauth: applied migrations changed")]
    SchemaChanged {
        /// Versions whose checksum differs.
        changed: Vec<i64>,
    },

    /// The configuration enables a sign-in method this build cannot serve: `microsoft`, `oidc`,
    /// `google`, `apple`, `okta`, or `auth0` without its feature, custom ports without the storage
    /// it needs (identities, the record of used ID tokens and captcha answers, email challenges), or `email`
    /// without a mailer (or, without the `crypto` feature, without a keyed hasher).
    #[error("The {method} sign-in method is enabled but {missing}")]
    MethodUnavailable {
        /// The method's name in `AUTH_METHODS`.
        method: &'static str,
        /// What is not there.
        missing: &'static str,
    },

    /// Custom ports have no vault or sharing storage, or (without the `crypto` feature) no digest
    /// or no boxes for the server's copies of data keys. Every account has a vault (ADR-029).
    #[error("The accounts' vaults need {missing}")]
    VaultUnavailable {
        /// What is not there.
        missing: &'static str,
    },

    /// Personal access tokens are on (`AUTH_ACCESS_TOKENS`) but custom ports have no storage
    /// for them.
    #[error(
        "Access tokens are enabled but the ports have no access token storage (Ports::access_tokens)"
    )]
    AccessTokensUnavailable,

    /// Two-factor authentication is on (`AUTH_MFA`) but custom ports have no storage for it,
    /// or (without the `crypto` feature) no cipher; or security keys are on
    /// (`AUTH_MFA_WEBAUTHN`) but custom ports have no key storage, or (without the `webauthn`
    /// feature) no verifier.
    #[error("Two-factor authentication is enabled but {missing}")]
    MfaUnavailable {
        /// What is not there.
        missing: &'static str,
    },

    /// Password sign-in (always OPAQUE) is enabled but custom ports have no OPAQUE storage, or
    /// the rsauth `opaque` feature (the OPAQUE server) is off.
    #[error("Password sign-in (OPAQUE) is enabled but {missing}")]
    OpaqueUnavailable {
        /// What is not there.
        missing: &'static str,
    },

    /// Self-signup is on (`AUTH_SIGNUP_LINK_URL` is set) but no mailer is set, or custom ports
    /// have no signup storage.
    #[error("Self-signup is enabled but {missing}")]
    SignupUnavailable {
        /// What is not there.
        missing: &'static str,
    },

    /// No server key that encrypts data at rest (`AUTH_ENCRYPTION_KEY`,
    /// [`AuthConfigBuilder::encryption`](rsauth_core::AuthConfigBuilder::encryption), ADR-028):
    /// Postgres storage needs it, and so do the server's copies of data keys (ADR-029) unless the
    /// ports bring [`Ports::vault_keys`].
    #[error("AUTH_ENCRYPTION_KEY is missing, the key that encrypts data at rest")]
    MissingEncryptionKey,

    /// New accounts start with end-to-end encryption (`AUTH_END_TO_END_BY_DEFAULT`), but the
    /// application has not declared with [`RsAuthBuilder::clients_show_recovery_key`] that its
    /// clients show the recovery key at sign-up. Without that step the operator would trust an
    /// encryption that is not there.
    #[error(
        "AUTH_END_TO_END_BY_DEFAULT is on, but this application has not declared that its clients show the recovery key at sign-up"
    )]
    EndToEndUnsupported,

    /// The services could not start (for example the database is unreachable).
    #[error(transparent)]
    Auth(#[from] AuthError),
}

/// The configured library: the core services plus the HTTP router and guard (feature `axum`).
/// Cheap to clone; every clone shares the services and their in-memory limiters.
///
/// ```no_run
/// # use std::collections::HashMap;
/// # use rsauth::{AuthConfig, RsAuth};
/// # async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
/// rsauth::migrate(&pool).await?;
/// let env: HashMap<String, String> = std::env::vars().collect();
/// let auth = RsAuth::builder()
///     .pool(pool.clone())
///     .config(AuthConfig::parse(&env)?)
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RsAuth {
    background: Background,
    auth: Arc<AuthService>,
    admin: Arc<AdminService>,
    devices: Option<Arc<DeviceService>>,
    limiter: Arc<RateLimiter>,
    #[cfg(feature = "postgres")]
    pool_backed: bool,
    #[cfg(all(feature = "postgres", feature = "vault-os"))]
    sharing_renewed: Arc<crate::sharing_renewal::RenewalState>,
}

impl RsAuth {
    /// Starts with nothing set: [`RsAuthBuilder::build`] needs storage and a configuration.
    pub fn builder() -> RsAuthBuilder {
        RsAuthBuilder::default()
    }

    /// The mails that no request waits for: notices, and with axum the sign-in and decision
    /// mails of its routes. An application that sends a `Notice` or a `Delivery` on a task of
    /// its own wraps it with [`Background::track`], so that [`RsAuth::drain`] waits for it.
    pub fn background(&self) -> &Background {
        &self.background
    }

    /// Waits up to `limit` for the mails that are still on their way. Call it when the server
    /// has stopped taking requests, before the program ends. `false` when some were not done
    /// in time (`rsauth.background.unfinished`); they are not tried again.
    pub async fn drain(&self, limit: Duration) -> bool {
        let done = tokio::time::timeout(limit, self.background.drained())
            .await
            .is_ok();
        if !done {
            let count = self.background.pending();
            tracing::warn!(count, "rsauth.background.unfinished");
        }
        done
    }

    /// What every sign-in method shares: token verification, setup status, the caller's
    /// account, approval of pending accounts, and account reads for background work.
    pub fn service(&self) -> &Arc<AuthService> {
        &self.auth
    }

    #[cfg(feature = "password")]
    /// Password sign-in over OPAQUE (ADR-011: registration, sign-in, password changes, and
    /// enrollments), while `password` is enabled.
    pub fn opaque(&self) -> Option<&Arc<OpaqueService>> {
        self.auth.opaque()
    }

    #[cfg(feature = "microsoft")]
    /// Microsoft sign-in (first-run setup with a Microsoft account), while `microsoft` is
    /// enabled. Its tokens are checked by [`AuthService::verify`] and the guard.
    pub fn microsoft(&self) -> Option<&Arc<MicrosoftService>> {
        self.auth.microsoft()
    }

    #[cfg(feature = "oidc")]
    /// OpenID Connect sign-in (exchanging an ID token for a session, first-run setup), while
    /// `oidc` is enabled.
    pub fn oidc(&self) -> Option<&Arc<OidcService>> {
        self.auth.oidc()
    }

    #[cfg(feature = "google")]
    /// Google sign-in (exchanging a Google ID token for a session, first-run setup), while
    /// `google` is enabled.
    pub fn google(&self) -> Option<&Arc<OidcService>> {
        self.auth.google()
    }

    #[cfg(feature = "apple")]
    /// Sign in with Apple (exchanging an Apple identity token for a session, first-run setup),
    /// while `apple` is enabled.
    pub fn apple(&self) -> Option<&Arc<OidcService>> {
        self.auth.apple()
    }

    #[cfg(feature = "okta")]
    /// Okta sign-in (exchanging an Okta ID token for a session, first-run setup),
    /// while `okta` is enabled.
    pub fn okta(&self) -> Option<&Arc<OidcService>> {
        self.auth.okta()
    }

    #[cfg(feature = "auth0")]
    /// Auth0 sign-in (exchanging an Auth0 ID token for a session, first-run setup),
    /// while `auth0` is enabled.
    pub fn auth0(&self) -> Option<&Arc<OidcService>> {
        self.auth.auth0()
    }

    #[cfg(feature = "email")]
    /// Email sign-in (a code and a link mailed to the address, first-run setup, adding an
    /// address), while `email` is enabled.
    pub fn email(&self) -> Option<&Arc<EmailService>> {
        self.auth.email()
    }

    #[cfg(all(feature = "email", feature = "password"))]
    /// Password recovery by email (ADR-013), while `password` and `email` are enabled and
    /// `AUTH_PASSWORD_RECOVERY_URL` is set.
    pub fn recovery(&self) -> Option<&Arc<RecoveryService>> {
        self.auth.recovery()
    }

    #[cfg(feature = "forward")]
    /// Forward-auth sign-in behind a trusted reverse proxy (ADR-021: the identity the proxy
    /// asserts exchanged for a session, first-run setup), while `forward` is enabled.
    pub fn forward(&self) -> Option<&Arc<ForwardService>> {
        self.auth.forward()
    }

    /// Self-signup with administrator approval (ADR-014), while `AUTH_SIGNUP_LINK_URL` is set.
    pub fn signup(&self) -> Option<&Arc<SignupService>> {
        self.auth.signup()
    }

    /// The encryption vault that every account has (ADR-007, ADR-029).
    pub fn vault(&self) -> &Arc<VaultService> {
        self.auth.vault()
    }

    /// Sharing between encrypted accounts (ADR-024).
    pub fn sharing(&self) -> &Arc<SharingService> {
        self.auth.sharing()
    }

    /// Renews shared groups with outdated membership. Call periodically from a server job.
    /// Returns the committed batches and the accounts and groups that failed; those are logged,
    /// skipped, and a failed account is tried again on the next two calls.
    #[cfg(all(feature = "postgres", feature = "vault-os"))]
    pub async fn renew_shared_groups(&self) -> crate::AuthResult<crate::SharingRenewal> {
        crate::sharing_renewal::renew(self, &self.sharing_renewed).await
    }

    /// Joins sharing operations to a SQLx Postgres transaction on this instance's database.
    /// Custom-port instances refuse these operations. Commit soon after the last call.
    #[cfg(feature = "postgres")]
    pub fn sharing_on<'a>(
        &'a self,
        conn: &'a mut sqlx::PgConnection,
    ) -> crate::SharingTransaction<'a> {
        crate::SharingTransaction::new(self, conn, self.pool_backed)
    }

    /// Locks the account and current vault through commit and returns the vault status and its
    /// retired envelopes, newest first. Use `READ COMMITTED` on this instance's pool database.
    ///
    /// Call inside [`VaultService::open_for_job`]. If the transaction changes groups, acquire the
    /// sharing locks first. Run this check before writing application rows and roll back on error.
    #[cfg(feature = "postgres")]
    pub async fn check_job_on(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        job: &crate::JobVault,
    ) -> crate::AuthResult<(crate::VaultStatus, Vec<crate::RetiredKey>)> {
        if !self.pool_backed {
            return Err(AuthError::internal(
                "rsauth.vault.transaction-unavailable",
                "transactional vault jobs require Postgres pool-backed RSAuth",
            ));
        }
        let status = self.vault().job_status(job)?;
        let retired = rsauth_postgres::check_vault_job(tx, job.user(), status).await?;
        Ok((status.clone(), retired))
    }

    /// Personal access tokens for service clients (ADR-022), while `AUTH_ACCESS_TOKENS` is on.
    pub fn access_tokens(&self) -> Option<&Arc<AccessTokenService>> {
        self.auth.access_tokens()
    }

    /// Two-factor authentication (ADR-008), while `AUTH_MFA` is on.
    pub fn mfa(&self) -> Option<&Arc<MfaService>> {
        self.auth.mfa()
    }

    #[cfg(feature = "passkey")]
    /// Passkey sign-in (ADR-015), while `passkey` is enabled (which needs `AUTH_MFA_WEBAUTHN`).
    pub fn passkey(&self) -> Option<&Arc<PasskeyService>> {
        self.auth.passkey()
    }

    /// The sessions of password, OpenID Connect, and email sign-in (the caller's list, sign-out,
    /// revocation), while any of them is enabled.
    pub fn sessions(&self) -> Option<&Arc<SessionService>> {
        self.auth.session_service()
    }

    /// Browser-approved device sign-in, while explicitly enabled.
    pub fn devices(&self) -> Option<&Arc<DeviceService>> {
        self.devices.as_ref()
    }

    /// Account administration (administrators only).
    pub fn admin(&self) -> &Arc<AdminService> {
        &self.admin
    }

    /// Per-IP request limits of the public routes.
    pub fn limiter(&self) -> &Arc<RateLimiter> {
        &self.limiter
    }

    /// The configuration the library was built with.
    pub fn config(&self) -> &AuthConfig {
        self.auth.config()
    }

    /// The `/auth/*` and `/admin/users` routes of the enabled sign-in methods, with their state
    /// applied, for any application state `S`: merge them into the application's
    /// `OpenApiRouter<S>` (and so its OpenAPI document), usually under `/api`.
    #[cfg(feature = "axum")]
    pub fn router<S>(&self) -> utoipa_axum::router::OpenApiRouter<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        rsauth_axum::router(self.state())
    }

    /// A layer that answers `401` unless the request carries a valid bearer token of an enabled
    /// sign-in method (and `403` for a pending account), and inserts [`crate::AuthUser`] for the
    /// handlers. See [`crate::Guard`] for the optional, pending, and minimum-role variants.
    #[cfg(feature = "axum")]
    pub fn guard(&self) -> rsauth_axum::Guard {
        rsauth_axum::Guard::new(self.auth.clone())
    }

    #[cfg(feature = "axum")]
    fn state(&self) -> rsauth_axum::AuthState {
        rsauth_axum::AuthState::new(self.auth.clone(), self.admin.clone(), self.limiter.clone())
            .with_devices(self.devices.clone())
            .with_background(self.background.clone())
    }
}

impl fmt::Debug for RsAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RsAuth")
            .field("config", self.config())
            .finish_non_exhaustive()
    }
}

/// Where the services keep their data.
#[derive(Default)]
enum Storage {
    #[default]
    Missing,
    #[cfg(feature = "postgres")]
    Pool(sqlx::PgPool),
    /// Boxed: `Ports` is much larger than a pool handle.
    Ports(Box<Ports>),
}

/// Builds a [`RsAuth`]. Call [`RsAuthBuilder::pool`] (or [`RsAuthBuilder::ports`]), then
/// [`RsAuthBuilder::build`]. Without [`RsAuthBuilder::config`] the defaults apply.
#[derive(Default)]
pub struct RsAuthBuilder {
    storage: Storage,
    device_client: Option<(String, String)>,
    shows_recovery_key: bool,
    config: Option<AuthConfig>,
    mailer: Option<Arc<dyn Mailer>>,
    #[cfg(feature = "microsoft")]
    microsoft_keys: Option<Arc<dyn rsauth_microsoft::KeySource>>,
    #[cfg(feature = "testing")]
    verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(any(
        feature = "apple",
        feature = "auth0",
        feature = "google",
        feature = "oidc",
        feature = "okta"
    ))]
    oidc_documents: Option<Arc<dyn rsauth_oidc::DocumentSource>>,
    #[cfg(feature = "testing")]
    oidc_verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "testing")]
    google_verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "testing")]
    apple_verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "testing")]
    okta_verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "testing")]
    auth0_verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "testing")]
    webauthn_verifier: Option<Arc<dyn rsauth_core::PasskeyVerifier>>,
}

impl RsAuthBuilder {
    /// Enable RFC 8628 for this public client. Serve the verification page on the configured
    /// origin at `path`, for example `/device`. The application owns sign-in and consent there.
    #[must_use]
    pub fn device_client(mut self, id: impl Into<String>, path: impl Into<String>) -> Self {
        self.device_client = Some((id.into(), path.into()));
        self
    }

    /// Declares that every client of the application makes the first vault of a new account
    /// without a server slot when `GET /auth/setup` says `endToEndByDefault`, after the person
    /// saved the recovery key and confirmed it. Only then does `build()` accept
    /// `AUTH_END_TO_END_BY_DEFAULT`.
    #[must_use]
    pub fn clients_show_recovery_key(mut self) -> Self {
        self.shows_recovery_key = true;
        self
    }

    /// Postgres storage on `pool` (the application's pool, or one to a separate database), with
    /// random session tokens and the system clock. `build()` checks
    /// that the `auth` migrations are applied.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn pool(mut self, pool: sqlx::PgPool) -> Self {
        self.storage = Storage::Pool(pool);
        self
    }

    /// Supplies every adapter: custom storage, or the in-memory fakes of the `testing` feature
    /// (`rsauth::testing::Fakes::ports()`). No schema check runs. Microsoft sign-in also
    /// needs `Ports::identities`; its token verifier is built from the configuration unless
    /// `Ports::microsoft` is set.
    #[must_use]
    pub fn ports(mut self, ports: Ports) -> Self {
        self.storage = Storage::Ports(Box::new(ports));
        self
    }

    /// The settings, from `AuthConfig::parse(&env)` or `AuthConfig::builder()`. Without them the
    /// defaults apply, which enable password sign-in without the OPAQUE setup it needs, so
    /// `build()` fails.
    #[must_use]
    pub fn config(mut self, config: AuthConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// How email sign-in and password recovery send their mail: the built-in SMTP mailer
    /// (`crate::smtp::SmtpMailer`, feature `smtp`) or the application's own [`Mailer`] (a mail
    /// provider's API, a queue). Required while `email` is enabled or self-signup is on
    /// (`AUTH_SIGNUP_LINK_URL`); unused otherwise.
    #[must_use]
    pub fn mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }

    /// Replaces the Microsoft token verifier altogether, also with [`RsAuthBuilder::pool`]:
    /// for integration tests against a real database that sign in without Microsoft (feature
    /// `testing`, so production builds cannot skip signature checks this way). Used only while
    /// Microsoft sign-in is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn microsoft_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Where Microsoft sign-in gets the tenant's signing keys, instead of the built-in HTTPS
    /// client ([`crate::microsoft::HttpsKeys`]): a client of the application's own, or fixed
    /// keys. Used only while Microsoft sign-in is enabled.
    #[cfg(feature = "microsoft")]
    #[must_use]
    pub fn microsoft_keys(mut self, source: Arc<dyn rsauth_microsoft::KeySource>) -> Self {
        self.microsoft_keys = Some(source);
        self
    }

    /// Replaces the OpenID Connect ID token verifier altogether, also with
    /// [`RsAuthBuilder::pool`]: for integration tests against a real database that sign in
    /// without a provider (feature `testing`, so production builds cannot skip signature checks
    /// this way). Used only while OpenID Connect sign-in is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn oidc_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.oidc_verifier = Some(verifier);
        self
    }

    /// Replaces the Google ID token verifier altogether, also with [`RsAuthBuilder::pool`], like
    /// [`RsAuthBuilder::oidc_verifier`] (feature `testing`). Used only while Google sign-in is
    /// enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn google_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.google_verifier = Some(verifier);
        self
    }

    /// Replaces the Apple identity token verifier altogether, also with [`RsAuthBuilder::pool`],
    /// like [`RsAuthBuilder::oidc_verifier`] (feature `testing`). Used only while Sign in with
    /// Apple is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn apple_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.apple_verifier = Some(verifier);
        self
    }

    /// Replaces the Okta ID token verifier altogether, also with [`RsAuthBuilder::pool`],
    /// like [`RsAuthBuilder::oidc_verifier`] (feature `testing`). Used only while Okta sign-in
    /// is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn okta_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.okta_verifier = Some(verifier);
        self
    }

    /// Replaces the Auth0 ID token verifier altogether, also with [`RsAuthBuilder::pool`],
    /// like [`RsAuthBuilder::oidc_verifier`] (feature `testing`). Used only while Auth0 sign-in
    /// is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn auth0_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.auth0_verifier = Some(verifier);
        self
    }

    /// Replaces the WebAuthn verifier altogether, also with [`RsAuthBuilder::pool`]: for
    /// integration tests against a real database that register keys without an authenticator,
    /// such as with `rsauth::testing::FakeKeys` (feature `testing`, so production builds cannot
    /// skip signature checks this way). Used only while security keys are on.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn webauthn_verifier(mut self, verifier: Arc<dyn rsauth_core::PasskeyVerifier>) -> Self {
        self.webauthn_verifier = Some(verifier);
        self
    }

    /// Where OpenID Connect, Google, Apple, Okta, and Auth0 sign-in get the provider's discovery
    /// document and key set, instead of the built-in HTTPS client
    /// ([`crate::oidc::HttpsDocuments`]): a client of the application's own, or fixed documents
    /// (asked by URL). Used only while one of those methods is enabled.
    #[cfg(any(
        feature = "apple",
        feature = "auth0",
        feature = "google",
        feature = "oidc",
        feature = "okta"
    ))]
    #[must_use]
    pub fn oidc_documents(mut self, source: Arc<dyn rsauth_oidc::DocumentSource>) -> Self {
        self.oidc_documents = Some(source);
        self
    }

    /// Checks the schema (Postgres storage), then starts the services of the enabled sign-in
    /// methods (`AUTH_METHODS`) and only those. While no active administrator exists and no
    /// setup token is configured, the service generates one and logs it once
    /// (`rsauth.setup.token-issued`); configure `AUTH_SETUP_TOKEN` when several instances run.
    ///
    /// Needs a reachable database (the schema check, and an administrator count without a
    /// configured setup token, run here without retries): with a lazy pool, call it once the
    /// database answers. Microsoft's signing keys are fetched on the first Microsoft token, and
    /// the OpenID Connect provider's, Google's, Apple's, Okta's, or Auth0's metadata and keys on
    /// the first ID token of that method, not here.
    pub async fn build(self) -> Result<RsAuth, BuildError> {
        let config = self.config.unwrap_or_default();
        if config.end_to_end_by_default() && !self.shows_recovery_key {
            return Err(BuildError::EndToEndUnsupported);
        }
        #[cfg(feature = "postgres")]
        let pool_backed = matches!(&self.storage, Storage::Pool(_));
        let ports = match self.storage {
            Storage::Missing => return Err(BuildError::MissingStorage),
            #[cfg(feature = "postgres")]
            Storage::Pool(pool) => {
                check_schema(&pool).await?;
                let encryption = config
                    .encryption()
                    .ok_or(BuildError::MissingEncryptionKey)?;
                let names = rsauth_core::Names::new(Arc::new(rsauth_crypto::MfaCipher), encryption);
                postgres_ports(pool, &config, &names)
            }
            Storage::Ports(ports) => *ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.verifier {
            Some(verifier) if config.enabled(AuthMethod::Microsoft) => ports.microsoft(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.oidc_verifier {
            Some(verifier) if config.enabled(AuthMethod::Oidc) => ports.oidc(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.google_verifier {
            Some(verifier) if config.enabled(AuthMethod::Google) => ports.google(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.apple_verifier {
            Some(verifier) if config.enabled(AuthMethod::Apple) => ports.apple(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.okta_verifier {
            Some(verifier) if config.enabled(AuthMethod::Okta) => ports.okta(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.auth0_verifier {
            Some(verifier) if config.enabled(AuthMethod::Auth0) => ports.auth0(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.webauthn_verifier {
            Some(verifier) if webauthn(&config) => ports.webauthn(verifier),
            _ => ports,
        };
        let ports = match self.mailer {
            Some(mailer) if config.enabled(AuthMethod::Email) || config.signup().is_some() => {
                ports.mailer(mailer)
            }
            _ => ports,
        };
        let background = Background::default();
        let ports = match ports.spawner {
            None => ports.spawner(Arc::new(Tasks(background.clone()))),
            Some(_) => ports,
        };
        let ports = defaults(ports, &config);
        #[cfg(feature = "microsoft")]
        let ports = microsoft_ports(ports, &config, self.microsoft_keys)?;
        #[cfg(any(
            feature = "apple",
            feature = "auth0",
            feature = "google",
            feature = "oidc",
            feature = "okta"
        ))]
        let ports = id_token_ports(ports, &config, self.oidc_documents)?;
        check(&ports, &config)?;
        let limiter = RateLimiter::new(ports.clock.clone(), config.rate_limit_per_minute());
        let admin = AdminService::new(ports.clone(), &config);
        let auth = AuthService::new(ports.clone(), config).await?;
        let devices = match self.device_client {
            Some((id, path)) => {
                let sessions = auth.session_service().ok_or_else(|| {
                    AuthError::validation(
                        "deviceClient",
                        "Enable a sign-in method that issues sessions.",
                    )
                })?;
                Some(Arc::new(DeviceService::new(
                    &ports,
                    auth.config(),
                    sessions.clone(),
                    id,
                    &path,
                )?))
            }
            None => None,
        };
        Ok(RsAuth {
            background,
            auth: Arc::new(auth),
            devices,
            admin: Arc::new(admin),
            limiter: Arc::new(limiter),
            #[cfg(feature = "postgres")]
            pool_backed,
            #[cfg(all(feature = "postgres", feature = "vault-os"))]
            sharing_renewed: Arc::default(),
        })
    }
}

/// The built-in adapters for the enabled features, where the ports bring none of their own.
#[cfg_attr(
    not(any(feature = "crypto", feature = "password", feature = "webauthn")),
    expect(unused_variables, reason = "this build has no built-in adapter")
)]
fn defaults(ports: Ports, config: &AuthConfig) -> Ports {
    // Codes and link tokens are hashed with HMAC-SHA256 unless the ports bring their own.
    #[cfg(feature = "crypto")]
    let ports = if config.enabled(AuthMethod::Email) && ports.keyed.is_none() {
        ports.keyed(Arc::new(rsauth_crypto::HmacHasher))
    } else {
        ports
    };
    // Proofs of key possession are hashed with SHA-256 unless the ports bring their own.
    #[cfg(feature = "crypto")]
    let ports = if ports.digest.is_none() {
        ports.digest(Arc::new(rsauth_crypto::ShaDigest))
    } else {
        ports
    };
    // The server's copies of data keys are sealed under AUTH_ENCRYPTION_KEY, and travel in the
    // format of the vault's client library, unless the ports bring their own.
    #[cfg(feature = "crypto")]
    let ports = match config.encryption() {
        Some(encryption) if ports.vault_keys.is_none() => {
            ports.vault_keys(rsauth_core::VaultKeys::new(
                Arc::new(rsauth_crypto::MfaCipher),
                Arc::new(rsauth_crypto::VaultBoxes),
                encryption,
            ))
        }
        _ => ports,
    };
    // Authenticator secrets and recovery codes use the default cipher unless the ports bring
    // their own.
    #[cfg(feature = "crypto")]
    let ports = if config.mfa().is_some() && ports.mfa_crypto.is_none() {
        ports.mfa_crypto(Arc::new(rsauth_crypto::MfaCipher))
    } else {
        ports
    };
    // Security keys use the built-in WebAuthn verifier unless the ports bring their own.
    #[cfg(feature = "webauthn")]
    let ports = if webauthn(config) && ports.webauthn.is_none() {
        ports.webauthn(Arc::new(rsauth_webauthn::WebAuthnVerifier::new()))
    } else {
        ports
    };
    // OPAQUE uses the built-in server unless the ports bring their own.
    #[cfg(feature = "password")]
    let ports = if config.enabled(AuthMethod::Password) && ports.opaque.is_none() {
        ports.opaque(Arc::new(rsauth_opaque::Server::new()))
    } else {
        ports
    };
    ports
}

/// Fails when an enabled method or feature lacks a port it needs.
fn check(ports: &Ports, config: &AuthConfig) -> Result<(), BuildError> {
    let id_tokens = [
        (
            AuthMethod::Oidc,
            ports.oidc.is_some(),
            "the rsauth `oidc` feature is off",
        ),
        (
            AuthMethod::Google,
            ports.google.is_some(),
            "the rsauth `google` feature is off",
        ),
        (
            AuthMethod::Apple,
            ports.apple.is_some(),
            "the rsauth `apple` feature is off",
        ),
        (
            AuthMethod::Okta,
            ports.okta.is_some(),
            "the rsauth `okta` feature is off",
        ),
        (
            AuthMethod::Auth0,
            ports.auth0.is_some(),
            "the rsauth `auth0` feature is off",
        ),
    ];
    for (method, verifier, off) in id_tokens {
        if !config.enabled(method) {
            continue;
        }
        let method = method.as_str();
        if !verifier {
            return Err(BuildError::MethodUnavailable {
                method,
                missing: off,
            });
        }
        if ports.identities.is_none() {
            return Err(BuildError::MethodUnavailable {
                method,
                missing: "the ports have no identity storage (Ports::identities)",
            });
        }
        if ports.replays.is_none() {
            return Err(BuildError::MethodUnavailable {
                method,
                missing: "the ports have no record of exchanged ID tokens (Ports::replays)",
            });
        }
    }
    if config.enabled(AuthMethod::Email) {
        if ports.mailer.is_none() {
            return Err(BuildError::MethodUnavailable {
                method: AuthMethod::Email.as_str(),
                missing: "no mailer is set (RsAuthBuilder::mailer)",
            });
        }
        if ports.emails.is_none() {
            return Err(BuildError::MethodUnavailable {
                method: AuthMethod::Email.as_str(),
                missing: "the ports have no email storage (Ports::emails)",
            });
        }
        if ports.keyed.is_none() {
            return Err(BuildError::MethodUnavailable {
                method: AuthMethod::Email.as_str(),
                missing: "the ports have no keyed hasher (Ports::keyed)",
            });
        }
        let captcha = config
            .email()
            .is_some_and(rsauth_core::EmailConfig::captcha);
        if captcha && ports.replays.is_none() {
            return Err(BuildError::MethodUnavailable {
                method: AuthMethod::Email.as_str(),
                missing: "the ports have no record of used captcha answers (Ports::replays)",
            });
        }
    }
    if config.enabled(AuthMethod::Microsoft) {
        if ports.microsoft.is_none() {
            return Err(BuildError::MethodUnavailable {
                method: AuthMethod::Microsoft.as_str(),
                missing: "the rsauth `microsoft` feature is off",
            });
        }
        if ports.identities.is_none() {
            return Err(BuildError::MethodUnavailable {
                method: AuthMethod::Microsoft.as_str(),
                missing: "the ports have no identity storage (Ports::identities)",
            });
        }
    }
    if config.enabled(AuthMethod::Forward) && ports.identities.is_none() {
        return Err(BuildError::MethodUnavailable {
            method: AuthMethod::Forward.as_str(),
            missing: "the ports have no identity storage (Ports::identities)",
        });
    }
    if config.access_tokens() && ports.access_tokens.is_none() {
        return Err(BuildError::AccessTokensUnavailable);
    }
    if ports.vaults.is_none() {
        return Err(BuildError::VaultUnavailable {
            missing: "vault storage (Ports::vaults)",
        });
    }
    if ports.sharing.is_none() {
        return Err(BuildError::VaultUnavailable {
            missing: "sharing storage (Ports::sharing)",
        });
    }
    if ports.digest.is_none() {
        return Err(BuildError::VaultUnavailable {
            missing: "a digest (Ports::digest)",
        });
    }
    if ports.vault_keys.is_none() {
        return Err(match config.encryption() {
            None => BuildError::MissingEncryptionKey,
            Some(_) => BuildError::VaultUnavailable {
                missing: "the boxes of the server's copies of data keys (Ports::vault_keys)",
            },
        });
    }
    if config.mfa().is_some() {
        if ports.mfa.is_none() {
            return Err(BuildError::MfaUnavailable {
                missing: "the ports have no two-factor storage (Ports::mfa)",
            });
        }
        if ports.mfa_crypto.is_none() {
            return Err(BuildError::MfaUnavailable {
                missing: "the ports have no two-factor cipher (Ports::mfa_crypto)",
            });
        }
    }
    if webauthn(config) {
        if ports.passkeys.is_none() {
            return Err(BuildError::MfaUnavailable {
                missing: "security keys are on but the ports have no key storage \
                          (Ports::passkeys)",
            });
        }
        if ports.webauthn.is_none() {
            return Err(BuildError::MfaUnavailable {
                missing: "security keys are on but the rsauth `webauthn` feature is off",
            });
        }
    }
    if config.enabled(AuthMethod::Password) {
        if ports.opaque_records.is_none() {
            return Err(BuildError::OpaqueUnavailable {
                missing: "the ports have no OPAQUE storage (Ports::opaque_records)",
            });
        }
        if ports.opaque.is_none() {
            return Err(BuildError::OpaqueUnavailable {
                missing: "the rsauth `opaque` feature is off",
            });
        }
    }
    if config.signup().is_some() {
        if ports.mailer.is_none() {
            return Err(BuildError::SignupUnavailable {
                missing: "no mailer is set (RsAuthBuilder::mailer)",
            });
        }
        if ports.signups.is_none() {
            return Err(BuildError::SignupUnavailable {
                missing: "the ports have no signup storage (Ports::signups)",
            });
        }
    }
    Ok(())
}

impl fmt::Debug for RsAuthBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let storage = match self.storage {
            Storage::Missing => "missing",
            #[cfg(feature = "postgres")]
            Storage::Pool(_) => "postgres",
            Storage::Ports(_) => "ports",
        };
        formatter
            .debug_struct("RsAuthBuilder")
            .field("storage", &storage)
            .field("config", &self.config)
            .field("mailer", &self.mailer.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether security keys are a second factor (`AUTH_MFA` and `AUTH_MFA_WEBAUTHN`).
fn webauthn(config: &AuthConfig) -> bool {
    config.mfa().is_some_and(|mfa| mfa.webauthn().is_some())
}

/// The schema check at startup: the applied `auth` migrations must be exactly the embedded ones.
#[cfg(feature = "postgres")]
async fn check_schema(pool: &sqlx::PgPool) -> Result<(), BuildError> {
    let status = rsauth_postgres::schema_status(pool).await?;
    if !status.changed.is_empty() {
        return Err(BuildError::SchemaChanged {
            changed: status.changed,
        });
    }
    if !status.pending.is_empty() {
        return Err(BuildError::SchemaOutdated {
            pending: status.pending,
        });
    }
    if !status.unknown.is_empty() {
        return Err(BuildError::SchemaNewer {
            unknown: status.unknown,
        });
    }
    Ok(())
}

/// The Postgres repositories with the default crypto adapters, plus identity storage while
/// Microsoft, OpenID Connect, Google, Apple, Okta, or Auth0 sign-in is enabled, the record of
/// used ID tokens and captcha answers while one of them or email sign-in is, email
/// storage while email sign-in is, vault and sharing storage, two-factor
/// storage while `AUTH_MFA` is on, security key storage while `AUTH_MFA_WEBAUTHN` is on too, OPAQUE
/// storage while password sign-in is enabled, and signup requests while `AUTH_SIGNUP_LINK_URL` is
/// set.
#[cfg(feature = "postgres")]
fn postgres_ports(pool: sqlx::PgPool, config: &AuthConfig, names: &rsauth_core::Names) -> Ports {
    let sessions = Arc::new(rsauth_postgres::SqlxSessionRepository::new(
        pool.clone(),
        names.clone(),
    ));
    let ports = Ports::new(
        Arc::new(rsauth_postgres::SqlxUserRepository::new(
            pool.clone(),
            names.clone(),
        )),
        sessions.clone(),
        Arc::new(rsauth_crypto::RandomTokens),
        Arc::new(rsauth_core::SystemClock),
    )
    .devices(sessions);
    #[cfg(feature = "email")]
    let ports = if config.enabled(AuthMethod::Email) {
        ports.emails(Arc::new(rsauth_postgres::SqlxEmailRepository::new(
            pool.clone(),
            names.clone(),
        )))
    } else {
        ports
    };
    let ports = ports
        .vaults(Arc::new(rsauth_postgres::SqlxVaultRepository::new(
            pool.clone(),
        )))
        .sharing(Arc::new(rsauth_postgres::SqlxSharingRepository::new(
            pool.clone(),
        )));
    let ports = if config.access_tokens() {
        ports.access_tokens(Arc::new(rsauth_postgres::SqlxAccessTokenRepository::new(
            pool.clone(),
            names.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.mfa().is_some() {
        ports.mfa(Arc::new(rsauth_postgres::SqlxMfaRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    #[cfg(feature = "webauthn")]
    let ports = if webauthn(config) {
        ports.passkeys(Arc::new(rsauth_postgres::SqlxPasskeyRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    #[cfg(feature = "password")]
    let ports = if config.enabled(AuthMethod::Password) {
        ports.opaque_records(Arc::new(rsauth_postgres::SqlxOpaqueRepository::new(
            pool.clone(),
            names.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.signup().is_some() {
        ports.signups(Arc::new(rsauth_postgres::SqlxSignupRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    #[cfg(any(
        feature = "apple",
        feature = "auth0",
        feature = "email",
        feature = "google",
        feature = "oidc",
        feature = "okta"
    ))]
    let ports = if config.enabled(AuthMethod::Email)
        || config.enabled(AuthMethod::Oidc)
        || config.enabled(AuthMethod::Google)
        || config.enabled(AuthMethod::Apple)
        || config.enabled(AuthMethod::Okta)
        || config.enabled(AuthMethod::Auth0)
    {
        ports.replays(Arc::new(rsauth_postgres::SqlxReplayRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    #[cfg(any(
        feature = "apple",
        feature = "auth0",
        feature = "forward",
        feature = "google",
        feature = "microsoft",
        feature = "oidc",
        feature = "okta"
    ))]
    let ports = if config.enabled(AuthMethod::Microsoft)
        || config.enabled(AuthMethod::Oidc)
        || config.enabled(AuthMethod::Google)
        || config.enabled(AuthMethod::Apple)
        || config.enabled(AuthMethod::Okta)
        || config.enabled(AuthMethod::Auth0)
        || config.enabled(AuthMethod::Forward)
    {
        ports.identities(Arc::new(rsauth_postgres::SqlxIdentityRepository::new(
            pool,
            names.clone(),
        )))
    } else {
        ports
    };
    ports
}

/// `ports` with the Microsoft token verifier while Microsoft sign-in is enabled and the ports
/// have none: on the keys from `source`, or fetched over HTTPS.
#[cfg(feature = "microsoft")]
fn microsoft_ports(
    ports: Ports,
    config: &AuthConfig,
    source: Option<Arc<dyn rsauth_microsoft::KeySource>>,
) -> Result<Ports, BuildError> {
    let Some(settings) = config.microsoft() else {
        return Ok(ports);
    };
    if ports.microsoft.is_some() {
        return Ok(ports);
    }
    let verifier = match source {
        Some(source) => rsauth_microsoft::MicrosoftVerifier::with_source(settings, source),
        None => rsauth_microsoft::MicrosoftVerifier::new(settings, config.tls_hybrid_only())?,
    };
    Ok(ports.microsoft(Arc::new(verifier)))
}

/// `ports` with the ID token verifiers of the enabled methods (OpenID Connect, Google, Apple,
/// Okta, Auth0) that the ports have none of: on the documents from `source`, or fetched over HTTPS.
/// A method left out of the build or of `AUTH_METHODS` gets no verifier, so nothing ever contacts
/// its provider.
#[cfg(any(
    feature = "apple",
    feature = "auth0",
    feature = "google",
    feature = "oidc",
    feature = "okta"
))]
fn id_token_ports(
    ports: Ports,
    config: &AuthConfig,
    source: Option<Arc<dyn rsauth_oidc::DocumentSource>>,
) -> Result<Ports, BuildError> {
    let verifier = |settings| -> Result<Arc<dyn rsauth_core::IdentityVerifier>, BuildError> {
        Ok(Arc::new(match &source {
            Some(source) => rsauth_oidc::OidcVerifier::with_source(settings, source.clone()),
            None => rsauth_oidc::OidcVerifier::new(settings, config.tls_hybrid_only())?,
        }))
    };
    #[cfg(feature = "oidc")]
    let ports = match config.oidc() {
        Some(settings) if ports.oidc.is_none() => ports.oidc(verifier(settings)?),
        _ => ports,
    };
    #[cfg(feature = "google")]
    let ports = match config.google() {
        Some(settings) if ports.google.is_none() => ports.google(verifier(settings)?),
        _ => ports,
    };
    #[cfg(feature = "apple")]
    let ports = match config.apple() {
        Some(settings) if ports.apple.is_none() => ports.apple(verifier(settings)?),
        _ => ports,
    };
    #[cfg(feature = "okta")]
    let ports = match config.okta() {
        Some(settings) if ports.okta.is_none() => ports.okta(verifier(settings)?),
        _ => ports,
    };
    #[cfg(feature = "auth0")]
    let ports = match config.auth0() {
        Some(settings) if ports.auth0.is_none() => ports.auth0(verifier(settings)?),
        _ => ports,
    };
    Ok(ports)
}
