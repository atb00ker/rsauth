//! `AuthService`: what every sign-in method shares. It holds the services of the enabled methods
//! ([`OpaqueService`] for passwords, [`MicrosoftService`], [`OidcService`] for OpenID Connect,
//! Google, Apple, Okta, and Auth0, [`EmailService`],
//! [`PasskeyService`], [`ForwardService`]) and nothing of the others, plus
//! the [`SessionService`] while a method that issues sessions is enabled. It sends each bearer
//! token to the one place that issues tokens of its shape, and serves what does not depend on the
//! method: setup status, the caller's account, approval of pending accounts, and account reads
//! for background work.

use std::sync::Arc;

use crate::config::{AuthConfig, Signups};
use crate::entities::{ACCESS_TOKEN_PREFIX, AcceptedWays, Principal, User, UserPatch};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, Ports, UserRepository};
use crate::services::access_tokens::{AccessTokenService, READ_CREDENTIAL_PREFIX};
use crate::services::bodies::{HeldBodies, HeldBody};
#[cfg(feature = "email")]
use crate::services::email::EmailService;
#[cfg(all(feature = "email", feature = "password"))]
use crate::services::email::RecoveryService;
#[cfg(feature = "forward")]
use crate::services::forward::ForwardService;
#[cfg(feature = "password")]
use crate::services::guard::LoginGuard;
use crate::services::inputs::{OidcProvider, SetupStatus};
use crate::services::mfa::MfaService;
#[cfg(feature = "microsoft")]
use crate::services::microsoft::MicrosoftService;
#[cfg(feature = "id-token")]
use crate::services::oidc::OidcService;
#[cfg(feature = "password")]
use crate::services::opaque::OpaqueService;
use crate::services::opaque_setups::Setups;
#[cfg(feature = "passkey")]
use crate::services::passkey::PasskeyService;
use crate::services::sessions::SessionService;
#[cfg(any(
    feature = "email",
    feature = "forward",
    feature = "id-token",
    feature = "microsoft",
    feature = "password"
))]
use crate::services::setup::Setup;
use crate::services::shared::not_pending;
use crate::services::sharing::SharingService;
use crate::services::signup::SignupService;
use crate::services::vault::VaultService;
#[cfg(any(feature = "id-token", feature = "password"))]
use crate::values::AuthMethod;
use crate::values::{DisplayName, Email, Role, UserId, Username};

/// What every sign-in method shares: verifying a bearer token, setup status, and the caller's
/// account. It also hands out the services of the enabled methods.
pub struct AuthService {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    config: AuthConfig,
    sessions: Option<Arc<SessionService>>,
    /// The ways to sign in, one of which the last administrator has to keep.
    accepted: AcceptedWays,
    #[cfg(feature = "password")]
    opaque: Option<Arc<OpaqueService>>,
    #[cfg(feature = "microsoft")]
    microsoft: Option<Arc<MicrosoftService>>,
    /// One service per enabled method that exchanges an ID token.
    #[cfg(feature = "id-token")]
    id_tokens: Vec<Arc<OidcService>>,
    #[cfg(feature = "email")]
    email: Option<Arc<EmailService>>,
    #[cfg(all(feature = "email", feature = "password"))]
    recovery: Option<Arc<RecoveryService>>,
    signup: Option<Arc<SignupService>>,
    vault: Arc<VaultService>,
    sharing: Arc<SharingService>,
    bodies: Arc<HeldBodies>,
    access_tokens: Option<Arc<AccessTokenService>>,
    read_credentials: Option<Arc<AccessTokenService>>,
    mfa: Option<Arc<MfaService>>,
    #[cfg(feature = "passkey")]
    passkey: Option<Arc<PasskeyService>>,
    #[cfg(feature = "forward")]
    forward: Option<Arc<ForwardService>>,
}

name_only_debug!(AuthService);

impl AuthService {
    /// Starts the services of the enabled sign-in methods ([`AuthConfig::methods`]) and only
    /// those: password sign-in (OPAQUE) needs [`Ports::opaque_records`], [`Ports::opaque`], and
    /// `AUTH_OPAQUE_KEY`, Microsoft sign-in needs
    /// [`Ports::microsoft`] and [`Ports::identities`], and OpenID Connect sign-in [`Ports::oidc`],
    /// [`Ports::identities`], and [`Ports::replays`], Google, Apple, Okta, and
    /// Auth0 sign-in the same with [`Ports::google`], [`Ports::apple`], [`Ports::okta`], and
    /// [`Ports::auth0`],
    /// and email sign-in [`Ports::emails`],
    /// [`Ports::mailer`], and [`Ports::keyed`]. Two-factor authentication (`AUTH_MFA`) needs
    /// [`Ports::mfa`] and [`Ports::mfa_crypto`]. Passkey sign-in (`passkey`) needs two-factor authentication with
    /// security keys on (`AUTH_MFA_WEBAUTHN`, [`Ports::passkeys`], [`Ports::webauthn`]).
    /// Forward-auth sign-in (`forward`) needs [`Ports::identities`].
    /// Sessions are served while password, OpenID Connect, Google, Apple, Okta, Auth0, email,
    /// passkey, or forward sign-in is enabled. The setup token is hashed (or generated and logged
    /// once while no active administrator exists; see `rsauth.setup.token-issued`).
    pub async fn new(ports: Ports, config: AuthConfig) -> AuthResult<Self> {
        #[cfg(any(
            feature = "email",
            feature = "forward",
            feature = "id-token",
            feature = "microsoft",
            feature = "password"
        ))]
        let setup = Arc::new(Setup::new(&ports, &config).await?);
        #[cfg(feature = "microsoft")]
        let microsoft = match config.microsoft() {
            Some(settings) => Some(Arc::new(MicrosoftService::new(
                &ports,
                settings,
                setup.clone(),
            )?)),
            None => None,
        };
        let sessions = config
            .sessions()
            .then(|| Arc::new(SessionService::new(&ports, config.clone())));
        let mfa = match (config.mfa(), &sessions) {
            (Some(settings), Some(sessions)) => Some(Arc::new(MfaService::new(
                &ports,
                &config,
                settings,
                sessions.clone(),
            )?)),
            _ => None,
        };
        #[cfg(feature = "id-token")]
        let id_tokens = match &sessions {
            Some(sessions) => config
                .id_tokens()
                .map(|(method, settings)| {
                    OidcService::new(
                        &ports,
                        method,
                        settings,
                        config.public_url(),
                        sessions.clone(),
                        setup.clone(),
                    )
                    .map(Arc::new)
                })
                .collect::<AuthResult<_>>()?,
            None => Vec::new(),
        };
        #[cfg(feature = "email")]
        let email = match (config.email(), &sessions) {
            (Some(settings), Some(sessions)) => Some(Arc::new(EmailService::new(
                &ports,
                &config,
                settings,
                sessions.clone(),
                setup.clone(),
                mfa.clone(),
            )?)),
            _ => None,
        };
        #[cfg(feature = "passkey")]
        let passkey = match (config.passkey(), &sessions, &mfa) {
            (Some(settings), Some(sessions), Some(mfa)) => Some(Arc::new(PasskeyService::new(
                &ports,
                &config,
                settings,
                sessions.clone(),
                mfa.clone(),
            )?)),
            _ => None,
        };
        #[cfg(feature = "forward")]
        let forward = match (config.forward(), &sessions) {
            (Some(settings), Some(sessions)) => Some(Arc::new(ForwardService::new(
                &ports,
                settings,
                sessions.clone(),
                setup.clone(),
            )?)),
            _ => None,
        };
        let vault = Arc::new(VaultService::new(&ports, &config)?);
        let sharing = Arc::new(SharingService::new(&ports, &config, vault.clone()));
        let token_service = if config.access_tokens() || config.read_credentials() {
            Some(Arc::new(AccessTokenService::new(&ports, &config)?))
        } else {
            None
        };
        let access_tokens = token_service.clone().filter(|_| config.access_tokens());
        let read_credentials = token_service.filter(|_| config.read_credentials());
        #[cfg(feature = "password")]
        let opaque = match &sessions {
            Some(sessions) if config.enabled(AuthMethod::Password) => {
                let guard = Arc::new(LoginGuard::new(
                    ports.users.clone(),
                    ports.clock.clone(),
                    &config,
                ));
                Some(Arc::new(OpaqueService::new(
                    ports.clone(),
                    config.clone(),
                    guard,
                    setup,
                    sessions.clone(),
                    mfa.clone(),
                )?))
            }
            _ => None,
        };
        // Password recovery needs both methods: `email` mails, `password` is what it resets.
        #[cfg(all(feature = "email", feature = "password"))]
        let recovery =
            match (&email, &opaque) {
                (Some(email), Some(_)) if config.recovery() => Some(Arc::new(
                    RecoveryService::new(&ports, &config, email.clone())?,
                )),
                _ => None,
            };
        let signup = match config.signup() {
            Some(settings) => Some(Arc::new(SignupService::new(&ports, &config, settings)?)),
            None => None,
        };
        if let Some(signup) = &signup {
            signup.warn_without_recipients().await?;
        }
        Ok(Self {
            accepted: Setups::accepted(&ports, &config)?,
            users: ports.users,
            clock: ports.clock,
            config,
            sessions,
            #[cfg(feature = "password")]
            opaque,
            #[cfg(feature = "microsoft")]
            microsoft,
            #[cfg(feature = "id-token")]
            id_tokens,
            #[cfg(feature = "email")]
            email,
            #[cfg(all(feature = "email", feature = "password"))]
            recovery,
            signup,
            vault,
            sharing,
            bodies: Arc::default(),
            access_tokens,
            read_credentials,
            mfa,
            #[cfg(feature = "passkey")]
            passkey,
            #[cfg(feature = "forward")]
            forward,
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    #[cfg(feature = "password")]
    /// Password sign-in with OPAQUE (ADR-011: registration, sign-in, password changes, and
    /// enrollments), while `password` is enabled.
    pub fn opaque(&self) -> Option<&Arc<OpaqueService>> {
        self.opaque.as_ref()
    }

    #[cfg(feature = "microsoft")]
    /// Microsoft sign-in, while `microsoft` is enabled.
    pub fn microsoft(&self) -> Option<&Arc<MicrosoftService>> {
        self.microsoft.as_ref()
    }

    #[cfg(feature = "oidc")]
    /// OpenID Connect sign-in, while `oidc` is enabled.
    pub fn oidc(&self) -> Option<&Arc<OidcService>> {
        self.id_token(AuthMethod::Oidc)
    }

    #[cfg(feature = "google")]
    /// Google sign-in, while `google` is enabled.
    pub fn google(&self) -> Option<&Arc<OidcService>> {
        self.id_token(AuthMethod::Google)
    }

    #[cfg(feature = "apple")]
    /// Sign in with Apple, while `apple` is enabled.
    pub fn apple(&self) -> Option<&Arc<OidcService>> {
        self.id_token(AuthMethod::Apple)
    }

    #[cfg(feature = "okta")]
    /// Okta sign-in, while `okta` is enabled.
    pub fn okta(&self) -> Option<&Arc<OidcService>> {
        self.id_token(AuthMethod::Okta)
    }

    #[cfg(feature = "auth0")]
    /// Auth0 sign-in, while `auth0` is enabled.
    pub fn auth0(&self) -> Option<&Arc<OidcService>> {
        self.id_token(AuthMethod::Auth0)
    }

    #[cfg(feature = "id-token")]
    /// Sign-in with an ID token of `method` (`oidc`, `google`, `apple`, `okta`, or `auth0`), while
    /// that method is enabled.
    pub fn id_token(&self, method: AuthMethod) -> Option<&Arc<OidcService>> {
        self.id_tokens
            .iter()
            .find(|service| service.method() == method)
    }

    #[cfg(feature = "email")]
    /// Email sign-in (a code and a link mailed to the address), while `email` is enabled.
    pub fn email(&self) -> Option<&Arc<EmailService>> {
        self.email.as_ref()
    }

    #[cfg(all(feature = "email", feature = "password"))]
    /// Password recovery by email, while `password` and `email` are enabled and
    /// `AUTH_PASSWORD_RECOVERY_URL` is set.
    pub fn recovery(&self) -> Option<&Arc<RecoveryService>> {
        self.recovery.as_ref()
    }

    /// Self-signup with administrator approval (ADR-014), while `AUTH_SIGNUP_LINK_URL` is set:
    /// a pending account's request, the approval mail, and the decision links.
    pub fn signup(&self) -> Option<&Arc<SignupService>> {
        self.signup.as_ref()
    }

    /// The accounts' encryption vaults (ADR-007, ADR-029).
    pub fn vault(&self) -> &Arc<VaultService> {
        &self.vault
    }

    /// Sharing between accounts (ADR-024).
    pub fn sharing(&self) -> &Arc<SharingService> {
        &self.sharing
    }

    /// Counts the body of one request of `user` against the [`MAX_HELD_BYTES`](crate::MAX_HELD_BYTES)
    /// that an account holds at once. The axum guard does it; an application without it calls this
    /// after it knows the caller and before it reads the body.
    pub fn hold_body(&self, user: UserId) -> HeldBody {
        self.bodies.begin(user)
    }

    /// Personal access tokens for service clients, while they are on (`AUTH_ACCESS_TOKENS`,
    /// ADR-022).
    pub fn access_tokens(&self) -> Option<&Arc<AccessTokenService>> {
        self.access_tokens.as_ref()
    }

    /// Delegated read credentials when the application enables them.
    pub fn read_credentials(&self) -> Option<&Arc<AccessTokenService>> {
        self.read_credentials.as_ref()
    }

    /// Verifies a scoped bearer using whichever scoped credential types are enabled.
    pub async fn verify_scoped(&self, bearer: &str, scope: crate::Scope) -> AuthResult<Principal> {
        self.access_tokens()
            .or(self.read_credentials())
            .ok_or(AuthError::Unauthorized)?
            .verify(bearer, scope)
            .await
    }

    /// Two-factor authentication, while it is on (`AUTH_MFA`, ADR-008) and a method that issues
    /// sessions is enabled.
    pub fn mfa(&self) -> Option<&Arc<MfaService>> {
        self.mfa.as_ref()
    }

    #[cfg(feature = "passkey")]
    /// Passkey sign-in (a discoverable passkey that verifies the user, ADR-015), while `passkey`
    /// is enabled.
    pub fn passkey(&self) -> Option<&Arc<PasskeyService>> {
        self.passkey.as_ref()
    }

    #[cfg(feature = "forward")]
    /// Forward-auth sign-in (ADR-021), while `forward` is enabled.
    pub fn forward(&self) -> Option<&Arc<ForwardService>> {
        self.forward.as_ref()
    }

    /// The sessions of the methods that issue them (password, OpenID Connect, Google, Apple, Okta,
    /// Auth0, email, passkey, and forward sign-in: verification, the caller's list, sign-out,
    /// revocation), while one is enabled.
    pub fn session_service(&self) -> Option<&Arc<SessionService>> {
        self.sessions.as_ref()
    }

    /// Whether first-run setup is still open (no active administrator exists), whether
    /// password sign-ups are open, and which sign-in methods are enabled.
    pub async fn setup_status(&self) -> AuthResult<SetupStatus> {
        Ok(SetupStatus {
            needs_setup: self.users.administrators().await? == 0,
            registration: if self.password() {
                self.config.registration()
            } else {
                Signups::Off
            },
            methods: self.config.methods().to_vec(),
            password_min_length: self.config.password_min_length(),
            oidc: self.config.oidc().map(OidcProvider::new),
            google: self.config.google().map(OidcProvider::new),
            apple: self.config.apple().map(OidcProvider::new),
            okta: self.config.okta().map(OidcProvider::new),
            auth0: self.config.auth0().map(OidcProvider::new),
            password_recovery: self.recovers(),
            email_captcha: self
                .config
                .email()
                .is_some_and(crate::config::EmailConfig::captcha),
            administrator_password_enrollment: self.password(),
            administrator_mfa_reset: self.administrator_mfa_reset(),
            end_to_end_by_default: self.config.end_to_end_by_default(),
            access_token_choice: self.config.access_token_choice(),
        })
    }

    /// Checks a bearer token and returns the caller, who may use the application: a pending
    /// account fails with `AccountPending`. Use it where a request is authenticated outside the
    /// guard (a WebSocket upgrade, a background job handed a token). See
    /// [`AuthService::identify`] for the rules.
    pub async fn verify(&self, bearer: &str) -> AuthResult<Principal> {
        let principal = self.identify(bearer).await?;
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        Ok(principal)
    }

    /// Checks a bearer token and returns the caller, pending accounts included
    /// (`Principal::pending` tells), for routes where the application decides what a pending
    /// account may do. A token with a `.` is a JSON Web Token, which only Microsoft sign-in
    /// accepts; any other is a session token, which every other method issues.
    /// Each kind goes only to its own place, and while no method that issues it is enabled the
    /// token is refused (`Unauthorized`) without being read. A session verifies only while the
    /// method it was established with is enabled.
    pub async fn identify(&self, bearer: &str) -> AuthResult<Principal> {
        if bearer.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        // Scoped credentials use the token store, separate from session and provider credentials.
        if bearer.starts_with(ACCESS_TOKEN_PREFIX) || bearer.starts_with(READ_CREDENTIAL_PREFIX) {
            return Err(AuthError::Unauthorized);
        }
        if bearer.contains('.') {
            #[cfg(feature = "microsoft")]
            if let Some(microsoft) = &self.microsoft {
                return microsoft.verify(bearer).await;
            }
            Err(AuthError::Unauthorized)
        } else {
            match &self.sessions {
                Some(sessions) => sessions.verify(bearer).await,
                None => Err(AuthError::Unauthorized),
            }
        }
    }

    /// The caller's account.
    pub async fn me(&self, principal: &Principal) -> AuthResult<User> {
        principal.require_sign_in()?;
        self.users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)
    }

    /// An account by id, without a signed-in caller: for background work (jobs, schedulers)
    /// that acts for a user and needs their role, disabled or pending state, or username. `None`
    /// when the account does not exist. Applications use this instead of reading `auth` tables.
    pub async fn user(&self, id: UserId) -> AuthResult<Option<User>> {
        self.users.get(id).await
    }

    /// The accounts with these ids (missing ones are left out, order not kept), for job runners
    /// that resolve many users at once.
    pub async fn users(&self, ids: &[UserId]) -> AuthResult<Vec<User>> {
        self.users.find_many(ids).await
    }

    /// The active account ([`User::is_active`]) a person names by username or verified email
    /// address, for applications whose people invite or share with each other. `None` when nobody
    /// has it, also for text that is neither, and for a disabled or pending account: the caller
    /// cannot tell these apart.
    ///
    /// The answer tells whether an account exists. Call it only for a signed-in caller who may
    /// invite, limit how often each caller may ask, and show the caller only the handle they
    /// typed: the account carries the person's other handle too.
    pub async fn find_user(&self, handle: &str) -> AuthResult<Option<User>> {
        // A username never holds an `@`, so nobody can take an address as their username.
        let found = if handle.contains('@') {
            match Email::new(handle) {
                Ok(email) => self.users.find_by_email(&email).await?,
                Err(_) => None,
            }
        } else {
            match Username::new(handle) {
                Ok(username) => self.users.find_by_username(&username).await?,
                Err(_) => None,
            }
        };
        Ok(found.filter(User::is_active))
    }

    /// Changes the caller's display name.
    pub async fn update_profile(
        &self,
        principal: &Principal,
        display_name: DisplayName,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        let patch = UserPatch {
            display_name: Some(display_name),
            ..UserPatch::default()
        };
        let now = self.clock.now();
        self.users
            .update(
                Some(&principal.caller(Role::User)),
                principal.user_id,
                &patch,
                now,
                &self.accepted,
            )
            .await
    }

    /// Approves a pending account, without a signed-in caller: for the application's own
    /// decision (at once, or after it collected more details from the person). An account that
    /// is not pending is returned unchanged. `NotFound` when it does not exist. With self-signup
    /// on, `SignupService::approve` does the same and also tells the person.
    pub async fn approve(&self, id: UserId) -> AuthResult<User> {
        let Some(user) = self.users.approve(None, id, self.clock.now()).await? else {
            return self
                .users
                .get(id)
                .await?
                .ok_or(AuthError::not_found("User"));
        };
        tracing::info!(user_id = %id, "rsauth.user.approved");
        Ok(user)
    }

    /// Rejects a pending account, without a signed-in caller: deletes it. `Forbidden` for an
    /// account that is not pending, `NotFound` when it does not exist. With self-signup on,
    /// `SignupService::reject` does the same and also tells the person.
    pub async fn reject(&self, id: UserId) -> AuthResult<()> {
        let user = self
            .users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))?;
        if !user.is_pending() || !self.users.reject(None, id).await? {
            return Err(not_pending());
        }
        tracing::info!(user_id = %id, "rsauth.user.rejected");
        Ok(())
    }

    /// Deletes expired sessions, the sign-in failures of usernames without an account that no
    /// longer count, expired email challenges, the records of exchanged OpenID Connect ID tokens
    /// and used captcha answers that no longer count, and (while `AUTH_MFA` is on) expired second-step challenges, stale
    /// unconfirmed authenticators, and second-step failures that never locked and no longer
    /// count, (while password sign-in is on) expired OPAQUE states and enrollments, and (while
    /// passkey sign-in is on) expired passkey sign-in ceremonies, and (while
    /// `AUTH_ACCESS_TOKENS` is on) expired personal access tokens; returns how many rows in all. Applications call it periodically (hourly is
    /// plenty).
    pub async fn purge(&self) -> AuthResult<u64> {
        let mut purged = match &self.sessions {
            Some(sessions) => sessions.purge().await?,
            None => 0,
        };
        #[cfg(feature = "email")]
        if let Some(email) = &self.email {
            purged += email.purge().await?;
        }
        // The exchanged ID tokens of every method share one table: after the first purge the
        // others find nothing left.
        #[cfg(feature = "id-token")]
        for service in &self.id_tokens {
            purged += service.purge().await?;
        }
        if let Some(mfa) = &self.mfa {
            purged += mfa.purge().await?;
        }
        #[cfg(feature = "password")]
        if let Some(opaque) = &self.opaque {
            purged += opaque.purge().await?;
        }
        #[cfg(feature = "passkey")]
        if let Some(passkey) = &self.passkey {
            purged += passkey.purge().await?;
        }
        if let Some(access_tokens) = self.access_tokens().or(self.read_credentials()) {
            purged += access_tokens.purge().await?;
        }
        Ok(purged)
    }

    /// Whether administrators may reset another account's factors after step-up.
    pub fn administrator_mfa_reset(&self) -> bool {
        self.mfa().is_some_and(|mfa| mfa.config().admin_reset())
    }

    /// Whether password sign-in runs (built and enabled).
    fn password(&self) -> bool {
        #[cfg(feature = "password")]
        return self.opaque.is_some();
        #[cfg(not(feature = "password"))]
        false
    }

    /// Whether password recovery by email runs.
    fn recovers(&self) -> bool {
        #[cfg(all(feature = "email", feature = "password"))]
        return self.recovery.is_some();
        #[cfg(not(all(feature = "email", feature = "password")))]
        false
    }
}

#[cfg(test)]
mod tests;
