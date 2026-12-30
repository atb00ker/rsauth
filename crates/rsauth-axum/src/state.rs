//! `AuthState`: the services the auth routes and the guard run on.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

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
    AccessTokenService, AdminService, AuthError, AuthMethod, AuthResult, AuthService, Background,
    DeviceService, IpRange, MfaService, RateLimiter, SessionService, SharingService, SignupService,
    VaultService,
};

use crate::guard::Guard;

/// The core services behind the HTTP adapter. The `rsauth` facade builds it; the router
/// applies it as its own state, so it never mixes with the application's state.
#[derive(Clone)]
pub struct AuthState {
    auth: Arc<AuthService>,
    admin: Arc<AdminService>,
    devices: Option<Arc<DeviceService>>,
    limiter: Arc<RateLimiter>,
    proxies: Arc<[IpRange]>,
    background: Background,
}

impl fmt::Debug for AuthState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("AuthState").finish_non_exhaustive()
    }
}

impl AuthState {
    /// The trusted proxies come from the auth service's configuration.
    pub fn new(
        auth: Arc<AuthService>,
        admin: Arc<AdminService>,
        limiter: Arc<RateLimiter>,
    ) -> Self {
        let proxies = auth.config().trusted_proxies().into();
        Self {
            auth,
            admin,
            limiter,
            devices: None,
            proxies,
            background: Background::default(),
        }
    }

    /// Counts the requests and mails of these routes in `background`, so that the application
    /// can wait for them before it stops.
    #[must_use]
    pub fn with_background(mut self, background: Background) -> Self {
        self.background = background;
        self
    }

    pub(crate) fn background(&self) -> &Background {
        &self.background
    }

    /// Runs `work` on a counted task of its own, which no answer waits for.
    pub(crate) fn detach<F>(&self, work: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(tokio::spawn(self.background.track(work)));
    }

    /// Mount device authorization only on explicit opt-in from the application.
    #[must_use]
    pub fn with_devices(mut self, devices: Option<Arc<DeviceService>>) -> Self {
        self.devices = devices;
        self
    }

    pub fn devices(&self) -> AuthResult<&DeviceService> {
        self.devices
            .as_deref()
            .ok_or_else(|| AuthError::forbidden("Device authorization is not enabled."))
    }

    pub fn auth(&self) -> &AuthService {
        &self.auth
    }

    pub fn admin(&self) -> &AdminService {
        &self.admin
    }

    #[cfg(feature = "password")]
    /// Password sign-in over OPAQUE; `MethodDisabled` while it is off (its routes are not
    /// mounted then).
    pub fn opaque(&self) -> AuthResult<&OpaqueService> {
        self.auth
            .opaque()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            })
    }

    #[cfg(feature = "microsoft")]
    /// Microsoft sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn microsoft(&self) -> AuthResult<&MicrosoftService> {
        self.auth
            .microsoft()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Microsoft.as_str(),
            })
    }

    #[cfg(feature = "oidc")]
    /// OpenID Connect sign-in; `MethodDisabled` while it is off (its routes are not mounted
    /// then).
    pub fn oidc(&self) -> AuthResult<&OidcService> {
        self.auth
            .oidc()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Oidc.as_str(),
            })
    }

    #[cfg(feature = "google")]
    /// Google sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn google(&self) -> AuthResult<&OidcService> {
        self.auth
            .google()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Google.as_str(),
            })
    }

    #[cfg(feature = "apple")]
    /// Sign in with Apple; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn apple(&self) -> AuthResult<&OidcService> {
        self.auth
            .apple()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Apple.as_str(),
            })
    }

    #[cfg(feature = "okta")]
    /// Okta sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn okta(&self) -> AuthResult<&OidcService> {
        self.auth
            .okta()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Okta.as_str(),
            })
    }

    #[cfg(feature = "auth0")]
    /// Auth0 sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn auth0(&self) -> AuthResult<&OidcService> {
        self.auth
            .auth0()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Auth0.as_str(),
            })
    }

    #[cfg(feature = "email")]
    /// Email sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn email(&self) -> AuthResult<&Arc<EmailService>> {
        self.auth.email().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Email.as_str(),
        })
    }

    /// Self-signup with administrator approval; `Forbidden` while it is off (its routes are not
    /// mounted then).
    pub fn signup(&self) -> AuthResult<&Arc<SignupService>> {
        self.auth
            .signup()
            .ok_or_else(|| AuthError::forbidden("Self-signup is not enabled on this server."))
    }

    #[cfg(all(feature = "email", feature = "password"))]
    /// Password recovery by email; `Forbidden` while it is off (its routes are not mounted then).
    pub fn recovery(&self) -> AuthResult<&Arc<RecoveryService>> {
        self.auth
            .recovery()
            .ok_or_else(|| AuthError::forbidden("Password recovery is not enabled on this server."))
    }

    /// Personal access tokens; `Forbidden` while they are off (their routes are not mounted
    /// then).
    pub fn access_tokens(&self) -> AuthResult<&Arc<AccessTokenService>> {
        self.auth
            .access_tokens()
            .ok_or_else(|| AuthError::forbidden("Access tokens are not enabled on this server."))
    }

    /// The encryption vault that every account has.
    pub fn vault(&self) -> &Arc<VaultService> {
        self.auth.vault()
    }

    /// Sharing between encrypted accounts.
    pub fn sharing(&self) -> &Arc<SharingService> {
        self.auth.sharing()
    }

    #[cfg(feature = "passkey")]
    /// Passkey sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn passkey(&self) -> AuthResult<&Arc<PasskeyService>> {
        self.auth.passkey().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Passkey.as_str(),
        })
    }

    #[cfg(feature = "forward")]
    /// Forward-auth sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn forward(&self) -> AuthResult<&Arc<ForwardService>> {
        self.auth.forward().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Forward.as_str(),
        })
    }

    /// Two-factor authentication; `Forbidden` while it is off (its routes are not mounted then).
    pub fn mfa(&self) -> AuthResult<&Arc<MfaService>> {
        self.auth.mfa().ok_or_else(|| {
            AuthError::forbidden("Two-factor authentication is not enabled on this server.")
        })
    }

    /// The sessions of the methods that issue them; `MethodDisabled` while none is on (their
    /// routes are not mounted then).
    pub fn sessions(&self) -> AuthResult<&SessionService> {
        self.auth
            .session_service()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            })
    }

    pub fn limiter(&self) -> &RateLimiter {
        &self.limiter
    }

    /// Peers whose `X-Forwarded-For` header is trusted (`AUTH_TRUSTED_PROXIES`).
    pub fn proxies(&self) -> &[IpRange] {
        &self.proxies
    }

    /// A guard layer on these services: `401` unless the request carries a valid bearer token.
    pub fn guard(&self) -> Guard {
        Guard::new(self.auth.clone())
    }
}
