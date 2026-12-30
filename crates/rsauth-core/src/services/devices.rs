//! RFC 8628 for one registered public client. The browser signs in normally. The device
//! presents its own secret and never sees the browser's session or the provider's credentials.

use std::sync::Arc;

use jiff::SignedDuration;

use crate::config::AuthConfig;
use crate::entities::{Principal, Session, code, code_tag, display_code, read_tagged_code};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{
    Clock, DeviceClient, DevicePoll, DeviceRepository, DeviceTiming, Ports, TokenIssuer,
    UserRepository,
};
use crate::services::inputs::SignedIn;
use crate::services::sessions::SessionService;
use crate::services::shared::server_bound;
use crate::services::stepup::StepUp;
use crate::values::{ClientInfo, SessionId, SessionToken};

/// How long a device code and its user code work, in seconds.
pub const DEVICE_CODE_SECS: i32 = 300;
/// The shortest wait between two polls of a device, in seconds.
pub const DEVICE_POLL_SECS: i32 = 5;

/// Return only to the initiating device. Only the user code and verification URI are displayed.
#[derive(Debug)]
#[non_exhaustive]
pub struct DeviceCode {
    pub device_code: SessionToken,
    pub user_code: SessionToken,
    pub verification_uri: String,
    pub expires_in: i32,
    pub interval: i32,
}

/// Browser approval for an application's registered device client.
pub struct DeviceService {
    client: DeviceClient,
    repo: Arc<dyn DeviceRepository>,
    users: Arc<dyn UserRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    step: StepUp,
    config: AuthConfig,
    sessions: Arc<SessionService>,
}

name_only_debug!(DeviceService);

impl DeviceService {
    /// Opt in with a public client identifier and an absolute path on the configured origin.
    pub fn new(
        ports: &Ports,
        config: &AuthConfig,
        sessions: Arc<SessionService>,
        id: String,
        path: &str,
    ) -> AuthResult<Self> {
        let client = DeviceClient::new(config.public_url(), id, path)?;
        Ok(Self {
            client,
            repo: ports.devices.clone().ok_or_else(|| {
                AuthError::internal(
                    "rsauth.devices.ports-missing",
                    "Device authorization needs Ports::devices",
                )
            })?,
            users: ports.users.clone(),
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            step: StepUp::new(ports, config),
            config: config.clone(),
            sessions,
        })
    }

    /// Only the configured public client can request an authorization.
    pub fn client_id(&self) -> &str {
        &self.client.id
    }

    /// Start a request. Apply the public route limiter before calling this.
    pub async fn issue(&self, client: &str) -> AuthResult<DeviceCode> {
        self.registered(client)?;
        let now = self.clock.now();
        let (expires_in, interval) = (DEVICE_CODE_SECS, DEVICE_POLL_SECS);
        let timing = DeviceTiming {
            expires_at: now + SignedDuration::from_secs(i64::from(expires_in)),
            next_poll: now + SignedDuration::from_secs(i64::from(interval)),
            interval,
        };
        // Retry a collision on the shorter code without disturbing any open request.
        for _ in 0..3 {
            let (device_code, device) = self.tokens.issue();
            let (_, random) = self.tokens.issue();
            let user = code(&random);
            let bound = server_bound(self.tokens.as_ref(), self.config.public_url(), &user);
            if self
                .repo
                .issue(&self.client, device, bound, timing, now)
                .await?
            {
                return Ok(DeviceCode {
                    device_code,
                    user_code: SessionToken::new(display_code(&user, &code_tag(&bound))),
                    verification_uri: self.client.verification_uri.clone(),
                    expires_in,
                    interval,
                });
            }
        }
        Err(AuthError::internal(
            "rsauth.devices.issue",
            "Could not allocate a device code.",
        ))
    }

    /// Approve or decline the code typed by the person. Rate limit this route as well. The log
    /// names the account, the deciding session and `client`'s address, never the code.
    pub async fn decide(
        &self,
        principal: &Principal,
        typed: &str,
        approve: bool,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        if principal.session_id.is_none() || principal.pending {
            return Err(AuthError::Unauthorized);
        }
        if approve {
            self.authorize(principal).await?;
            self.admitted(principal).await?;
        }
        let invalid = || AuthError::validation("userCode", "No open request for this code.");
        let (user, tag) = read_tagged_code(typed).ok_or_else(invalid)?;
        let bound = server_bound(self.tokens.as_ref(), self.config.public_url(), &user);
        if tag != code_tag(&bound)
            || !self
                .repo
                .decide(
                    &self.client,
                    bound,
                    &principal.caller(principal.role),
                    approve,
                    self.clock.now(),
                )
                .await?
        {
            return Err(invalid());
        }
        let (user_id, session_id, ip) = (principal.user_id, principal.session_id, client.ip());
        let client_id = &self.client.id;
        if approve {
            tracing::info!(%user_id, ?session_id, ?ip, %client_id, "rsauth.device.approved");
        } else {
            tracing::info!(%user_id, ?session_id, ?ip, %client_id, "rsauth.device.refused");
        }
        Ok(())
    }

    /// The exchange refuses a browser session that began before the account's access last
    /// ended (a password change keeps the session that made it), so the approval refuses it
    /// first and the person signs in again.
    async fn admitted(&self, principal: &Principal) -> AuthResult<()> {
        let signed_in = principal.signed_in_at.ok_or(AuthError::ReauthRequired)?;
        let user = self
            .users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        if !user.admits(signed_in) {
            return Err(AuthError::ReauthRequired);
        }
        Ok(())
    }

    async fn authorize(&self, principal: &Principal) -> AuthResult<()> {
        if !principal.signed_in_within(self.config.recent_sign_in(), self.clock.now()) {
            return Err(AuthError::ReauthRequired);
        }
        self.step.check(principal).await
    }

    /// Stop waiting, including after approval but before exchange. Safe to repeat.
    pub async fn cancel(&self, client: &str, secret: &str) -> AuthResult<()> {
        self.registered(client)?;
        self.repo
            .cancel(&self.client, self.tokens.hash(secret))
            .await
    }

    /// Issue a distinct session only while the browser session still qualifies. Preserve its
    /// original authentication times so a handoff cannot extend freshness or absolute lifetime.
    pub async fn poll(
        &self,
        client: &str,
        secret: &str,
        peer: &ClientInfo,
    ) -> AuthResult<DevicePoll<Box<SignedIn>>> {
        self.registered(client)?;
        let hash = self.tokens.hash(secret);
        let (browser, user) = match self.repo.poll(&self.client, hash, self.clock.now()).await? {
            DevicePoll::Approved(pair) => *pair,
            DevicePoll::Expired => return Ok(DevicePoll::Expired),
            DevicePoll::Denied => return Ok(DevicePoll::Denied),
            DevicePoll::SlowDown => return Ok(DevicePoll::SlowDown),
            DevicePoll::Pending => return Ok(DevicePoll::Pending),
        };
        let Ok(principal) = self.sessions.principal(&browser, &user) else {
            return Ok(DevicePoll::Denied);
        };
        if principal.pending || !user.admits(browser.created_at) {
            return Ok(DevicePoll::Denied);
        }
        // An approval that no longer holds ends the request as RFC 8628 says, so the device
        // starts a new one instead of reading a browser error.
        match self.authorize(&principal).await {
            Ok(()) => {}
            Err(
                AuthError::ReauthRequired
                | AuthError::StepUpRequired
                | AuthError::MfaEnrollmentRequired,
            ) => return Ok(DevicePoll::Expired),
            Err(error) => return Err(error),
        }
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let session = Session {
            id: SessionId::generate(),
            user_id: user.id,
            token_hash,
            methods: browser.methods,
            assurance: principal.assurance,
            created_at: browser.created_at,
            last_used_at: now,
            expires_at: self.sessions.expiry(browser.created_at, now),
            user_agent: peer.user_agent().to_owned(),
            ip: peer.ip(),
            stepped_up_at: principal.stepped_up_at,
        };
        let caller = principal.caller(principal.role);
        if !self
            .repo
            .exchange(&self.client, hash, &caller, &session, now)
            .await?
        {
            return Ok(DevicePoll::Expired);
        }
        tracing::info!(
            user_id = %user.id,
            session_id = %session.id,
            approved_by = %browser.id,
            ip = ?peer.ip(),
            client_id = %self.client.id,
            "rsauth.session.created"
        );
        Ok(DevicePoll::Approved(Box::new(SignedIn {
            token,
            session,
            user,
        })))
    }

    fn registered(&self, id: &str) -> AuthResult<()> {
        if id != self.client.id {
            return Err(AuthError::validation("client_id", "Unknown device client."));
        }
        Ok(())
    }
}
