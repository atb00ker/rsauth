//! `EmailService`: the `email` sign-in method. [`EmailService::start`] creates a challenge for an
//! address and mails it as an 8-character code and a link; either one redeems the challenge
//! once, for a normal RSAuth session ([`EmailService::redeem_code`],
//! [`EmailService::redeem_token`]). Signed-in people confirm a new address the same way, by
//! code ([`EmailService::change`], [`EmailService::confirm`]).
//!
//! `start` answers the same for every address: it validates the input, checks the client's limit
//! and the captcha (`AUTH_EMAIL_CAPTCHA`, see `captcha`), and returns a [`Delivery`] that does the work that depends on the address (reading the
//! account, storing the challenge, calling the [`Mailer`]). Run the delivery after answering
//! (the axum route spawns it), so neither the answer nor its timing tells whether the address
//! has an account. See ADR-006.
//!
//! A new mail leaves the earlier ones usable, since anyone may ask for one. Whoever asks gets a
//! handle ([`Delivery::request`]) and sends it with the code: wrong codes count against the mail
//! of that handle only. A device that signed in before has an allowance of mails of its own (see
//! `device`).
//!
//! Password recovery ([`RecoveryService`]) mails its codes and links through the same
//! challenges, limits, and delivery slots; see `recovery`.
//!
//! Built by `AuthService::new` only while `email` is enabled (`AUTH_METHODS`). While it is not,
//! nothing in this module runs: no route reaches it, no mail is sent, and the sessions it issued
//! no longer verify.

mod accounts;
mod captcha;
mod device;
pub(crate) mod message;
#[cfg(feature = "password")]
mod recovery;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::SignedDuration;

use crate::config::{AuthConfig, EmailConfig, Signups};
use crate::entities::{
    AcceptedWays, Challenge, ChallengeKey, Guess, Principal, Purpose, User, code, code_tag,
    read_code,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
#[cfg(feature = "password")]
use crate::ports::OpaqueRepository;
use crate::ports::{
    Clock, EmailRepository, KeyedHasher, Mailer, Ports, TokenIssuer, UserRepository,
};
use crate::services::email::captcha::Captcha;
use crate::services::email::message::compose;
use crate::services::guard::LoginGuard;
use crate::services::inputs::SignIn;
use crate::services::limiter::RateLimiter;
use crate::services::mfa::{MfaService, Proved};
use crate::services::notices::Notices;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::shared::stamp_access_end;
use crate::services::stepup::StepUp;
use crate::values::{
    AuthMethod, ChallengeId, ClientInfo, Email, Role, SessionToken, TokenHash, UserId,
};

pub use crate::services::email::captcha::{CaptchaChallenge, CaptchaParameters};
pub use crate::services::email::device::KnownDevice;
#[cfg(feature = "password")]
pub use crate::services::email::recovery::RecoveryService;

/// The window the per-address limit counts challenges in.
const WINDOW: SignedDuration = SignedDuration::from_hours(1);
/// Longest token accepted from a client (issued tokens are 43 characters).
const MAX_TOKEN_CHARS: usize = 128;
/// Deliveries that may exist at once (started and not yet finished or dropped). Bounds the
/// detached tasks a flood of starts from many addresses can pile up behind a slow mailer.
const MAX_DELIVERIES: usize = 256;
/// The wait `RateLimited` names while every delivery slot is taken.
const BUSY_RETRY_SECS: u64 = 5;

/// Email sign-in: a mailed code or link signs in once, and confirms a new address.
pub struct EmailService {
    emails: Arc<dyn EmailRepository>,
    users: Arc<dyn UserRepository>,
    mailer: Arc<dyn Mailer>,
    tokens: Arc<dyn TokenIssuer>,
    /// Keys the stored hashes of codes and tokens with the server secret.
    keyed: Arc<dyn KeyedHasher>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    /// How recent the sign-in of a caller who changes their address must be.
    recent: SignedDuration,
    /// Failed redemptions per client IP (shared limit with wrong passwords, own counts).
    guard: LoginGuard,
    /// Starts per client IP.
    starts: RateLimiter,
    /// The captcha of starts, while `AUTH_EMAIL_CAPTCHA` is on.
    captcha: Option<Captcha>,
    /// Deliveries in flight, at most [`MAX_DELIVERIES`].
    deliveries: Arc<AtomicUsize>,
    /// The second step of sign-in, while `AUTH_MFA` is on.
    mfa: Option<Arc<MfaService>>,
    /// The step-up check of address changes.
    step: StepUp,
    /// The notice to a removed address.
    notices: Notices,
    /// OPAQUE records, while password sign-in is enabled: an account with one has a password
    /// that recovery may replace.
    #[cfg(feature = "password")]
    records: Option<Arc<dyn OpaqueRepository>>,
    /// The ways to sign in, one of which has to stay usable when an address goes.
    accepted: AcceptedWays,
    config: EmailConfig,
    /// `AUTH_PUBLIC_URL`, which the mails name.
    address: String,
}

name_only_debug!(EmailService);

/// What a delivery mails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// A sign-in code and link.
    SignIn,
    /// A code that confirms a new address of the account.
    Change(UserId),
    /// A password recovery code and link, to the account the address is verified for.
    #[cfg(feature = "password")]
    Recover,
}

impl EmailService {
    /// Needs [`Ports::emails`], [`Ports::mailer`], and [`Ports::keyed`], and [`Ports::replays`]
    /// for the captcha.
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        settings: &EmailConfig,
        sessions: Arc<SessionService>,
        setup: Arc<Setup>,
        mfa: Option<Arc<MfaService>>,
    ) -> AuthResult<Self> {
        let (Some(emails), Some(mailer), Some(keyed)) = (
            ports.emails.clone(),
            ports.mailer.clone(),
            ports.keyed.clone(),
        ) else {
            return Err(AuthError::internal(
                "rsauth.email.ports-missing",
                "email sign-in needs Ports::emails, Ports::mailer, and Ports::keyed",
            ));
        };
        let captcha = settings
            .captcha()
            .then(|| Captcha::new(ports, keyed.clone(), settings))
            .transpose()?;
        Ok(Self {
            captcha,
            emails,
            users: ports.users.clone(),
            mailer,
            tokens: ports.tokens.clone(),
            keyed,
            clock: ports.clock.clone(),
            sessions,
            setup,
            recent: config.recent_sign_in(),
            address: config.public_url().to_owned(),
            guard: LoginGuard::new(ports.users.clone(), ports.clock.clone(), config),
            starts: RateLimiter::per(
                ports.clock.clone(),
                settings.ip_per_hour(),
                SignedDuration::from_hours(1),
            ),
            deliveries: Arc::new(AtomicUsize::new(0)),
            mfa,
            step: StepUp::new(ports, config),
            notices: Notices::new(ports, config),
            #[cfg(feature = "password")]
            records: config
                .enabled(AuthMethod::Password)
                .then(|| ports.opaque_records.clone())
                .flatten(),
            accepted: config.accepted(),
            config: settings.clone(),
        })
    }

    /// The settings: link page, product name, lifetimes, and limits.
    pub fn config(&self) -> &EmailConfig {
        &self.config
    }

    /// A new captcha challenge for [`EmailService::start`] and `RecoveryService::forgot`, to
    /// serve as JSON to the ALTCHA widget; `None` while `AUTH_EMAIL_CAPTCHA` is off. Limit the
    /// calls per client, as for every public route.
    pub fn captcha(&self) -> AuthResult<Option<CaptchaChallenge>> {
        self.captcha.as_ref().map(Captcha::challenge).transpose()
    }

    /// Starts a sign-in for `email`: validates it (`Validation` on `email`), counts the
    /// start against the client's IP (`RateLimited` over `AUTH_EMAIL_IP_PER_HOUR`), and takes the
    /// `captcha` answer (`InvalidCaptcha`; not read while `AUTH_EMAIL_CAPTCHA` is off), then
    /// returns the [`Delivery`] that mails the code and link. Answer the client with
    /// [`Delivery::request`] first and run [`Delivery::send`] after (spawn it): the answer must
    /// not depend on the address. While 256 deliveries are in flight, further starts fail with
    /// `RateLimited` for every address. Put the device token of
    /// [`EmailService::remember_device`], when the client sent one, in `client`
    /// ([`ClientInfo::with_device`]).
    pub async fn start(
        self: &Arc<Self>,
        email: &str,
        captcha: Option<&str>,
        client: &ClientInfo,
    ) -> AuthResult<Delivery> {
        self.request(email, Kind::SignIn, captcha, client).await
    }

    /// A delivery anyone may ask for, so one that needs the captcha.
    async fn request(
        self: &Arc<Self>,
        email: &str,
        kind: Kind,
        captcha: Option<&str>,
        client: &ClientInfo,
    ) -> AuthResult<Delivery> {
        let mut delivery = self.delivery(email, kind, client)?;
        if let Some(required) = &self.captcha
            && let Err(error) = required.check(captcha).await
        {
            tracing::info!(ip = ?client.ip(), code = error.code(), "rsauth.email.captcha-refused");
            return Err(error);
        }
        delivery.device = client.device().map(str::to_owned);
        Ok(delivery)
    }

    /// Validates `email`, counts the start against the client's IP, and takes a delivery slot.
    fn delivery(
        self: &Arc<Self>,
        email: &str,
        kind: Kind,
        client: &ClientInfo,
    ) -> AuthResult<Delivery> {
        let email = Email::new(email)?;
        self.starts.check(client.ip())?;
        let Some(slot) = Slot::take(&self.deliveries) else {
            tracing::warn!(ip = ?client.ip(), "rsauth.email.deliveries-full");
            return Err(AuthError::RateLimited {
                retry_after_secs: BUSY_RETRY_SECS,
            });
        };
        let (request, request_hash) = self.tokens.issue();
        Ok(Delivery {
            service: self.clone(),
            email,
            kind,
            request,
            request_hash,
            device: None,
            ip: client.ip(),
            _slot: slot,
        })
    }

    /// Presents a typed `code` to the open challenges of `key`; `None` for every failure.
    async fn redeem(
        &self,
        key: ChallengeKey,
        code: &str,
        request: Option<&str>,
    ) -> AuthResult<Option<Challenge>> {
        let Some(code) = read_code(code) else {
            return Ok(None);
        };
        let guess = Guess {
            request: request.map(|request| self.tokens.hash(request)),
            code_hashes: self.code_hashes(&key, &code),
            key,
        };
        self.emails
            .redeem(&guess, self.clock.now(), self.config.max_attempts())
            .await
    }

    /// Redeems a sign-in challenge of `email` with the `code` from its mail, for a session
    /// (`methods` `{email}`) or the second step the account needs (see
    /// `OpaqueService::login_finish`). `request` is the handle of a start
    /// ([`Delivery::request`]): a wrong code counts against the mail of that start, and the code
    /// of any mail that still works is right. Every failure (wrong, expired, or used code, too
    /// many attempts, an unknown handle) is `InvalidCode` and counts against the client's IP
    /// (`RateLimited` over `AUTH_IP_FAILURE_LIMIT`). Then as [`EmailService::redeem_token`].
    pub async fn redeem_code(
        &self,
        email: &str,
        code: &str,
        request: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignIn> {
        let email = Email::new(email)?;
        let slot = self.guard.admit(client)?;
        let key = ChallengeKey::SignIn(email);
        let Some(challenge) = self.redeem(key, code, Some(request)).await? else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.email.code-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.sign_in(challenge, client).await
    }

    /// Redeems a sign-in challenge with the token from its link, for a session (`methods`
    /// `{email}`) or the second step the account needs. An unknown, expired, or used
    /// token is `InvalidCode` and counts against the client's IP. The account with
    /// the verified address signs in (a disabled one fails with `Forbidden`); without one,
    /// `AUTH_EMAIL_NEW_ACCOUNTS` decides: `off` fails with `RegistrationClosed`, `pending` and
    /// `open` create an account (role `user`).
    pub async fn redeem_token(&self, token: &str, client: &ClientInfo) -> AuthResult<SignIn> {
        let slot = self.guard.admit(client)?;
        let challenge = if valid_token(token) {
            let hashes = self.token_hashes(token);
            self.emails
                .redeem_link(Purpose::SignIn, &hashes, self.clock.now())
                .await?
        } else {
            None
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.email.token-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.sign_in(challenge, client).await
    }

    /// Starts confirming `email` as the caller's address: as [`EmailService::start`], but the
    /// mail holds a code only, which [`EmailService::confirm`] redeems for this account.
    ///
    /// Since anyone who confirms an address can then sign in with it, an account with a
    /// password needs that password confirmed in this session within
    /// `AUTH_RECENT_SIGNIN_MINUTES` ([`crate::OpaqueService::confirm_finish`]), and an account
    /// without one a session created within that time. `ReauthRequired` otherwise, also for a
    /// caller without a session, as with Microsoft sign-in. A pending account fails with
    /// `AccountPending`. The mail is bounded as for
    /// sign-in (per client IP and per mailbox), and also per account: at most
    /// `AUTH_EMAIL_PER_HOUR` change challenges per hour, so a signed-in caller cannot mail
    /// arbitrary addresses, also while new accounts are `off`. While the account has a second
    /// factor, the caller needs a recent `aal2` session (`StepUpRequired`).
    pub async fn change(
        self: &Arc<Self>,
        principal: &Principal,
        email: &str,
        client: &ClientInfo,
    ) -> AuthResult<Delivery> {
        self.may_change(principal).await?;
        self.delivery(email, Kind::Change(principal.user_id), client)
    }

    /// Confirms the caller's new address with the `code` from its mail: the address becomes
    /// the account's verified email. `InvalidCode` as for sign-in; `EmailTaken` when another
    /// account verified the address meanwhile. The previous verified address, if any, gets a
    /// notice of the change ([`Purpose::Changed`]); a failure to send it is logged only.
    ///
    /// Confirming the address the account has already, on an account without a password, also
    /// confirms the person in this session: what the first second factor and every sign-in
    /// passkey need (ADR-015).
    pub async fn confirm(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        let slot = self.guard.admit(client)?;
        let key = ChallengeKey::Change(principal.user_id);
        let now = self.clock.now();
        let Some(challenge) = self.redeem(key, code, None).await? else {
            slot.keep();
            tracing::warn!(user_id = %principal.user_id, ip = ?client.ip(), "rsauth.email.code-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        let (mut user, previous) = self
            .emails
            .verify(&principal.caller(Role::User), &challenge.email, now)
            .await?;
        tracing::info!(user_id = %user.id, email = %challenge.email, "rsauth.email.verified");
        match previous {
            // The change ended the account's other access with it. The old address hears of
            // it first: nothing may come between the change and the notice.
            Some(previous) if previous != challenge.email => {
                self.notices
                    .changed(user.id, previous, &challenge.email)
                    .await;
                user.access_ended_at =
                    Some(stamp_access_end(&self.users, &self.clock, user.id).await);
            }
            // A mailed code at the account's address confirms the person, where there is no
            // password to ask for (ADR-015).
            // Where there is a password it is what confirms the person, not this code.
            Some(_) if !self.has_password(&user).await? => {
                self.sessions.vouch(principal).await?;
            }
            Some(_) => {}
            None => {}
        }
        Ok(user)
    }

    /// Removes the caller's own email address: it no longer signs in or recovers the account,
    /// its open codes and links are spent, the caller's other sessions, access tokens, and open
    /// second-step challenges end, and it gets a notice. Needs what [`EmailService::change`]
    /// needs. `LastSignIn` when nothing this server accepts would sign in to the account any more. Without
    /// an address it changes nothing.
    pub async fn remove(&self, principal: &Principal) -> AuthResult<User> {
        let user = self.may_change(principal).await?;
        if user.email.is_none() {
            return Ok(user);
        }
        let (mut user, removed) = self
            .emails
            .remove(
                &principal.caller(Role::User),
                self.clock.now(),
                &self.accepted,
            )
            .await?;
        tracing::info!(user_id = %user.id, "rsauth.email.removed");
        if let Some(removed) = removed {
            self.notices.removed(user.id, removed).await;
        }
        user.access_ended_at = Some(stamp_access_end(&self.users, &self.clock, user.id).await);
        Ok(user)
    }

    /// The checks of a change of the caller's address: an approved account, the password
    /// confirmed in this session (or, without a password, a recent sign-in), and the step-up
    /// check. Returns the account.
    async fn may_change(&self, principal: &Principal) -> AuthResult<User> {
        principal.require_sign_in()?;
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        let user = self
            .users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        let recent = if self.has_password(&user).await? {
            self.sessions.proven(principal).await?
        } else {
            // A Microsoft token has no session, and its sign-in time does not open this.
            principal.method != AuthMethod::Microsoft
                && principal.signed_in_within(self.recent, self.clock.now())
        };
        if !recent {
            tracing::info!(user_id = %principal.user_id, "rsauth.email.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        self.step.check(principal).await?;
        Ok(user)
    }

    /// First-run setup with email sign-in: when `setup_token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in by email.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        if principal.method != AuthMethod::Email {
            return Err(AuthError::forbidden(
                "Setup on this route needs an email sign-in.",
            ));
        }
        if !self.setup.accepts(setup_token) {
            return Err(AuthError::SetupRequired);
        }
        let user = self
            .emails
            .promote(principal.user_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %user.id, "rsauth.setup.claimed");
        Ok(user)
    }

    /// Deletes challenges that expired more than an hour ago (the per-address limit no longer
    /// counts them), and used captcha answers that expired; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        let challenges = self.emails.purge(self.clock.now() - WINDOW).await?;
        Ok(match &self.captcha {
            Some(captcha) => challenges + captcha.purge().await?,
            None => challenges,
        })
    }

    /// The hash a new code is stored as: HMAC-SHA256 of the code with the challenge's key,
    /// keyed by the current secret.
    fn code_hash(&self, key: &ChallengeKey, code: &str) -> TokenHash {
        self.keyed
            .hash(self.config.secret(), &code_message(key, code))
    }

    /// The hashes a presented code is compared as: under the current secret, then the previous
    /// one during a rotation.
    fn code_hashes(&self, key: &ChallengeKey, code: &str) -> Vec<TokenHash> {
        let message = code_message(key, code);
        self.config
            .secrets()
            .map(|secret| self.keyed.hash(secret, &message))
            .collect()
    }

    /// The hash a new link token is stored as, keyed by the current secret.
    fn token_hash(&self, token: &str) -> TokenHash {
        self.keyed.hash(self.config.secret(), &token_message(token))
    }

    /// The hashes a presented link token is looked up by, under each accepted secret.
    fn token_hashes(&self, token: &str) -> Vec<TokenHash> {
        let message = token_message(token);
        self.config
            .secrets()
            .map(|secret| self.keyed.hash(secret, &message))
            .collect()
    }

    #[cfg(not(feature = "password"))]
    /// Whether `user` has a password: never in a build without password sign-in.
    fn has_password(&self, _user: &User) -> std::future::Ready<AuthResult<bool>> {
        std::future::ready(Ok(false))
    }

    #[cfg(feature = "password")]
    /// Whether `user` has a password: an OPAQUE record, while password sign-in is enabled.
    /// Accounts that sign in only by email or through a provider have none, and password
    /// recovery leaves them alone.
    async fn has_password(&self, user: &User) -> AuthResult<bool> {
        let Some(records) = &self.records else {
            return Ok(false);
        };
        Ok(records
            .find(&user.username)
            .await?
            .is_some_and(|(found, record)| found.id == user.id && record.is_some()))
    }

    /// The session of a redeemed sign-in challenge, or the second step the account needs.
    async fn sign_in(&self, challenge: Challenge, client: &ClientInfo) -> AuthResult<SignIn> {
        let user = match self.users.find_by_email(&challenge.email).await? {
            Some(user) => user,
            None => self.provision(&challenge.email).await?,
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        if let Some(mfa) = &self.mfa
            && let Some(step) = mfa.screen(&user, Proved::Email(&challenge.email)).await?
        {
            return Ok(step);
        }
        let signed = self.sessions.start(user, AuthMethod::Email, client).await?;
        // A change or removal of the address ended the sessions there were before this one.
        let current = self.users.find_by_email(&challenge.email).await?;
        if current.is_none_or(|current| current.id != signed.user.id) {
            self.sessions.withdraw(&signed).await?;
            tracing::info!(user_id = %signed.user.id, "rsauth.email.superseded");
            return Err(AuthError::InvalidCode);
        }
        if let Some(mfa) = &self.mfa
            && mfa.withdraw_outdated(&signed).await?
        {
            return Err(AuthError::InvalidCode);
        }
        tracing::info!(user_id = %signed.user.id, ip = ?client.ip(), "rsauth.email.signed-in");
        Ok(SignIn::Session(Box::new(signed)))
    }
}

/// The work of a start that depends on the address: storing the challenge and mailing it.
/// Returned by [`EmailService::start`] and [`EmailService::change`] after the checks that
/// decide the answer; run [`Delivery::send`] after answering.
#[must_use = "a delivery does nothing until it is sent"]
pub struct Delivery {
    service: Arc<EmailService>,
    email: Email,
    kind: Kind,
    request: SessionToken,
    request_hash: TokenHash,
    /// The device token the client sent, not yet checked: that depends on the address.
    device: Option<String>,
    ip: Option<std::net::IpAddr>,
    /// Held until the delivery is sent or dropped.
    _slot: Slot,
}

name_only_debug!(Delivery);

/// One of the [`MAX_DELIVERIES`] delivery slots, given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(count: &Arc<AtomicUsize>) -> Option<Self> {
        // `fetch_add` then undo keeps to APIs stable on every supported toolchain.
        if count.fetch_add(1, Ordering::AcqRel) >= MAX_DELIVERIES {
            count.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(count.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Delivery {
    /// The handle of this request (`request`), which every start has, also when nothing is
    /// mailed. The client keeps it and sends it with the code. The code of an address change
    /// needs none.
    pub fn request(&self) -> &SessionToken {
        &self.request
    }

    /// How long the code (and link) will work, for the answer (`expiresInSecs`).
    pub fn lifetime(&self) -> SignedDuration {
        self.service.config.ttl()
    }

    /// Stores the challenge and mails it. Mails nothing when `AUTH_EMAIL_PER_HOUR`
    /// challenges for the address counted together with this one in the last hour (those of the
    /// same known device, or those of every other client), for a sign-in of an address without an
    /// account while new accounts are `off`, or of a disabled account; the challenge is stored
    /// all the same (except over the limit), so every address behaves alike. Failures are
    /// logged (`rsauth.email.delivery-failed`) and returned.
    pub async fn send(self) -> AuthResult<()> {
        let result = self.deliver().await;
        if let Err(error) = &result {
            tracing::warn!(error = %error, email = %self.email, "rsauth.email.delivery-failed");
        }
        result
    }

    /// What to store and whether to mail it: a change is always mailed; a sign-in only to an
    /// enabled account, or to an address without one while new accounts are allowed. A
    /// recovery is stored and mailed only for an enabled account with a password whose
    /// verified address this is; `None` (nothing stored, nothing mailed) otherwise.
    async fn plan(&self) -> AuthResult<Option<Plan>> {
        let service = &self.service;
        match self.kind {
            Kind::Change(user) => Ok(Some(Plan {
                purpose: Purpose::Change,
                key: ChallengeKey::Change(user),
                user: Some(user),
                mailed: true,
            })),
            Kind::SignIn => {
                let mailed = match service.users.find_by_email(&self.email).await? {
                    Some(user) => !user.is_disabled(),
                    None => service.config.new_accounts() != Signups::Off,
                };
                Ok(Some(Plan {
                    purpose: Purpose::SignIn,
                    key: ChallengeKey::SignIn(self.email.clone()),
                    user: None,
                    mailed,
                }))
            }
            #[cfg(feature = "password")]
            Kind::Recover => self.recovery().await,
        }
    }

    #[cfg(feature = "password")]
    /// The plan of a recovery: only for an enabled account with a password whose verified
    /// address this is.
    async fn recovery(&self) -> AuthResult<Option<Plan>> {
        let service = &self.service;
        let Some(user) = service.users.find_by_email(&self.email).await? else {
            return Ok(None);
        };
        if user.is_disabled() || !service.has_password(&user).await? {
            return Ok(None);
        }
        Ok(Some(Plan {
            purpose: Purpose::Recover,
            key: ChallengeKey::Recover(user.id),
            user: Some(user.id),
            mailed: true,
        }))
    }

    async fn deliver(&self) -> AuthResult<()> {
        let Some(plan) = self.plan().await? else {
            tracing::debug!(email = %self.email, "rsauth.recovery.not-mailed");
            return Ok(());
        };
        let Some((code, token)) = self.store(&plan).await? else {
            tracing::info!(email = %self.email, ip = ?self.ip, "rsauth.email.limited");
            return Ok(());
        };
        if !plan.mailed {
            tracing::debug!(email = %self.email, "rsauth.email.not-mailed");
            return Ok(());
        }
        self.mail(&plan, &code, &token).await
    }

    /// Mails the stored challenge of `plan`.
    async fn mail(&self, plan: &Plan, code: &str, token: &str) -> AuthResult<()> {
        let config = &self.service.config;
        let link = match plan.purpose {
            Purpose::SignIn => Some(config.link(token)),
            Purpose::Recover => config.recovery_link(token),
            _ => None,
        };
        let server = &self.service.address;
        let tag = code_tag(&self.service.tokens.hash(&format!("{server}\n{code}")));
        let to = self.email.clone();
        let mail = compose(config, server, to, plan.purpose, code, &tag, link);
        self.service.mailer.send(&mail).await?;
        tracing::info!(email = %self.email, purpose = %plan.purpose, ip = ?self.ip, "rsauth.email.sent");
        Ok(())
    }

    /// Stores the challenge of `plan`, with a fresh code and link token; returns both, or
    /// `None` when the address (or the account) is over its limit.
    async fn store(&self, plan: &Plan) -> AuthResult<Option<(String, String)>> {
        let service = &self.service;
        let config = &service.config;
        let now = service.clock.now();
        let (token, _) = service.tokens.issue();
        let token_hash = service.token_hash(token.expose());
        let (_, random) = service.tokens.issue();
        let code = code(&random);
        let challenge = Challenge {
            id: ChallengeId::generate(),
            email: self.email.clone(),
            purpose: plan.purpose,
            user_id: plan.user,
            code_hash: service.code_hash(&plan.key, &code),
            token_hash,
            request_hash: self.request_hash,
            device: self
                .device
                .as_deref()
                .and_then(|token| service.known_device(token, &self.email)),
            attempts: 0,
            created_at: now,
            expires_at: now + config.ttl(),
            consumed_at: None,
        };
        let stored = service
            .emails
            .issue(&challenge, now - WINDOW, config.per_hour())
            .await?;
        Ok(stored.then(|| (code, token.expose().to_owned())))
    }
}

/// What a delivery stores and whether it mails it.
struct Plan {
    purpose: Purpose,
    key: ChallengeKey,
    /// The account of a change or a recovery; `None` for sign-in.
    user: Option<UserId>,
    mailed: bool,
}

/// What a code's keyed hash covers: a label, the challenge's key, and the code. The labels keep
/// code and token hashes apart under one secret.
fn code_message(key: &ChallengeKey, code: &str) -> String {
    format!("rsauth.email.code:{}:{code}", key.salt())
}

/// What a link token's keyed hash covers.
fn token_message(token: &str) -> String {
    format!("rsauth.email.token:{token}")
}

/// Whether `token` can be an issued token: base64url, 1 to 128 characters.
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_CHARS
        && token
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || char == '-' || char == '_')
}

#[cfg(test)]
mod tests;
