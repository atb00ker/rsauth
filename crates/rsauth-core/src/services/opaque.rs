//! `OpaqueService`: password sign-in with OPAQUE (RFC 9807, ADR-011), so the server never sees
//! the password: not at registration, sign-in, or a password change. Every operation is two
//! round trips: a `*_start` call answers the client's first protocol message and keeps the
//! server's state under a random token, and the matching `*_finish` call takes that state
//! (once, within a minute) with the client's last message.
//!
//! Built by `AuthService::new` only while `password` is enabled: OPAQUE is the only password
//! protocol. Sign-ins use the brute-force protection of [`LoginGuard`] and issue sessions with
//! the method `password`, and answer a [`SignIn`] outcome, so a second factor still follows.
//!
//! The starts of registration ([`OpaqueService::register_start`]) and of an enrollment
//! ([`OpaqueService::enroll_start`]) have no rate limit of their own here: each stores a state
//! (deleted by `AuthService::purge` once it expires), so applications that call them without
//! the axum router (whose public routes are rate limited per client IP) must limit them
//! themselves, for example with [`crate::RateLimiter`].
//!
//! During a rotation of the server setup (ADR-017), `AUTH_OPAQUE_KEY_PREVIOUS` answers the
//! records made under it. A sign-in that proves such a record hands the client a rekey token
//! ([`OpaqueSignIn::rekey`]), with which the signed-in client registers the same password under
//! the current setup ([`OpaqueService::rekey_start`], [`OpaqueService::rekey_finish`]).

use std::net::IpAddr;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use crate::config::AuthConfig;
use crate::entities::{
    Ended, Lockout, NewRecord, NewUser, OpaquePurpose, OpaqueRecord, OpaqueState, Principal,
    RegisterPolicy, Subject, User,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{OpaqueRepository, OpaqueServer, Ports};
use crate::services::guard::{LoginGuard, Slot, name};
use crate::services::inputs::{
    AccessLeft, OpaqueChange, OpaqueSignIn, OpaqueStep, SignIn, SignedIn,
};
use crate::services::mfa::{MfaService, Proved};
use crate::services::notices::{FactorChange, Notices};
use crate::services::opaque_setups::Setups;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::shared::{content_needs_key, seconds_until, server_bound, stamp_access_end};
use crate::services::stepup::StepUp;
use crate::values::{
    AuthMethod, ClientInfo, DisplayName, Role, SessionToken, TokenHash, UserId, Username, base64,
};

/// How long the server keeps its half of a protocol run. The client stretches the password
/// (Argon2id) between the two round trips, which takes seconds at most.
const STATE_TTL_SECS: i64 = 60;

/// The prefix of the credential identifier of a fake record: a username without an OPAQUE
/// record gets an answer keyed by its name, the same every time, like a real record's.
const UNKNOWN: &[u8] = b"rsauth/opaque/unknown/";

/// Password sign-in over OPAQUE (ADR-011): registration, sign-in, password changes, and
/// enrollments, each in two round trips. The server never sees a password.
pub struct OpaqueService {
    ports: Ports,
    records: Arc<dyn OpaqueRepository>,
    server: Arc<dyn OpaqueServer>,
    /// The OPAQUE server setups (`AUTH_OPAQUE_KEY`, and `AUTH_OPAQUE_KEY_PREVIOUS` during a
    /// rotation) with their public keys, which the records made under them carry.
    setups: Setups,
    config: AuthConfig,
    /// The brute-force protection of password sign-in.
    guard: Arc<LoginGuard>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    sessions: Arc<SessionService>,
    /// The second step of sign-in, while `AUTH_MFA` is on.
    mfa: Option<Arc<MfaService>>,
    /// The step-up check of password changes.
    step: StepUp,
    /// The mails that tell the account's address about removed passkeys.
    notices: Notices,
}

name_only_debug!(OpaqueService);

impl OpaqueService {
    /// Prepares OPAQUE: needs [`Ports::opaque_records`], [`Ports::opaque`], and a setup the
    /// port can read; a previous setup must be readable too and have another server key.
    pub(crate) fn new(
        ports: Ports,
        config: AuthConfig,
        guard: Arc<LoginGuard>,
        setup: Arc<Setup>,
        sessions: Arc<SessionService>,
        mfa: Option<Arc<MfaService>>,
    ) -> AuthResult<Self> {
        let (Some(records), Some(server)) = (ports.opaque_records.clone(), ports.opaque.clone())
        else {
            return Err(AuthError::internal(
                "rsauth.opaque.ports-missing",
                "OPAQUE needs Ports::opaque_records and Ports::opaque",
            ));
        };
        let Some(setups) = Setups::load(server.as_ref(), &config)? else {
            return Err(AuthError::internal(
                "rsauth.opaque.setup-missing",
                "OPAQUE needs AUTH_OPAQUE_KEY",
            ));
        };
        let step = StepUp::new(&ports, &config);
        let notices = Notices::new(&ports, &config);
        Ok(Self {
            notices,
            ports,
            records,
            server,
            setups,
            config,
            guard,
            setup,
            sessions,
            mfa,
            step,
        })
    }

    /// The server's public key (base64url): clients may pin it, since the protocol returns the
    /// key the record was made with.
    pub fn server_key(&self) -> &str {
        self.setups.current().key()
    }

    /// The public key (base64url) of the previous setup (`AUTH_OPAQUE_KEY_PREVIOUS`) during a
    /// rotation: records that carry it still sign in, and their clients are asked to register
    /// again (ADR-017).
    pub fn previous_key(&self) -> Option<&str> {
        self.setups
            .previous()
            .map(crate::services::opaque_setups::Keyed::key)
    }

    /// The protocol version and cipher suite of new records.
    pub fn suite(&self) -> &'static str {
        self.server.suite()
    }

    /// Counts a password check of `subject` before it is answered: against the client IP (`slot`),
    /// the lockout, and the limit of wrong passwords in a row. The answer alone tests a password,
    /// so every start that answers with an account's record comes through here and heeds
    /// [`Attempt::exhausted`]. The line it logs is the only one of a client that sees the wrong
    /// password for itself and stops. `NotFound` for an account that was deleted meanwhile.
    async fn attempt(
        &self,
        slot: Slot<'_>,
        subject: &Subject,
        client: &ClientInfo,
    ) -> AuthResult<Attempt> {
        let seen = match self.guard.begin(subject).await {
            Err(error @ AuthError::NotFound { .. }) => {
                slot.keep();
                return Err(error);
            }
            other => other?,
        };
        tracing::info!(
            user_id = name(subject),
            ip = ?client.ip(),
            count = seen.failed_count,
            "rsauth.login.started"
        );
        let ip = slot.defer();
        let locked_until = self.guard.hold(client, subject, seen).await?;
        let exhausted = matches!(subject, Subject::User(_)) && seen.streak > Lockout::LIMIT;
        if exhausted {
            tracing::warn!(
                user_id = name(subject),
                ip = ?client.ip(),
                "rsauth.login.password-exhausted"
            );
        }
        Ok(Attempt {
            failures: seen.failed_count,
            locked_until,
            ip,
            exhausted,
        })
    }

    /// Starts a sign-in with the client's credential request. Every username gets an answer of
    /// the same shape and cost: one without an account or an OPAQUE record gets a fake record
    /// no password opens. The attempt counts as a failure of the account (or username) and the
    /// client IP from here on, because the client can test its password guess against the
    /// answer alone; [`OpaqueService::login_finish`] gives it back when it proves the password.
    /// The reservation that fills the failure window locks the account at once, and its own
    /// correct finish lifts that lock. A locked account fails with `AccountLocked` here. A record
    /// made under the previous setup is answered with that setup, which costs the same and
    /// looks the same as an answer under the current one.
    pub async fn login_start(
        &self,
        username: &str,
        request: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<OpaqueStep> {
        let slot = self.guard.admit(client)?;
        let Ok(username) = Username::new(username) else {
            // No account can have an invalid username: not tracked by name.
            slot.keep();
            return Err(AuthError::InvalidCredentials);
        };
        let found = self.records.find(&username).await?;
        let owner = found
            .as_ref()
            .and_then(|(user, record)| Some((user.id, record.as_ref()?)));
        let device = self.device(owner, client).await?;
        let subject = match &found {
            Some((user, _)) => account(user.id, device),
            None => Subject::Name(username.clone()),
        };
        let attempt = match self.attempt(slot, &subject, client).await {
            Err(AuthError::NotFound { .. }) => return Err(AuthError::InvalidCredentials),
            other => other?,
        };
        let user_id = found.as_ref().map(|(user, _)| user.id);
        let stored = found
            .as_ref()
            .and_then(|(_, record)| record.as_ref())
            .and_then(|record| Some((record, self.setups.find(record)?)));
        let (identifier, keyed) = match stored {
            Some((record, keyed)) => (record.identifier.clone(), keyed),
            None => (unknown(&username), self.setups.current()),
        };
        // Past the limit a new device gets an answer that no password opens, made with the OPRF key
        // of the account's own record.
        let record = stored
            .filter(|_| !attempt.exhausted)
            .map(|(record, _)| record);
        let Some((state, response)) = self.server.start(
            keyed.bytes(),
            record.map(|record| record.record.as_slice()),
            request,
            &identifier,
        )?
        else {
            return Err(malformed("credentialRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Login);
        draft.user_id = user_id;
        draft.username = Some(username);
        draft.identifier = record.map(|record| record.identifier.clone());
        draft.state = Some(state);
        draft.failures = attempt.failures;
        draft.locked_until = attempt.locked_until;
        draft.ip = attempt.ip;
        draft.device = device;
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: None,
        })
    }

    /// Finishes a sign-in with the token [`OpaqueService::login_start`] returned and the
    /// client's credential finalization. A wrong password, an unknown username, an expired or
    /// used token, and a record replaced meanwhile all fail with `InvalidCredentials` (or
    /// `AccountLocked` when this attempt locked the account); a disabled account fails with
    /// `Forbidden` only after the correct password. While `AUTH_MFA` is on, an account that
    /// needs a second step gets its challenge instead of a session, unless its record was
    /// replaced (a password change or reset) since the start. A second factor added before the
    /// session was stored withdraws it (`InvalidCredentials`), and the next sign-in asks for it. The challenge is bound to the
    /// record this attempt proved, so a change that lands later voids it too. A record made under the
    /// previous setup also gets a rekey token ([`OpaqueSignIn::rekey`]), with the session or
    /// the challenge.
    pub async fn login_finish(
        &self,
        login: &str,
        finalization: &[u8],
        server_proof: &str,
        client: &ClientInfo,
    ) -> AuthResult<OpaqueSignIn> {
        let (user, state) = self
            .prove_login(login, finalization, server_proof, client)
            .await?;
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let device = self.remember(user.id, &state).await?;
        if let Some(mfa) = &self.mfa {
            let Some(record) = self.proved(&user, state.identifier.as_deref()).await? else {
                tracing::info!(user_id = %user.id, "rsauth.login.superseded");
                return Err(AuthError::InvalidCredentials);
            };
            if let Some(step) = mfa
                .screen(&user, Proved::Password(&record.identifier))
                .await?
            {
                let rekey = self.offer(&user, &record, &state).await?;
                return Ok(OpaqueSignIn {
                    outcome: step,
                    rekey,
                    device,
                });
            }
        }
        let signed = self
            .sessions
            .start(user, AuthMethod::Password, client)
            .await?;
        let record = self.confirm(&signed, state.identifier.as_deref()).await?;
        if let Some(mfa) = &self.mfa
            && mfa.withdraw_outdated(&signed).await?
        {
            return Err(AuthError::InvalidCredentials);
        }
        let rekey = match self.offer(&signed.user, &record, &state).await {
            Ok(rekey) => rekey,
            Err(error) => {
                // No session without the answer that carries it.
                self.sessions.withdraw(&signed).await?;
                return Err(error);
            }
        };
        tracing::info!(
            user_id = %signed.user.id,
            ip = ?client.ip(),
            protocol = "opaque",
            "rsauth.login.succeeded"
        );
        Ok(OpaqueSignIn {
            outcome: SignIn::Session(Box::new(signed)),
            rekey,
            device,
        })
    }

    /// Whether `finalization` proves the password of the run `state` holds, and `server_proof`
    /// that the client made it for this server: the base64url SHA-256 of `AUTH_PUBLIC_URL`, a
    /// line feed, and the base64url session key (ADR-027). A relaying server does not learn the
    /// session key, so it cannot make the proof for this one.
    fn proves(&self, state: &OpaqueState, finalization: &[u8], server_proof: &str) -> bool {
        let Some(key) = state
            .state
            .as_deref()
            .and_then(|server| self.server.finish(server, finalization))
        else {
            return false;
        };
        let expected = server_bound(
            self.ports.tokens.as_ref(),
            self.config.public_url(),
            &base64::encode(&key),
        );
        let proven = base64::decode(server_proof)
            .and_then(|proof| TokenHash::try_from(proof.as_slice()).ok())
            .is_some_and(|proof| proof.matches(&expected));
        if !proven {
            tracing::warn!("rsauth.opaque.server-mismatch");
        }
        proven
    }

    /// Finishes the OPAQUE run a [`OpaqueService::login_start`] began: the account and the state
    /// of a proven password, with the attempt's failure count given back.
    /// `InvalidCredentials` or `AccountLocked` otherwise.
    async fn prove_login(
        &self,
        login: &str,
        finalization: &[u8],
        server_proof: &str,
        client: &ClientInfo,
    ) -> AuthResult<(User, OpaqueState)> {
        let now = self.ports.clock.now();
        let hash = self.ports.tokens.hash(login);
        let Some(state) = self.records.take(&hash, OpaquePurpose::Login, now).await? else {
            return Err(AuthError::InvalidCredentials);
        };
        let subject = subject(&state)?;
        let proven = self.proves(&state, finalization, server_proof);
        let user = match (proven, state.user_id) {
            (true, Some(id)) => self.ports.users.get(id).await?,
            _ => None,
        };
        let Some(mut user) = user else {
            self.guard.failed(client, &subject, state.failures);
            return Err(refusal(&state, now, AuthError::InvalidCredentials));
        };
        match self.lift(&subject, &state).await {
            Err(AuthError::NotFound { .. }) => return Err(AuthError::InvalidCredentials),
            other => other?,
        }
        if let Subject::Device(id, _) = &subject {
            self.ports.users.forgive(*id).await?;
        }
        if let Subject::User(_) = subject {
            // The failures were cleared: the account read before says otherwise.
            user.lockout = Lockout::default();
        }
        self.guard.forgive(state.ip);
        Ok((user, state))
    }

    /// Confirms the password of a signed-in person, before what a session alone may not do: a
    /// change or removal of the email address (ADR-006), the first second factor of the account,
    /// and every sign-in passkey (ADR-015). The client runs
    /// [`OpaqueService::login_start`] with the caller's username and finishes here instead of
    /// signing in; the confirmation counts in the caller's session for
    /// `AUTH_RECENT_SIGNIN_MINUTES`. A wrong password counts toward the lockout as at sign-in
    /// and fails as a validation error on `password`, so clients do not take it for an expired
    /// session.
    pub async fn confirm_finish(
        &self,
        principal: &Principal,
        login: &str,
        finalization: &[u8],
        server_proof: &str,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        let proof = self.prove_login(login, finalization, server_proof, client);
        let (user, state) = match proof.await {
            Err(AuthError::InvalidCredentials) => return Err(wrong_password()),
            other => other?,
        };
        if user.id != principal.user_id
            || self
                .proved(&user, state.identifier.as_deref())
                .await?
                .is_none()
        {
            return Err(wrong_password());
        }
        self.sessions.vouch(principal).await
    }

    /// Starts the move of the caller's record to the current setup (ADR-017), with the rekey
    /// token its sign-in under the previous setup answered ([`OpaqueSignIn::rekey`]) and the
    /// client's registration request for the same password. The token is spent here and works
    /// only for the account that signed in, from a password session created by that sign-in
    /// (or after it), within `AUTH_RECENT_SIGNIN_MINUTES`; otherwise this fails with a
    /// validation error on `rekey`, and the client signs in again. While the account has a
    /// second factor, the caller needs a recent `aal2` session (`StepUpRequired`), which the
    /// second step of that sign-in gives. Nothing counts toward the lockout: the sign-in proved
    /// the password. The answer's token goes to [`OpaqueService::rekey_finish`]; only that
    /// token does, the rekey token itself does not.
    pub async fn rekey_start(
        &self,
        principal: &Principal,
        rekey: &str,
        request: &[u8],
    ) -> AuthResult<OpaqueStep> {
        principal.require_sign_in()?;
        self.step.check(principal).await?;
        let grant = self
            .take(rekey, OpaquePurpose::RekeyGrant, Some(principal.user_id))
            .await?
            .ok_or_else(|| expired("rekey"))?;
        let (Some(identifier), Some(proved)) = (grant.identifier, grant.proved) else {
            return Err(broken());
        };
        if !bound(principal, grant.created_at) {
            return Err(expired("rekey"));
        }
        let Some((user, record)) = self.caller(principal).await? else {
            return Err(AuthError::Unauthorized);
        };
        let Some(record) = record.filter(|record| self.setups.outdated(record)) else {
            return Err(AuthError::validation(
                "rekey",
                "This password already uses the current server setup.",
            ));
        };
        if record.identifier != proved {
            return Err(changed());
        }
        let Some(response) =
            self.server
                .register(self.setups.current().bytes(), request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Rekey);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username);
        draft.identifier = Some(identifier);
        draft.proved = Some(proved);
        // Dated like the grant, so the finish checks the same sign-in.
        draft.created_at = grant.created_at;
        draft.expires_at = draft.expires_at.min(grant.expires_at);
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: None,
        })
    }

    /// Finishes the move with the token [`OpaqueService::rekey_start`] answered (a rekey token
    /// from a sign-in is refused here): the client's registration record (made with the same
    /// password) replaces the record the sign-in proved, which keeps the account's sessions,
    /// second factors, and pending enrollments. The caller must still hold a password session
    /// from that sign-in (or a later one). When the record changed meanwhile (a password
    /// change, a reset, or another device's move), nothing is stored and this fails with a
    /// validation error on `rekey`. The new record gives the client a new export key: a vault
    /// password slot must be wrapped again with it (ADR-016, ADR-017).
    pub async fn rekey_finish(
        &self,
        principal: &Principal,
        rekey: &str,
        upload: &[u8],
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        self.step.check(principal).await?;
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let state = self
            .take(rekey, OpaquePurpose::Rekey, Some(principal.user_id))
            .await?
            .ok_or_else(|| expired("rekey"))?;
        let (Some(identifier), Some(proved)) = (state.identifier, state.proved) else {
            return Err(broken());
        };
        if !bound(principal, state.created_at) {
            return Err(expired("rekey"));
        }
        let moved = match self.setups.previous() {
            Some(previous) => self
                .records
                .rekey(
                    &principal.caller(Role::User),
                    previous.key(),
                    &proved,
                    self.new_record(identifier, record),
                )
                .await
                .map_err(stale)?,
            None => false,
        };
        if !moved {
            return Err(changed());
        }
        tracing::info!(
            user_id = %principal.user_id,
            session_id = principal.session_id.map(tracing::field::display),
            protocol = "opaque",
            "rsauth.password.rekeyed"
        );
        Ok(())
    }

    /// Starts the registration of a new account with the client's registration request. The
    /// record to come gets a fresh random credential identifier, so the answer reveals nothing
    /// about any other account and cannot be prepared ahead of a registration. Fails early with
    /// `RegistrationClosed` while registration is closed and setup is done; the username is
    /// checked for its form only (whether it is taken shows at the finish).
    pub async fn register_start(&self, username: &str, request: &[u8]) -> AuthResult<OpaqueStep> {
        let username = Username::new(username)?;
        if !self.config.registration().allowed() && self.ports.users.administrators().await? > 0 {
            return Err(AuthError::RegistrationClosed);
        }
        let identifier = self.identifier();
        let Some(response) =
            self.server
                .register(self.setups.current().bytes(), request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Register);
        draft.username = Some(username);
        draft.identifier = Some(identifier);
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: None,
        })
    }

    /// Creates the account with the client's registration record and signs it in. While no
    /// active administrator exists (first-run setup), `setup_token` must match and the account
    /// becomes an administrator; afterwards registration must be open and creates plain users.
    /// The repository makes the final decision inside its lock.
    pub async fn register_finish(
        &self,
        registration: &str,
        display_name: &str,
        setup_token: Option<&str>,
        upload: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let display_name = DisplayName::new(display_name)?;
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let policy = RegisterPolicy {
            registration: self.config.registration(),
            setup_token_ok: self.setup.accepts(setup_token),
        };
        // Fail before the state is spent; the repository checks again under its lock.
        policy.decide(self.ports.users.administrators().await?)?;
        let state = self
            .take(registration, OpaquePurpose::Register, None)
            .await?
            .ok_or_else(|| expired("registration"))?;
        let (Some(username), Some(identifier)) = (state.username, state.identifier) else {
            return Err(broken());
        };
        let now = self.ports.clock.now();
        let user = self
            .records
            .sign_up(
                NewUser {
                    id: UserId::generate(),
                    username,
                    display_name,
                    role: Role::User,
                    created_at: now,
                },
                self.new_record(identifier, record),
                policy,
            )
            .await?;
        tracing::info!(
            user_id = %user.id,
            role = %user.role,
            protocol = "opaque",
            "rsauth.user.registered"
        );
        self.sessions
            .start(user, AuthMethod::Password, client)
            .await
    }

    /// Starts a password change of the caller: a sign-in with the current password (its
    /// credential request) and the registration of the new one (its registration request) in
    /// one round trip. The current password counts toward the lockout as at sign-in. While the
    /// account has a second factor, the caller needs a recent `aal2` session
    /// (`StepUpRequired`). An account without a usable OPAQUE record (an invited account that
    /// has not enrolled yet, or a record of another suite or of a setup this server no longer
    /// has) fails at once with a validation error on `current`, before anything counts: the
    /// caller is signed in, so this reveals nothing. So does an account past the limit of wrong
    /// passwords in a row ([`Lockout::LIMIT`]) from a device that it does not know. A record under the previous setup is proven
    /// with that setup, and the new one is made under the current setup.
    pub async fn change_start(
        &self,
        principal: &Principal,
        credential_request: &[u8],
        registration_request: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<OpaqueChange> {
        principal.require_sign_in()?;
        self.step.check(principal).await?;
        let Some((user, record)) = self.caller(principal).await? else {
            return Err(AuthError::Unauthorized);
        };
        let Some((record, keyed)) = record.and_then(|record| {
            let keyed = self.setups.find(&record)?;
            Some((record, keyed))
        }) else {
            return Err(AuthError::validation(
                "current",
                "This account has no OPAQUE password to change.",
            ));
        };
        let slot = self.guard.admit(client)?;
        let device = self.device(Some((user.id, &record)), client).await?;
        let subject = account(user.id, device);
        let attempt = self.attempt(slot, &subject, client).await.map_err(stale)?;
        if attempt.exhausted {
            self.guard.forgive(attempt.ip);
            return Err(AuthError::validation(
                "current",
                "Too many wrong passwords in a row. Change the password on a device you have signed in with before, or reset it.",
            ));
        }
        let Some((state, credential_response)) = self.server.start(
            keyed.bytes(),
            Some(record.record.as_slice()),
            credential_request,
            &record.identifier,
        )?
        else {
            return Err(malformed("credentialRequest"));
        };
        let identifier = self.identifier();
        let Some(registration_response) = self.server.register(
            self.setups.current().bytes(),
            registration_request,
            &identifier,
        )?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Change);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username);
        draft.identifier = Some(identifier);
        draft.proved = Some(record.identifier.clone());
        draft.state = Some(state);
        draft.failures = attempt.failures;
        draft.locked_until = attempt.locked_until;
        draft.ip = attempt.ip;
        draft.device = device;
        self.records.start(&draft).await?;
        Ok(OpaqueChange {
            token,
            credential_response,
            registration_response,
            expires_at: draft.expires_at,
        })
    }

    /// Finishes a password change: the credential finalization must prove the current
    /// password (a wrong one fails as a validation error on `current`, so clients do not take
    /// it for an expired session), then the new record replaces the old one, and
    /// the caller's other sessions, access tokens, open second-step challenges, and sign-in
    /// passkeys end, in one transaction. The other devices are forgotten too; the one the start
    /// named stays known. Answers what ended ([`AccessLeft`]).
    pub async fn change_finish(
        &self,
        principal: &Principal,
        change: &str,
        finalization: &[u8],
        server_proof: &str,
        upload: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<AccessLeft> {
        principal.require_sign_in()?;
        self.step.check(principal).await?;
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let state = self
            .take(change, OpaquePurpose::Change, Some(principal.user_id))
            .await?
            .ok_or_else(|| expired("change"))?;
        let subject = account(principal.user_id, state.device);
        let now = self.ports.clock.now();
        if !self.proves(&state, finalization, server_proof) {
            self.guard.failed(client, &subject, state.failures);
            return Err(refusal(
                &state,
                now,
                AuthError::validation("current", "Current password is incorrect."),
            ));
        }
        self.lift(&subject, &state).await.map_err(stale)?;
        self.guard.forgive(state.ip);
        let (Some(identifier), Some(proved)) = (state.identifier, state.proved) else {
            return Err(broken());
        };
        let ended = self
            .records
            .save(
                &principal.caller(Role::User),
                &proved,
                self.new_record(identifier, record),
                state.device.as_ref(),
            )
            .await
            .map_err(stale)?
            .ok_or_else(|| {
                AuthError::validation("current", "The password changed meanwhile. Start again.")
            })?;
        stamp_access_end(&self.ports.users, &self.ports.clock, principal.user_id).await;
        tracing::info!(
            user_id = %principal.user_id,
            session_id = principal.session_id.map(tracing::field::display),
            ip = ?client.ip(),
            revoked = ended.sessions,
            passkeys = ended.passkeys,
            protocol = "opaque",
            "rsauth.password.changed"
        );
        Ok(self.left(principal.user_id, ended).await)
    }

    /// Starts an enrollment: the first OPAQUE password of an account an administrator invited
    /// or reset ([`crate::AdminService::invite`], [`crate::AdminService::enroll`]), with the
    /// enrollment token the administrator handed out and the client's registration request.
    /// The token is checked, not spent: it stays usable until a finish stores a record with
    /// it, so a client that loses the second round trip can start again. An unknown, expired,
    /// spent, or replaced token fails with a validation error on `enrollment`. The answer names
    /// the account's username.
    pub async fn enroll_start(&self, enrollment: &str, request: &[u8]) -> AuthResult<OpaqueStep> {
        let now = self.ports.clock.now();
        let hash = self.ports.tokens.hash(enrollment);
        let Some((user, offer)) = self.records.enrollment(&hash, now).await? else {
            return Err(expired_enrollment());
        };
        let identifier = self.identifier();
        let Some(response) =
            self.server
                .register(self.setups.current().bytes(), request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Enroll);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username.clone());
        draft.identifier = Some(identifier);
        draft.enrollment = Some(hash);
        draft.expires_at = draft.expires_at.min(offer.expires_at);
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: Some(user.username),
        })
    }

    /// Finishes an enrollment: spends the enrollment token and stores the record in one
    /// transaction. Fails with a validation error on
    /// `registration` for an unknown, expired, or used state, and on `enrollment` when the
    /// token was spent, expired, or replaced by a newer one meanwhile. Revokes the account's
    /// sessions, access tokens, open second-step challenges, and sign-in passkeys, and answers
    /// what ended ([`AccessLeft`]). No session: the person signs in with the new password next,
    /// so a second factor still applies.
    pub async fn enroll_finish(&self, registration: &str, upload: &[u8]) -> AuthResult<AccessLeft> {
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let state = self
            .take(registration, OpaquePurpose::Enroll, None)
            .await?
            .ok_or_else(|| expired("registration"))?;
        let (Some(user), Some(identifier), Some(enrollment)) =
            (state.user_id, state.identifier, state.enrollment)
        else {
            return Err(broken());
        };
        // A recovery keeps the old password until now, so whoever knew it may have signed in
        // since the reset: the same transaction ends the account's access.
        let ended = self
            .records
            .enroll(user, &enrollment, self.new_record(identifier, record))
            .await?
            .ok_or_else(expired_enrollment)?;
        stamp_access_end(&self.ports.users, &self.ports.clock, user).await;
        tracing::info!(user_id = %user, revoked = ended.sessions,
            passkeys = ended.passkeys, protocol = "opaque", "rsauth.password.enrolled");
        Ok(self.left(user, ended).await)
    }

    /// Deletes server states of protocol runs and enrollments that expired, and the sign-in
    /// failures of usernames without an account and of devices that no longer count
    /// ([`crate::Lockout::is_stale`]); returns how many rows in all.
    pub async fn purge(&self) -> AuthResult<u64> {
        let now = self.ports.clock.now();
        let states = self.records.purge(now).await?;
        let names = self
            .ports
            .users
            .prune(now - self.config.failure_window(), now)
            .await?;
        Ok(states + names)
    }

    /// What a new password ended, told to the account's address too.
    async fn left(&self, user: UserId, ended: Ended) -> AccessLeft {
        if ended.passkeys > 0 {
            self.notices
                .factors(user, FactorChange::PasskeysEnded)
                .await;
        }
        // The change stands: a failed read leaves the address out rather than failing it.
        let account = self.ports.users.get(user).await.unwrap_or_else(|error| {
            tracing::warn!(user_id = %user, error = %error, "rsauth.access.address-read.failed");
            None
        });
        AccessLeft {
            passkeys_ended: ended.passkeys,
            sign_in_email: account.and_then(|account| self.notices.sign_in_email(&account)),
            content_needs_key: content_needs_key(&self.ports.vault, user).await,
        }
    }

    /// The caller's account and OPAQUE record; `None` when the session is stale.
    async fn caller(
        &self,
        principal: &Principal,
    ) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        Ok(self
            .records
            .find(&principal.username)
            .await?
            .filter(|(user, _)| user.id == principal.user_id))
    }

    /// Takes the state under `token` for `purpose`, when it belongs to `user` (if given).
    async fn take(
        &self,
        token: &str,
        purpose: OpaquePurpose,
        user: Option<UserId>,
    ) -> AuthResult<Option<OpaqueState>> {
        let hash = self.ports.tokens.hash(token);
        let state = self
            .records
            .take(&hash, purpose, self.ports.clock.now())
            .await?;
        Ok(state.filter(|state| user.is_none() || state.user_id == user))
    }

    /// Clears the failures after a proven password: lifts the lock this attempt's reservation
    /// set, or clears the count unless a concurrent attempt locked the account (that lock
    /// wins).
    async fn lift(&self, subject: &Subject, state: &OpaqueState) -> AuthResult<()> {
        match state.locked_until {
            Some(until) => self.guard.succeed_at(subject, until).await,
            None => self.guard.succeed(subject).await,
        }
    }

    /// The hash of the device token `client` sent, when `owner` (an account with its record)
    /// remembers it for the password it has now. A token is looked up without an owner too, so
    /// the time of the answer does not reveal whether the account exists.
    async fn device(
        &self,
        owner: Option<(UserId, &OpaqueRecord)>,
        client: &ClientInfo,
    ) -> AuthResult<Option<TokenHash>> {
        let Some(token) = client.device() else {
            return Ok(None);
        };
        let hash = self.ports.tokens.hash(token);
        let known = self.records.device(&hash).await?;
        Ok(known
            .zip(owner)
            .filter(|((id, identifier), (user, record))| {
                id == user && *identifier == record.identifier
            })
            .map(|_| hash))
    }

    /// Remembers the device of a sign-in that proved the password; answers the token of one
    /// that had none.
    async fn remember(
        &self,
        user: UserId,
        state: &OpaqueState,
    ) -> AuthResult<Option<SessionToken>> {
        let Some(identifier) = state.identifier.as_deref() else {
            return Ok(None);
        };
        let (token, hash) = if let Some(hash) = state.device {
            (None, hash)
        } else {
            let (token, hash) = self.ports.tokens.issue();
            (Some(token), hash)
        };
        let now = self.ports.clock.now();
        self.records.remember(user, &hash, identifier, now).await?;
        Ok(token)
    }

    /// The record a new session's sign-in proved; withdraws the session when that record was
    /// replaced while the sign-in ran (a password change or reset revoked the account's
    /// sessions before this one existed).
    async fn confirm(
        &self,
        signed: &SignedIn,
        identifier: Option<&[u8]>,
    ) -> AuthResult<OpaqueRecord> {
        if let Some(record) = self.proved(&signed.user, identifier).await? {
            return Ok(record);
        }
        self.sessions.withdraw(signed).await?;
        tracing::info!(
            user_id = %signed.user.id,
            session_id = %signed.session.id,
            "rsauth.login.superseded"
        );
        Err(AuthError::InvalidCredentials)
    }

    /// The record whose credential `identifier` the sign-in proved, while `user` still has it.
    async fn proved(
        &self,
        user: &User,
        identifier: Option<&[u8]>,
    ) -> AuthResult<Option<OpaqueRecord>> {
        let current = self.records.find(&user.username).await?;
        Ok(current
            .filter(|(found, _)| found.id == user.id)
            .and_then(|(_, record)| record)
            .filter(|record| Some(record.identifier.as_slice()) == identifier))
    }

    /// A rekey token for `user` when the sign-in `login` proved a record made under the previous
    /// setup (ADR-017): a grant stored with the proved record's credential identifier and a
    /// fresh one for the record to come, dated at the sign-in's start (so only sessions created
    /// since qualify), and valid for the recent sign-in window, which leaves time for a second
    /// step.
    async fn offer(
        &self,
        user: &User,
        record: &OpaqueRecord,
        login: &OpaqueState,
    ) -> AuthResult<Option<SessionToken>> {
        if !self.setups.outdated(record) {
            return Ok(None);
        }
        let (token, mut draft) = self.draft(OpaquePurpose::RekeyGrant);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username.clone());
        draft.identifier = Some(self.identifier());
        draft.proved = Some(record.identifier.clone());
        draft.created_at = login.created_at;
        draft.expires_at = self.ports.clock.now() + self.config.recent_sign_in();
        self.records.start(&draft).await?;
        tracing::info!(user_id = %user.id, "rsauth.opaque.rekey-offered");
        Ok(Some(token))
    }

    /// A new state for `purpose` with its token, expiring in a minute.
    fn draft(&self, purpose: OpaquePurpose) -> (SessionToken, OpaqueState) {
        let now = self.ports.clock.now();
        let (token, token_hash) = self.ports.tokens.issue();
        let state = OpaqueState {
            token_hash,
            purpose,
            user_id: None,
            username: None,
            identifier: None,
            proved: None,
            state: None,
            failures: 0,
            locked_until: None,
            enrollment: None,
            ip: None,
            device: None,
            created_at: now,
            expires_at: now + SignedDuration::from_secs(STATE_TTL_SECS),
        };
        (token, state)
    }

    /// A fresh random credential identifier for a new record (256 bits).
    fn identifier(&self) -> Vec<u8> {
        let (token, _) = self.ports.tokens.issue();
        token.expose().as_bytes().to_vec()
    }

    fn new_record(&self, identifier: Vec<u8>, record: Vec<u8>) -> NewRecord {
        NewRecord {
            suite: self.server.suite().to_owned(),
            server_key: self.setups.current().key().to_owned(),
            identifier,
            record,
            at: self.ports.clock.now(),
        }
    }
}

/// The credential identifier of a fake record for `username`.
fn unknown(username: &Username) -> Vec<u8> {
    [UNKNOWN, username.canonical().as_bytes()].concat()
}

/// Whether `principal` is a password session of the sign-in that started at `at` (or a later
/// one): a rekey belongs to the sign-in that proved the password.
fn bound(principal: &Principal, at: Timestamp) -> bool {
    principal.method == AuthMethod::Password
        && principal.signed_in_at.is_some_and(|signed| signed >= at)
}

/// The account or username a sign-in state counts against.
fn subject(state: &OpaqueState) -> AuthResult<Subject> {
    match (state.user_id, &state.username) {
        (Some(id), _) => Ok(account(id, state.device)),
        (None, Some(name)) => Ok(Subject::Name(name.clone())),
        (None, None) => Err(broken()),
    }
}

/// Whose failures a password check of `user` counts: the device's own, or the account's.
fn account(user: UserId, device: Option<TokenHash>) -> Subject {
    match device {
        Some(hash) => Subject::Device(user, hash),
        None => Subject::User(user),
    }
}

/// A password check that [`OpaqueService::attempt`] counted.
struct Attempt {
    /// The failures in the window, this one included.
    failures: u32,
    /// The end of the lock that this attempt set.
    locked_until: Option<Timestamp>,
    /// What the client IP gets back when the password proves right.
    ip: Option<(IpAddr, Timestamp)>,
    /// The account is past [`Lockout::LIMIT`] and the device is not known: no answer may test the
    /// password.
    exhausted: bool,
}

/// The answer to an unproven attempt: `AccountLocked` while the lock its reservation set
/// holds, `error` otherwise.
fn refusal(state: &OpaqueState, now: Timestamp, error: AuthError) -> AuthError {
    match state.locked_until {
        Some(until) if until > now => AuthError::AccountLocked {
            retry_after_secs: seconds_until(now, until),
        },
        _ => error,
    }
}

/// A missing account means the caller's session is stale.
fn stale(error: AuthError) -> AuthError {
    match error {
        AuthError::NotFound { .. } => AuthError::Unauthorized,
        other => other,
    }
}

fn wrong_password() -> AuthError {
    AuthError::validation("password", "Password is incorrect.")
}

fn malformed(field: &str) -> AuthError {
    AuthError::validation(field, "The OPAQUE message is malformed.")
}

fn expired(field: &str) -> AuthError {
    AuthError::validation(field, "This step expired or was already used. Start again.")
}

fn changed() -> AuthError {
    AuthError::validation("rekey", "The password changed meanwhile. Sign in again.")
}

fn expired_enrollment() -> AuthError {
    AuthError::validation(
        "enrollment",
        "This enrollment expired or was already used. Ask an administrator for a new one.",
    )
}

fn broken() -> AuthError {
    AuthError::internal(
        "rsauth.opaque.state-incomplete",
        "an OPAQUE state misses a field its purpose needs",
    )
}

#[cfg(test)]
mod rotation;
#[cfg(test)]
mod tests;
