//! `MfaService`: two-factor authentication (ADR-008). Authenticator apps (TOTP, RFC 6238),
//! security keys and passkeys (WebAuthn, ADR-009, in `keys`), and single-use recovery codes as
//! a second step after a password or email sign-in, enrollment, step-up of a session, and the
//! changes of the factors themselves.
//!
//! Built by `AuthService::new` only while `AUTH_MFA` is on. While it is off, nothing in this
//! module runs: no route reaches it, its ports are never called, and sign-in answers as before.
//! Security keys add their own switch (`AUTH_MFA_WEBAUTHN`): while it is off, their ports are
//! never called either.

#[cfg(test)]
mod first_step;
mod keys;
#[cfg(test)]
mod races;
mod sealed;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use crate::config::{AuthConfig, MfaConfig, WebAuthnConfig};
use crate::entities::{
    AcceptedWays, AccessTokenChoice, Assertion, Caller, CeremonyPurpose, Enrolling, Factors,
    Lockout, MfaChallenge, MfaPurpose, MustRemain, Passkey, Principal, RECOVERY_CODES, Removal,
    Reservation, TotpFactor, User, display_recovery, read_recovery, recovery_code,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{
    Clock, MfaCrypto, MfaRepository, OpaqueRepository, PasskeyRepository, PasskeyVerifier, Ports,
    SessionRepository, TokenIssuer, UserRepository,
};
use crate::services::guard::{LoginGuard, Slot};
use crate::services::inputs::{MfaProof, MfaSummary, SignedIn, TotpSetup};
#[cfg(any(feature = "email", feature = "password"))]
use crate::services::inputs::{MfaStep, SignIn};
use crate::services::notices::{FactorChange, Notices};
use crate::services::opaque_setups::Setups;
use crate::services::sessions::SessionService;
use crate::services::shared::{seconds_until, stamp_access_end};
use crate::services::stepup::StepUp;
use crate::totp;
use crate::values::{
    Assurance, AuthMethod, ClientInfo, Email, FactorKind, Role, SessionId, TokenHash, UserId,
};

/// How long an unconfirmed authenticator secret stays usable.
const UNCONFIRMED: SignedDuration = SignedDuration::from_hours(24);
/// Longest challenge token accepted from a client (issued tokens are 43 characters).
const MAX_TOKEN_CHARS: usize = 128;
/// The label the recovery code key is derived from (HMAC-SHA256 under `AUTH_MFA_KEY`).
const RECOVERY_LABEL: &[u8] = b"rsauth.mfa.recovery";
/// The label the challenge proof key is derived from (HMAC-SHA256 under `AUTH_MFA_KEY`).
const PROOF_LABEL: &[u8] = b"rsauth.mfa.proof";

/// What a correct first factor proved, which its second-step challenge stays bound to.
#[derive(Clone, Copy)]
pub(crate) enum Proved<'a> {
    /// The password of the OPAQUE record with this credential identifier.
    Password(&'a [u8]),
    /// A code mailed to this address.
    Email(&'a Email),
}

impl Proved<'_> {
    #[cfg(any(feature = "email", feature = "password"))]
    /// The sign-in method of the first factor.
    fn method(self) -> AuthMethod {
        match self {
            Self::Password(_) => AuthMethod::Password,
            Self::Email(_) => AuthMethod::Email,
        }
    }
}

/// What started the ceremony a security key answers.
#[derive(Clone, Copy)]
pub(crate) enum Binding<'a> {
    /// A sign-in challenge (its token hash).
    Challenge(&'a TokenHash),
    /// The caller's session.
    Session(SessionId),
}

impl Binding<'_> {
    /// The bytes a ceremony stores for it.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Challenge(hash) => hash.as_bytes().to_vec(),
            Self::Session(session) => session.as_uuid().as_bytes().to_vec(),
        }
    }
}

/// What a second step's session rests on, checked once the session is stored.
#[derive(Clone, Copy)]
pub(crate) enum Basis<'a> {
    /// This challenge, which is consumed then.
    Challenge(&'a TokenHash),
    /// The factor enrolled with the challenge, which consumed it.
    Enrolled,
}

/// What a code check accepts.
enum Expect<'a> {
    /// A current code of the confirmed authenticator, an unused recovery code, or an assertion
    /// of one of the account's security keys answering the ceremony of `purpose` this binding
    /// started.
    Any {
        purpose: CeremonyPurpose,
        binding: Binding<'a>,
    },
    /// A current code of this unconfirmed authenticator, which confirms it. With a challenge,
    /// the confirmation also consumes it, atomically.
    Enroll {
        factor: &'a TotpFactor,
        enrolling: Enrolling<'a>,
    },
}

/// A code check prepared before it counts against the lockout: everything that can fail for
/// reasons other than a wrong code (reading the authenticator, opening its secret, taking a
/// ceremony) is done.
pub(crate) enum Check<'a> {
    /// An authenticator code and the factor's opened secret; `previous` when the previous key
    /// opened it.
    Totp {
        factor: TotpFactor,
        secret: Vec<u8>,
        previous: bool,
        code: u32,
    },
    /// A recovery code, normalized.
    Recovery(String),
    /// An assertion of one of the account's keys, and the challenge of the ceremony it answers.
    Key {
        key: Box<Passkey>,
        challenge: Vec<u8>,
        assertion: &'a Assertion,
    },
    /// Nothing that can pass: a malformed code, an authenticator code without an
    /// authenticator, or an assertion of a credential the account does not hold.
    Nothing,
}

/// A second factor that passed, and the lock that other failures of the same moment set
/// meanwhile.
pub(crate) struct Passed {
    kind: FactorKind,
    locked: Option<AuthError>,
}

impl Passed {
    /// The kind of factor that passed, or the lock: the answer of a check that stores nothing.
    pub(crate) fn unlocked(self) -> AuthResult<FactorKind> {
        self.locked.map_or(Ok(self.kind), Err)
    }
}

/// The ports and relying party of security keys, while they are on.
pub(crate) struct Keys {
    repo: Arc<dyn PasskeyRepository>,
    verifier: Arc<dyn PasskeyVerifier>,
    config: WebAuthnConfig,
}

/// Two-factor authentication, while `AUTH_MFA` is on: the second step of a sign-in, enrollment of
/// authenticator apps and security keys, recovery codes, and step-up of a session.
pub struct MfaService {
    repo: Arc<dyn MfaRepository>,
    crypto: Arc<dyn MfaCrypto>,
    users: Arc<dyn UserRepository>,
    session_store: Arc<dyn SessionRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// Failed code checks per client IP (shared limit with wrong passwords, own counts).
    guard: LoginGuard,
    step: StepUp,
    /// The mails that tell the account's address about a changed factor.
    notices: Notices,
    /// How long a confirmation of the password or a mailed code counts ([`SessionRepository::prove`]).
    recent: SignedDuration,
    /// The failure window the second-step lockout counts in.
    window: SignedDuration,
    config: MfaConfig,
    /// `AUTH_PUBLIC_URL`, which a security key's answer is made for.
    address: String,
    /// Security keys, while `AUTH_MFA_WEBAUTHN` is on.
    keys: Option<Keys>,
    /// OPAQUE records, while password sign-in is enabled: a password challenge is checked
    /// against the account's record (a password changed since then voids it).
    records: Option<Arc<dyn OpaqueRepository>>,
    /// Whether passkey sign-in is enabled (`passkey` in `AUTH_METHODS`, ADR-015): only then are
    /// keys registered as sign-in passkeys.
    passkey: bool,
    /// The ways to sign in, one of which has to stay usable when a passkey goes.
    accepted: AcceptedWays,
    /// Whether a changed factor needs the person's choice about their access tokens
    /// ([`AuthConfig::access_token_choice`]).
    token_choice: bool,
}

name_only_debug!(MfaService);

impl MfaService {
    /// Needs [`Ports::mfa`] and [`Ports::mfa_crypto`], and while security keys are on
    /// [`Ports::passkeys`] and [`Ports::webauthn`].
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        settings: &MfaConfig,
        sessions: Arc<SessionService>,
    ) -> AuthResult<Self> {
        let (Some(repo), Some(crypto)) = (ports.mfa.clone(), ports.mfa_crypto.clone()) else {
            return Err(AuthError::internal(
                "rsauth.mfa.ports-missing",
                "two-factor authentication needs Ports::mfa and Ports::mfa_crypto",
            ));
        };
        let keys = match settings.webauthn() {
            None => None,
            Some(webauthn) => {
                let (Some(repo), Some(verifier)) = (ports.passkeys.clone(), ports.webauthn.clone())
                else {
                    return Err(AuthError::internal(
                        "rsauth.mfa.ports-missing",
                        "security keys need Ports::passkeys and Ports::webauthn",
                    ));
                };
                Some(Keys {
                    repo,
                    verifier,
                    config: webauthn.clone(),
                })
            }
        };
        Ok(Self {
            repo,
            crypto,
            users: ports.users.clone(),
            session_store: ports.sessions.clone(),
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            sessions,
            guard: LoginGuard::new(ports.users.clone(), ports.clock.clone(), config),
            step: StepUp::new(ports, config),
            notices: Notices::new(ports, config),
            recent: config.recent_sign_in(),
            window: config.failure_window(),
            config: settings.clone(),
            address: config.public_url().to_owned(),
            keys,
            records: config
                .enabled(AuthMethod::Password)
                .then(|| ports.opaque_records.clone())
                .flatten(),
            passkey: config.passkey().is_some(),
            accepted: Setups::accepted(ports, config)?,
            token_choice: config.access_token_choice(),
        })
    }

    /// The settings: issuer, required roles, lifetimes, and limits.
    pub fn config(&self) -> &MfaConfig {
        &self.config
    }

    /// The account's two-factor state, for account screens (`GET /auth/me`). `method` is how the
    /// caller signed in ([`Principal::method`]): `required` is `false` for a method two-factor
    /// authentication does not cover (a provider or forward auth), since the policy does not
    /// apply to that sign-in.
    pub async fn summary(&self, user: &User, method: AuthMethod) -> AuthResult<MfaSummary> {
        let factors = self.repo.factors(user.id).await?;
        Ok(MfaSummary {
            factors: self.kinds(&factors),
            recovery_codes: if factors.any() {
                factors.recovery_codes
            } else {
                0
            },
            required: self.config.covers(method) && self.config.requires(user.role),
        })
    }

    #[cfg(any(feature = "email", feature = "password"))]
    /// The second step a correct first factor of `user` needs, which `proved`: `None` when it
    /// needs none (MFA does not cover the method, or the account has no factor and its role
    /// does not require one). Otherwise a challenge bound to what the first factor proved.
    pub(crate) async fn screen(
        &self,
        user: &User,
        proved: Proved<'_>,
    ) -> AuthResult<Option<SignIn>> {
        let method = proved.method();
        if !self.config.covers(method) {
            return Ok(None);
        }
        let Some((purpose, kinds)) = self.due(user).await? else {
            return Ok(None);
        };
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let challenge = MfaChallenge {
            token_hash,
            user_id: user.id,
            purpose,
            method,
            proof: self.proof(proved),
            created_at: now,
            expires_at: now + self.config.challenge_ttl(),
        };
        self.repo.issue(&challenge).await?;
        tracing::info!(
            user_id = %user.id,
            purpose = %purpose,
            method = %method,
            "rsauth.mfa.challenge-issued"
        );
        let step = MfaStep {
            challenge: token,
            factors: kinds,
            expires_at: challenge.expires_at,
        };
        Ok(Some(match purpose {
            MfaPurpose::Verify => SignIn::MfaRequired(step),
            MfaPurpose::Enroll => SignIn::EnrollmentRequired(step),
        }))
    }

    #[cfg(any(feature = "email", feature = "password"))]
    /// The second step `user` needs now after a first factor MFA covers, and the kinds of factor
    /// it takes.
    async fn due(&self, user: &User) -> AuthResult<Option<(MfaPurpose, Vec<FactorKind>)>> {
        let factors = self.repo.factors(user.id).await?;
        Ok(if factors.any() {
            Some((MfaPurpose::Verify, self.kinds(&factors)))
        } else if self.config.requires(user.role) {
            Some((MfaPurpose::Enroll, Vec::new()))
        } else {
            None
        })
    }

    #[cfg(any(feature = "email", feature = "password"))]
    /// Checks a one-factor sign-in again now that its session is stored: a factor added since
    /// [`MfaService::screen`] ended the sessions there were before this one. Withdraws the
    /// session and returns `true` when a second step is due by now.
    pub(crate) async fn withdraw_outdated(&self, signed: &SignedIn) -> AuthResult<bool> {
        let due = self.due(&signed.user).await;
        if matches!(due, Ok(None)) {
            return Ok(false);
        }
        self.sessions.withdraw(signed).await?;
        tracing::info!(
            user_id = %signed.user.id,
            session_id = %signed.session.id,
            "rsauth.mfa.session-withdrawn"
        );
        due.map(|_| true)
    }

    /// Finishes a sign-in that needs a second step: `proof` is a current authenticator code, an
    /// unused recovery code, or an assertion of a security key answering the ceremony
    /// [`MfaService::sign_in_options`] started for this challenge. The answer is an `aal2`
    /// session with the first method and the factor (`{password, totp}`, for example). The
    /// challenge is consumed once that session is stored, and a changed second factor deletes the
    /// account's challenges, so of the two only one stands. An unknown, expired,
    /// or spent challenge and a wrong or replayed code are `InvalidCode` and count against the
    /// client's IP; wrong codes also count toward the account's second-step lockout
    /// (`MfaLocked`). A disabled account fails with `Forbidden`, and a challenge whose account no
    /// longer has the password or address its first factor proved with `InvalidCode`; both are
    /// checked before the
    /// code, again after it, and once more after the session is stored, which withdraws it
    /// (see `MfaService::establish`).
    pub async fn verify<'a>(
        &self,
        challenge: &str,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Verify).await? else {
            return Err(reject(slot, client));
        };
        self.vet(&challenge).await?;
        let expect = Expect::Any {
            purpose: CeremonyPurpose::Verify,
            binding: Binding::Challenge(&hash),
        };
        let kind = self
            .prove(challenge.user_id, proof.into(), expect, slot, client)
            .await?
            .unlocked()?;
        let user = self.vet(&challenge).await?;
        let methods = vec![challenge.method, kind.method()];
        let basis = Basis::Challenge(&hash);
        let signed = self
            .establish(user, &challenge, basis, methods, client)
            .await?;
        tracing::info!(
            user_id = %signed.user.id,
            factor = %kind,
            ip = ?client.ip(),
            "rsauth.mfa.verified"
        );
        Ok(signed)
    }

    /// Starts the enrollment an enrollment challenge allows: stores a new unconfirmed secret
    /// (replacing an earlier one) and returns it. `InvalidCode` for an unknown, expired, or
    /// spent challenge (counted against the client's IP), and the errors of the sign-in checks
    /// of [`MfaService::verify`].
    pub async fn enroll(&self, challenge: &str, client: &ClientInfo) -> AuthResult<TotpSetup> {
        let slot = self.guard.admit(client)?;
        let Some((_, challenge)) = self.open(challenge, MfaPurpose::Enroll).await? else {
            return Err(reject(slot, client));
        };
        drop(slot);
        let user = self.vet(&challenge).await?;
        self.create(None, &user).await
    }

    /// Finishes an enrollment challenge with a current code of the secret [`MfaService::enroll`]
    /// returned: the authenticator becomes a factor, every session of the account is revoked,
    /// and the answer is an `aal2` session. Errors as for [`MfaService::verify`].
    ///
    /// The sign-in checks (a disabled account, a password or address changed since the first
    /// factor) run before the code, and the confirmation consumes the challenge in the same
    /// atomic step, so a challenge that is spent, expired, or revoked (a password change revokes
    /// it) never confirms a factor. Once the authenticator is stored, the sessions have ended and
    /// the notice goes out, also when other wrong codes locked the second step meanwhile (then the
    /// answer is `MfaLocked`). The checks run again after the code and once more, with a check
    /// that a factor is still enrolled, after the session is stored, so a change that lands
    /// meanwhile leaves no session.
    ///
    /// `tokens` says what happens to the account's personal access tokens, as
    /// [`MfaService::confirm`] describes.
    pub async fn finish(
        &self,
        challenge: &str,
        code: &str,
        client: &ClientInfo,
        tokens: Option<AccessTokenChoice>,
    ) -> AuthResult<SignedIn> {
        let tokens = self.tokens_after(tokens)?;
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Enroll).await? else {
            return Err(reject(slot, client));
        };
        let pending = self.pending(challenge.user_id).await?;
        let Some(pending) = pending else {
            return Err(reject(slot, client));
        };
        self.vet(&challenge).await?;
        let expect = Expect::Enroll {
            factor: &pending,
            enrolling: Enrolling {
                caller: None,
                challenge: Some(&hash),
                tokens,
            },
        };
        let passed = self
            .prove(
                challenge.user_id,
                MfaProof::Code(code),
                expect,
                slot,
                client,
            )
            .await?;
        passed.unlocked()?;
        // A change that landed during the check still keeps the session from being issued.
        let user = self.vet(&challenge).await?;
        let methods = vec![challenge.method, AuthMethod::Totp];
        self.establish(user, &challenge, Basis::Enrolled, methods, client)
            .await
    }

    /// Runs the second factor on the caller's session and raises it to `aal2`, so sensitive
    /// operations pass for `AUTH_RECENT_SIGNIN_MINUTES`. `proof` is a code as for
    /// [`MfaService::verify`], or an assertion answering [`MfaService::step_up_options`].
    /// `Forbidden` for a caller without a session or of a method MFA does not cover;
    /// `NotFound` (`Authenticator`) without a primary factor.
    pub async fn step_up<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        let session = self.own(principal)?;
        self.require_factor(principal.user_id).await?;
        let slot = self.guard.admit(client)?;
        let kind = self
            .prove(
                principal.user_id,
                proof.into(),
                Self::fresh(session),
                slot,
                client,
            )
            .await?
            .unlocked()?;
        let now = self.clock.now();
        if !self
            .repo
            .step_up(principal.user_id, session, kind.method(), now)
            .await?
        {
            return Err(AuthError::Unauthorized);
        }
        tracing::info!(user_id = %principal.user_id, session_id = %session, ip = ?client.ip(), factor = %kind, "rsauth.mfa.stepped-up");
        Ok(())
    }

    /// Starts enrolling an authenticator for the caller: stores a new unconfirmed secret
    /// (replacing an earlier one) and returns it for the app. Needs a session of a covered
    /// method (`Forbidden`), and a step-up (`StepUpRequired`) while the account has a security
    /// key. For the account's first factor the person must have confirmed their password (or,
    /// without one, a mailed code) in this session within `AUTH_RECENT_SIGNIN_MINUTES`
    /// (`ReauthRequired`, see [`crate::OpaqueService::confirm_finish`] and
    /// [`crate::EmailService::confirm`]). `AccountPending` for a pending account;
    /// `FactorExists` while an authenticator is confirmed.
    pub async fn begin(&self, principal: &Principal) -> AuthResult<TotpSetup> {
        principal.require_sign_in()?;
        self.own(principal)?;
        let user = self.admit(principal, false).await?;
        self.create(Some(&principal.caller(Role::User)), &user)
            .await
    }

    /// Confirms the caller's unconfirmed authenticator with a current code: it becomes a factor,
    /// the caller's other sessions are revoked, and the current one becomes `aal2`. Runs the
    /// checks of [`MfaService::begin`] again, so a secret begun long ago confirms nothing. Once
    /// the authenticator is stored, the other sessions have ended and the notice goes out, also when
    /// other wrong codes locked the second step meanwhile; the answer is then `MfaLocked` and the
    /// current session keeps its assurance.
    /// `NotFound` (`Authenticator`) without an unconfirmed one (or after a day);
    /// `FactorExists` when one is confirmed already; `InvalidCode` and `MfaLocked` as for
    /// [`MfaService::verify`].
    ///
    /// `tokens` says what happens to the account's personal access tokens
    /// ([`AuthConfig::access_token_choice`]). With `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` on,
    /// the default, they always end with the change: pass `None`, a choice is a `Validation` on
    /// `accessTokens`. With it off the choice is required (`AccessTokenChoiceRequired`). Checked
    /// first, so a refused request spends no code.
    pub async fn confirm(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
        tokens: Option<AccessTokenChoice>,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        let tokens = self.tokens_after(tokens)?;
        let session = self.own(principal)?;
        self.admit(principal, false).await?;
        let Some(pending) = self.pending(principal.user_id).await? else {
            return Err(AuthError::not_found("Authenticator"));
        };
        let slot = self.guard.admit(client)?;
        let caller = principal.caller(Role::User);
        let expect = Expect::Enroll {
            factor: &pending,
            enrolling: Enrolling {
                caller: Some(&caller),
                challenge: None,
                tokens,
            },
        };
        let passed = self
            .prove(
                principal.user_id,
                MfaProof::Code(code),
                expect,
                slot,
                client,
            )
            .await?;
        // A lock set meanwhile keeps only the current session from `aal2`.
        passed.unlocked()?;
        let now = self.clock.now();
        self.repo
            .step_up(principal.user_id, session, AuthMethod::Totp, now)
            .await?;
        Ok(())
    }

    /// Removes the caller's authenticator (and the recovery codes, when no security key
    /// remains), and revokes the caller's other sessions and open challenges. Needs a step-up
    /// (`StepUpRequired`) and a fresh `proof` (a current authenticator code, a recovery code, or
    /// a security key's assertion answering [`MfaService::step_up_options`]). `LastFactor` while
    /// the caller's role requires MFA and no usable security key remains (stored keys count only
    /// while `AUTH_MFA_WEBAUTHN` is on). `LastAnswer` while security keys are off, a stored one
    /// still asks for the second step, and no unused recovery code is left to answer it.
    ///
    /// `tokens` says what happens to the account's personal access tokens, as
    /// [`MfaService::confirm`] describes.
    pub async fn remove<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
        tokens: Option<AccessTokenChoice>,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        let tokens = self.tokens_after(tokens)?;
        let (user, session) = self.change(principal).await?;
        let factors = self.repo.factors(user.id).await?;
        if !factors.totp {
            return Err(AuthError::not_found("Authenticator"));
        }
        let keep = self.config.requires(user.role);
        let keys = self.keys.is_some();
        if keep && factors.usable(keys) <= 1 {
            return Err(AuthError::LastFactor);
        }
        let required = match (keep, keys) {
            (false, true) => MustRemain::Nothing,
            (false, false) => MustRemain::Answer,
            (true, true) => MustRemain::SecurityKey,
            (true, false) => MustRemain::OtherFactor,
        };
        let left = Factors {
            totp: false,
            ..factors
        };
        if required == MustRemain::Answer && !left.answered() {
            return Err(AuthError::LastAnswer);
        }
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?
            .unlocked()?;
        let caller = principal.caller(Role::User);
        let revoked = match self.repo.remove(&caller, required, tokens).await? {
            Removal::Removed { sessions } => sessions,
            // The proof may have used the last recovery code.
            Removal::Last if required == MustRemain::Answer => return Err(AuthError::LastAnswer),
            Removal::Last => return Err(AuthError::LastFactor),
            _ => return Err(AuthError::not_found("Authenticator")),
        };
        tracing::info!(user_id = %user.id, session_id = %session, ip = ?client.ip(), factor = %FactorKind::Totp, revoked, "rsauth.mfa.removed");
        self.notices
            .factors(user.id, FactorChange::AuthenticatorRemoved)
            .await;
        Ok(())
    }

    /// Generates new recovery codes for the caller, replacing every earlier one, and returns
    /// them grouped for display (`ABCDE-FGHJK`), shown once. Needs a step-up and a fresh
    /// `proof`, as [`MfaService::remove`].
    pub async fn generate<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<Vec<String>> {
        principal.require_sign_in()?;
        let (user, session) = self.change(principal).await?;
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?
            .unlocked()?;
        let codes: Vec<String> = (0..RECOVERY_CODES)
            .map(|_| recovery_code(&self.crypto.random()))
            .collect();
        let key = self.recovery_key(self.config.key().bytes());
        let hashes: Vec<TokenHash> = codes
            .iter()
            .map(|code| TokenHash::new(self.crypto.hmac_sha256(&key, code.as_bytes())))
            .collect();
        if !self
            .repo
            .replace_codes(&principal.caller(Role::User), &hashes, self.clock.now())
            .await?
        {
            return Err(AuthError::not_found("Authenticator"));
        }
        tracing::info!(user_id = %user.id, session_id = %session, ip = ?client.ip(), "rsauth.mfa.recovery-generated");
        Ok(codes.iter().map(|code| display_recovery(code)).collect())
    }

    /// Deletes the caller's recovery codes. Needs a step-up and a fresh `proof`, as
    /// [`MfaService::remove`]. `LastAnswer` while they are all that answers the second step.
    pub async fn clear<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        let (user, session) = self.change(principal).await?;
        let keys = self.keys.is_some();
        // Refused before the proof, which spends a recovery code. `delete_codes` checks again.
        let without = Factors {
            recovery_codes: 0,
            ..self.repo.factors(user.id).await?
        };
        if !keys && !without.answered() {
            return Err(AuthError::LastAnswer);
        }
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?
            .unlocked()?;
        let Some(deleted) = self.repo.delete_codes(user.id, keys).await? else {
            return Err(AuthError::LastAnswer);
        };
        tracing::info!(user_id = %user.id, session_id = %session, ip = ?client.ip(), deleted, "rsauth.mfa.recovery-cleared");
        Ok(())
    }

    /// Clears another account's second factors, for deployments without self-serve recovery
    /// (`AUTH_MFA_ADMIN_RESET`, ADR-015): its authenticator, security keys and sign-in
    /// passkeys, recovery codes, open challenges and ceremonies, and second-step failures, after
    /// ending every session and access token of the account, in one transaction. Returns how many
    /// authenticators and keys were deleted. Logged as `rsauth.mfa.admin-reset` with both
    /// accounts, never with a secret. The account's vault slots stay (ADR-012).
    ///
    /// Needs an administrator (`Forbidden`, `AccountPending`) with a step-up, as every
    /// administrator write (`StepUpRequired`); `Forbidden` while `AUTH_MFA_ADMIN_RESET` is off
    /// and for the administrator's own account, which changes its factors itself; `NotFound`
    /// (`User`) for an unknown account.
    pub async fn reset(&self, actor: &Principal, id: UserId) -> AuthResult<u64> {
        actor.require_sign_in()?;
        if actor.pending {
            return Err(AuthError::AccountPending);
        }
        actor.require(Role::Administrator)?;
        if !self.config.admin_reset() {
            return Err(AuthError::forbidden(
                "Administrators cannot reset two-factor authentication on this server.",
            ));
        }
        if actor.user_id == id {
            return Err(AuthError::forbidden(
                "Change your own second factors in your account settings.",
            ));
        }
        self.step.check(actor).await?;
        let user = self
            .users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))?;
        let caller = actor.caller(Role::Administrator);
        let (removed, revoked) = self.repo.reset(&caller, user.id, self.clock.now()).await?;
        stamp_access_end(&self.users, &self.clock, user.id).await;
        tracing::warn!(
            actor_id = %actor.user_id,
            user_id = %user.id,
            removed,
            revoked,
            "rsauth.mfa.admin-reset"
        );
        if removed > 0 {
            self.notices.factors(user.id, FactorChange::Reset).await;
        }
        Ok(removed)
    }

    /// Deletes expired challenges and unconfirmed authenticators older than a day; returns how
    /// many rows. Wrong factors count until a right one, so their records stay.
    pub async fn purge(&self) -> AuthResult<u64> {
        let now = self.clock.now();
        self.repo.purge(now, now - UNCONFIRMED).await
    }

    /// The session of a caller who may change their factors: a session of a covered method
    /// (`Forbidden` otherwise).
    fn own(&self, principal: &Principal) -> AuthResult<SessionId> {
        match principal.session_id {
            Some(session) if self.config.covers(principal.method) => Ok(session),
            _ => Err(AuthError::forbidden(
                "Two-factor authentication needs a password or email sign-in.",
            )),
        }
    }

    /// The checks every change of a confirmed factor shares: a session of a covered method, a
    /// primary factor, and a step-up. Returns the account and the session.
    async fn change(&self, principal: &Principal) -> AuthResult<(User, SessionId)> {
        let session = self.own(principal)?;
        self.step.check(principal).await?;
        self.require_factor(principal.user_id).await?;
        let user = self
            .users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        Ok((user, session))
    }

    /// The session service, for tests to confirm a person in their session.
    #[cfg(test)]
    pub(crate) fn sessions_service(&self) -> &SessionService {
        &self.sessions
    }

    /// The check before a new factor (an authenticator or a security key) of a signed-in
    /// caller: `AccountPending` for a pending account; while the account has a primary factor a
    /// step-up (`StepUpRequired`). The first factor, and every sign-in passkey (`passkey`), also
    /// need the person's password or mailed code confirmed in this session within
    /// `AUTH_RECENT_SIGNIN_MINUTES` (`ReauthRequired`, [`SessionRepository::prove`]), so a session
    /// someone took over cannot add its own way in. Returns the account.
    async fn admit(&self, principal: &Principal, passkey: bool) -> AuthResult<User> {
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        let session = self.own(principal)?;
        let enrolled = self.repo.factors(principal.user_id).await?.any();
        if enrolled {
            self.step.check(principal).await?;
        }
        if (passkey || !enrolled)
            && !self
                .session_store
                .proven(session, self.clock.now() - self.recent)
                .await?
        {
            tracing::info!(user_id = %principal.user_id, "rsauth.mfa.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        self.users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)
    }

    /// What an added or removed factor does with the account's access tokens, given the choice of
    /// the request ([`MfaService::confirm`]).
    fn tokens_after(&self, choice: Option<AccessTokenChoice>) -> AuthResult<AccessTokenChoice> {
        match (self.token_choice, choice) {
            (true, Some(choice)) => Ok(choice),
            (true, None) => Err(AuthError::AccessTokenChoiceRequired),
            (false, None) => Ok(AccessTokenChoice::End),
            (false, Some(_)) => Err(AuthError::validation(
                "accessTokens",
                "This server decides what happens to access tokens. Leave the choice out.",
            )),
        }
    }

    /// What a fresh second factor of the caller accepts: a code, or a key answering the
    /// session's step-up ceremony.
    fn fresh(session: SessionId) -> Expect<'static> {
        Expect::Any {
            purpose: CeremonyPurpose::StepUp,
            binding: Binding::Session(session),
        }
    }

    /// The kinds a client can use: security keys only while they are on (an account whose keys
    /// remain after they were turned off still needs its second step, and finishes it with an
    /// authenticator or a recovery code when it has one; otherwise it waits until keys are back).
    fn kinds(&self, factors: &Factors) -> Vec<FactorKind> {
        factors
            .kinds()
            .into_iter()
            .filter(|kind| *kind != FactorKind::WebAuthn || self.keys.is_some())
            .collect()
    }

    /// `NotFound` (`Authenticator`) unless the account has a primary factor.
    async fn require_factor(&self, user: UserId) -> AuthResult<()> {
        if self.repo.factors(user).await?.any() {
            Ok(())
        } else {
            Err(AuthError::not_found("Authenticator"))
        }
    }

    /// Stores a new unconfirmed secret for `user` and returns it for the app.
    async fn create(&self, caller: Option<&Caller>, user: &User) -> AuthResult<TotpSetup> {
        let random = self.crypto.random();
        let secret = &random[..totp::SECRET_BYTES];
        let sealed = sealed::seal(self.crypto.as_ref(), &self.config, user.id, secret);
        let factor = TotpFactor {
            user_id: user.id,
            secret: sealed,
            last_step: 0,
            created_at: self.clock.now(),
            confirmed_at: None,
        };
        if !self.repo.begin(caller, &factor).await? {
            return Err(AuthError::FactorExists);
        }
        let encoded = totp::base32(secret);
        let uri = totp::uri(self.config.issuer(), user.username.as_str(), &encoded);
        Ok(TotpSetup {
            secret: encoded,
            uri,
        })
    }

    /// The account's unconfirmed authenticator while it is usable. `FactorExists` when the
    /// authenticator is confirmed already.
    async fn pending(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        match self.repo.totp(user).await? {
            Some(factor) if factor.confirmed_at.is_some() => Err(AuthError::FactorExists),
            Some(factor) if self.clock.now() < factor.created_at + UNCONFIRMED => Ok(Some(factor)),
            _ => Ok(None),
        }
    }

    /// The open challenge of `purpose` with this token, and its hash.
    async fn open(
        &self,
        token: &str,
        purpose: MfaPurpose,
    ) -> AuthResult<Option<(TokenHash, MfaChallenge)>> {
        if token.is_empty() || token.len() > MAX_TOKEN_CHARS {
            return Ok(None);
        }
        let hash = self.tokens.hash(token);
        let challenge = self
            .repo
            .challenge(&hash, self.clock.now())
            .await?
            .filter(|challenge| challenge.purpose == purpose);
        Ok(challenge.map(|challenge| (hash, challenge)))
    }

    /// Issues the `aal2` session of a finished second step, then checks the sign-in again
    /// ([`MfaService::vet`] and `basis`) now that the session is stored. A password change or
    /// reset, a disabled account, or a changed second factor that landed after the earlier check
    /// revoked the account's sessions before this one existed: the session is withdrawn and the
    /// step fails as the check does. A change that lands later revokes the session itself, so no
    /// second step finished under a replaced password or factor keeps a session.
    async fn establish(
        &self,
        user: User,
        challenge: &MfaChallenge,
        basis: Basis<'_>,
        methods: Vec<AuthMethod>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let signed = self
            .sessions
            .establish(user, methods, Assurance::Aal2, client)
            .await?;
        if let Err(error) = self.settle(challenge, basis).await {
            self.sessions.withdraw(&signed).await?;
            tracing::info!(
                user_id = %signed.user.id,
                session_id = %signed.session.id,
                "rsauth.mfa.session-withdrawn"
            );
            return Err(error);
        }
        Ok(signed)
    }

    /// The last check of a second step, once its session is stored: the account
    /// ([`MfaService::vet`]), then `basis`. `InvalidCode` when the challenge is gone (another
    /// request consumed it, or a change to the account deleted it) or no factor is left.
    async fn settle(&self, challenge: &MfaChallenge, basis: Basis<'_>) -> AuthResult<()> {
        self.vet(challenge).await?;
        let stands = match basis {
            Basis::Challenge(hash) => self.repo.consume(hash, self.clock.now()).await?,
            Basis::Enrolled => self.repo.factors(challenge.user_id).await?.any(),
        };
        if stands {
            Ok(())
        } else {
            Err(AuthError::InvalidCode)
        }
    }

    /// The account of a challenge, while its sign-in still stands: `Forbidden` for a disabled
    /// account, `InvalidCode` for a deleted one, or one that no longer has the password record
    /// or the address the challenge's first factor proved (a password change or reset, a
    /// changed or removed address).
    async fn vet(&self, challenge: &MfaChallenge) -> AuthResult<User> {
        let user = self
            .users
            .get(challenge.user_id)
            .await?
            .ok_or(AuthError::InvalidCode)?;
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let identifier = match challenge.method {
            AuthMethod::Password => self.credential(&user).await?,
            _ => None,
        };
        let current = match challenge.method {
            AuthMethod::Password => identifier.as_deref().map(Proved::Password),
            AuthMethod::Email => user.verified_email().map(Proved::Email),
            _ => None,
        };
        // A challenge issued before a key rotation is hashed under the previous key.
        let stands = current.is_some_and(|proved| {
            self.config
                .keys()
                .any(|key| self.proof_under(key.bytes(), proved) == challenge.proof)
        });
        if !stands {
            tracing::info!(user_id = %user.id, method = %challenge.method, "rsauth.login.superseded");
            return Err(AuthError::InvalidCode);
        }
        Ok(user)
    }

    /// The credential identifier of the account's OPAQUE record (ADR-011), while password
    /// sign-in is enabled and the account has one.
    async fn credential(&self, user: &User) -> AuthResult<Option<Vec<u8>>> {
        let Some(records) = &self.records else {
            return Ok(None);
        };
        Ok(records
            .find(&user.username)
            .await?
            .and_then(|(found, record)| (found.id == user.id).then_some(record))
            .flatten()
            .map(|record| record.identifier))
    }

    /// The keyed hash a challenge keeps of what its first factor proved, under the current key.
    #[cfg(any(feature = "email", feature = "password"))]
    fn proof(&self, proved: Proved<'_>) -> TokenHash {
        self.proof_under(self.config.key().bytes(), proved)
    }

    /// The proof under one server key: a key derived from it hashes the proved value, so a
    /// stored proof cannot be checked against guesses without the server key.
    fn proof_under(&self, key: &[u8; 32], proved: Proved<'_>) -> TokenHash {
        let message = match proved {
            Proved::Password(identifier) => [b"password\n".as_slice(), identifier].concat(),
            Proved::Email(email) => [b"email\n".as_slice(), email.as_str().as_bytes()].concat(),
        };
        let key = self.crypto.hmac_sha256(key, PROOF_LABEL);
        TokenHash::new(self.crypto.hmac_sha256(&key, &message))
    }

    /// Checks a code under the account's second-step lockout: prepares the check (an
    /// unreadable secret fails here, without counting), reserves it, runs it, and clears the
    /// failures on success or settles the failure (locking at the limit, longer after each
    /// consecutive lock). A failure also keeps the client's slot. A pass reports the lock
    /// other failures set meanwhile ([`Passed`]).
    async fn prove(
        &self,
        user: UserId,
        proof: MfaProof<'_>,
        expect: Expect<'_>,
        slot: Slot<'_>,
        client: &ClientInfo,
    ) -> AuthResult<Passed> {
        let Some(check) = self.prepare(user, proof, &expect).await? else {
            // No open ceremony: like an unknown challenge, counted against the client only.
            return Err(reject(slot, client));
        };
        let enrolling = match expect {
            Expect::Enroll { enrolling, .. } => Some(enrolling),
            Expect::Any { .. } => None,
        };
        self.guarded(user, check, enrolling, slot, client).await
    }

    /// Runs a prepared check under the account's second-step lockout: reserves it, runs it, and
    /// clears the failures on success or settles the failure. `enrolling` as for
    /// [`MfaService::totp`]. A check that passed while other failures locked the second step
    /// meanwhile answers the lock with it: a confirmed authenticator is stored by then.
    async fn guarded(
        &self,
        user: UserId,
        check: Check<'_>,
        enrolling: Option<Enrolling<'_>>,
        slot: Slot<'_>,
        client: &ClientInfo,
    ) -> AuthResult<Passed> {
        let now = self.clock.now();
        let threshold = self.config.max_failures();
        let seen = match self
            .repo
            .reserve(user, now, now - self.window, threshold)
            .await?
        {
            Reservation::Granted(lockout) => lockout,
            Reservation::Refused(lockout) => {
                let until = lockout
                    .locked(now)
                    .unwrap_or_else(|| now + self.config.lock_length(lockout.lockouts));
                return Err(AuthError::MfaLocked {
                    retry_after_secs: seconds_until(now, until),
                });
            }
        };
        if let Some(kind) = self.attempt(user, check, enrolling).await? {
            drop(slot);
            let now = self.clock.now();
            let locked = self
                .repo
                .clear(user, now)
                .await?
                .map(|lockout| AuthError::MfaLocked {
                    retry_after_secs: seconds_until(now, lockout.locked(now).unwrap_or(now)),
                });
            return Ok(Passed { kind, locked });
        }
        slot.keep();
        tracing::warn!(
            user_id = %user,
            ip = ?client.ip(),
            count = seen.failed_count,
            "rsauth.mfa.code-rejected"
        );
        match self.tally(user, seen).await? {
            None => Err(AuthError::InvalidCode),
            Some(until) => Err(AuthError::MfaLocked {
                retry_after_secs: seconds_until(self.clock.now(), until),
            }),
        }
    }

    #[cfg(feature = "passkey")]
    /// Counts one failure toward the account's second-step lockout without a check: a sign-in
    /// passkey whose signature verified but a rule refused (ADR-015). Locks at the limit, and
    /// does nothing while the account is already locked or its window is full.
    pub(crate) async fn count(&self, user: UserId) -> AuthResult<()> {
        let now = self.clock.now();
        let threshold = self.config.max_failures();
        if let Reservation::Granted(seen) = self
            .repo
            .reserve(user, now, now - self.window, threshold)
            .await?
        {
            self.tally(user, seen).await?;
        }
        Ok(())
    }

    /// Locks the second step once a reserved failure `seen` reaches the limit (longer after each
    /// consecutive lock); the end of the lock, or `None` below the limit.
    async fn tally(&self, user: UserId, seen: Lockout) -> AuthResult<Option<Timestamp>> {
        if seen.failed_count < self.config.max_failures() {
            return Ok(None);
        }
        let until = self.clock.now() + self.config.lock_length(seen.lockouts);
        if self.repo.lock(user, seen, until).await? {
            tracing::info!(user_id = %user, until = %until, "rsauth.mfa.locked");
        }
        Ok(Some(until))
    }

    /// Reads what a check needs; `None` when a key's ceremony is not open (spent, expired, or
    /// never started). An authenticator secret of an unknown format version, sealed with no
    /// configured key, or that does not open is an `Internal` error
    /// (`rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`,
    /// `rsauth.mfa.secret-unreadable`), not a wrong code: the person typed nothing wrong, so it
    /// must not count toward their lockout.
    async fn prepare<'a>(
        &self,
        user: UserId,
        proof: MfaProof<'a>,
        expect: &Expect<'_>,
    ) -> AuthResult<Option<Check<'a>>> {
        let code = match proof {
            MfaProof::Code(code) => code,
            MfaProof::Key(assertion) => {
                let Expect::Any { purpose, binding } = expect else {
                    return Ok(Some(Check::Nothing));
                };
                return self.prepare_key(user, assertion, *purpose, *binding).await;
            }
        };
        let Some(digits) = totp::read(code) else {
            return Ok(Some(match expect {
                Expect::Any { .. } => read_recovery(code).map_or(Check::Nothing, Check::Recovery),
                Expect::Enroll { .. } => Check::Nothing,
            }));
        };
        let factor = match expect {
            Expect::Enroll { factor, .. } => (*factor).clone(),
            Expect::Any { .. } => {
                let confirmed = self
                    .repo
                    .totp(user)
                    .await?
                    .filter(|factor| factor.confirmed_at.is_some());
                let Some(factor) = confirmed else {
                    return Ok(Some(Check::Nothing));
                };
                factor
            }
        };
        let (secret, previous) = self.unseal(&factor)?;
        Ok(Some(Check::Totp {
            factor,
            secret,
            previous,
            code: digits,
        }))
    }

    /// Opens an authenticator secret with the key its stored form names: `true` when that is
    /// the previous key.
    fn unseal(&self, factor: &TotpFactor) -> AuthResult<(Vec<u8>, bool)> {
        sealed::open(
            self.crypto.as_ref(),
            &self.config,
            factor.user_id,
            &factor.secret,
        )
    }

    /// Runs one prepared code check; the kind of factor that passed, or `None`.
    async fn attempt(
        &self,
        user: UserId,
        check: Check<'_>,
        enrolling: Option<Enrolling<'_>>,
    ) -> AuthResult<Option<FactorKind>> {
        match check {
            Check::Nothing => Ok(None),
            Check::Key {
                key,
                challenge,
                assertion,
            } => Ok(self
                .assert_key(&key, &challenge, assertion)
                .await?
                .then_some(FactorKind::WebAuthn)),
            Check::Totp {
                factor,
                secret,
                previous,
                code,
            } => Ok(self
                .totp(&factor, &secret, previous, code, enrolling)
                .await?
                .then_some(FactorKind::Totp)),
            Check::Recovery(code) => {
                let hashes: Vec<TokenHash> = self
                    .config
                    .keys()
                    .map(|key| {
                        let key = self.recovery_key(key.bytes());
                        TokenHash::new(self.crypto.hmac_sha256(&key, code.as_bytes()))
                    })
                    .collect();
                let redeemed = self
                    .repo
                    .redeem_code(user, &hashes, self.clock.now())
                    .await?;
                if redeemed {
                    tracing::info!(user_id = %user, "rsauth.mfa.recovery-used");
                }
                Ok(redeemed.then_some(FactorKind::RecoveryCode))
            }
        }
    }

    /// Checks an authenticator code against the time steps within the skew that are above the
    /// factor's last step, and stores the matching step atomically. `enrolling` is `Some` for
    /// an unconfirmed factor, which this confirms (consuming the challenge it holds, if any). A
    /// secret opened with the previous key is stored again under the current one.
    async fn totp(
        &self,
        factor: &TotpFactor,
        secret: &[u8],
        previous: bool,
        code: u32,
        enrolling: Option<Enrolling<'_>>,
    ) -> AuthResult<bool> {
        let now = totp::step(self.clock.now());
        let skew = i64::from(self.config.skew());
        let steps = (now - skew..=now + skew).filter(|step| *step > factor.last_step);
        let matched = totp::find(self.crypto.as_ref(), secret, steps, code);
        let Some(step) = matched else {
            return Ok(false);
        };
        let resealed = previous
            .then(|| sealed::seal(self.crypto.as_ref(), &self.config, factor.user_id, secret));
        match enrolling {
            Some(enrolling) => {
                let confirmed = self
                    .repo
                    .confirm(
                        factor,
                        step,
                        resealed.as_deref(),
                        self.clock.now(),
                        &enrolling,
                    )
                    .await?;
                let Some(revoked) = confirmed else {
                    return Ok(false);
                };
                // Told right away: nothing that fails later may keep the notice back.
                let session_id = enrolling.caller.and_then(|caller| caller.session_id);
                let session_id = session_id.map(tracing::field::display);
                tracing::info!(user_id = %factor.user_id, session_id, factor = %FactorKind::Totp, revoked, "rsauth.mfa.enrolled");
                self.notices
                    .factors(factor.user_id, FactorChange::AuthenticatorAdded)
                    .await;
                Ok(true)
            }
            None => self.repo.advance(factor, step, resealed.as_deref()).await,
        }
    }

    /// The key recovery codes are hashed under, derived from a server key.
    fn recovery_key(&self, key: &[u8; 32]) -> [u8; 32] {
        self.crypto.hmac_sha256(key, RECOVERY_LABEL)
    }
}

/// Fails a request whose challenge (or pending authenticator) is unknown: counted against the
/// client's IP, answered `InvalidCode`.
fn reject(slot: Slot<'_>, client: &ClientInfo) -> AuthError {
    slot.keep();
    tracing::warn!(ip = ?client.ip(), "rsauth.mfa.code-rejected");
    AuthError::InvalidCode
}
