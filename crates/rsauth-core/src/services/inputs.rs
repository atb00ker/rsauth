//! Service inputs (validated by their constructors) and outputs.

use std::fmt;

use jiff::Timestamp;

use crate::config::{OidcConfig, Signups};
use crate::entities::{Assertion, RequestOptions, Session, User, UserPatch};
use crate::error::AuthResult;
use crate::values::{AuthMethod, DisplayName, Email, FactorKind, Role, SessionToken, Username};

/// A fresh second factor: a current authenticator code or an unused recovery code, or an
/// assertion of a security key (ADR-009) answering the ceremony that
/// `MfaService::step_up_options` (or, at sign-in, `MfaService::sign_in_options`) started.
/// `&str` and `&String` convert into a code, `&Assertion` into a key.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum MfaProof<'a> {
    Code(&'a str),
    Key(&'a Assertion),
}

impl<'a> From<&'a str> for MfaProof<'a> {
    fn from(code: &'a str) -> Self {
        Self::Code(code)
    }
}

impl<'a> From<&'a String> for MfaProof<'a> {
    fn from(code: &'a String) -> Self {
        Self::Code(code)
    }
}

impl<'a> From<&'a Assertion> for MfaProof<'a> {
    fn from(assertion: &'a Assertion) -> Self {
        Self::Key(assertion)
    }
}

/// What `GET /auth/setup` reports, for first-run and sign-in screens.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SetupStatus {
    /// No active administrator exists yet: the first one needs the setup token (with password
    /// registration, or the Microsoft setup route).
    pub needs_setup: bool,
    /// Who may register with a password (`AUTH_REGISTRATION`; always `off` while password
    /// sign-in is off): a `pending` registration signs in to an account that waits for approval.
    pub registration: Signups,
    /// The enabled sign-in methods, so a client shows only those.
    pub methods: Vec<AuthMethod>,
    /// The fewest characters of a new password (`AUTH_PASSWORD_MIN_LENGTH`), which the client
    /// checks while password sign-in is on.
    pub password_min_length: u32,
    /// Where a client signs in with OpenID Connect, while `oidc` is enabled.
    pub oidc: Option<OidcProvider>,
    /// Where a client signs in with Google, while `google` is enabled.
    pub google: Option<OidcProvider>,
    /// Where a client signs in with Apple, while `apple` is enabled.
    pub apple: Option<OidcProvider>,
    /// Where a client signs in with Okta, while `okta` is enabled.
    pub okta: Option<OidcProvider>,
    /// Where a client signs in with Auth0, while `auth0` is enabled.
    pub auth0: Option<OidcProvider>,
    /// Password recovery by email is on (`AUTH_PASSWORD_RECOVERY_URL`), so a sign-in screen
    /// offers "Forgot password".
    pub password_recovery: bool,
    /// Starting email sign-in or password recovery needs a solved captcha
    /// (`AUTH_EMAIL_CAPTCHA`; always `false` while email sign-in is off).
    pub email_captcha: bool,
    /// Administrators can issue OPAQUE enrollments while password sign-in is enabled.
    pub administrator_password_enrollment: bool,
    /// Administrators can reset another account's MFA when explicitly enabled.
    pub administrator_mfa_reset: bool,
    /// New accounts start with end-to-end encryption (`AUTH_END_TO_END_BY_DEFAULT`), so a
    /// client makes the first vault without a server slot and shows the recovery key.
    pub end_to_end_by_default: bool,
    /// A person who adds or removes a second factor is asked whether their personal access
    /// tokens end or keep working ([`AuthConfig::access_token_choice`](crate::AuthConfig::access_token_choice)).
    pub access_token_choice: bool,
}

/// The provider a client signs in with an ID token at (OpenID Connect, Google, Apple, Okta, or
/// Auth0): what a sign-in screen shows and what the client's authorization request needs. Nothing
/// in it is secret.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct OidcProvider {
    /// The provider's name for sign-in screens (`AUTH_OIDC_NAME`, `Google`, `Apple`, `Okta`, or
    /// `Auth0`).
    pub name: String,
    /// The issuer URL; its discovery document names the authorization endpoint.
    pub issuer: String,
    /// The client id to sign in with.
    pub client_id: String,
}

impl OidcProvider {
    pub(crate) fn new(config: &OidcConfig) -> Self {
        Self {
            name: config.name().to_owned(),
            issuer: config.issuer().to_owned(),
            client_id: config.client_id().to_owned(),
        }
    }
}

/// A successful registration or sign-in. `token` is shown to the client once; only its hash is
/// stored.
#[derive(Clone, Debug)]
pub struct SignedIn {
    pub token: SessionToken,
    pub session: Session,
    pub user: User,
}

/// The outcome of a correct first factor while two-factor authentication may apply (ADR-008):
/// a session, or a second step the client finishes with [`MfaStep::challenge`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SignIn {
    /// No second step: signed in.
    Session(Box<SignedIn>),
    /// The account has a second factor: finish with `MfaService::verify`.
    MfaRequired(MfaStep),
    /// The account's role requires a second factor and none is enrolled: enroll an
    /// authenticator with `MfaService::enroll` and `MfaService::finish`.
    EnrollmentRequired(MfaStep),
}

impl SignIn {
    /// The session, when no second step is needed.
    pub fn session(self) -> Option<SignedIn> {
        match self {
            Self::Session(signed) => Some(*signed),
            _ => None,
        }
    }
}

/// The outcome of a proven OPAQUE password ([`crate::OpaqueService::login_finish`]): the
/// [`SignIn`] every method answers, and while the account's record was made under the previous
/// server setup (`AUTH_OPAQUE_KEY_PREVIOUS`, ADR-017), a rekey token. With it, the client
/// registers the same password under the current setup once it holds the session
/// ([`crate::OpaqueService::rekey_start`]), and then wraps a vault password slot again with
/// the new export key. Shown to the client once; only its hash is stored. `Debug` hides it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct OpaqueSignIn {
    pub outcome: SignIn,
    pub rekey: Option<SessionToken>,
    /// A new device token, unless the sign-in sent the one it has. The client keeps it for
    /// this account and sends it with its next password checks ([`crate::ClientInfo::with_device`]),
    /// which then count on their own.
    pub device: Option<SessionToken>,
}

impl OpaqueSignIn {
    /// The session, when no second step is needed.
    pub fn session(self) -> Option<SignedIn> {
        self.outcome.session()
    }
}

/// How many OPAQUE records each server setup answers ([`crate::AdminService::opaque_records`],
/// ADR-017): `current` under `AUTH_OPAQUE_KEY`, and `previous` under
/// `AUTH_OPAQUE_KEY_PREVIOUS` (`None` while none is set).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RecordCounts {
    pub current: u64,
    pub previous: Option<u64>,
}

/// The server's answer to the first message of an OPAQUE run (ADR-011): the token that names
/// the server's state (shown to the client once; only its hash is stored), the protocol
/// message for the client, and when the state expires.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct OpaqueStep {
    pub token: SessionToken,
    /// A credential response (sign-in) or a registration response (registration, enrollment).
    pub response: Vec<u8>,
    pub expires_at: Timestamp,
    /// An enrollment's: the account's username, so the client can show whose password it sets
    /// and sign in with it afterwards. `None` for the other operations.
    pub username: Option<Username>,
}

/// An enrollment an administrator handed out (ADR-011): the account, the single-use token the
/// user registers an OPAQUE password with (shown once; only its hash is stored), and when it
/// expires. Deliver the token to the person, for example in the fragment of a link to the
/// application's enrollment page. `Debug` hides the token.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Enrollment {
    pub user: User,
    pub token: SessionToken,
    pub expires_at: Timestamp,
    /// What the reset ended and left (nothing for an invitation).
    pub access: AccessLeft,
}

/// What a password change or reset ended beside the account's sessions and access tokens, for
/// applications to show the person.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct AccessLeft {
    /// The sign-in passkeys it removed (ADR-015): the person registers them again.
    pub passkeys_ended: u64,
    /// The verified address that can still sign in by mail, while email sign-in is on. When it
    /// is not the person's own, remove it.
    pub sign_in_email: Option<Email>,
    /// Whether the server cannot open the account, because only the person's devices can or it
    /// lost its copy of the key (ADR-029): what they stored needs one of their other keys, and a
    /// new password alone does not open it. Say so.
    pub content_needs_key: bool,
}

/// The server's answer to the start of an OPAQUE password change: the state's token, the
/// credential response that lets the client prove the current password, and the registration
/// response for the new one.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct OpaqueChange {
    pub token: SessionToken,
    pub credential_response: Vec<u8>,
    pub registration_response: Vec<u8>,
    pub expires_at: Timestamp,
}

/// A pending second step: the challenge token (shown to the client once; only its hash is
/// stored), the factor kinds the account can use, and when the challenge expires.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct MfaStep {
    pub challenge: SessionToken,
    /// Empty for an enrollment challenge.
    pub factors: Vec<FactorKind>,
    pub expires_at: Timestamp,
}

/// The start of a passkey sign-in (ADR-015): the token that names the ceremony (shown to the
/// client once; only its hash is stored), the options for `navigator.credentials.get` with an
/// empty `allowCredentials` (usernameless, `mediation: "conditional"` works), and when the
/// ceremony expires.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PasskeyStart {
    pub token: SessionToken,
    pub options: RequestOptions,
    pub expires_at: Timestamp,
}

/// A new authenticator secret, shown once: the base32 secret to type in and the `otpauth://`
/// URI to show as a QR code. `Debug` hides both.
#[derive(Clone)]
#[non_exhaustive]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
}

impl fmt::Debug for TotpSetup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpSetup")
            .field("secret", &"***")
            .field("uri", &"***")
            .finish()
    }
}

/// The caller's two-factor state, for account screens.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct MfaSummary {
    /// The kinds the account can verify with, primary ones first.
    pub factors: Vec<FactorKind>,
    /// Unused recovery codes.
    pub recovery_codes: u32,
    /// Whether the account's role requires a second factor (`AUTH_MFA_REQUIRED_ROLES`).
    pub required: bool,
}

/// An account an administrator invites under OPAQUE (ADR-011): created without a credential,
/// with an [`Enrollment`] the person sets their password with.
#[derive(Clone, Debug)]
pub struct Invitee {
    pub(crate) username: Username,
    pub(crate) display_name: DisplayName,
    pub(crate) role: Role,
}

impl Invitee {
    /// Validates every field.
    pub fn new(username: &str, display_name: &str, role: Role) -> AuthResult<Self> {
        Ok(Self {
            username: Username::new(username)?,
            display_name: DisplayName::new(display_name)?,
            role,
        })
    }
}

/// An administrator's change to an account. Every setter is optional. A password reset is
/// `AdminService::enroll`.
#[derive(Clone, Debug, Default)]
pub struct UserChanges {
    pub(crate) patch: UserPatch,
}

impl UserChanges {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn display_name(mut self, display_name: DisplayName) -> Self {
        self.patch.display_name = Some(display_name);
        self
    }

    #[must_use]
    pub fn role(mut self, role: Role) -> Self {
        self.patch.role = Some(role);
        self
    }

    #[must_use]
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.patch.disabled = Some(disabled);
        self
    }

    /// Removes the account's email address, so no code, link, or recovery mail for it works.
    /// It spends the account's password enrollment too, which a recovery mail may have opened:
    /// remove the address first, then reset the password ([`crate::AdminService::enroll`]).
    #[must_use]
    pub fn remove_email(mut self) -> Self {
        self.patch.remove_email = true;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.patch.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitees_are_validated() {
        assert!(Invitee::new("alice", "Alice", Role::User).is_ok());
        assert!(Invitee::new("a", "Alice", Role::User).is_err());
        assert!(Invitee::new("alice", " ", Role::User).is_err());
    }

    #[test]
    fn user_changes_start_empty() {
        assert!(UserChanges::new().is_empty());
        assert!(!UserChanges::new().disabled(true).is_empty());
    }
}
