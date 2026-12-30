//! `AuthError`: every failure a service returns.
//!
//! Variants carry human-readable messages and stable codes (`INVALID_CREDENTIALS`,
//! `ACCOUNT_LOCKED`, ...). Only `Internal` uses a dotted key (`rsauth.users.insert.failed`),
//! which is for logs; clients only ever see a generic message for it ([`AuthError::public_message`]).
//! [`AuthError::status`] gives the HTTP status code as a plain number, so applications on any
//! framework answer the way the axum adapter does; this crate still depends on no HTTP crate.

/// A boxed error from infrastructure code (database driver, hasher, and so on).
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// The result type of every port and service.
pub type AuthResult<T> = Result<T, AuthError>;

/// Every failure an RSAuth service returns. New variants may appear in any release, so match
/// with a wildcard arm and fall back on [`AuthError::code`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// Wrong username or password; deliberately does not say which. Maps to 401.
    #[error("Invalid username or password.")]
    InvalidCredentials,

    /// The bearer token is missing, expired, or revoked. Maps to 401.
    #[error("Sign in to continue.")]
    Unauthorized,

    /// The caller is signed in but may not do this. Maps to 403.
    #[error("{message}")]
    Forbidden { message: String },

    /// Input failed validation. `field` names the request field. Maps to 400.
    #[error("{message}")]
    Validation { field: String, message: String },

    /// The entity (`"User"`, `"Session"`) does not exist. Maps to 404.
    #[error("{entity} not found.")]
    NotFound { entity: &'static str },

    /// Another account already uses this username (compared case-insensitively). Maps to 409.
    #[error("This username is already taken.")]
    UsernameTaken,

    /// No account exists yet and the setup token was missing or wrong. Maps to 403.
    #[error("A valid setup token is required to create the first account.")]
    SetupRequired,

    /// Accounts exist and open registration is turned off. Maps to 403.
    #[error("Registration is closed. Ask an administrator to create your account.")]
    RegistrationClosed,

    /// The change would leave no enabled administrator who can sign in. Maps to 422.
    #[error("At least one enabled administrator who can sign in must remain.")]
    LastAdministrator,

    /// The account cannot be deleted while other records refer to it (an application table that
    /// references `auth.users (id)` without `ON DELETE CASCADE` or `SET NULL`). Maps to 409.
    #[error(
        "Other records still refer to this account, so it cannot be deleted. Disable it instead."
    )]
    UserInUse,

    /// The client sent too many requests or too many failed sign-ins. Maps to 429.
    #[error("Too many requests. Try again in {}.", seconds(.retry_after_secs))]
    RateLimited { retry_after_secs: u64 },

    /// The account is temporarily locked after repeated wrong passwords. Maps to 429.
    #[error("Too many failed sign-in attempts. Try again in {}.", minutes(.retry_after_secs))]
    AccountLocked { retry_after_secs: u64 },

    /// The account was created by a first sign-in with an identity provider and waits for the
    /// application or an administrator to approve it. Maps to 403.
    #[error("This account is waiting for approval.")]
    AccountPending,

    /// The sign-in method this operation belongs to is not enabled on this server
    /// (`AUTH_METHODS`). Maps to 403.
    #[error("The {method} sign-in method is not enabled.")]
    MethodDisabled { method: &'static str },

    /// An email sign-in code or link is wrong, expired, used, or out of attempts;
    /// deliberately does not say which. Maps to 401.
    #[error("The code or link is invalid or has expired. Request a new one.")]
    InvalidCode,

    /// The captcha answer of a request for a mail is missing, wrong, expired, or used
    /// (`AUTH_EMAIL_CAPTCHA`); deliberately does not say which. Solve a new challenge. Maps to
    /// 400.
    #[error("The captcha was not solved, or its answer has expired. Try again.")]
    InvalidCaptcha,

    /// Another account already verified this email address. Maps to 409.
    #[error("Another account already uses this email address.")]
    EmailTaken,

    /// The operation needs a recent sign-in (within `AUTH_RECENT_SIGNIN_MINUTES`), and the
    /// caller's session is older, or the caller has no session whose sign-in time RSAuth knows
    /// (Microsoft sign-in). Sign in again, then retry. Maps to 401.
    #[error("Sign in again to continue.")]
    ReauthRequired,

    /// The user already has an end-to-end encryption vault. Maps to 409.
    #[error("End-to-end encryption is already set up for this account.")]
    VaultExists,

    /// The user has no end-to-end encryption vault. Maps to 404.
    #[error("End-to-end encryption is not set up for this account.")]
    VaultMissing,

    /// The vault changed since the client read it (its `epoch` moved on). Read the vault again,
    /// then retry. Maps to 409.
    #[error("The encryption keys changed on another device. Reload them and try again.")]
    VaultConflict,

    /// Another session of the account has a vault transfer open. It ends by itself. Maps to 409.
    #[error("Another device is being added. Try again in {}.", seconds(.retry_after_secs))]
    TransferPending { retry_after_secs: u64 },

    /// The proof of key possession does not match the vault: the caller does not hold the data
    /// key. Maps to 403.
    #[error("Unlock end-to-end encryption on this device to change it.")]
    ProofInvalid,

    /// The change would remove the vault's last key slot. Maps to 422.
    #[error("At least one way to unlock the encryption key must remain.")]
    LastSlot,

    /// The sharing key or the group changed since the client read it. Read it again, then retry.
    /// Maps to 409.
    #[error("This was changed on another device. Reload it and try again.")]
    SharingConflict,

    /// A former group member must ask to rejoin before they can be invited again. Maps to 400.
    #[error("Somebody left this group and has to ask to rejoin it.")]
    LeftGroup,

    /// Only the person's own devices can open the account (ADR-029): the server holds no copy of its
    /// key. Maps to 409.
    #[error(
        "Only your devices can open this account. Unlock it with your passkey, password, recovery key, or passphrase."
    )]
    VaultClosed,

    /// The server cannot open its copy of the account's key any more, for example because
    /// `AUTH_ENCRYPTION_KEY` was lost. A device that has the key gives it another one. Maps to 409.
    #[error(
        "The server lost its key to this account. Open the app on a device where you are signed in, or start over."
    )]
    ServerKeyLost,

    /// The account cannot start over while the application's records still refer to the vault (a
    /// foreign key that references `auth.vaults (user_id)` without `ON DELETE CASCADE`). Maps to
    /// 409.
    #[error("Encrypted data still needs this key. Delete the data before you start over.")]
    VaultInUse,

    /// The last accepted manager of a standalone group cannot leave. Maps to 422.
    #[error("Make somebody else a manager first.")]
    LastManager,

    /// The first factor was right and the account's role requires two-factor authentication,
    /// which it has not set up, but the call cannot continue to enrollment: use the call that
    /// returns a `SignIn` outcome. Maps to 401.
    #[error("Set up two-factor authentication to finish signing in.")]
    MfaEnrollmentRequired,

    /// Too many wrong second factors: the second step is locked for a while. Maps to 429.
    #[error("Too many wrong codes. Try again in {}.", minutes(.retry_after_secs))]
    MfaLocked { retry_after_secs: u64 },

    /// The operation is sensitive and the account has a second factor: it needs a session that
    /// verified the second factor (`aal2`) at sign-in or by a step-up within
    /// `AUTH_RECENT_SIGNIN_MINUTES`. Step up, then retry. Maps to 401.
    #[error("Confirm it is you with your second factor to continue.")]
    StepUpRequired,

    /// The change would remove the account's last primary second factor while its role
    /// requires two-factor authentication. Maps to 422.
    #[error("Your role requires two-factor authentication, so the last factor must stay.")]
    LastFactor,

    /// The change would remove the last thing that answers the account's second step: a stored
    /// security key still asks for it, but the server takes no security keys now. Maps to 422 with
    /// the code of [`AuthError::LastFactor`].
    #[error(
        "Your account has a security key that this server does not take at the moment, so your \
         authenticator app or an unused recovery code must stay."
    )]
    LastAnswer,

    /// The address or passkey to remove is the only way left to sign in to the account. Maps to
    /// 422.
    #[error("This is the only way left to sign in to your account. {hint}")]
    LastSignIn {
        /// What the person can do first, or instead.
        hint: String,
    },

    /// A second factor is added or removed while the server leaves the account's personal access
    /// tokens to the person (`AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE=false`), and the request
    /// does not say whether they end. Nothing changed. Maps to 422.
    #[error("Choose whether your access tokens end with this change or keep working.")]
    AccessTokenChoiceRequired,

    /// An authenticator app is already set up for the account; remove it first. Maps to 409.
    #[error("An authenticator app is already set up for this account.")]
    FactorExists,

    /// A passkey sign-in did not pass: the assertion does not verify, the passkey is unknown or
    /// not registered for sign-in, the user was not verified, or the ceremony is unknown,
    /// expired, or spent; deliberately does not say which. Maps to 401.
    #[error("This passkey was not accepted. Try again, or sign in another way.")]
    PasskeyRejected,

    /// Infrastructure failure. `key` is a dotted log key, never shown to clients. Maps to 500.
    #[error("{key}")]
    Internal {
        key: String,
        #[source]
        source: Option<BoxError>,
    },
}

impl AuthError {
    /// The message every service uses when a role check fails.
    pub const FORBIDDEN: &'static str = "You do not have permission to do this.";

    /// The message when a personal access token lacks the scope a route needs (ADR-022).
    pub const SCOPE_MISSING: &'static str = "This access token does not allow this.";

    /// What clients see instead of a server error's key and source.
    pub const INTERNAL_MESSAGE: &'static str = "An unexpected error occurred.";

    /// Enrollment would delete the last factor along with the sign-in passkeys.
    pub fn enrollment_clears_mfa() -> Self {
        Self::forbidden(
            "Password enrollment would remove your last second factor. Use a remaining sign-in method or contact your administrator.",
        )
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden {
            message: message.into(),
        }
    }

    pub fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation {
            field: field.into(),
            message: message.into(),
        }
    }

    pub fn not_found(entity: &'static str) -> Self {
        Self::NotFound { entity }
    }

    /// Wraps an infrastructure failure under a dotted log key.
    pub fn internal(key: impl Into<String>, source: impl Into<BoxError>) -> Self {
        Self::Internal {
            key: key.into(),
            source: Some(source.into()),
        }
    }

    /// Renames the failing field of a [`AuthError::Validation`] (for example `password` to
    /// `new`); other variants are unchanged.
    #[must_use]
    pub fn with_field(mut self, name: impl Into<String>) -> Self {
        if let Self::Validation { field, .. } = &mut self {
            *field = name.into();
        }
        self
    }

    /// Stable machine-readable code for clients and log filters.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden { .. } => "FORBIDDEN",
            Self::Validation { .. } => "VALIDATION_ERROR",
            Self::NotFound { .. } => "ENTITY_NOT_FOUND",
            Self::UsernameTaken => "USERNAME_TAKEN",
            Self::SetupRequired => "SETUP_REQUIRED",
            Self::RegistrationClosed => "REGISTRATION_CLOSED",
            Self::LastAdministrator => "LAST_ADMINISTRATOR",
            Self::UserInUse => "USER_IN_USE",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::AccountLocked { .. } => "ACCOUNT_LOCKED",
            Self::AccountPending => "ACCOUNT_PENDING",
            Self::MethodDisabled { .. } => "METHOD_DISABLED",
            Self::InvalidCode => "INVALID_CODE",
            Self::InvalidCaptcha => "INVALID_CAPTCHA",
            Self::EmailTaken => "EMAIL_TAKEN",
            Self::ReauthRequired => "REAUTH_REQUIRED",
            Self::VaultExists => "VAULT_EXISTS",
            Self::VaultMissing => "VAULT_MISSING",
            Self::VaultConflict => "VAULT_CONFLICT",
            Self::TransferPending { .. } => "VAULT_TRANSFER_PENDING",
            Self::ProofInvalid => "PROOF_INVALID",
            Self::LastSlot => "LAST_SLOT",
            Self::SharingConflict => "SHARING_CONFLICT",
            Self::LeftGroup => "LEFT_GROUP",
            Self::VaultClosed => "VAULT_CLOSED",
            Self::ServerKeyLost => "SERVER_KEY_LOST",
            Self::VaultInUse => "VAULT_IN_USE",
            Self::LastManager => "LAST_MANAGER",
            Self::MfaEnrollmentRequired => "MFA_ENROLLMENT_REQUIRED",
            Self::MfaLocked { .. } => "MFA_LOCKED",
            Self::StepUpRequired => "STEP_UP_REQUIRED",
            Self::LastFactor | Self::LastAnswer => "LAST_FACTOR",
            Self::LastSignIn { .. } => "LAST_SIGN_IN",
            Self::AccessTokenChoiceRequired => "ACCESS_TOKEN_CHOICE_REQUIRED",
            Self::FactorExists => "FACTOR_EXISTS",
            Self::PasskeyRejected => "PASSKEY_REJECTED",
            Self::Internal { .. } => "INTERNAL_ERROR",
        }
    }

    /// Seconds the client should wait (`Retry-After`) for the variants that limit retries.
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_secs }
            | Self::AccountLocked { retry_after_secs }
            | Self::MfaLocked { retry_after_secs }
            | Self::TransferPending { retry_after_secs } => Some(*retry_after_secs),
            _ => None,
        }
    }

    /// The HTTP status code to answer with. `401` answers also carry `WWW-Authenticate: Bearer`,
    /// and `429` answers `Retry-After` ([`AuthError::retry_after_secs`]).
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidCredentials
            | Self::Unauthorized
            | Self::InvalidCode
            | Self::ReauthRequired
            | Self::MfaEnrollmentRequired
            | Self::StepUpRequired
            | Self::PasskeyRejected => 401,
            Self::Forbidden { .. }
            | Self::SetupRequired
            | Self::RegistrationClosed
            | Self::AccountPending
            | Self::MethodDisabled { .. }
            | Self::ProofInvalid => 403,
            Self::Validation { .. } | Self::InvalidCaptcha | Self::LeftGroup => 400,
            Self::NotFound { .. } | Self::VaultMissing => 404,
            Self::UsernameTaken
            | Self::UserInUse
            | Self::EmailTaken
            | Self::VaultExists
            | Self::VaultConflict
            | Self::TransferPending { .. }
            | Self::SharingConflict
            | Self::VaultClosed
            | Self::ServerKeyLost
            | Self::VaultInUse
            | Self::FactorExists => 409,
            Self::LastAdministrator
            | Self::LastSlot
            | Self::LastFactor
            | Self::LastAnswer
            | Self::LastSignIn { .. }
            | Self::AccessTokenChoiceRequired
            | Self::LastManager => 422,
            Self::RateLimited { .. } | Self::AccountLocked { .. } | Self::MfaLocked { .. } => 429,
            Self::Internal { .. } => 500,
        }
    }

    /// The message to show clients: the human-readable message, or a generic one for a server
    /// error, whose dotted key and source belong in the log only.
    pub fn public_message(&self) -> String {
        if self.status() >= 500 {
            Self::INTERNAL_MESSAGE.to_owned()
        } else {
            self.to_string()
        }
    }
}

/// "1 second", "45 seconds".
fn seconds(secs: &u64) -> String {
    plural(*secs, "second")
}

/// Whole minutes, rounded up and at least one: "1 minute", "15 minutes".
fn minutes(secs: &u64) -> String {
    plural(secs.div_ceil(60).max(1), "minute")
}

fn plural(count: u64, unit: &str) -> String {
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        let cases = [
            (AuthError::InvalidCredentials, "INVALID_CREDENTIALS"),
            (AuthError::Unauthorized, "UNAUTHORIZED"),
            (AuthError::forbidden("No."), "FORBIDDEN"),
            (
                AuthError::validation("username", "Bad."),
                "VALIDATION_ERROR",
            ),
            (AuthError::not_found("User"), "ENTITY_NOT_FOUND"),
            (AuthError::UsernameTaken, "USERNAME_TAKEN"),
            (AuthError::SetupRequired, "SETUP_REQUIRED"),
            (AuthError::RegistrationClosed, "REGISTRATION_CLOSED"),
            (AuthError::LastAdministrator, "LAST_ADMINISTRATOR"),
            (AuthError::UserInUse, "USER_IN_USE"),
            (AuthError::InvalidCode, "INVALID_CODE"),
            (AuthError::EmailTaken, "EMAIL_TAKEN"),
            (AuthError::ReauthRequired, "REAUTH_REQUIRED"),
            (AuthError::VaultExists, "VAULT_EXISTS"),
            (AuthError::VaultMissing, "VAULT_MISSING"),
            (AuthError::VaultConflict, "VAULT_CONFLICT"),
            (
                AuthError::TransferPending {
                    retry_after_secs: 1,
                },
                "VAULT_TRANSFER_PENDING",
            ),
            (AuthError::ProofInvalid, "PROOF_INVALID"),
            (AuthError::LastSlot, "LAST_SLOT"),
            (AuthError::SharingConflict, "SHARING_CONFLICT"),
            (AuthError::LeftGroup, "LEFT_GROUP"),
            (AuthError::VaultClosed, "VAULT_CLOSED"),
            (AuthError::ServerKeyLost, "SERVER_KEY_LOST"),
            (AuthError::VaultInUse, "VAULT_IN_USE"),
            (AuthError::LastManager, "LAST_MANAGER"),
            (AuthError::MfaEnrollmentRequired, "MFA_ENROLLMENT_REQUIRED"),
            (
                AuthError::MfaLocked {
                    retry_after_secs: 1,
                },
                "MFA_LOCKED",
            ),
            (AuthError::StepUpRequired, "STEP_UP_REQUIRED"),
            (AuthError::LastFactor, "LAST_FACTOR"),
            (AuthError::LastAnswer, "LAST_FACTOR"),
            (
                AuthError::LastSignIn {
                    hint: String::new(),
                },
                "LAST_SIGN_IN",
            ),
            (
                AuthError::AccessTokenChoiceRequired,
                "ACCESS_TOKEN_CHOICE_REQUIRED",
            ),
            (AuthError::FactorExists, "FACTOR_EXISTS"),
            (AuthError::PasskeyRejected, "PASSKEY_REJECTED"),
            (
                AuthError::RateLimited {
                    retry_after_secs: 1,
                },
                "RATE_LIMITED",
            ),
            (
                AuthError::AccountLocked {
                    retry_after_secs: 1,
                },
                "ACCOUNT_LOCKED",
            ),
            (AuthError::AccountPending, "ACCOUNT_PENDING"),
            (AuthError::InvalidCaptcha, "INVALID_CAPTCHA"),
            (
                AuthError::MethodDisabled { method: "password" },
                "METHOD_DISABLED",
            ),
            (
                AuthError::internal("rsauth.users.insert.failed", "boom"),
                "INTERNAL_ERROR",
            ),
        ];
        for (error, code) in cases {
            assert_eq!(error.code(), code);
        }
    }

    #[test]
    fn messages_are_human_readable() {
        assert_eq!(
            AuthError::InvalidCredentials.to_string(),
            "Invalid username or password."
        );
        assert_eq!(
            AuthError::not_found("Session").to_string(),
            "Session not found."
        );
        assert_eq!(
            AuthError::validation("username", "Username is too short.").to_string(),
            "Username is too short."
        );
        assert_eq!(
            AuthError::MethodDisabled { method: "password" }.to_string(),
            "The password sign-in method is not enabled."
        );
    }

    #[test]
    fn locked_message_rounds_up_to_whole_minutes() {
        let message = |secs| {
            AuthError::AccountLocked {
                retry_after_secs: secs,
            }
            .to_string()
        };
        assert_eq!(
            message(900),
            "Too many failed sign-in attempts. Try again in 15 minutes."
        );
        assert_eq!(
            message(61),
            "Too many failed sign-in attempts. Try again in 2 minutes."
        );
        assert_eq!(
            message(5),
            "Too many failed sign-in attempts. Try again in 1 minute."
        );
    }

    #[test]
    fn mfa_locks_name_the_wait() {
        let error = AuthError::MfaLocked {
            retry_after_secs: 900,
        };
        assert_eq!(
            error.to_string(),
            "Too many wrong codes. Try again in 15 minutes."
        );
        assert_eq!(error.retry_after_secs(), Some(900));
    }

    #[test]
    fn rate_limited_message_counts_seconds() {
        let error = AuthError::RateLimited {
            retry_after_secs: 1,
        };
        assert_eq!(
            error.to_string(),
            "Too many requests. Try again in 1 second."
        );
        assert_eq!(error.retry_after_secs(), Some(1));
        assert_eq!(AuthError::Unauthorized.retry_after_secs(), None);
    }

    #[test]
    fn renames_the_validation_field() {
        let error = AuthError::validation("password", "Too short.").with_field("new");
        assert!(matches!(error, AuthError::Validation { field, .. } if field == "new"));
        let other = AuthError::Unauthorized.with_field("new");
        assert!(matches!(other, AuthError::Unauthorized));
    }

    #[test]
    fn statuses_are_stable() {
        let cases = [
            (AuthError::InvalidCredentials, 401),
            (AuthError::Unauthorized, 401),
            (AuthError::forbidden("No."), 403),
            (AuthError::SetupRequired, 403),
            (AuthError::RegistrationClosed, 403),
            (AuthError::AccountPending, 403),
            (AuthError::MethodDisabled { method: "password" }, 403),
            (AuthError::validation("username", "Bad."), 400),
            (AuthError::InvalidCaptcha, 400),
            (AuthError::not_found("User"), 404),
            (AuthError::UsernameTaken, 409),
            (AuthError::UserInUse, 409),
            (AuthError::InvalidCode, 401),
            (AuthError::EmailTaken, 409),
            (AuthError::ReauthRequired, 401),
            (AuthError::VaultExists, 409),
            (AuthError::VaultMissing, 404),
            (AuthError::VaultConflict, 409),
            (
                AuthError::TransferPending {
                    retry_after_secs: 1,
                },
                409,
            ),
            (AuthError::ProofInvalid, 403),
            (AuthError::LastSlot, 422),
            (AuthError::SharingConflict, 409),
            (AuthError::LeftGroup, 400),
            (AuthError::VaultClosed, 409),
            (AuthError::ServerKeyLost, 409),
            (AuthError::VaultInUse, 409),
            (AuthError::LastManager, 422),
            (AuthError::LastAdministrator, 422),
            (AuthError::MfaEnrollmentRequired, 401),
            (
                AuthError::MfaLocked {
                    retry_after_secs: 60,
                },
                429,
            ),
            (AuthError::StepUpRequired, 401),
            (AuthError::LastFactor, 422),
            (AuthError::LastAnswer, 422),
            (
                AuthError::LastSignIn {
                    hint: String::new(),
                },
                422,
            ),
            (AuthError::AccessTokenChoiceRequired, 422),
            (AuthError::FactorExists, 409),
            (
                AuthError::RateLimited {
                    retry_after_secs: 1,
                },
                429,
            ),
            (
                AuthError::AccountLocked {
                    retry_after_secs: 1,
                },
                429,
            ),
            (
                AuthError::internal("rsauth.users.insert.failed", "boom"),
                500,
            ),
        ];
        for (error, status) in cases {
            assert_eq!(error.status(), status, "{error:?}");
        }
    }

    #[test]
    fn public_messages_hide_internal_keys() {
        let error = AuthError::internal("rsauth.users.insert.failed", "connection reset");
        assert_eq!(error.public_message(), AuthError::INTERNAL_MESSAGE);
        assert_eq!(
            AuthError::UsernameTaken.public_message(),
            AuthError::UsernameTaken.to_string()
        );
    }

    #[test]
    fn internal_errors_display_their_key_and_keep_the_source() {
        let error = AuthError::internal("rsauth.users.insert.failed", "connection reset");
        assert_eq!(error.to_string(), "rsauth.users.insert.failed");
        assert!(std::error::Error::source(&error).is_some());
    }
}
