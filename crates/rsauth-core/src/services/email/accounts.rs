//! The account of a first sign-in by mail, created with a free username.

use crate::config::Signups;
use crate::entities::{NewUser, User, derive_username};
use crate::error::{AuthError, AuthResult};
use crate::services::email::EmailService;
use crate::values::{DisplayName, Email, Role, UserId};

/// Numbered username suffixes tried after the derived name, before random ones.
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=5;
/// Random username suffixes tried after the numbered ones.
const RANDOM: usize = 2;

impl EmailService {
    /// Creates the account of a first sign-in when `AUTH_EMAIL_NEW_ACCOUNTS` allows it, trying
    /// the address's local part, then numbered and random suffixes while one is taken.
    pub(super) async fn provision(&self, email: &Email) -> AuthResult<User> {
        let pending = match self.config.new_accounts() {
            Signups::Pending => true,
            Signups::Open => false,
            _ => return Err(AuthError::RegistrationClosed),
        };
        let now = self.clock.now();
        let numbered = NUMBERED.map(|number| Some(number.to_string()));
        let random = (0..RANDOM).map(|_| Some(random_suffix()));
        for suffix in std::iter::once(None).chain(numbered).chain(random) {
            let username = derive_username(email.local(), suffix.as_deref());
            let display_name = DisplayName::new(email.local())
                .unwrap_or_else(|_| DisplayName::stored(username.as_str()));
            let user = NewUser {
                id: UserId::generate(),
                username,
                display_name,
                role: Role::User,
                created_at: now,
            };
            match self.emails.enroll(user, email, pending).await {
                Ok((user, created)) => {
                    if created {
                        tracing::info!(user_id = %user.id, pending, "rsauth.email.account-created");
                    }
                    return Ok(user);
                }
                Err(AuthError::UsernameTaken) => {}
                Err(error) => return Err(error),
            }
        }
        Err(AuthError::internal(
            "rsauth.email.username-unavailable",
            "every username tried for a new account was taken",
        ))
    }
}

/// Eight hex digits from the random part of a fresh UUID v7.
fn random_suffix() -> String {
    let simple = UserId::generate().as_uuid().simple().to_string();
    simple[simple.len() - 8..].to_owned()
}
