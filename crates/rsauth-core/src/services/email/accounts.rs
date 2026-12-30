//! The account of a first sign-in by mail, created with a free username.

use crate::config::Signups;
use crate::entities::{NewUser, User, derive_username};
use crate::error::{AuthError, AuthResult};
use crate::services::email::EmailService;
use crate::services::username::with_free_username;
use crate::values::{DisplayName, Email, Role, UserId};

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
        let create = |suffix: Option<String>| {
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
            self.emails.enroll(user, email, pending)
        };
        let (user, created) = with_free_username(
            create,
            "rsauth.email.username-unavailable",
            "every username tried for a new account was taken".to_owned(),
        )
        .await?;
        if created {
            tracing::info!(user_id = %user.id, pending, "rsauth.email.account-created");
        }
        Ok(user)
    }
}
