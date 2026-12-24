//! `Notices`: the mails that tell a person that the ways into their account changed, sent to the
//! account's verified address while email sign-in is enabled. A notice carries no code or link,
//! and a failure to send one never fails the change.

use std::sync::Arc;

use crate::config::{AuthConfig, EmailConfig};
use crate::entities::Purpose;
use crate::ports::{Mail, Mailer, Ports, UserRepository};
use crate::services::shared::escape;
use crate::values::{AuthMethod, Email, UserId};

/// What happened to the account's authenticators and keys.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FactorChange {
    AuthenticatorAdded,
    AuthenticatorRemoved,
    /// A security key, or a sign-in passkey.
    KeyAdded {
        sign_in: bool,
    },
    KeyRemoved,
    /// An administrator cleared every second factor.
    Reset,
    /// A new password, or a reset to one, removed the sign-in passkeys.
    PasskeysEnded,
}

impl FactorChange {
    fn sentence(self) -> &'static str {
        match self {
            Self::AuthenticatorAdded => "An authenticator app was added to",
            Self::AuthenticatorRemoved => "The authenticator app was removed from",
            Self::KeyAdded { sign_in: false } => "A security key was added to",
            Self::KeyAdded { sign_in: true } => "A passkey that signs in was added to",
            Self::KeyRemoved => "A security key or passkey was removed from",
            Self::Reset => "An administrator removed every second factor and passkey from",
            Self::PasskeysEnded => "A password change or reset removed the sign-in passkeys from",
        }
    }
}

/// Sends the notices; does nothing without email sign-in and a mailer.
#[derive(Clone)]
pub(crate) struct Notices {
    users: Arc<dyn UserRepository>,
    mail: Option<(Arc<dyn Mailer>, EmailConfig)>,
}

impl Notices {
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> Self {
        let mailer = ports.notices.clone().or_else(|| ports.mailer.clone());
        let email = config
            .enabled(AuthMethod::Email)
            .then(|| config.email().cloned())
            .flatten();
        Self {
            users: ports.users.clone(),
            mail: mailer.zip(email),
        }
    }

    /// Tells the verified address of `user` about `change`.
    pub(crate) async fn factors(&self, user: UserId, change: FactorChange) {
        let Some((mailer, config)) = &self.mail else {
            return;
        };
        let to = match self.users.get(user).await {
            Ok(found) => found.and_then(|user| user.verified_email().cloned()),
            Err(error) => {
                tracing::warn!(user_id = %user, error = %error, "rsauth.notice.failed");
                return;
            }
        };
        if let Some(to) = to {
            send(mailer.as_ref(), user, factor_mail(config, to, change)).await;
        }
    }
}

async fn send(mailer: &dyn Mailer, user: UserId, mail: Mail) {
    match mailer.send(&mail).await {
        Ok(()) => {
            tracing::info!(user_id = %user, email = %mail.recipient(), "rsauth.notice.sent");
        }
        Err(error) => tracing::warn!(
            user_id = %user,
            email = %mail.recipient(),
            error = %error,
            "rsauth.notice.failed"
        ),
    }
}

fn factor_mail(config: &EmailConfig, to: Email, change: FactorChange) -> Mail {
    let (subject, account) = match config.product() {
        Some(product) => (
            format!("The sign-in security of your {product} account changed"),
            format!("your {product} account"),
        ),
        None => (
            "The sign-in security of your account changed".to_owned(),
            "your account".to_owned(),
        ),
    };
    let body = format!("{} {account}.", change.sentence());
    notice_mail(to, subject, &body, Purpose::Security)
}

/// A notice with `body`, and the advice for a change the person did not make.
pub(crate) fn notice_mail(to: Email, subject: String, body: &str, purpose: Purpose) -> Mail {
    let closing = "If you did not make this change, contact the administrator right away.";
    let text = format!("{body}\n\n{closing}\n");
    let html = format!(
        "<!DOCTYPE html>\n<html>\n<body>\n<p>{}</p>\n<p>{}</p>\n</body>\n</html>\n",
        escape(body),
        escape(closing)
    );
    Mail {
        to,
        subject,
        text,
        html,
        code: String::new(),
        link: None,
        purpose,
        reject: None,
    }
}
