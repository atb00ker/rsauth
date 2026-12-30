//! `Notices`: the mails that tell a person that the ways into their account changed, sent to the
//! account's verified address while email sign-in is enabled. A notice carries no code or link,
//! and a failure to send one never fails the change.

use std::sync::Arc;

use crate::config::{AuthConfig, EmailConfig};
use crate::entities::Purpose;
use crate::entities::User;
use crate::ports::{Mail, Mailer, Ports, Spawner, UserRepository};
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
    spawner: Option<Arc<dyn Spawner>>,
    /// Whether email sign-in is enabled.
    email: bool,
}

impl Notices {
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> Self {
        let email = config
            .enabled(AuthMethod::Email)
            .then(|| config.email().cloned())
            .flatten();
        Self {
            users: ports.users.clone(),
            mail: ports.mailer.clone().zip(email),
            spawner: ports.spawner.clone(),
            email: config.enabled(AuthMethod::Email),
        }
    }

    /// The address of `user` that signs in by mail: the verified one, while email sign-in is
    /// enabled.
    pub(crate) fn sign_in_email(&self, user: &User) -> Option<Email> {
        user.verified_email().filter(|_| self.email).cloned()
    }

    /// Tells the address `previous` that the account of `user` now has `new`.
    #[cfg(feature = "email")]
    pub(crate) async fn changed(&self, user: UserId, previous: Email, new: &Email) {
        let Some((mailer, config)) = &self.mail else {
            return;
        };
        let mail = crate::services::email::message::notice(config, previous, new);
        self.send(mailer.clone(), user, mail).await;
    }

    /// Tells the address `to` that the account of `user` no longer has it.
    pub(crate) async fn removed(&self, user: UserId, to: Email) {
        let Some((mailer, config)) = &self.mail else {
            return;
        };
        let account = account(config);
        let body = format!(
            "This email address was removed from {account}. Sign-in codes and links no longer \
             come here."
        );
        let subject = match config.product() {
            Some(product) => format!("Your email address for {product} was removed"),
            None => "Your email address was removed".to_owned(),
        };
        let mail = notice_mail(to, subject, &body, Purpose::Changed);
        self.send(mailer.clone(), user, mail).await;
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
            self.send(mailer.clone(), user, factor_mail(config, to, change))
                .await;
        }
    }

    /// Sends `mail` once and logs how that ended, where the sending ends.
    async fn send(&self, mailer: Arc<dyn Mailer>, user: UserId, mail: Mail) {
        let work = async move {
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
        };
        match &self.spawner {
            Some(spawner) => spawner.spawn(Box::pin(work)).await,
            None => work.await,
        }
    }
}

/// "your account", with the product's name when one is configured.
pub(crate) fn account(config: &EmailConfig) -> String {
    match config.product() {
        Some(product) => format!("your {product} account"),
        None => "your account".to_owned(),
    }
}

fn factor_mail(config: &EmailConfig, to: Email, change: FactorChange) -> Mail {
    let subject = match config.product() {
        Some(product) => format!("The sign-in security of your {product} account changed"),
        None => "The sign-in security of your account changed".to_owned(),
    };
    let body = format!("{} {}.", change.sentence(), account(config));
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
