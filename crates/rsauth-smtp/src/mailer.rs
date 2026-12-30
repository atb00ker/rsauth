//! `SmtpMailer`: the core [`Mailer`] port over SMTP with lettre (tokio, rustls). Each mail goes
//! out as plain text and HTML alternatives, from the configured sender, on a connection of its
//! own that is sent or failed within the configured timeout. Failures log
//! `rsauth.mail.send.failed` with the masked recipient; the server's answers, the URL, and its
//! credentials are never logged.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rsauth_core::{AuthError, AuthResult, ChallengeId, Mail, Mailer};

use crate::config::{Delivery, SmtpConfig, mailbox};

/// Sends RSAuth's mail through an SMTP server, or logs it in development mode
/// ([`SmtpConfig::log`]).
pub struct SmtpMailer {
    transport: Option<AsyncSmtpTransport<Tokio1Executor>>,
    /// The longest a send or a check may take.
    limit: Duration,
    from: Mailbox,
    reply_to: Option<Mailbox>,
}

impl fmt::Debug for SmtpMailer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SmtpMailer").finish_non_exhaustive()
    }
}

impl SmtpMailer {
    /// The mailer for `config`; connects for each mail. Use [`SmtpMailer::start`] to honor `AUTH_SMTP_CHECK`.
    pub fn new(config: &SmtpConfig) -> AuthResult<Self> {
        let from = mailbox(&config.from).ok_or_else(|| {
            AuthError::internal(
                "rsauth.mail.from.invalid",
                "AUTH_SMTP_FROM is not a mailbox",
            )
        })?;
        let reply_to = match config.reply_to.as_deref() {
            Some(reply_to) => Some(mailbox(reply_to).ok_or_else(|| {
                AuthError::internal(
                    "rsauth.mail.reply-to.invalid",
                    "AUTH_SMTP_REPLY_TO is not a mailbox",
                )
            })?),
            None => None,
        };
        let (transport, limit) = match &config.delivery {
            Delivery::Smtp { url, timeout, .. } => (Some(transport(url, *timeout)?), *timeout),
            Delivery::Log => {
                tracing::warn!("rsauth.mail.log-only");
                (None, Duration::ZERO)
            }
        };
        Ok(Self {
            transport,
            limit,
            from,
            reply_to,
        })
    }

    /// [`SmtpMailer::new`], then, with `AUTH_SMTP_CHECK`, [`SmtpMailer::check`]: a wrong host or
    /// wrong credentials fail here, at startup, instead of on the first mail.
    pub async fn start(config: &SmtpConfig) -> AuthResult<Self> {
        let mailer = Self::new(config)?;
        if config.checks() {
            mailer.check().await?;
        }
        Ok(mailer)
    }

    /// Connects to the server once (TLS, `EHLO`, and the login when the URL has credentials).
    /// Does nothing in development mode.
    pub async fn check(&self) -> AuthResult<()> {
        let Some(transport) = &self.transport else {
            return Ok(());
        };
        let failure = match tokio::time::timeout(self.limit, transport.test_connection()).await {
            Ok(Ok(true)) => {
                tracing::info!("rsauth.mail.checked");
                return Ok(());
            }
            Ok(Ok(false)) => "the SMTP server did not answer".to_owned(),
            Ok(Err(error)) => failure(&error),
            Err(_) => TIMED_OUT.to_owned(),
        };
        Err(AuthError::internal("rsauth.mail.check.failed", failure))
    }

    /// The message for `mail`: plain text and HTML alternatives.
    fn message(&self, mail: &Mail) -> AuthResult<Message> {
        let to: Mailbox = mail
            .to()
            .parse()
            .map_err(|error| AuthError::internal("rsauth.mail.address.invalid", error))?;
        let mut builder = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject())
            // Strict receivers refuse a mail without one, and lettre adds none. It names the
            // sender's domain, not this machine.
            .message_id(Some(format!(
                "<{}@{}>",
                ChallengeId::generate(),
                self.from.email.domain()
            )));
        if let Some(reply_to) = &self.reply_to {
            builder = builder.reply_to(reply_to.clone());
        }
        builder
            .multipart(MultiPart::alternative_plain_html(
                mail.text().to_owned(),
                mail.html().to_owned(),
            ))
            .map_err(|error| AuthError::internal("rsauth.mail.build.failed", error))
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        let message = self.message(mail)?;
        let Some(transport) = &self.transport else {
            logged(mail);
            return Ok(());
        };
        let failure = match tokio::time::timeout(self.limit, transport.send(message)).await {
            Ok(Ok(_)) => {
                tracing::info!(to = %mail.recipient(), purpose = %mail.purpose(), "rsauth.mail.sent");
                return Ok(());
            }
            Ok(Err(error)) => failure(&error),
            Err(_) => TIMED_OUT.to_owned(),
        };
        tracing::warn!(to = %mail.recipient(), purpose = %mail.purpose(), error = %failure, "rsauth.mail.send.failed");
        Err(AuthError::internal("rsauth.mail.send.failed", failure))
    }
}

const TIMED_OUT: &str = "the SMTP server took longer than AUTH_SMTP_TIMEOUT_SECONDS";

/// What to log of `error`. A server's answer often repeats the address, so a refusal is named
/// by its status code alone, and an answer that could not be read is not quoted either.
fn failure(error: &lettre::transport::smtp::Error) -> String {
    if let Some(status) = error.status() {
        format!("the SMTP server refused with status {status}")
    } else if error.is_response() {
        "the SMTP server sent an answer that could not be read".to_owned()
    } else {
        error.to_string()
    }
}

/// The transport of `url` with `timeout`. lettre's error may quote the URL, password included,
/// so it is never passed on.
fn transport(url: &str, timeout: Duration) -> AuthResult<AsyncSmtpTransport<Tokio1Executor>> {
    let builder = AsyncSmtpTransport::<Tokio1Executor>::from_url(url).map_err(|_| {
        AuthError::internal("rsauth.mail.url.invalid", "AUTH_SMTP_URL is not accepted")
    })?;
    Ok(builder.timeout(Some(timeout)).build())
}

#[cfg(test)]
mod tests;

/// The log mode's record of a mail it did not send: never its code or link.
fn logged(mail: &Mail) {
    tracing::warn!(
        to = %mail.recipient(),
        purpose = %mail.purpose(),
        subject = mail.subject(),
        "rsauth.mail.logged"
    );
}
