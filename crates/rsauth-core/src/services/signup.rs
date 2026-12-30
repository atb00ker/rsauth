//! `SignupService`: self-signup with administrator approval (ADR-014). A pending account (from
//! password registration with `AUTH_REGISTRATION=pending`, or a first sign-in with OpenID
//! Connect, Microsoft, or email that creates pending accounts) tells the administrators who it
//! is with [`SignupService::request`]. That stores a [`SignupRequest`] and mails the
//! administrators (or the `AUTH_SIGNUP_NOTIFY` addresses) the request with two single-use links,
//! Approve and Reject. The link opens the application's page, which shows the request
//! ([`SignupService::review`]) and POSTs the token only when the administrator presses a button
//! ([`SignupService::decide`]), so mail scanners that open links spend nothing. Both also need a
//! signed-in active administrator, so access to a mailbox alone lets no one in. The person is
//! told the decision by mail when the request has an address.
//!
//! Built by `AuthService::new` only while `AUTH_SIGNUP_LINK_URL` is set; needs
//! [`Ports::signups`] and [`Ports::mailer`]. It serves every sign-in method alike and calls no
//! method's service.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use jiff::SignedDuration;

use crate::config::{AuthConfig, SignupConfig};
use crate::entities::{MAX_NOTE_CHARS, Principal, Purpose, SignupRequest, User, Verdict};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, Mail, Mailer, Ports, SignupRepository, TokenIssuer, UserRepository};
use crate::services::admin::administrator;
use crate::services::limiter::RateLimiter;
use crate::services::shared::{escape, not_pending};
use crate::services::stepup::StepUp;
use crate::values::{ClientInfo, Email, Role, UserId};

/// What a pending account tells the administrators ([`SignupService::request`]).
#[derive(Clone, Default)]
pub struct SignupInput {
    /// Where to tell the person about the decision. Ignored when the account has a verified
    /// address, which is used instead.
    pub email: Option<String>,
    /// Who the person is and why they want an account, at most 1000 characters.
    pub note: Option<String>,
}

impl std::fmt::Debug for SignupInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignupInput")
            .field("email", &self.email.as_ref().map(|_| "***"))
            .field("note", &self.note.as_ref().map(|_| "***"))
            .finish()
    }
}

/// What the decision page shows ([`SignupService::review`]): the account, its request, and what
/// the link decides.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Review {
    pub user: User,
    pub request: SignupRequest,
    pub verdict: Verdict,
}

/// The outcome of a decision: the account as it is now (approved, or as it was before it was
/// deleted), what was decided, and the mail that tells the person.
#[derive(Debug)]
#[non_exhaustive]
pub struct Decided {
    pub user: User,
    pub verdict: Verdict,
    pub notice: Notice,
}

/// Mail to send after the answer: the approval mail to the administrators, or the decision to the
/// person. Spawn [`Notice::send`] so a slow mail server does not show in response times.
/// Delivery failures are logged, never returned.
#[must_use = "send the notice, or the mail never goes out"]
pub struct Notice {
    mailer: Option<Arc<dyn Mailer>>,
    mails: Vec<Mail>,
}

impl std::fmt::Debug for Notice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Notice")
            .field("mails", &self.mails.len())
            .finish_non_exhaustive()
    }
}

impl Notice {
    /// A notice that sends nothing.
    pub fn none() -> Self {
        Self {
            mailer: None,
            mails: Vec::new(),
        }
    }

    /// The mails it will send.
    pub fn mails(&self) -> &[Mail] {
        &self.mails
    }

    /// Sends every mail, one after the other; failures are logged
    /// (`rsauth.signup.mail-failed`) and the rest still go out.
    pub async fn send(self) {
        let Some(mailer) = self.mailer else {
            return;
        };
        for mail in &self.mails {
            match mailer.send(mail).await {
                Ok(()) => tracing::info!(
                    to = %mail.recipient().masked(),
                    purpose = %mail.purpose(),
                    "rsauth.signup.mail-sent"
                ),
                Err(error) => tracing::warn!(
                    to = %mail.recipient().masked(),
                    purpose = %mail.purpose(),
                    error = %error,
                    "rsauth.signup.mail-failed"
                ),
            }
        }
    }
}

/// Self-signup with administrator approval (ADR-014): asks the administrators by mail and applies
/// their decision.
pub struct SignupService {
    config: SignupConfig,
    /// `AUTH_PUBLIC_URL`, which the approval mail names.
    address: String,
    signups: Arc<dyn SignupRepository>,
    users: Arc<dyn UserRepository>,
    mailer: Arc<dyn Mailer>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    /// The step-up check of administrator writes and reads while `AUTH_MFA` is on.
    step: StepUp,
    /// Requests per client IP (`AUTH_SIGNUP_IP_PER_HOUR`).
    per_ip: RateLimiter,
    /// Requests that are mailed (`AUTH_SIGNUP_PER_HOUR`), counted under one key.
    total: RateLimiter,
}

name_only_debug!(SignupService);

/// The key every approval mail counts under in [`SignupService::total`].
const TOTAL: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

impl SignupService {
    /// Needs [`Ports::signups`] and [`Ports::mailer`].
    pub(crate) fn new(ports: &Ports, auth: &AuthConfig, config: &SignupConfig) -> AuthResult<Self> {
        let (Some(signups), Some(mailer)) = (ports.signups.clone(), ports.mailer.clone()) else {
            return Err(AuthError::internal(
                "rsauth.signup.ports-missing",
                "self-signup needs Ports::signups and Ports::mailer",
            ));
        };
        let hour = SignedDuration::from_hours(1);
        Ok(Self {
            config: config.clone(),
            address: auth.public_url().to_owned(),
            signups,
            users: ports.users.clone(),
            mailer,
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            step: StepUp::new(ports, auth),
            per_ip: RateLimiter::per(ports.clock.clone(), config.ip_per_hour(), hour),
            total: RateLimiter::per(ports.clock.clone(), config.per_hour(), hour),
        })
    }

    pub fn config(&self) -> &SignupConfig {
        &self.config
    }

    /// Warns at the start when no approval mail would reach anybody: `AUTH_SIGNUP_NOTIFY` is
    /// empty and no active administrator has a verified address. Only a warning, since an
    /// administrator can add an address while the server runs.
    pub(crate) async fn warn_without_recipients(&self) -> AuthResult<()> {
        if self.config.notify().is_empty() && self.signups.administrators().await?.is_empty() {
            tracing::warn!("rsauth.signup.nobody-to-notify");
        }
        Ok(())
    }

    /// Stores the caller's request for approval and returns the [`Notice`] that mails it to the
    /// administrators (or the `AUTH_SIGNUP_NOTIFY` addresses) with fresh Approve and Reject links.
    /// A new request replaces the account's earlier one, whose links stop working.
    ///
    /// Only a pending account may ask (`Forbidden` otherwise). The note is trimmed and at most
    /// 1000 characters (`Validation` on `note`); a typed address must be valid (`Validation` on
    /// `email`) and is used only while the account has no verified address. Counts against the
    /// client's IP (`RateLimited` over `AUTH_SIGNUP_IP_PER_HOUR`). Over `AUTH_SIGNUP_PER_HOUR`
    /// requests that are mailed, the request is still stored but no mail goes out
    /// (`rsauth.signup.notify-limited`); the account shows in the administrators' list as before.
    pub async fn request(
        &self,
        principal: &Principal,
        input: SignupInput,
        client: &ClientInfo,
    ) -> AuthResult<Notice> {
        principal.require_sign_in()?;
        if !principal.pending {
            return Err(not_pending());
        }
        let note = note(input.note)?;
        let typed = match input.email.as_deref().map(str::trim) {
            Some(value) if !value.is_empty() => Some(Email::new(value)?),
            _ => None,
        };
        self.per_ip.check(client.ip())?;
        let user = self
            .users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        if !user.is_pending() {
            return Err(not_pending());
        }
        let (email, verified) = match user.verified_email() {
            Some(email) => (Some(email.clone()), true),
            None => (typed, false),
        };
        let now = self.clock.now();
        let created_at = match self.signups.get(user.id).await? {
            Some(earlier) => earlier.created_at,
            None => now,
        };
        let (approve, approve_hash) = self.tokens.issue();
        let (reject, reject_hash) = self.tokens.issue();
        let request = SignupRequest {
            user_id: user.id,
            method: principal.method,
            email,
            verified,
            note,
            approve_hash,
            reject_hash,
            created_at,
            updated_at: now,
            expires_at: now + self.config.ttl(),
        };
        if !self.signups.save(&request).await? {
            return Err(not_pending());
        }
        tracing::info!(
            user_id = %user.id,
            method = %request.method,
            ip = ?client.ip(),
            "rsauth.signup.requested"
        );
        let links = (
            self.config.link(approve.expose()),
            self.config.link(reject.expose()),
        );
        self.notify(&user, &request, &links).await
    }

    /// The approval mails of a stored request, while `AUTH_SIGNUP_PER_HOUR` permits.
    async fn notify(
        &self,
        user: &User,
        request: &SignupRequest,
        links: &(String, String),
    ) -> AuthResult<Notice> {
        if self.total.check(Some(TOTAL)).is_err() {
            tracing::warn!(user_id = %user.id, "rsauth.signup.notify-limited");
            return Ok(Notice::none());
        }
        let recipients = if self.config.notify().is_empty() {
            self.signups.administrators().await?
        } else {
            self.config.notify().to_vec()
        };
        if recipients.is_empty() {
            tracing::warn!(user_id = %user.id, "rsauth.signup.no-recipients");
        }
        let mails = recipients
            .into_iter()
            .map(|to| self.ask(to, user, request, links))
            .collect();
        Ok(Notice {
            mailer: Some(self.mailer.clone()),
            mails,
        })
    }

    /// The request a link's `token` belongs to, for the decision page; spends nothing. An
    /// unknown, expired, or spent token, or one of an account that is no longer pending, is
    /// `InvalidCode`. `caller` must be a signed-in active administrator
    /// (`Unauthorized` without one, `Forbidden` for anyone else), whose session is checked as for
    /// `AdminService::list` while two-factor authentication is on.
    pub async fn review(&self, token: &str, caller: Option<&Principal>) -> AuthResult<Review> {
        self.step.assure(Self::authorize(caller)?).await?;
        let (user, request, verdict) = self.open(token).await?;
        Ok(Review {
            user,
            request,
            verdict,
        })
    }

    /// Carries out what the link's `token` decides, for the callers of
    /// [`SignupService::review`] with a recent step-up, as every administrator write needs
    /// (`StepUpRequired`): approves the account, or deletes it. The token works once; of
    /// two concurrent decisions on one request (the approve and the reject link, say), the first
    /// wins and the other is `InvalidCode`. Returns the [`Notice`] that tells the person.
    pub async fn decide(&self, token: &str, caller: Option<&Principal>) -> AuthResult<Decided> {
        let actor = Self::authorize(caller)?;
        self.step.check(actor).await?;
        let (user, request, verdict) = self.open(token).await?;
        self.carry(actor, user, Some(request), verdict)
            .await?
            .ok_or(AuthError::InvalidCode)
    }

    /// Approves a pending account and tells the person, for the administration API: as
    /// `AdminService::approve`, for the same callers, plus the mail and the end of its request.
    /// An account that is not pending is returned unchanged with no mail. `NotFound` when it does
    /// not exist.
    pub async fn approve(&self, actor: &Principal, id: UserId) -> AuthResult<Decided> {
        self.admit(actor).await?;
        let user = self.pending(id).await?;
        if user.is_pending() {
            let request = self.signups.get(id).await?;
            if let Some(decided) = self.carry(actor, user, request, Verdict::Approve).await? {
                return Ok(decided);
            }
        }
        Ok(Decided {
            user: self.pending(id).await?,
            verdict: Verdict::Approve,
            notice: Notice::none(),
        })
    }

    /// Rejects a pending account, as `AdminService::reject` for the same callers: deletes it and
    /// tells the person. `Forbidden` for an account
    /// that is not pending (delete those with `AdminService::delete`), `NotFound` when it does
    /// not exist.
    pub async fn reject(&self, actor: &Principal, id: UserId) -> AuthResult<Decided> {
        self.admit(actor).await?;
        let user = self.pending(id).await?;
        if !user.is_pending() {
            return Err(not_pending());
        }
        let request = self.signups.get(id).await?;
        self.carry(actor, user, request, Verdict::Reject)
            .await?
            .ok_or_else(not_pending)
    }

    /// The caller check of `AdminService` writes.
    async fn admit(&self, actor: &Principal) -> AuthResult<()> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await
    }

    async fn pending(&self, id: UserId) -> AuthResult<User> {
        self.users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))
    }

    /// Applies `verdict` to `user`, ending its request in the same step, and builds the mail to
    /// the person. `None` when the account is no longer pending; after a failure the request and
    /// its links are as before.
    async fn carry(
        &self,
        actor: &Principal,
        user: User,
        request: Option<SignupRequest>,
        verdict: Verdict,
    ) -> AuthResult<Option<Decided>> {
        let caller = actor.caller(Role::Administrator);
        let user = if verdict == Verdict::Reject {
            if !self.users.reject(Some(&caller), user.id).await? {
                return Ok(None);
            }
            tracing::info!(actor_id = %actor.user_id, user_id = %user.id, "rsauth.user.rejected");
            user
        } else {
            let approved = self
                .users
                .approve(Some(&caller), user.id, self.clock.now())
                .await?;
            let Some(user) = approved else {
                return Ok(None);
            };
            tracing::info!(actor_id = %actor.user_id, user_id = %user.id, "rsauth.user.approved");
            user
        };
        let to = request
            .and_then(|request| request.email)
            .or_else(|| user.verified_email().cloned());
        // A disabled account cannot sign in: telling it that it can would be wrong.
        let to = to.filter(|_| verdict == Verdict::Reject || !user.is_disabled());
        let mails = to.map(|to| self.tell(to, verdict)).into_iter().collect();
        Ok(Some(Decided {
            user,
            verdict,
            notice: Notice {
                mailer: Some(self.mailer.clone()),
                mails,
            },
        }))
    }

    /// The signed-in administrator behind `caller`.
    fn authorize(caller: Option<&Principal>) -> AuthResult<&Principal> {
        match caller {
            None => Err(AuthError::Unauthorized),
            Some(caller) if caller.require_sign_in().is_err() => Err(AuthError::Unauthorized),
            Some(caller) if caller.role == Role::Administrator && !caller.pending => Ok(caller),
            Some(_) => Err(AuthError::forbidden(
                "Only an administrator can decide on account requests.",
            )),
        }
    }

    /// The pending account and request a token names, with its verdict.
    async fn open(&self, token: &str) -> AuthResult<(User, SignupRequest, Verdict)> {
        if token.is_empty() || token.len() > 256 {
            return Err(AuthError::InvalidCode);
        }
        let hash = self.tokens.hash(token);
        let Some((request, verdict)) = self.signups.find(&hash, self.clock.now()).await? else {
            return Err(AuthError::InvalidCode);
        };
        match self.users.get(request.user_id).await? {
            Some(user) if user.is_pending() => Ok((user, request, verdict)),
            _ => Err(AuthError::InvalidCode),
        }
    }

    /// The approval mail to one administrator.
    fn ask(
        &self,
        to: Email,
        user: &User,
        request: &SignupRequest,
        (approve, reject): &(String, String),
    ) -> Mail {
        let subject = match self.config.product() {
            Some(product) => format!("New account request for {product}"),
            None => "New account request".to_owned(),
        };
        let address = match &request.email {
            Some(email) if request.verified => format!("{} (verified)", email.as_str()),
            Some(email) => format!("{} (not verified)", email.as_str()),
            None => "none given".to_owned(),
        };
        let days = self.config.ttl().as_hours() / 24;
        let lifetime = if days == 1 {
            "1 day".to_owned()
        } else {
            format!("{days} days")
        };
        let rows = [
            ("Username", user.username.as_str().to_owned()),
            ("Name", user.display_name.as_str().to_owned()),
            ("Email", address),
            ("Signed up with", request.method.as_str().to_owned()),
        ];
        let note = request.note.as_deref().unwrap_or("none");
        let intro = format!(
            "Someone asked for an account on the server at {}. Open a link to review the \
             request; nothing changes until you confirm on that page.",
            self.address
        );
        let closing = format!(
            "The links work once and expire in {lifetime}. If you do nothing, the account keeps \
             waiting and cannot use the application."
        );
        let mut text = format!("{intro}\n\n");
        let mut html = format!(
            "<!DOCTYPE html>\n<html>\n<body>\n<p>{}</p>\n<table>\n",
            escape(&intro)
        );
        for (label, value) in &rows {
            text.push_str(&format!("{label}: {value}\n"));
            html.push_str(&format!(
                "<tr><th align=\"left\">{}</th><td>{}</td></tr>\n",
                escape(label),
                escape(value)
            ));
        }
        text.push_str(&format!("Note:\n{}\n", quote(note)));
        html.push_str(&format!(
            "<tr><th align=\"left\">Note</th><td>{}</td></tr>\n",
            escape(note)
        ));
        text.push_str(&format!(
            "\nApprove:\n{approve}\n\nReject:\n{reject}\n\n{closing}\n"
        ));
        html.push_str(&format!(
            "</table>\n<p><a href=\"{}\">Approve</a> &middot; <a href=\"{}\">Reject</a></p>\n\
             <p>{}</p>\n</body>\n</html>\n",
            escape(approve),
            escape(reject),
            escape(&closing)
        ));
        Mail {
            to,
            subject,
            text,
            html,
            code: String::new(),
            link: Some(approve.clone()),
            purpose: Purpose::Signup,
            reject: Some(reject.clone()),
        }
    }

    /// The decision mail to the person.
    fn tell(&self, to: Email, verdict: Verdict) -> Mail {
        let product = self.config.product();
        let (purpose, subject, body) = match verdict {
            Verdict::Reject => (
                Purpose::Rejected,
                match product {
                    Some(product) => format!("Your account request for {product}"),
                    None => "Your account request".to_owned(),
                },
                "Your request for an account was not approved.".to_owned(),
            ),
            _ => (
                Purpose::Approved,
                match product {
                    Some(product) => format!("Your {product} account is ready"),
                    None => "Your account is ready".to_owned(),
                },
                "Your account was approved. You can sign in now.".to_owned(),
            ),
        };
        Mail {
            to,
            subject,
            text: format!("{body}\n"),
            html: format!(
                "<!DOCTYPE html>\n<html>\n<body>\n<p>{}</p>\n</body>\n</html>\n",
                escape(&body)
            ),
            code: String::new(),
            link: None,
            purpose,
            reject: None,
        }
    }
}

/// `note` with every line marked as a quote, so a stranger's text cannot pass for the mail's own
/// links.
fn quote(note: &str) -> String {
    note.replace("\r\n", "\n")
        .split(['\n', '\r', '\u{2028}', '\u{2029}'])
        .map(|line| format!("> {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The trimmed note, `None` when blank.
fn note(value: Option<String>) -> AuthResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > MAX_NOTE_CHARS {
        return Err(AuthError::validation(
            "note",
            format!("Note must be at most {MAX_NOTE_CHARS} characters."),
        ));
    }
    if value
        .chars()
        .any(|char| char.is_control() && char != '\n' && char != '\r' && char != '\t')
    {
        return Err(AuthError::validation(
            "note",
            "Note must not contain control characters.",
        ));
    }
    Ok(Some(value.to_owned()))
}

#[cfg(test)]
mod tests;
