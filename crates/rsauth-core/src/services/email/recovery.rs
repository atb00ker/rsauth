//! `RecoveryService`: password recovery by email, as an OPAQUE re-registration.
//! [`RecoveryService::forgot`] mails a code and a link to the verified address of an account
//! with a password; either one, once, resets the account to an OPAQUE enrollment
//! ([`RecoveryService::reset_token`], [`RecoveryService::reset_code`]): every session and
//! access token is revoked, the lockout is cleared, and the answer carries an
//! enrollment token with which the client registers the new password
//! (`OpaqueService::enroll_start` and `enroll_finish`). The server never sees the new password.
//! The old password keeps working until the new one is registered, so a recovery left
//! unfinished never locks the person out.
//!
//! `forgot` answers the same for every address, as email sign-in's `start` does: the work that
//! depends on the address runs in the returned [`Delivery`], after the answer. The challenges,
//! the per-mailbox and per-IP limits, the delivery slots, and the failure counts per client IP
//! are email sign-in's.
//!
//! Built by `AuthService::new` only while `password` and `email` are enabled,
//! `AUTH_PASSWORD_RECOVERY_URL` is set (`AuthConfig::recovery`). A reset leaves the account's second factors in place (the next sign-in still
//! asks for one). What the person stored stays while the server can open the account. When only
//! their devices can, a new password does not open it, and the answer says so
//! ([`AccessLeft::content_needs_key`]).

use std::sync::Arc;

use jiff::SignedDuration;

use crate::config::AuthConfig;
use crate::entities::{ChallengeKey, Lockout, OpaqueEnrollment, Purpose, read_code};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, OpaqueRepository, Ports, TokenIssuer, UserRepository, VaultRepository};
use crate::services::email::{Delivery, EmailService, Kind, valid_token};
use crate::services::inputs::{AccessLeft, Enrollment};
use crate::services::notices::{FactorChange, Notices};
use crate::services::shared::{content_needs_key, stamp_access_end};
use crate::values::{ClientInfo, Email, UserId};
use crate::vault_keys::VaultKeys;

/// Password recovery by email: a mailed code or link resets the account to an OPAQUE enrollment.
pub struct RecoveryService {
    email: Arc<EmailService>,
    users: Arc<dyn UserRepository>,
    vaults: Option<Arc<dyn VaultRepository>>,
    vault_keys: Option<VaultKeys>,
    records: Arc<dyn OpaqueRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    /// The mails that tell the account's address about removed passkeys.
    notices: Notices,
    /// How long the enrollment of a reset works: the mail's lifetime, since the person is on
    /// the recovery page already.
    lifetime: SignedDuration,
}

name_only_debug!(RecoveryService);

impl RecoveryService {
    /// Needs [`Ports::opaque_records`].
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        email: Arc<EmailService>,
    ) -> AuthResult<Self> {
        let Some(records) = ports.opaque_records.clone() else {
            return Err(AuthError::internal(
                "rsauth.recovery.ports-missing",
                "password recovery needs Ports::opaque_records",
            ));
        };
        let lifetime = email.config.ttl();
        Ok(Self {
            email,
            users: ports.users.clone(),
            vaults: ports.vaults.clone(),
            vault_keys: ports.vault_keys.clone(),
            records,
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            notices: Notices::new(ports, config),
            lifetime,
        })
    }

    /// Starts a recovery for `email`: validates it (`Validation` on `email`) and counts the
    /// start against the client's IP with email sign-in's starts (`RateLimited` over
    /// `AUTH_EMAIL_IP_PER_HOUR`), then returns the [`Delivery`] that mails the code and link.
    /// Answer the client first and run [`Delivery::send`] after (spawn it): the answer must not
    /// depend on the address. The delivery mails only an enabled account with a password whose
    /// verified address `email` is, within the per-mailbox and per-account limit
    /// (`AUTH_EMAIL_PER_HOUR`); it does nothing for any other address.
    pub fn forgot(&self, email: &str, client: &ClientInfo) -> AuthResult<Delivery> {
        self.email.delivery(email, Kind::Recover, client)
    }

    /// Resets the account to an OPAQUE enrollment with the token from a recovery link. An
    /// unknown, expired, used, or superseded token is `InvalidCode` and counts against the
    /// client's IP (`RateLimited` over `AUTH_IP_FAILURE_LIMIT`). Then as
    /// [`RecoveryService::reset_code`].
    pub async fn reset_token(&self, token: &str, client: &ClientInfo) -> AuthResult<Enrollment> {
        let service = &self.email;
        let slot = service.guard.admit(client)?;
        let challenge = if valid_token(token) {
            let hashes = service.token_hashes(token);
            service
                .emails
                .redeem_link(Purpose::Recover, &hashes, self.clock.now())
                .await?
        } else {
            None
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.recovery.token-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.reset(challenge.user_id, &challenge.email).await
    }

    /// Resets the account to an OPAQUE enrollment with the address and the `code` from a
    /// recovery mail. Every failure (wrong, expired, used, or superseded code, too many
    /// attempts, an address without an account) is `InvalidCode` and counts against the
    /// client's IP.
    ///
    /// The reset offers the account an OPAQUE enrollment in place of any earlier one, revokes
    /// every session, clears the lockout, and ends open second-step challenges. Unlike an
    /// administrator's reset (`AdminService::enroll`) it keeps the old password until the
    /// enrollment is used. The answer's token registers the new password with
    /// `OpaqueService::enroll_start` and `enroll_finish`; it works for the mail's lifetime
    /// (`AUTH_EMAIL_TTL_MINUTES`), so hand it to the person only.
    /// Two-factor authentication stays: the next sign-in still asks for the second step. The
    /// address must still be the account's verified address (`InvalidCode` otherwise), and a
    /// disabled account fails with `Forbidden`.
    pub async fn reset_code(
        &self,
        email: &str,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<Enrollment> {
        let email = Email::new(email)?;
        let service = &self.email;
        let slot = service.guard.admit(client)?;
        let challenge = match read_code(code) {
            Some(code) => {
                // An unknown address redeems under an account that does not exist, so every
                // address costs the same database work and answers alike.
                let user = match self.users.find_by_email(&email).await? {
                    Some(user) => user.id,
                    None => UserId::generate(),
                };
                let key = ChallengeKey::Recover(user);
                let hashes = service.code_hashes(&key, &code);
                service
                    .emails
                    .redeem(
                        &key,
                        &hashes,
                        self.clock.now(),
                        service.config.max_attempts(),
                    )
                    .await?
            }
            None => None,
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.recovery.code-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.reset(challenge.user_id, &challenge.email).await
    }

    /// Resets the account a redeemed challenge belongs to to a new enrollment.
    async fn reset(&self, user: Option<UserId>, email: &Email) -> AuthResult<Enrollment> {
        let Some(user) = user else {
            return Err(AuthError::InvalidCode);
        };
        let Some(mut user) = self.users.get(user).await? else {
            return Err(AuthError::InvalidCode);
        };
        // The address may have changed (or lost its verification) since the mail went out.
        if user.verified_email() != Some(email) {
            tracing::warn!(user_id = %user.id, "rsauth.recovery.address-changed");
            return Err(AuthError::InvalidCode);
        }
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let offer = OpaqueEnrollment {
            user_id: user.id,
            token_hash,
            created_at: now,
            expires_at: now + self.lifetime,
        };
        let ended = match self.records.offer(&offer, email).await {
            Err(AuthError::NotFound { .. }) => return Err(AuthError::InvalidCode),
            other => other?,
        };
        user.access_ended_at = Some(stamp_access_end(&self.users, &self.clock, user.id).await);
        self.users.unlock(None, user.id).await?;
        user.lockout = Lockout::default();
        tracing::info!(
            user_id = %user.id,
            revoked = ended.sessions,
            passkeys = ended.passkeys,
            protocol = "opaque",
            "rsauth.password.recovered"
        );
        if ended.passkeys > 0 {
            self.notices
                .factors(user.id, FactorChange::PasskeysEnded)
                .await;
        }
        let content_needs_key =
            content_needs_key(self.vaults.as_ref(), self.vault_keys.as_ref(), user.id).await;
        Ok(Enrollment {
            user,
            token,
            expires_at: offer.expires_at,
            access: AccessLeft {
                passkeys_ended: ended.passkeys,
                sign_in_email: Some(email.clone()),
                content_needs_key,
            },
        })
    }
}

#[cfg(test)]
mod tests;
