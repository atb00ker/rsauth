//! `AdminService`: account administration. Every operation requires an administrator.
//!
//! The operations that belong to password sign-in (inviting an account, resetting a password,
//! unlocking) hold the OPAQUE storage only while `password` is enabled; otherwise they fail
//! before any password code runs. The server never sees a password (ADR-011): administrators
//! invite accounts and reset passwords with enrollments ([`AdminService::invite`],
//! [`AdminService::enroll`]), a single-use token with which the person registers an OPAQUE
//! password.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use crate::config::AuthConfig;
use crate::entities::{AcceptedWays, Lockout, NewUser, OpaqueEnrollment, Principal, User};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, OpaqueRepository, Ports, TokenIssuer, UserRepository, VaultPorts};
use crate::services::inputs::{AccessLeft, Enrollment, Invitee, RecordCounts, UserChanges};
use crate::services::notices::{FactorChange, Notices};
use crate::services::opaque_setups::Setups;
use crate::services::shared::{content_needs_key, not_pending, stamp_access_end};
use crate::services::stepup::StepUp;
use crate::values::{AuthMethod, Page, Role, SessionToken, UserId};

/// Account administration: list, invite, approve, change, unlock, and delete accounts. Every
/// operation takes the caller and requires an administrator.
pub struct AdminService {
    users: Arc<dyn UserRepository>,
    vault: VaultPorts,
    clock: Arc<dyn Clock>,
    /// Whether password sign-in is enabled (its lockout can be unlocked).
    password: bool,
    /// OPAQUE storage, while password sign-in is enabled: enrollments.
    records: Option<Arc<dyn OpaqueRepository>>,
    /// The OPAQUE server setups, while password sign-in is enabled: counts per setup.
    setups: Option<Setups>,
    /// Issues enrollment tokens.
    tokens: Arc<dyn TokenIssuer>,
    /// How long an enrollment stays usable (`AUTH_OPAQUE_ENROLL_HOURS`).
    lifetime: SignedDuration,
    /// The ways to sign in, one of which an administrator has to keep.
    accepted: AcceptedWays,
    /// The step-up check of administrator writes and reads while `AUTH_MFA` is on.
    step: StepUp,
    /// The mails that tell an account's address about removed passkeys.
    notices: Notices,
}

name_only_debug!(AdminService);

impl AdminService {
    /// Administration over `ports`, with the password operations only while `config` enables
    /// password sign-in. While two-factor authentication is on, writes (invite, enroll, update,
    /// approve, reject, delete, unlock) need a step-up from an administrator with a second factor, and
    /// reads (list, get) a session that meets the sign-in policy.
    pub fn new(ports: Ports, config: &AuthConfig) -> Self {
        let password = config.enabled(AuthMethod::Password);
        let step = StepUp::new(&ports, config);
        // `AuthService::new` refuses a setup the port cannot read, so the error is not lost.
        let setups = match (&ports.opaque, password) {
            (Some(server), true) => Setups::load(server.as_ref(), config).ok().flatten(),
            _ => None,
        };
        Self {
            accepted: Setups::ways(setups.as_ref(), config),
            notices: Notices::new(&ports, config),
            step,
            setups,
            password,
            records: if password { ports.opaque_records } else { None },
            tokens: ports.tokens,
            lifetime: config.opaque_enrollment(),
            users: ports.users,
            vault: ports.vault,
            clock: ports.clock,
        }
    }

    /// A page of accounts ordered by username, plus the total count. While two-factor
    /// authentication is on, the administrator's session must meet the sign-in policy: an
    /// administrator with a factor needs an `aal2` session (`StepUpRequired`), and one without a
    /// factor whose role requires one enrolls first (`MfaEnrollmentRequired`); unlike writes, an
    /// `aal2` session of any age passes.
    pub async fn list(&self, actor: &Principal, page: Page) -> AuthResult<(Vec<User>, u64)> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.assure(actor).await?;
        self.users.list(page).await
    }

    /// One account; the administrator's session is checked as for [`AdminService::list`].
    pub async fn get(&self, actor: &Principal, id: UserId) -> AuthResult<User> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.assure(actor).await?;
        self.fetch(id).await
    }

    /// Changes display name, role, or disabled state, or removes the email address (which gets
    /// a notice, and whose open codes and links are spent). Any change also ends that user's access, in
    /// one transaction ([`crate::UserPatch::end_access`]; the actor's own sessions included, when they
    /// change themselves). Refuses to demote or disable the last enabled administrator who can
    /// sign in, or to take the only way in from them (`LastAdministrator`). Without changes, returns the user untouched. A
    /// password reset is [`AdminService::enroll`].
    pub async fn update(
        &self,
        actor: &Principal,
        id: UserId,
        changes: UserChanges,
    ) -> AuthResult<User> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        if changes.is_empty() {
            return self.fetch(id).await;
        }
        let UserChanges { mut patch } = changes;
        patch.end_access = true;
        let caller = actor.caller(Role::Administrator);
        let before = self.fetch(id).await?;
        let removed = match patch.remove_email {
            true => before.verified_email().cloned(),
            false => None,
        };
        let mut user = self
            .users
            .update(Some(&caller), id, &patch, self.clock.now(), &self.accepted)
            .await?;
        log_changes(actor, &before, &user);
        if let Some(address) = removed {
            self.notices.removed(id, address).await;
        }
        user.access_ended_at = Some(stamp_access_end(&self.users, &self.clock, id).await);
        tracing::info!(actor_id = %actor.user_id, user_id = %id, "rsauth.admin.user-updated");
        Ok(user)
    }

    /// Creates an account without a credential under OPAQUE (ADR-011), with any role, and
    /// returns its [`Enrollment`]: a single-use token, valid for `AUTH_OPAQUE_ENROLL_HOURS`,
    /// with which the person registers their OPAQUE password
    /// ([`crate::OpaqueService::enroll_start`]). Hand the token to the person, never to logs.
    /// `MethodDisabled` while password sign-in is off.
    pub async fn invite(&self, actor: &Principal, invitee: Invitee) -> AuthResult<Enrollment> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        let records = self.records()?;
        let now = self.clock.now();
        let id = UserId::generate();
        let (token, offer) = self.offer(id, now);
        let user = records
            .invite(
                &actor.caller(Role::Administrator),
                NewUser {
                    id,
                    username: invitee.username,
                    display_name: invitee.display_name,
                    role: invitee.role,
                    created_at: now,
                },
                &offer,
            )
            .await?;
        tracing::info!(
            actor_id = %actor.user_id,
            user_id = %user.id,
            role = %user.role,
            "rsauth.admin.user-invited"
        );
        Ok(Enrollment {
            user,
            token,
            expires_at: offer.expires_at,
            access: AccessLeft::default(),
        })
    }

    /// Resets the account's password to a fresh [`Enrollment`] under OPAQUE (ADR-011): in one
    /// transaction it deletes the account's OPAQUE record and earlier enrollment, stores the new
    /// one, and ends the account's access (sessions, access tokens, open second-step
    /// challenges, and sign-in passkeys); then it unlocks the account. The person registers a new
    /// password with the token ([`crate::OpaqueService::enroll_start`]). `MethodDisabled` while
    /// password sign-in is off.
    ///
    /// Administrators may reset their own account, also the last one who can sign in: for a
    /// forgotten password it is the last way back. The new token is then the only way into an
    /// account without another one, so keep it until the password is set.
    pub async fn enroll(&self, actor: &Principal, id: UserId) -> AuthResult<Enrollment> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        let records = self.records()?;
        let mut user = self.fetch(id).await?;
        let now = self.clock.now();
        let (token, offer) = self.offer(id, now);
        let ended = records
            .reset(&actor.caller(Role::Administrator), &offer)
            .await?;
        user.access_ended_at = Some(stamp_access_end(&self.users, &self.clock, id).await);
        self.users.unlock(None, id).await?;
        if !user.lockout.is_clear() {
            tracing::info!(user_id = %id, by = %actor.user_id, "rsauth.login.unlocked");
        }
        user.lockout = Lockout::default();
        let sign_in_email = self.notices.sign_in_email(&user);
        tracing::info!(
            user_id = %id,
            by = %actor.user_id,
            revoked = ended.sessions,
            passkeys = ended.passkeys,
            "rsauth.admin.password-reset"
        );
        if ended.passkeys > 0 {
            self.notices.factors(id, FactorChange::PasskeysEnded).await;
        }
        Ok(Enrollment {
            user,
            token,
            expires_at: offer.expires_at,
            access: AccessLeft {
                passkeys_ended: ended.passkeys,
                sign_in_email,
                content_needs_key: content_needs_key(&self.vault, id).await,
            },
        })
    }

    /// A new enrollment of `user` and its token.
    fn offer(&self, user: UserId, now: Timestamp) -> (SessionToken, OpaqueEnrollment) {
        let (token, token_hash) = self.tokens.issue();
        let offer = OpaqueEnrollment {
            user_id: user,
            token_hash,
            created_at: now,
            expires_at: now + self.lifetime,
        };
        (token, offer)
    }

    /// The OPAQUE storage: `MethodDisabled` while password sign-in is off.
    fn records(&self) -> AuthResult<&Arc<dyn OpaqueRepository>> {
        self.records.as_ref().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Password.as_str(),
        })
    }

    /// How many OPAQUE records the current setup and, during a rotation, the previous setup
    /// (`AUTH_OPAQUE_KEY_PREVIOUS`) still answer (ADR-017). Each sign-in under the previous
    /// setup moves its record once the client registers again, so `previous` falls as people
    /// sign in; at `0` the previous setup can go. Records counted in neither already get the
    /// answer of a missing record and need a recovery or an enrollment. The administrator's
    /// session is checked as for [`AdminService::list`]. `MethodDisabled` while password sign-in
    /// is off.
    pub async fn opaque_records(&self, actor: &Principal) -> AuthResult<RecordCounts> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.assure(actor).await?;
        let records = self.records()?;
        let Some(setups) = &self.setups else {
            return Err(AuthError::internal(
                "rsauth.opaque.setup-missing",
                "OPAQUE needs a readable AUTH_OPAQUE_KEY",
            ));
        };
        let current = records
            .count(setups.suite(), setups.current().key())
            .await?;
        let previous = match setups.previous() {
            Some(previous) => Some(records.count(setups.suite(), previous.key()).await?),
            None => None,
        };
        Ok(RecordCounts { current, previous })
    }

    /// Clears the account's lockout so the user can sign in again at once. `MethodDisabled`
    /// while password sign-in (whose brute-force protection locks accounts) is off.
    pub async fn unlock(&self, actor: &Principal, id: UserId) -> AuthResult<()> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        if !self.password {
            return Err(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            });
        }
        self.fetch(id).await?;
        self.users
            .unlock(Some(&actor.caller(Role::Administrator)), id)
            .await?;
        tracing::info!(user_id = %id, by = %actor.user_id, "rsauth.login.unlocked");
        Ok(())
    }

    /// Approves a pending account, so it can use the application. An account that is not
    /// pending is returned unchanged. With self-signup on, `SignupService::approve` does the
    /// same and also tells the person.
    pub async fn approve(&self, actor: &Principal, id: UserId) -> AuthResult<User> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        let caller = actor.caller(Role::Administrator);
        let approved = self
            .users
            .approve(Some(&caller), id, self.clock.now())
            .await?;
        let Some(user) = approved else {
            return self.fetch(id).await;
        };
        tracing::info!(actor_id = %actor.user_id, user_id = %id, "rsauth.admin.user-approved");
        Ok(user)
    }

    /// Rejects a pending account: deletes it. `Forbidden` for an account that is not pending,
    /// also when it was approved meanwhile (use [`AdminService::delete`]). With self-signup on,
    /// `SignupService::reject` does the same and also tells the person.
    pub async fn reject(&self, actor: &Principal, id: UserId) -> AuthResult<()> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        self.fetch(id).await?;
        let caller = actor.caller(Role::Administrator);
        if !self.users.reject(Some(&caller), id).await? {
            return Err(not_pending());
        }
        tracing::info!(actor_id = %actor.user_id, user_id = %id, "rsauth.admin.user-rejected");
        Ok(())
    }

    /// Deletes the account with its credential and sessions. Refuses to delete the last enabled
    /// administrator who can sign in (`LastAdministrator`): one who was only invited does not
    /// count until they have a password.
    pub async fn delete(&self, actor: &Principal, id: UserId) -> AuthResult<()> {
        actor.require_sign_in()?;
        administrator(actor)?;
        self.step.check(actor).await?;
        let caller = actor.caller(Role::Administrator);
        if !self.users.delete(Some(&caller), id, &self.accepted).await? {
            return Err(AuthError::not_found("User"));
        }
        tracing::info!(actor_id = %actor.user_id, user_id = %id, "rsauth.admin.user-deleted");
        Ok(())
    }

    async fn fetch(&self, id: UserId) -> AuthResult<User> {
        self.users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))
    }
}

/// Logs a changed role and a changed state with the old and the new value, so a new
/// administrator does not look like a corrected name.
fn log_changes(actor: &Principal, before: &User, after: &User) {
    if after.role != before.role {
        tracing::info!(
            actor_id = %actor.user_id,
            user_id = %after.id,
            from = %before.role,
            to = %after.role,
            "rsauth.admin.role-changed"
        );
    }
    if state(after) != state(before) {
        tracing::info!(
            actor_id = %actor.user_id,
            user_id = %after.id,
            from = %state(before),
            to = %state(after),
            "rsauth.admin.state-changed"
        );
    }
}

/// The state an administrator's change can move an account between, for the log.
fn state(user: &User) -> &'static str {
    if user.is_disabled() {
        "disabled"
    } else if user.is_pending() {
        "pending"
    } else {
        "active"
    }
}

#[cfg(test)]
mod tests;

/// Refuses callers below administrator (`Forbidden`) and pending accounts whatever their role
/// (`AccountPending`): code that identifies callers with `AuthService::identify`, which admits
/// pending accounts, must not reach the administration through them.
pub(super) fn administrator(actor: &Principal) -> AuthResult<()> {
    if actor.pending {
        return Err(AuthError::AccountPending);
    }
    actor.require(Role::Administrator)
}
