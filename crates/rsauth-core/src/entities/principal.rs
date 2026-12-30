//! `Principal`: the caller of a verified request.

use std::net::IpAddr;

use jiff::Timestamp;

use crate::error::{AuthError, AuthResult};
use crate::values::{
    AccessTokenId, Assurance, AuthMethod, Role, Scope, SessionId, UserId, Username,
};

/// What a verified request carries. `AuthService::verify` builds it from the database on every
/// request (never from a cached claim), so a role change or a disabled account takes effect at
/// once.
///
/// Fields stay readable; outside this crate it is built with [`Principal::new`] or
/// [`Principal::external`] (applications do so in tests), so fields added later do not break
/// that code.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Principal {
    pub user_id: UserId,
    pub username: Username,
    pub role: Role,
    /// The session the request used (every sign-in method but `microsoft`); `None` for a caller
    /// verified by an identity provider's token on every request (Microsoft sign-in), which has
    /// no session to list or revoke.
    pub session_id: Option<SessionId>,
    pub assurance: Assurance,
    /// How the caller proved who they are.
    pub method: AuthMethod,
    /// The account waits for approval ([`crate::User::is_pending`]). The guard refuses such
    /// callers except on routes that admit pending accounts.
    pub pending: bool,
    /// When the caller signed in: the creation of the session the request used, or, for a caller
    /// without a session (Microsoft sign-in), the `auth_time` claim of the token. `None` when
    /// neither says. Operations that need a recent sign-in compare it with
    /// `AUTH_RECENT_SIGNIN_MINUTES`.
    pub signed_in_at: Option<Timestamp>,
    /// When the session last stepped up to `aal2` with a second factor (ADR-008); `None`
    /// before any step-up. A step-up counts as a recent sign-in.
    pub stepped_up_at: Option<Timestamp>,
    /// The personal access token the request used (ADR-022), with its scopes; `None` for a
    /// session or an identity provider's token.
    pub access: Option<Access>,
}

/// The personal access token a caller presented and what it may do.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Access {
    pub token_id: AccessTokenId,
    pub scopes: Vec<Scope>,
}

/// The caller of a sensitive write, which the repository checks again inside the write's
/// transaction ([`Caller::admit`]): a password reset, a sign-out, or a demotion may have ended
/// what was true when the request was verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Caller {
    pub user_id: UserId,
    /// `None` for a caller without a session (Microsoft sign-in).
    pub session_id: Option<SessionId>,
    /// The lowest role the write needs.
    pub role: Role,
}

impl Caller {
    /// The rule of the check, on what the repository read and locked: `role` is the account's
    /// role, `None` when it is missing or disabled, and `signed_in` whether the caller's session
    /// is still stored (`true` for a caller without one). [`AuthError::Unauthorized`] for an
    /// ended session or account, [`AuthError::Forbidden`] for a role below [`Caller::role`].
    pub fn admit(&self, role: Option<Role>, signed_in: bool) -> AuthResult<()> {
        match role {
            Some(role) if signed_in && role >= self.role => Ok(()),
            Some(_) if signed_in => Err(AuthError::forbidden(AuthError::FORBIDDEN)),
            _ => Err(AuthError::Unauthorized),
        }
    }
}

impl Principal {
    /// This caller as the repository checks it again in a write that needs `role`.
    pub(crate) fn caller(&self, role: Role) -> Caller {
        Caller {
            user_id: self.user_id,
            session_id: self.session_id,
            role,
        }
    }

    /// A caller signed in with a password session and one factor ([`Assurance::Aal1`]); see
    /// [`Principal::assurance`].
    pub fn new(user_id: UserId, username: Username, role: Role, session_id: SessionId) -> Self {
        Self {
            user_id,
            username,
            role,
            session_id: Some(session_id),
            assurance: Assurance::Aal1,
            method: AuthMethod::Password,
            pending: false,
            signed_in_at: None,
            stepped_up_at: None,
            access: None,
        }
    }

    /// A caller verified by an identity provider's token (`method`, for example
    /// [`AuthMethod::Microsoft`]), without a session.
    pub fn external(user_id: UserId, username: Username, role: Role, method: AuthMethod) -> Self {
        Self {
            user_id,
            username,
            role,
            session_id: None,
            assurance: Assurance::Aal1,
            method,
            pending: false,
            signed_in_at: None,
            stepped_up_at: None,
            access: None,
        }
    }

    /// A caller that presented the personal access token `token_id` holding `scopes`, without a
    /// session or a sign-in time ([`AuthMethod::AccessToken`]).
    pub fn access_token(
        user_id: UserId,
        username: Username,
        role: Role,
        token_id: AccessTokenId,
        scopes: Vec<Scope>,
    ) -> Self {
        Self {
            access: Some(Access { token_id, scopes }),
            ..Self::external(user_id, username, role, AuthMethod::AccessToken)
        }
    }

    /// The same caller with another assurance level.
    #[must_use]
    pub fn assurance(mut self, assurance: Assurance) -> Self {
        self.assurance = assurance;
        self
    }

    /// The same caller signed in with another method (a session that OpenID Connect sign-in
    /// issued is [`AuthMethod::Oidc`]).
    #[must_use]
    pub fn method(mut self, method: AuthMethod) -> Self {
        self.method = method;
        self
    }

    /// The same caller with its account pending or approved.
    #[must_use]
    pub fn pending(mut self, pending: bool) -> Self {
        self.pending = pending;
        self
    }

    /// The same caller signed in at `at` (the creation of its session).
    #[must_use]
    pub fn signed_in(mut self, at: Timestamp) -> Self {
        self.signed_in_at = Some(at);
        self
    }

    /// The same caller with a step-up at `at`.
    #[must_use]
    pub fn stepped_up(mut self, at: Timestamp) -> Self {
        self.stepped_up_at = Some(at);
        self
    }

    /// Whether the caller signed in, or stepped up with a second factor, within `window` before
    /// `now`. A caller without a known sign-in time never has.
    pub fn signed_in_within(&self, window: jiff::SignedDuration, now: Timestamp) -> bool {
        let recent = |at: Timestamp| {
            at <= now + jiff::SignedDuration::from_mins(1) && now.duration_since(at) <= window
        };
        self.signed_in_at.is_some_and(recent) || self.stepped_up_at.is_some_and(recent)
    }

    /// Whether the caller has `minimum` or a higher role.
    pub fn has_role(&self, minimum: Role) -> bool {
        self.role >= minimum
    }

    /// Fails with [`AuthError::Forbidden`] unless the caller has `minimum` or a higher role,
    /// and logs the refusal (`rsauth.access.role-refused`).
    pub fn require(&self, minimum: Role) -> AuthResult<()> {
        self.check_role(minimum, None)
    }

    /// [`Principal::require`] for a caller whose address is known, which the log line names.
    pub fn check_role(&self, minimum: Role, ip: Option<IpAddr>) -> AuthResult<()> {
        if self.has_role(minimum) {
            return Ok(());
        }
        tracing::info!(
            user_id = %self.user_id,
            role = %self.role,
            required = %minimum,
            ip = ?ip,
            "rsauth.access.role-refused"
        );
        Err(AuthError::forbidden(AuthError::FORBIDDEN))
    }

    /// Fails with [`AuthError::Unauthorized`] for a caller that presented a personal access
    /// token (ADR-022). Every RSAuth operation on a caller (its account, sessions, password,
    /// second factors, vault, identity links, administration) runs this first, so a token
    /// verified for an application's service route never manages the account, whatever code
    /// hands it on. Applications call it on their own routes that need a person's sign-in.
    pub fn require_sign_in(&self) -> AuthResult<()> {
        if self.access.is_some() || self.method == AuthMethod::AccessToken {
            return Err(AuthError::Unauthorized);
        }
        Ok(())
    }

    /// Whether the caller presented a personal access token that holds `scope`. A session never
    /// has a scope, so a browser cannot use a route meant for service clients.
    pub fn has_scope(&self, scope: Scope) -> bool {
        self.access
            .as_ref()
            .is_some_and(|access| access.scopes.contains(&scope))
    }

    /// Fails unless the caller presented a personal access token that holds `scope`:
    /// [`AuthError::Unauthorized`] for any other credential, [`AuthError::Forbidden`] for a
    /// token without the scope.
    pub fn require_scope(&self, scope: Scope) -> AuthResult<()> {
        match &self.access {
            None => Err(AuthError::Unauthorized),
            Some(access) if access.scopes.contains(&scope) => Ok(()),
            Some(_) => Err(AuthError::forbidden(AuthError::SCOPE_MISSING)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(role: Role) -> Principal {
        Principal::new(
            UserId::generate(),
            Username::new("alice").expect("valid"),
            role,
            SessionId::generate(),
        )
    }

    #[test]
    fn new_callers_have_one_factor() {
        let caller = principal(Role::User);
        assert_eq!(caller.assurance, Assurance::Aal1);
        assert_eq!(caller.clone().assurance(Assurance::Aal1), caller);
        assert_eq!(caller.method, AuthMethod::Password);
        assert!(caller.session_id.is_some());
        assert!(!caller.pending);
    }

    #[test]
    fn external_callers_have_no_session() {
        let caller = Principal::external(
            UserId::generate(),
            Username::new("alice").expect("valid"),
            Role::User,
            AuthMethod::Microsoft,
        )
        .pending(true);
        assert_eq!(caller.session_id, None);
        assert_eq!(caller.method, AuthMethod::Microsoft);
        assert!(caller.pending);
    }

    #[test]
    fn recent_sign_ins_count_within_the_window() {
        let now = Timestamp::UNIX_EPOCH + jiff::SignedDuration::from_hours(24);
        let window = jiff::SignedDuration::from_mins(10);
        let caller = principal(Role::User);
        assert_eq!(caller.signed_in_at, None);
        assert!(!caller.signed_in_within(window, now));
        let fresh = caller
            .clone()
            .signed_in(now - jiff::SignedDuration::from_mins(10));
        assert!(fresh.signed_in_within(window, now));
        let stale = caller
            .clone()
            .signed_in(now - jiff::SignedDuration::from_mins(11));
        assert!(!stale.signed_in_within(window, now));
        // A sign-in time far in the future (a clock jump) is not trusted.
        let ahead = caller
            .clone()
            .signed_in(now + jiff::SignedDuration::from_hours(1));
        assert!(!ahead.signed_in_within(window, now));
        // A recent step-up counts as a recent sign-in.
        let stepped = stale.stepped_up(now - jiff::SignedDuration::from_mins(2));
        assert!(stepped.signed_in_within(window, now));
        let old_step = caller.stepped_up(now - jiff::SignedDuration::from_mins(11));
        assert!(!old_step.signed_in_within(window, now));
    }

    #[test]
    fn higher_roles_pass_lower_checks() {
        let manager = principal(Role::Manager);
        assert!(manager.has_role(Role::User));
        assert!(manager.has_role(Role::Manager));
        assert!(!manager.has_role(Role::Administrator));
        assert!(principal(Role::Administrator).has_role(Role::Manager));
    }

    #[test]
    fn only_access_tokens_have_scopes() {
        let session = principal(Role::Administrator);
        assert!(!session.has_scope(Scope::Read));
        assert!(matches!(
            session.require_scope(Scope::Read),
            Err(AuthError::Unauthorized)
        ));
        let token = Principal::access_token(
            UserId::generate(),
            Username::new("alice").expect("valid"),
            Role::User,
            AccessTokenId::generate(),
            vec![Scope::Read],
        );
        assert_eq!(token.method, AuthMethod::AccessToken);
        assert_eq!(token.session_id, None);
        assert_eq!(token.signed_in_at, None);
        assert!(token.has_scope(Scope::Read));
        token.require_scope(Scope::Read).expect("read");
        let error = token.require_scope(Scope::Write).expect_err("no write");
        assert_eq!(error.code(), "FORBIDDEN");
        assert_eq!(error.to_string(), AuthError::SCOPE_MISSING);
    }

    #[test]
    fn the_write_scope_does_not_include_read() {
        let token = Principal::access_token(
            UserId::generate(),
            Username::new("alice").expect("valid"),
            Role::User,
            AccessTokenId::generate(),
            vec![Scope::Write],
        );
        let error = token.require_scope(Scope::Read).expect_err("no read");
        assert_eq!(error.code(), "FORBIDDEN");
    }

    #[test]
    fn require_fails_with_forbidden() {
        assert!(
            principal(Role::Administrator)
                .require(Role::Administrator)
                .is_ok()
        );
        let error = principal(Role::User)
            .require(Role::Manager)
            .expect_err("too low");
        assert_eq!(error.code(), "FORBIDDEN");
        assert_eq!(error.to_string(), "You do not have permission to do this.");
    }
}
