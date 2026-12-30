//! Row types and their conversion into core entities.
//!
//! Stored values are read strictly: the schema's `CHECK` constraints admit only the roles,
//! methods, assurance levels, and purposes this release knows, so any other value is a corrupt row
//! and fails with `rsauth.users.decode.failed`, `rsauth.sessions.decode.failed`, or
//! `rsauth.email-challenges.decode.failed`. Usernames, display names, and addresses are trusted as
//! written, since only the input rules of core put them there.

use std::net::IpAddr;

use crate::repositories::shared::FromSql;
use rsauth_core::{
    Assurance, AuthError, AuthMethod, AuthResult, BoxError, Challenge, DeviceId, DisplayName,
    Email, Lockout, Names, Purpose, Role, Session, TokenHash, User, UserId, Username,
};
use uuid::Uuid;

/// The `auth.users` columns that [`UserRow`] reads, for a query that names the table `u`.
macro_rules! user_columns {
    () => {
        "u.id, u.username, u.display_name, u.role, u.disabled_at, u.created_at, u.updated_at, \
         u.failed_login_count, u.lockout_count, u.failed_streak, u.last_failed_login_at, u.locked_until, \
         u.pending_since, u.email, u.email_verified_at, u.access_ended_at"
    };
}
pub(crate) use user_columns;

/// The lockout columns, which `auth.users` and `auth.login_failures` share ([`LockoutRow`]).
macro_rules! lockout_columns {
    () => {
        "failed_login_count, lockout_count, failed_streak, last_failed_login_at, locked_until"
    };
}
pub(crate) use lockout_columns;

/// The `auth.sessions` columns that [`SessionRow`] reads, for a query that names the table `s`.
/// Aliased so they can sit next to [`user_columns`] in one joined row.
macro_rules! session_columns {
    () => {
        "s.id AS session_id, s.user_id AS session_user_id, s.token_hash, s.methods, \
         s.assurance, s.created_at AS session_created_at, s.last_used_at, s.expires_at, \
         s.user_agent, host(s.ip) AS ip, s.stepped_up_at"
    };
}
pub(crate) use session_columns;

fn user_error(error: impl Into<BoxError>) -> AuthError {
    AuthError::internal("rsauth.users.decode.failed", error)
}

fn session_error(error: impl Into<BoxError>) -> AuthError {
    AuthError::internal("rsauth.sessions.decode.failed", error)
}

/// The lockout columns of `auth.users` or `auth.login_failures` ([`lockout_columns`]).
#[derive(sqlx::FromRow)]
pub(crate) struct LockoutRow {
    failed_login_count: i32,
    lockout_count: i32,
    failed_streak: i32,
    last_failed_login_at: Option<jiff_sqlx::Timestamp>,
    locked_until: Option<jiff_sqlx::Timestamp>,
}

impl TryFrom<LockoutRow> for Lockout {
    type Error = AuthError;

    fn try_from(row: LockoutRow) -> AuthResult<Self> {
        Ok(Self {
            failed_count: u32::try_from(row.failed_login_count).map_err(user_error)?,
            lockouts: u32::try_from(row.lockout_count).map_err(user_error)?,
            streak: u32::try_from(row.failed_streak).map_err(user_error)?,
            last_failed_at: row.last_failed_login_at.jiff(),
            locked_until: row.locked_until.jiff(),
        })
    }
}

/// One `auth.users` row ([`user_columns`]). The display name is sealed ([`Names`], ADR-020).
/// One that does not open shows as the username, so that a lost key stops no sign-in (ADR-028).
#[derive(sqlx::FromRow)]
pub(crate) struct UserRow {
    id: Uuid,
    username: String,
    display_name: Vec<u8>,
    role: String,
    disabled_at: Option<jiff_sqlx::Timestamp>,
    created_at: jiff_sqlx::Timestamp,
    updated_at: jiff_sqlx::Timestamp,
    #[sqlx(flatten)]
    lockout: LockoutRow,
    pending_since: Option<jiff_sqlx::Timestamp>,
    email: Option<String>,
    email_verified_at: Option<jiff_sqlx::Timestamp>,
    access_ended_at: Option<jiff_sqlx::Timestamp>,
}

impl UserRow {
    /// The user, with its display name opened by `names`, which logs a name it cannot open.
    pub(crate) fn decode(self, names: &Names) -> AuthResult<User> {
        let id = UserId::from(self.id);
        let username = Username::stored(self.username);
        let display_name = names
            .open(id, &self.display_name)
            .unwrap_or_else(|_| DisplayName::stored(username.as_str().to_owned()));
        Ok(User {
            id,
            username,
            display_name,
            role: self.role.parse::<Role>().map_err(user_error)?,
            disabled_at: self.disabled_at.jiff(),
            created_at: self.created_at.jiff(),
            updated_at: self.updated_at.jiff(),
            lockout: Lockout::try_from(self.lockout)?,
            pending_since: self.pending_since.jiff(),
            email: self.email.map(Email::stored),
            email_verified_at: self.email_verified_at.jiff(),
            access_ended_at: self.access_ended_at.jiff(),
        })
    }
}

/// One `auth.sessions` row ([`session_columns`]).
#[derive(sqlx::FromRow)]
pub(crate) struct SessionRow {
    #[sqlx(rename = "session_id")]
    id: Uuid,
    #[sqlx(rename = "session_user_id")]
    user_id: Uuid,
    token_hash: Vec<u8>,
    methods: Vec<String>,
    assurance: String,
    #[sqlx(rename = "session_created_at")]
    created_at: jiff_sqlx::Timestamp,
    last_used_at: jiff_sqlx::Timestamp,
    expires_at: jiff_sqlx::Timestamp,
    user_agent: String,
    /// `host(ip)`: the address as text, without a prefix length.
    ip: Option<String>,
    stepped_up_at: Option<jiff_sqlx::Timestamp>,
}

impl TryFrom<SessionRow> for Session {
    type Error = AuthError;

    fn try_from(row: SessionRow) -> AuthResult<Self> {
        let methods = row
            .methods
            .iter()
            .map(|method| {
                AuthMethod::stored(method)
                    .ok_or_else(|| session_error(format!("unknown method {method}")))
            })
            .collect::<AuthResult<_>>()?;
        let ip = row
            .ip
            .as_deref()
            .map(str::parse::<IpAddr>)
            .transpose()
            .map_err(session_error)?;
        Ok(Self {
            id: row.id.into(),
            user_id: row.user_id.into(),
            token_hash: TokenHash::try_from(row.token_hash.as_slice()).map_err(session_error)?,
            methods,
            assurance: row.assurance.parse::<Assurance>().map_err(session_error)?,
            created_at: row.created_at.jiff(),
            last_used_at: row.last_used_at.jiff(),
            expires_at: row.expires_at.jiff(),
            user_agent: row.user_agent,
            ip,
            stepped_up_at: row.stepped_up_at.jiff(),
        })
    }
}

/// A session joined with its user ([`session_columns`] plus [`user_columns`]).
#[derive(sqlx::FromRow)]
pub(crate) struct SignedInRow {
    #[sqlx(flatten)]
    session: SessionRow,
    #[sqlx(flatten)]
    user: UserRow,
}

impl SignedInRow {
    pub(crate) fn decode(self, names: &Names) -> AuthResult<(Session, User)> {
        Ok((Session::try_from(self.session)?, self.user.decode(names)?))
    }
}

/// The `auth.email_challenges` columns that [`ChallengeRow`] reads.
macro_rules! challenge_columns {
    () => {
        "id, email, purpose, user_id, device, code_hash, token_hash, request_hash, attempts, \
         created_at, expires_at, consumed_at"
    };
}
pub(crate) use challenge_columns;

fn challenge_error(error: impl Into<BoxError>) -> AuthError {
    AuthError::internal("rsauth.email-challenges.decode.failed", error)
}

/// One `auth.email_challenges` row ([`challenge_columns`]).
#[derive(sqlx::FromRow)]
pub(crate) struct ChallengeRow {
    id: Uuid,
    email: String,
    purpose: String,
    user_id: Option<Uuid>,
    device: Option<Uuid>,
    code_hash: Vec<u8>,
    token_hash: Vec<u8>,
    request_hash: Vec<u8>,
    attempts: i32,
    created_at: jiff_sqlx::Timestamp,
    expires_at: jiff_sqlx::Timestamp,
    consumed_at: Option<jiff_sqlx::Timestamp>,
}

impl TryFrom<ChallengeRow> for Challenge {
    type Error = AuthError;

    fn try_from(row: ChallengeRow) -> AuthResult<Self> {
        Ok(Self {
            id: row.id.into(),
            email: Email::stored(row.email),
            purpose: row.purpose.parse::<Purpose>().map_err(challenge_error)?,
            user_id: row.user_id.map(UserId::from),
            code_hash: TokenHash::try_from(row.code_hash.as_slice()).map_err(challenge_error)?,
            token_hash: TokenHash::try_from(row.token_hash.as_slice()).map_err(challenge_error)?,
            request_hash: TokenHash::try_from(row.request_hash.as_slice())
                .map_err(challenge_error)?,
            device: row.device.map(DeviceId::from),
            attempts: u32::try_from(row.attempts).map_err(challenge_error)?,
            created_at: row.created_at.jiff(),
            expires_at: row.expires_at.jiff(),
            consumed_at: row.consumed_at.jiff(),
        })
    }
}
