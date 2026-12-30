//! Helpers shared by the repositories: driver error mapping and the locks.
//!
//! Two writes that lock the same rows in opposite orders deadlock, so every transaction takes
//! its locks in this order and skips the ones it does not need:
//!
//! 1. an advisory lock: [`advisory_lock`], or the email locks (account, then mailbox);
//! 2. the account's sharing key, then its groups;
//! 3. the account's row, also where only a foreign key would lock it later ([`refer`]);
//! 4. what belongs to the account: its vault, codes, sessions, and the rows that go with them.
//!
//! A cleanup that spans accounts takes no account's row. From a table with rows of an account it
//! deletes with `delete_unlocked!`, which skips rows that are locked.

use jiff::Timestamp;
use rsauth_core::{
    AccessTokenChoice, AuthError, AuthResult, Caller, Ended, Role, SessionId, SignInWays, UserId,
};
use sqlx::PgConnection;

/// Key of the transaction-scoped advisory lock that serializes self-registration and every
/// change the last-administrator guard checks: the ASCII bytes of `rsauth`, padded with two
/// zero bytes. The value is fixed, so every instance takes the same lock. The two-integer form of `pg_advisory_xact_lock` uses a
/// separate key space, so applications that lock on their own keys do not collide with it
/// unless they pick this exact number.
pub(crate) const LOCK_KEY: i64 = i64::from_be_bytes(*b"rsauth\0\0");

/// The statement of a cleanup: deletes the rows of `$table` that match `$condition` and that no
/// other transaction holds. A later cleanup takes those, so a cleanup never waits, and never
/// deadlocks with a change of one account.
macro_rules! delete_unlocked {
    ($table:literal, $condition:expr) => {
        concat!(
            "DELETE FROM ",
            $table,
            " WHERE ctid = ANY(ARRAY(SELECT ctid FROM ",
            $table,
            " WHERE ",
            $condition,
            " FOR UPDATE SKIP LOCKED))"
        )
    };
}
pub(crate) use delete_unlocked;

/// Maps a driver error to `AuthError::Internal` under the dotted log key `key`.
pub(crate) fn internal(key: &'static str) -> impl FnOnce(sqlx::Error) -> AuthError {
    move |error| AuthError::internal(key, error)
}

/// Whether `error` violates the constraint or unique index called `name`.
pub(crate) fn violates(error: &sqlx::Error, name: &str) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.constraint())
        == Some(name)
}

/// Whether `error` is a foreign key violation: the referenced user no longer exists, or (on a
/// delete) another row still references it.
pub(crate) fn orphaned(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation)
}

pub(crate) fn retry(error: &sqlx::Error) -> bool {
    matches!(
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref(),
        Some("40P01" | "40001")
    )
}

pub(crate) fn retryable(key: &'static str) -> impl FnOnce(sqlx::Error) -> AuthError {
    move |error| {
        if retry(&error) {
            AuthError::SharingConflict
        } else {
            AuthError::internal(key, error)
        }
    }
}

pub(crate) fn retry_auth(error: AuthError) -> AuthError {
    if let AuthError::Internal {
        source: Some(source),
        ..
    } = &error
        && source.downcast_ref::<sqlx::Error>().is_some_and(retry)
    {
        return AuthError::SharingConflict;
    }
    error
}

/// Takes the advisory lock until the transaction on `conn` ends. Every caller takes it before
/// any row lock, so lock order is the same everywhere and transactions cannot deadlock on it.
pub(crate) async fn advisory_lock(conn: &mut PgConnection, key: &'static str) -> AuthResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(conn)
        .await
        .map_err(internal(key))?;
    Ok(())
}

/// Locks the account's row against its removal and against [`SqlxUserRepository::hold`], for a
/// write that only refers to the account (`FOR KEY SHARE`, what a foreign key check takes).
pub(crate) async fn refer(
    conn: &mut PgConnection,
    user: UserId,
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query("SELECT 1 FROM auth.users WHERE id = $1 FOR KEY SHARE")
        .bind(user.as_uuid())
        .execute(conn)
        .await
        .map_err(internal(key))?;
    Ok(())
}

/// Holds an active account stable through the surrounding transaction.
pub(super) async fn lock_active_account(
    conn: &mut PgConnection,
    user: UserId,
    key: &'static str,
) -> AuthResult<()> {
    let account: Option<(bool, bool)> = sqlx::query_as(
        "SELECT disabled_at IS NOT NULL, pending_since IS NOT NULL
         FROM auth.users WHERE id = $1 FOR NO KEY UPDATE",
    )
    .bind(user.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .map_err(internal(key))?;
    match account {
        Some((false, false)) => (),
        Some((false, true)) => return Err(AuthError::AccountPending),
        _ => return Err(AuthError::Unauthorized),
    }
    Ok(())
}

/// Checks `caller` again inside the transaction of a write ([`Caller::admit`]): the account and
/// the session are locked until the commit, so a change of the role, a sign-out, or a reset
/// either shows here or waits for the write. Call it after the transaction holds the lock of the
/// row it changes.
pub(crate) async fn admit(
    conn: &mut PgConnection,
    caller: &Caller,
    key: &'static str,
) -> AuthResult<()> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM auth.users WHERE id = $1 AND disabled_at IS NULL FOR SHARE",
    )
    .bind(caller.user_id.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .map_err(internal(key))?;
    let role = role
        .map(|role| role.parse::<Role>())
        .transpose()
        .map_err(|error| AuthError::internal(key, error))?;
    let signed_in = match caller.session_id {
        None => true,
        Some(session) => sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM auth.sessions WHERE id = $1 AND user_id = $2 FOR SHARE",
        )
        .bind(session.as_uuid())
        .bind(caller.user_id.as_uuid())
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal(key))?
        .is_some(),
    };
    caller.admit(role, signed_in)
}

/// Deletes the sessions of `user` but `keep` on `conn`, with the device sign-ins that wait for one
/// of its approvals: those of an ended session go with it, and those `keep` approved go here, or
/// they would become another session. Returns how many sessions. Call it as [`end_sessions`].
pub(crate) async fn delete_sessions(
    conn: &mut PgConnection,
    user: UserId,
    keep: Option<SessionId>,
    key: &'static str,
) -> AuthResult<u64> {
    let keep = keep.map(|id| id.as_uuid());
    sqlx::query("DELETE FROM auth.device_requests WHERE approved_by = $1")
        .bind(keep)
        .execute(&mut *conn)
        .await
        .map_err(internal(key))?;
    let ended = sqlx::query(
        "DELETE FROM auth.sessions WHERE user_id = $1 AND ($2::uuid IS NULL OR id <> $2)",
    )
    .bind(user.as_uuid())
    .bind(keep)
    .execute(conn)
    .await
    .map_err(internal(key))?;
    Ok(ended.rows_affected())
}

/// Ends the sessions of `user` but `keep` on `conn`, its open second-step challenges and
/// ceremonies, and with [`AccessTokenChoice::End`] its access tokens; returns how many sessions.
/// Call it while the transaction holds the account
/// ([`SqlxUserRepository::hold`](crate::SqlxUserRepository)): a session stored meanwhile would
/// be missed otherwise.
pub(crate) async fn end_sessions(
    conn: &mut PgConnection,
    user: UserId,
    keep: Option<SessionId>,
    tokens: AccessTokenChoice,
    key: &'static str,
) -> AuthResult<u64> {
    let ended = delete_sessions(conn, user, keep, key).await?;
    for statement in [
        "DELETE FROM auth.mfa_challenges WHERE user_id = $1",
        "DELETE FROM auth.webauthn_challenges WHERE user_id = $1",
    ] {
        sqlx::query(statement)
            .bind(user.as_uuid())
            .execute(&mut *conn)
            .await
            .map_err(internal(key))?;
    }
    if tokens == AccessTokenChoice::End {
        sqlx::query("DELETE FROM auth.access_tokens WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *conn)
            .await
            .map_err(internal(key))?;
    }
    Ok(ended)
}

/// Ends the access of `user` at `at` on `conn`: what [`end_sessions`] ends, access tokens
/// included, and stores the time for the application's own credentials. Returns how many sessions
/// ended.
pub(crate) async fn end_access(
    conn: &mut PgConnection,
    user: UserId,
    keep: Option<SessionId>,
    at: Timestamp,
    key: &'static str,
) -> AuthResult<u64> {
    let ended = end_sessions(conn, user, keep, AccessTokenChoice::End, key).await?;
    sqlx::query(
        "UPDATE auth.users SET access_ended_at = GREATEST(access_ended_at, $2) WHERE id = $1",
    )
    .bind(user.as_uuid())
    .bind(at.sql())
    .execute(&mut *conn)
    .await
    .map_err(internal(key))?;
    Ok(ended)
}

/// What a new password ends, at `at` on `conn`: the account's access ([`end_access`]) and its
/// sign-in passkeys (ADR-015), with the recovery codes when no primary factor remains, and every
/// open recovery mail, so that one recovery cannot follow another.
pub(crate) async fn end_password(
    conn: &mut PgConnection,
    user: UserId,
    keep: Option<SessionId>,
    at: Timestamp,
    key: &'static str,
) -> AuthResult<Ended> {
    let sessions = end_access(conn, user, keep, at, key).await?;
    sqlx::query(concat!(
        "UPDATE auth.email_challenges SET consumed_at = $1 ",
        "WHERE user_id = $2 AND purpose = 'recover' AND consumed_at IS NULL"
    ))
    .bind(at.sql())
    .bind(user.as_uuid())
    .execute(&mut *conn)
    .await
    .map_err(internal(key))?;
    let passkeys = sqlx::query("DELETE FROM auth.passkeys WHERE user_id = $1 AND sign_in")
        .bind(user.as_uuid())
        .execute(&mut *conn)
        .await
        .map_err(internal(key))?
        .rows_affected();
    if passkeys > 0 {
        sqlx::query(concat!(
            "DELETE FROM auth.recovery_codes WHERE user_id = $1 ",
            "AND NOT EXISTS (SELECT 1 FROM auth.passkeys WHERE user_id = $1) ",
            "AND NOT EXISTS (SELECT 1 FROM auth.totp_factors ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL)"
        ))
        .bind(user.as_uuid())
        .execute(&mut *conn)
        .await
        .map_err(internal(key))?;
    }
    Ok(Ended { sessions, passkeys })
}

/// Selects a [`WaysRow`] of each account `u`; both lists of identities have the same order.
macro_rules! ways {
    () => {
        concat!(
            "SELECT c.suite, c.server_key, u.email_verified_at IS NOT NULL AS email, ",
            "EXISTS (SELECT 1 FROM auth.passkeys p WHERE p.user_id = u.id AND p.sign_in) ",
            "AS passkey, ARRAY(SELECT i.provider FROM auth.identities i WHERE i.user_id = u.id ",
            "ORDER BY i.provider, i.tenant, i.subject) AS providers, ",
            "ARRAY(SELECT i.tenant FROM auth.identities i WHERE i.user_id = u.id ",
            "ORDER BY i.provider, i.tenant, i.subject) AS tenants ",
            "FROM auth.users u LEFT JOIN auth.opaque_credentials c ON c.user_id = u.id "
        )
    };
}

/// The ways into the account `user`, read on `conn`. Call it while the transaction holds the
/// account ([`SqlxUserRepository::hold`](crate::SqlxUserRepository)), so two removals cannot
/// each count on what the other takes away.
pub(crate) async fn sign_in_ways(
    conn: &mut PgConnection,
    user: UserId,
    key: &'static str,
) -> AuthResult<SignInWays> {
    let row: WaysRow = sqlx::query_as(concat!(ways!(), "WHERE u.id = $1"))
        .bind(user.as_uuid())
        .fetch_one(conn)
        .await
        .map_err(internal(key))?;
    row.decode(key)
}

/// The ways into every active administrator but `user`, read on `conn`. Call it under the
/// [`advisory_lock`].
pub(crate) async fn other_administrators(
    conn: &mut PgConnection,
    user: UserId,
    key: &'static str,
) -> AuthResult<Vec<SignInWays>> {
    // The role is written out so that the partial index on administrators applies.
    let rows: Vec<WaysRow> = sqlx::query_as(concat!(
        ways!(),
        "WHERE u.id <> $1 AND u.role = 'administrator' ",
        "AND u.disabled_at IS NULL AND u.pending_since IS NULL"
    ))
    .bind(user.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(internal(key))?;
    rows.into_iter().map(|row| row.decode(key)).collect()
}

/// One account's ways in, as [`ways!`] selects them.
#[derive(sqlx::FromRow)]
struct WaysRow {
    suite: Option<String>,
    server_key: Option<String>,
    email: bool,
    passkey: bool,
    providers: Vec<String>,
    tenants: Vec<String>,
}

impl WaysRow {
    fn decode(self, key: &'static str) -> AuthResult<SignInWays> {
        let links = self
            .providers
            .into_iter()
            .zip(self.tenants)
            .map(|(provider, tenant)| Ok((provider.parse()?, tenant)))
            .collect::<AuthResult<_>>()
            .map_err(|error| AuthError::internal(key, error))?;
        Ok(SignInWays {
            password: self.suite.zip(self.server_key),
            email: self.email,
            passkey: self.passkey,
            links,
        })
    }
}

/// Spends what was mailed for the account and to `address`, which the account no longer has: the
/// open email challenges, and the password enrollment, which a recovery mail may have opened.
pub(crate) async fn spend_mailed(
    conn: &mut PgConnection,
    user: UserId,
    address: &str,
    at: Timestamp,
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(concat!(
        "UPDATE auth.email_challenges SET consumed_at = $1 ",
        "WHERE consumed_at IS NULL AND (user_id = $2 OR email = lower($3))"
    ))
    .bind(at.sql())
    .bind(user.as_uuid())
    .bind(address)
    .execute(&mut *conn)
    .await
    .map_err(internal(key))?;
    sqlx::query("DELETE FROM auth.opaque_enrollments WHERE user_id = $1")
        .bind(user.as_uuid())
        .execute(conn)
        .await
        .map_err(internal(key))?;
    Ok(())
}

/// A row count from Postgres (`bigint`) as the ports return it.
pub(crate) fn count(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

/// A timestamp as sqlx binds it: `timestamptz` through `jiff-sqlx`, since sqlx has no `jiff`
/// feature.
pub(crate) trait ToSql {
    type Sql;

    fn sql(self) -> Self::Sql;
}

impl ToSql for Timestamp {
    type Sql = jiff_sqlx::Timestamp;

    fn sql(self) -> Self::Sql {
        self.into()
    }
}

impl ToSql for Option<Timestamp> {
    type Sql = Option<jiff_sqlx::Timestamp>;

    fn sql(self) -> Self::Sql {
        self.map(Into::into)
    }
}

/// A `timestamptz` column read through `jiff-sqlx`, back as the core's timestamp.
pub(crate) trait FromSql {
    type Jiff;

    fn jiff(self) -> Self::Jiff;
}

impl FromSql for jiff_sqlx::Timestamp {
    type Jiff = Timestamp;

    fn jiff(self) -> Self::Jiff {
        self.to_jiff()
    }
}

impl FromSql for Option<jiff_sqlx::Timestamp> {
    type Jiff = Option<Timestamp>;

    fn jiff(self) -> Self::Jiff {
        self.map(jiff_sqlx::Timestamp::to_jiff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every instance must take the same lock, or they race. The value is `rsauth` in ASCII,
    /// padded with two zero bytes.
    #[test]
    fn the_lock_key_is_fixed() {
        assert_eq!(LOCK_KEY, 0x7273_6175_7468_0000);
    }
}
