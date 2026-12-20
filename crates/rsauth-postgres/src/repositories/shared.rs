//! Helpers shared by the repositories: driver error mapping and the advisory lock.

use rsauth_core::{AuthError, AuthResult};
use sqlx::PgConnection;

/// Key of the transaction-scoped advisory lock that serializes self-registration and every
/// change the last-administrator guard checks: the ASCII bytes of `rsauth`, padded with two
/// zero bytes. The value is fixed, so every instance takes the same lock. The two-integer form of `pg_advisory_xact_lock` uses a
/// separate key space, so applications that lock on their own keys do not collide with it
/// unless they pick this exact number.
pub(crate) const LOCK_KEY: i64 = i64::from_be_bytes(*b"rsauth\0\0");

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

impl ToSql for jiff::Timestamp {
    type Sql = jiff_sqlx::Timestamp;

    fn sql(self) -> Self::Sql {
        self.into()
    }
}

impl ToSql for Option<jiff::Timestamp> {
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
    type Jiff = jiff::Timestamp;

    fn jiff(self) -> Self::Jiff {
        self.to_jiff()
    }
}

impl FromSql for Option<jiff_sqlx::Timestamp> {
    type Jiff = Option<jiff::Timestamp>;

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
