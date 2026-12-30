//! `SqlxMfaRepository`: two-factor authentication in `auth.totp_factors`,
//! `auth.recovery_codes`, `auth.mfa_challenges`, and `auth.mfa_failures` (ADR-008), plus the
//! step-up column of `auth.sessions`. Security keys (`auth.passkeys`, ADR-009) count as primary
//! factors here; `SqlxPasskeyRepository` stores them.

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AccessTokenChoice, AuthError, AuthMethod, AuthResult, BoxError, Caller, Enrolling, Factors,
    Lockout, MfaChallenge, MfaPurpose, MfaRepository, MustRemain, Removal, Reservation, SessionId,
    TokenHash, TotpFactor, UserId,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::rows::LockoutRow;
use crate::repositories::shared::{FromSql, ToSql, delete_unlocked};
use crate::repositories::shared::{
    admit, advisory_lock, count, end_access, end_sessions, internal, orphaned,
};
use crate::repositories::users::SqlxUserRepository;

/// The columns of `auth.mfa_failures` under the names of [`LockoutRow`].
macro_rules! lockout {
    () => {
        "failed_count AS failed_login_count, lockout_count, 0 AS failed_streak, last_failed_at AS last_failed_login_at, locked_until"
    };
}

/// [`MfaRepository`] on Postgres, with runtime-checked queries. Every step that decides something
/// is one statement (or one transaction), so parallel requests cannot both pass it.
#[derive(Clone, Debug)]
pub struct SqlxMfaRepository {
    pool: PgPool,
}

impl SqlxMfaRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether the account has an unused recovery code, read on `conn`.
    async fn coded(conn: &mut PgConnection, user: UserId, key: &'static str) -> AuthResult<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM auth.recovery_codes WHERE user_id = $1 AND used_at IS NULL)",
        )
        .bind(user.as_uuid())
        .fetch_one(conn)
        .await
        .map_err(internal(key))
    }

    async fn lockout(&self, user: UserId, key: &'static str) -> AuthResult<Option<Lockout>> {
        let row: Option<LockoutRow> = sqlx::query_as(concat!(
            "SELECT ",
            lockout!(),
            " FROM auth.mfa_failures WHERE user_id = $1"
        ))
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal(key))?;
        row.map(Lockout::try_from).transpose()
    }
}

/// One `auth.totp_factors` row.
#[derive(sqlx::FromRow)]
struct TotpRow {
    created_at: jiff_sqlx::Timestamp,
    confirmed_at: Option<jiff_sqlx::Timestamp>,
    last_step: i64,
    user_id: Uuid,
    secret: Vec<u8>,
}

impl From<TotpRow> for TotpFactor {
    fn from(row: TotpRow) -> Self {
        Self {
            user_id: row.user_id.into(),
            secret: row.secret,
            last_step: row.last_step,
            created_at: row.created_at.jiff(),
            confirmed_at: row.confirmed_at.jiff(),
        }
    }
}

/// One `auth.mfa_challenges` row.
#[derive(sqlx::FromRow)]
struct ChallengeRow {
    created_at: jiff_sqlx::Timestamp,
    expires_at: jiff_sqlx::Timestamp,
    user_id: Uuid,
    token_hash: Vec<u8>,
    proof: Vec<u8>,
    purpose: String,
    method: String,
}

fn challenge_error(error: impl Into<BoxError>) -> AuthError {
    AuthError::internal("rsauth.mfa-challenges.decode.failed", error)
}

impl TryFrom<ChallengeRow> for MfaChallenge {
    type Error = AuthError;

    fn try_from(row: ChallengeRow) -> AuthResult<Self> {
        let method = AuthMethod::stored(&row.method)
            .ok_or_else(|| challenge_error(format!("unknown method {}", row.method)))?;
        Ok(Self {
            token_hash: TokenHash::try_from(row.token_hash.as_slice()).map_err(challenge_error)?,
            user_id: row.user_id.into(),
            purpose: row.purpose.parse::<MfaPurpose>().map_err(challenge_error)?,
            method,
            proof: TokenHash::try_from(row.proof.as_slice()).map_err(challenge_error)?,
            created_at: row.created_at.jiff(),
            expires_at: row.expires_at.jiff(),
        })
    }
}

/// Whether the account `$1` has a primary factor: a confirmed authenticator or a security key.
pub(crate) const HAS_PRIMARY: &str = concat!(
    "SELECT EXISTS (SELECT 1 FROM auth.totp_factors ",
    "WHERE user_id = $1 AND confirmed_at IS NOT NULL) ",
    "OR EXISTS (SELECT 1 FROM auth.passkeys WHERE user_id = $1)"
);

fn to_bytes(values: &[TokenHash]) -> Vec<Vec<u8>> {
    values.iter().map(|hash| hash.as_bytes().to_vec()).collect()
}

#[async_trait]
impl MfaRepository for SqlxMfaRepository {
    async fn factors(&self, user: UserId) -> AuthResult<Factors> {
        let (totp, codes, passkeys): (bool, i64, i64) = sqlx::query_as(concat!(
            "SELECT EXISTS (SELECT 1 FROM auth.totp_factors ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL), ",
            "(SELECT count(*) FROM auth.recovery_codes WHERE user_id = $1 AND used_at IS NULL), ",
            "(SELECT count(*) FROM auth.passkeys WHERE user_id = $1)"
        ))
        .bind(user.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.factors.failed"))?;
        Ok(Factors {
            totp,
            recovery_codes: u32::try_from(count(codes)).unwrap_or(u32::MAX),
            passkeys: u32::try_from(count(passkeys)).unwrap_or(u32::MAX),
        })
    }

    async fn totp(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        let row: Option<TotpRow> = sqlx::query_as(concat!(
            "SELECT created_at, confirmed_at, last_step, user_id, secret ",
            "FROM auth.totp_factors WHERE user_id = $1"
        ))
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.totp.failed"))?;
        Ok(row.map(TotpFactor::from))
    }

    /// Fails with `NotFound` when the user no longer exists.
    async fn begin(&self, caller: Option<&Caller>, factor: &TotpFactor) -> AuthResult<bool> {
        const KEY: &str = "rsauth.mfa.begin.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        if let Some(caller) = caller {
            SqlxUserRepository::hold(&mut tx, caller.user_id, KEY).await?;
            admit(&mut tx, caller, KEY).await?;
        }
        let done = sqlx::query(concat!(
            "INSERT INTO auth.totp_factors AS t (created_at, last_step, user_id, secret) ",
            "VALUES ($1, 0, $2, $3) ON CONFLICT (user_id) DO UPDATE SET ",
            "created_at = EXCLUDED.created_at, last_step = 0, secret = EXCLUDED.secret ",
            "WHERE t.confirmed_at IS NULL"
        ))
        .bind(factor.created_at.sql())
        .bind(factor.user_id.as_uuid())
        .bind(factor.secret.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal(KEY, error)
            }
        })?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(done.rows_affected() > 0)
    }

    /// One transaction that holds the account. A challenge is deleted first (its row lock orders
    /// two requests with the same challenge), a security key enrolled meanwhile refuses it, and
    /// the confirmation rolls back with it.
    async fn confirm(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
        at: Timestamp,
        enrolling: &Enrolling<'_>,
    ) -> AuthResult<Option<u64>> {
        const KEY: &str = "rsauth.mfa.confirm.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, seen.user_id, KEY).await?;
        if let Some(caller) = enrolling.caller {
            admit(&mut tx, caller, KEY).await?;
        }
        if let Some(hash) = enrolling.challenge {
            let consumed = sqlx::query(concat!(
                "DELETE FROM auth.mfa_challenges WHERE token_hash = $1 AND user_id = $2 ",
                "AND expires_at > $3"
            ))
            .bind(hash.as_bytes().as_slice())
            .bind(seen.user_id.as_uuid())
            .bind(at.sql())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
            if consumed == 0 {
                return Ok(None);
            }
            let keyed: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM auth.passkeys WHERE user_id = $1)",
            )
            .bind(seen.user_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?;
            if keyed {
                return Ok(None);
            }
        }
        let confirmed = sqlx::query(concat!(
            "UPDATE auth.totp_factors SET last_step = $2, secret = COALESCE($3, secret), ",
            "confirmed_at = $4 WHERE user_id = $1 AND confirmed_at IS NULL AND secret = $5 ",
            "AND last_step < $2"
        ))
        .bind(seen.user_id.as_uuid())
        .bind(step)
        .bind(secret)
        .bind(at.sql())
        .bind(seen.secret.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?
        .rows_affected();
        if confirmed == 0 {
            return Ok(None);
        }
        let keep = enrolling.caller.and_then(|caller| caller.session_id);
        let sessions = end_sessions(&mut tx, seen.user_id, keep, enrolling.tokens, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(Some(sessions))
    }

    async fn advance(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.totp_factors SET last_step = $2, secret = COALESCE($3, secret) ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL AND secret = $4 AND last_step < $2"
        ))
        .bind(seen.user_id.as_uuid())
        .bind(step)
        .bind(secret)
        .bind(seen.secret.as_slice())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.advance.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn remove(
        &self,
        caller: &Caller,
        required: MustRemain,
        tokens: AccessTokenChoice,
    ) -> AuthResult<Removal> {
        const KEY: &str = "rsauth.mfa.remove.failed";
        let user = caller.user_id;
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        admit(&mut tx, caller, KEY).await?;
        let removed = sqlx::query("DELETE FROM auth.totp_factors WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
        if removed == 0 {
            return Ok(Removal::Missing);
        }
        let keyed: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM auth.passkeys WHERE user_id = $1)")
                .bind(user.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(internal(KEY))?;
        let refused = match required {
            MustRemain::Nothing => false,
            MustRemain::SecurityKey => !keyed,
            MustRemain::OtherFactor => true,
            MustRemain::Answer => keyed && !Self::coded(&mut tx, user, KEY).await?,
        };
        if refused {
            // Dropping the transaction rolls the delete back.
            return Ok(Removal::Last);
        }
        if !keyed {
            sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
                .bind(user.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(KEY))?;
        }
        let sessions = end_sessions(&mut tx, user, caller.session_id, tokens, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(Removal::Removed { sessions })
    }

    async fn replace_codes(
        &self,
        caller: &Caller,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool> {
        const KEY: &str = "rsauth.mfa.replace-codes.failed";
        let user = caller.user_id;
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        admit(&mut tx, caller, KEY).await?;
        let primary: bool = sqlx::query_scalar(HAS_PRIMARY)
            .bind(user.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        if !primary {
            return Ok(false);
        }
        sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        sqlx::query(concat!(
            "INSERT INTO auth.recovery_codes (created_at, user_id, code_hash) ",
            "SELECT $1, $2, code_hash FROM UNNEST($3::bytea[]) AS code_hash"
        ))
        .bind(at.sql())
        .bind(user.as_uuid())
        .bind(to_bytes(hashes))
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
    }

    /// One statement: a concurrent redemption of the same code waits on the row and then sees
    /// it used.
    async fn redeem_code(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.recovery_codes SET used_at = $3 WHERE user_id = $1 AND used_at IS NULL ",
            "AND code_hash = (SELECT code_hash FROM auth.recovery_codes WHERE user_id = $1 ",
            "AND used_at IS NULL AND code_hash = ANY($2) LIMIT 1) ",
            "AND (EXISTS (SELECT 1 FROM auth.totp_factors ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL) ",
            "OR EXISTS (SELECT 1 FROM auth.passkeys WHERE user_id = $1))"
        ))
        .bind(user.as_uuid())
        .bind(to_bytes(hashes))
        .bind(at.sql())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.redeem-code.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// One transaction that holds the account, so the codes and the authenticator cannot both go.
    async fn delete_codes(&self, user: UserId, keys: bool) -> AuthResult<Option<u64>> {
        const KEY: &str = "rsauth.mfa.delete-codes.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        let needed: bool = sqlx::query_scalar(concat!(
            "SELECT EXISTS (SELECT 1 FROM auth.passkeys WHERE user_id = $1) ",
            "AND NOT EXISTS (SELECT 1 FROM auth.totp_factors ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL)"
        ))
        .bind(user.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if needed && !keys {
            return Ok(None);
        }
        let done = sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(Some(done.rows_affected()))
    }

    /// Fails with `NotFound` when the user no longer exists.
    async fn issue(&self, challenge: &MfaChallenge) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.mfa_challenges ",
            "(created_at, expires_at, user_id, token_hash, proof, purpose, method) ",
            "VALUES ($1, $2, $3, $4, $5, $6, $7)"
        ))
        .bind(challenge.created_at.sql())
        .bind(challenge.expires_at.sql())
        .bind(challenge.user_id.as_uuid())
        .bind(challenge.token_hash.as_bytes().as_slice())
        .bind(challenge.proof.as_bytes().as_slice())
        .bind(challenge.purpose.as_str())
        .bind(challenge.method.as_str())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal("rsauth.mfa.issue.failed", error)
            }
        })?;
        Ok(())
    }

    async fn challenge(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<Option<MfaChallenge>> {
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT created_at, expires_at, user_id, token_hash, proof, purpose, method ",
            "FROM auth.mfa_challenges WHERE token_hash = $1 AND expires_at > $2"
        ))
        .bind(hash.as_bytes().as_slice())
        .bind(at.sql())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.challenge.failed"))?;
        row.map(MfaChallenge::try_from).transpose()
    }

    async fn consume(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<bool> {
        let done = sqlx::query(
            "DELETE FROM auth.mfa_challenges WHERE token_hash = $1 AND expires_at > $2",
        )
        .bind(hash.as_bytes().as_slice())
        .bind(at.sql())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.consume.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn revoke_challenges(&self, user: UserId) -> AuthResult<u64> {
        const KEY: &str = "rsauth.mfa.revoke-challenges.failed";
        let done = sqlx::query("DELETE FROM auth.mfa_challenges WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal(KEY))?;
        sqlx::query("DELETE FROM auth.webauthn_challenges WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal(KEY))?;
        Ok(done.rows_affected())
    }

    /// The upsert of `UserRepository::reserve` for usernames, on `auth.mfa_failures`. Fails with
    /// `NotFound` when the user no longer exists.
    async fn reserve(
        &self,
        user: UserId,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        const KEY: &str = "rsauth.mfa.reserve.failed";
        let threshold = i32::try_from(threshold).unwrap_or(i32::MAX);
        let granted: Option<LockoutRow> = sqlx::query_as(concat!(
            "INSERT INTO auth.mfa_failures AS f (last_failed_at, failed_count, user_id) ",
            "VALUES ($2, 1, $1) ON CONFLICT (user_id) DO UPDATE SET ",
            "failed_count = f.failed_count + 1, last_failed_at = $2 ",
            "WHERE (f.locked_until IS NULL OR f.locked_until <= $2) ",
            "AND (f.last_failed_at IS NULL OR f.last_failed_at < $3 OR f.failed_count < $4) ",
            "RETURNING ",
            lockout!()
        ))
        .bind(user.as_uuid())
        .bind(at.sql())
        .bind(since.sql())
        .bind(threshold)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal(KEY, error)
            }
        })?;
        if let Some(row) = granted {
            return Ok(Reservation::Granted(Lockout::try_from(row)?));
        }
        // Only a refused upsert returns no row, and it leaves the row in place.
        let stored = self.lockout(user, KEY).await?.unwrap_or_default();
        Ok(Reservation::Refused(stored))
    }

    async fn lock(&self, user: UserId, seen: Lockout, until: Timestamp) -> AuthResult<bool> {
        let (Ok(lockouts), Ok(failures)) = (
            i32::try_from(seen.lockouts),
            i32::try_from(seen.failed_count),
        ) else {
            return Ok(false);
        };
        let done = sqlx::query(concat!(
            "UPDATE auth.mfa_failures SET failed_count = 0, lockout_count = lockout_count + 1, ",
            "locked_until = $2 WHERE user_id = $1 AND lockout_count = $3 AND failed_count >= $4"
        ))
        .bind(user.as_uuid())
        .bind(until.sql())
        .bind(lockouts)
        .bind(failures)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.lock.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Deletes the row in one statement that leaves a locked one alone.
    async fn clear(&self, user: UserId, at: Timestamp) -> AuthResult<Option<Lockout>> {
        const KEY: &str = "rsauth.mfa.clear.failed";
        let done = sqlx::query(concat!(
            "DELETE FROM auth.mfa_failures ",
            "WHERE user_id = $1 AND (locked_until IS NULL OR locked_until <= $2)"
        ))
        .bind(user.as_uuid())
        .bind(at.sql())
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?;
        if done.rows_affected() > 0 {
            return Ok(None);
        }
        Ok(self
            .lockout(user, KEY)
            .await?
            .filter(|lockout| lockout.locked(at).is_some()))
    }

    async fn step_up(
        &self,
        user: UserId,
        session: SessionId,
        method: AuthMethod,
        at: Timestamp,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.sessions SET assurance = 'aal2', stepped_up_at = $3, ",
            "methods = CASE WHEN $4 = ANY(methods) THEN methods ELSE array_append(methods, $4) END ",
            "WHERE id = $1 AND user_id = $2"
        ))
        .bind(session.as_uuid())
        .bind(user.as_uuid())
        .bind(at.sql())
        .bind(method.as_str())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.step-up.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// One transaction that holds the account.
    async fn reset(&self, caller: &Caller, user: UserId, at: Timestamp) -> AuthResult<(u64, u64)> {
        const KEY: &str = "rsauth.mfa.reset.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        advisory_lock(&mut tx, KEY).await?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        admit(&mut tx, caller, KEY).await?;
        let revoked = end_access(&mut tx, user, None, at, KEY).await?;
        let mut removed = 0;
        for (statement, counts) in [
            ("DELETE FROM auth.totp_factors WHERE user_id = $1", true),
            ("DELETE FROM auth.passkeys WHERE user_id = $1", true),
            ("DELETE FROM auth.recovery_codes WHERE user_id = $1", false),
            ("DELETE FROM auth.mfa_challenges WHERE user_id = $1", false),
            (
                "DELETE FROM auth.webauthn_challenges WHERE user_id = $1",
                false,
            ),
            ("DELETE FROM auth.mfa_failures WHERE user_id = $1", false),
        ] {
            let rows = sqlx::query(statement)
                .bind(user.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(KEY))?
                .rows_affected();
            if counts {
                removed += rows;
            }
        }
        tx.commit().await.map_err(internal(KEY))?;
        Ok((removed, revoked))
    }

    async fn purge(&self, expired: Timestamp, stale: Timestamp) -> AuthResult<u64> {
        const KEY: &str = "rsauth.mfa.purge.failed";
        let challenges = sqlx::query(delete_unlocked!("auth.mfa_challenges", "expires_at <= $1"))
            .bind(expired.sql())
            .execute(&self.pool)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
        let ceremonies = sqlx::query(delete_unlocked!(
            "auth.webauthn_challenges",
            "expires_at <= $1"
        ))
        .bind(expired.sql())
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?
        .rows_affected();
        let unconfirmed = sqlx::query(delete_unlocked!(
            "auth.totp_factors",
            "confirmed_at IS NULL AND created_at <= $1"
        ))
        .bind(stale.sql())
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?
        .rows_affected();
        Ok(challenges + ceremonies + unconfirmed)
    }
}
