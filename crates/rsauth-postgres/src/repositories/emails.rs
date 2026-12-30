//! `SqlxEmailRepository`: the challenges of email sign-in in `auth.email_challenges` and the
//! verified address of accounts in `auth.users.email`.

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AcceptedWays, Attempt, AuthError, AuthMethod, AuthResult, Caller, Challenge, ChallengeKey,
    Email, EmailRepository, Guess, Names, NewUser, Purpose, SignInWays, TokenHash, User, UserId,
};
use sqlx::{PgConnection, PgPool};

use crate::repositories::rows::{ChallengeRow, UserRow, challenge_columns, user_columns};
use crate::repositories::shared::ToSql;
use crate::repositories::shared::{
    admit, count, end_access, internal, refer, sign_in_ways, spend_mailed, violates,
};
use crate::repositories::users::SqlxUserRepository;

/// First key of the two-integer advisory lock taken per address (the second is a hash of the
/// address, of its mailbox, or of an account): the ASCII bytes of `rmai`. Serializes the
/// challenges and the first account of one address across connections and processes.
const EMAIL_LOCK: i32 = i32::from_be_bytes(*b"rmai");

/// The unique index on the lowercase verified email.
const EMAIL_INDEX: &str = "users_email_key";

/// [`EmailRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxEmailRepository {
    pool: PgPool,
    names: Names,
}

impl SqlxEmailRepository {
    pub fn new(pool: PgPool, names: Names) -> Self {
        Self { pool, names }
    }

    /// Takes the lock of `name` (an address, a mailbox, or `account:<id>`) until the
    /// transaction on `conn` ends.
    async fn lock(conn: &mut PgConnection, name: &str, key: &'static str) -> AuthResult<()> {
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(EMAIL_LOCK)
            .bind(name)
            .execute(conn)
            .await
            .map_err(internal(key))?;
        Ok(())
    }

    /// The account `user`, on `conn`.
    async fn account(
        conn: &mut PgConnection,
        names: &Names,
        user: UserId,
        key: &'static str,
    ) -> AuthResult<User> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE u.id = $1"
        ))
        .bind(user.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(internal(key))?;
        row.map(|row| row.decode(names))
            .transpose()?
            .ok_or(AuthError::not_found("User"))
    }

    /// The account whose verified email is `email`, on `conn`.
    async fn verified(
        conn: &mut PgConnection,
        names: &Names,
        email: &Email,
        key: &'static str,
    ) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE lower(u.email) = lower($1) ",
            "AND u.email_verified_at IS NOT NULL"
        ))
        .bind(email.as_str())
        .fetch_optional(conn)
        .await
        .map_err(internal(key))?;
        row.map(|row| row.decode(names)).transpose()
    }
}

/// A unique violation on the verified email becomes `EmailTaken`.
fn email_error(key: &'static str) -> impl FnOnce(sqlx::Error) -> AuthError {
    move |error| {
        if violates(&error, EMAIL_INDEX) {
            AuthError::EmailTaken
        } else {
            AuthError::internal(key, error)
        }
    }
}

#[async_trait]
impl EmailRepository for SqlxEmailRepository {
    async fn issue(&self, challenge: &Challenge, since: Timestamp, limit: u32) -> AuthResult<bool> {
        const KEY: &str = "rsauth.email-challenges.insert.failed";
        let mailbox = challenge.email.mailbox();
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        // The order of `shared`: the advisory locks, the account's row, then its codes.
        // The limit and the one open challenge of an account are for its address changes only.
        let changes = challenge
            .user_id
            .filter(|_| challenge.purpose == Purpose::Change);
        if let Some(user) = changes {
            Self::lock(&mut tx, &format!("account:{user}"), KEY).await?;
        }
        Self::lock(&mut tx, &mailbox, KEY).await?;
        if let Some(user) = challenge.user_id {
            refer(&mut tx, user, KEY).await?;
        }
        let recent: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM auth.email_challenges ",
            "WHERE mailbox = $1 AND created_at > $2 AND device IS NOT DISTINCT FROM $3"
        ))
        .bind(&mailbox)
        .bind(since.sql())
        .bind(challenge.device.map(|id| id.as_uuid()))
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        let changed: i64 = match changes {
            Some(user) => sqlx::query_scalar(concat!(
                "SELECT count(*) FROM auth.email_challenges ",
                "WHERE user_id = $1 AND purpose = 'change' AND created_at > $2"
            ))
            .bind(user.as_uuid())
            .bind(since.sql())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?,
            None => 0,
        };
        if count(recent) >= u64::from(limit) || count(changed) >= u64::from(limit) {
            tx.rollback().await.map_err(internal(KEY))?;
            return Ok(false);
        }
        if let Some(user) = changes {
            sqlx::query(concat!(
                "UPDATE auth.email_challenges SET consumed_at = $2 ",
                "WHERE user_id = $1 AND purpose = 'change' AND consumed_at IS NULL"
            ))
            .bind(user.as_uuid())
            .bind(challenge.created_at.sql())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        }
        sqlx::query(concat!(
            "INSERT INTO auth.email_challenges (created_at, expires_at, consumed_at, attempts, ",
            "id, user_id, device, code_hash, token_hash, request_hash, purpose, email, mailbox) ",
            "VALUES ($1, $2, NULL, 0, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        ))
        .bind(challenge.created_at.sql())
        .bind(challenge.expires_at.sql())
        .bind(challenge.id.as_uuid())
        .bind(challenge.user_id.map(|id| id.as_uuid()))
        .bind(challenge.device.map(|id| id.as_uuid()))
        .bind(challenge.code_hash.as_bytes().as_slice())
        .bind(challenge.token_hash.as_bytes().as_slice())
        .bind(challenge.request_hash.as_bytes().as_slice())
        .bind(challenge.purpose.as_str())
        .bind(challenge.email.as_str())
        .bind(&mailbox)
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
    }

    async fn redeem(
        &self,
        guess: &Guess,
        at: Timestamp,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        const KEY: &str = "rsauth.email-challenges.redeem.failed";
        let (purpose, user, email, name) = match &guess.key {
            ChallengeKey::SignIn(email) => ("sign_in", None, Some(email.as_str()), email.mailbox()),
            ChallengeKey::Change(user) => ("change", Some(*user), None, format!("account:{user}")),
            ChallengeKey::Recover(user) => {
                ("recover", Some(*user), None, format!("account:{user}"))
            }
            _ => return Ok(None),
        };
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        // Concurrent codes for one key queue here and see each other's counts and redemptions. No
        // row is locked before the one that changes, so this cannot deadlock with a write that
        // spends several.
        Self::lock(&mut tx, &name, KEY).await?;
        let rows: Vec<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT ",
            challenge_columns!(),
            " FROM auth.email_challenges WHERE consumed_at IS NULL AND purpose = $1 ",
            "AND CASE WHEN $2::uuid IS NULL THEN email = $3 AND user_id IS NULL ",
            "ELSE user_id = $2 END ",
            "AND expires_at > $4"
        ))
        .bind(purpose)
        .bind(user.map(|id| id.as_uuid()))
        .bind(email)
        .bind(at.sql())
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        let open: Vec<Challenge> = rows
            .into_iter()
            .map(Challenge::try_from)
            .collect::<AuthResult<_>>()?;
        // A link or a change of the address may have spent the challenge since it was read.
        let redeemed: Option<ChallengeRow> = match guess.attempt(&open, at, max_attempts) {
            Attempt::Redeemed(id) => sqlx::query_as(concat!(
                "UPDATE auth.email_challenges SET consumed_at = $2 ",
                "WHERE id = $1 AND consumed_at IS NULL RETURNING ",
                challenge_columns!()
            ))
            .bind(id.as_uuid())
            .bind(at.sql())
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal(KEY))?,
            Attempt::Failed(id) => {
                sqlx::query(
                    "UPDATE auth.email_challenges SET attempts = attempts + 1 WHERE id = $1",
                )
                .bind(id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(KEY))?;
                None
            }
            Attempt::Spent => None,
        };
        tx.commit().await.map_err(internal(KEY))?;
        redeemed.map(Challenge::try_from).transpose()
    }

    async fn redeem_link(
        &self,
        purpose: Purpose,
        token_hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<Option<Challenge>> {
        let hashes: Vec<&[u8]> = token_hashes
            .iter()
            .map(|hash| hash.as_bytes().as_slice())
            .collect();
        // One statement: of concurrent redemptions of the same token, one updates the row and
        // the others find it consumed. Token hashes are unique, so at most one row matches.
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "UPDATE auth.email_challenges SET consumed_at = $2 ",
            "WHERE token_hash = ANY($1) AND purpose = $3 AND consumed_at IS NULL ",
            "AND expires_at > $2 RETURNING ",
            challenge_columns!()
        ))
        .bind(hashes)
        .bind(at.sql())
        .bind(purpose.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.email-challenges.redeem.failed"))?;
        row.map(Challenge::try_from).transpose()
    }

    async fn enroll(
        &self,
        user: NewUser,
        email: &Email,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        const KEY: &str = "rsauth.users.enroll.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        Self::lock(&mut tx, email.as_str(), KEY).await?;
        if let Some(existing) = Self::verified(&mut tx, &self.names, email, KEY).await? {
            tx.rollback().await.map_err(internal(KEY))?;
            return Ok((existing, false));
        }
        let created_at = user.created_at;
        let role = user.role;
        let created = SqlxUserRepository::add(&mut tx, &self.names, user, role, pending).await?;
        let row: UserRow = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET email = $2, email_verified_at = $3 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(created.id.as_uuid())
        .bind(email.as_str())
        .bind(created_at.sql())
        .fetch_one(&mut *tx)
        .await
        .map_err(email_error(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok((row.decode(&self.names)?, true))
    }

    async fn verify(
        &self,
        caller: &Caller,
        email: &Email,
        at: Timestamp,
    ) -> AuthResult<(User, Option<Email>)> {
        const KEY: &str = "rsauth.users.verify-email.failed";
        let user = caller.user_id;
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        admit(&mut tx, caller, KEY).await?;
        let previous = Self::account(&mut tx, &self.names, user, KEY)
            .await?
            .verified_email()
            .cloned();
        if let Some(old) = previous.as_ref().filter(|old| *old != email) {
            spend_mailed(&mut tx, user, old.as_str(), at, KEY).await?;
            end_access(&mut tx, user, caller.session_id, at, KEY).await?;
        }
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET email = $2, email_verified_at = $3, updated_at = $3 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(user.as_uuid())
        .bind(email.as_str())
        .bind(at.sql())
        .fetch_optional(&mut *tx)
        .await
        .map_err(email_error(KEY))?;
        tx.commit().await.map_err(email_error(KEY))?;
        let account = row
            .map(|row| row.decode(&self.names))
            .transpose()?
            .ok_or(AuthError::not_found("User"))?;
        Ok((account, previous))
    }

    async fn remove(
        &self,
        caller: &Caller,
        at: Timestamp,
        accepted: &AcceptedWays,
    ) -> AuthResult<(User, Option<Email>)> {
        const KEY: &str = "rsauth.users.remove-email.failed";
        let user = caller.user_id;
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        admit(&mut tx, caller, KEY).await?;
        let before = Self::account(&mut tx, &self.names, user, KEY).await?;
        if before.verified_email().is_some() {
            let left = SignInWays {
                email: false,
                ..sign_in_ways(&mut tx, user, KEY).await?
            };
            left.ensure_left(AuthMethod::Email, accepted)?;
        }
        if let Some(address) = &before.email {
            spend_mailed(&mut tx, user, address.as_str(), at, KEY).await?;
        }
        end_access(&mut tx, user, caller.session_id, at, KEY).await?;
        let row: UserRow = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET email = NULL, email_verified_at = NULL, ",
            "updated_at = $2 WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(user.as_uuid())
        .bind(at.sql())
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok((row.decode(&self.names)?, before.verified_email().cloned()))
    }

    async fn promote(&self, user: UserId, at: Timestamp) -> AuthResult<User> {
        SqlxUserRepository::claim(
            &self.pool,
            &self.names,
            user,
            at,
            "rsauth.users.claim.failed",
        )
        .await
    }

    async fn purge(&self, before: Timestamp) -> AuthResult<u64> {
        let result = sqlx::query("DELETE FROM auth.email_challenges WHERE expires_at < $1")
            .bind(before.sql())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.email-challenges.purge.failed"))?;
        Ok(result.rows_affected())
    }
}
