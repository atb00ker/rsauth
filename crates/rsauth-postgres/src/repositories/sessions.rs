//! `SqlxSessionRepository`: signed-in devices in `auth.sessions`, looked up by token hash.

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AuthError, AuthResult, MAX_SESSIONS, Names, Session, SessionId, SessionRepository, TokenHash,
    User, UserId,
};
use sqlx::PgPool;

use crate::repositories::rows::{SessionRow, SignedInRow, session_columns, user_columns};
use crate::repositories::shared::ToSql;
use crate::repositories::shared::{delete_sessions, internal, orphaned};
use crate::repositories::users::SqlxUserRepository;

/// [`SessionRepository`] on Postgres, with runtime-checked queries (builds never need a
/// database). `find` runs on every authenticated request: one indexed lookup by token hash,
/// joined with the user.
#[derive(Clone, Debug)]
pub struct SqlxSessionRepository {
    pub(crate) pool: PgPool,
    pub(crate) names: Names,
}

impl SqlxSessionRepository {
    pub fn new(pool: PgPool, names: Names) -> Self {
        Self { pool, names }
    }
}

#[async_trait]
impl SessionRepository for SqlxSessionRepository {
    /// Fails with `NotFound` when the user no longer exists.
    async fn insert(&self, session: &Session) -> AuthResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(internal("rsauth.sessions.insert.failed"))?;
        insert(&mut tx, session, false).await?;
        tx.commit()
            .await
            .map_err(internal("rsauth.sessions.insert.failed"))
    }

    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        let row: Option<SignedInRow> = sqlx::query_as(concat!(
            "SELECT ",
            session_columns!(),
            ", ",
            user_columns!(),
            " FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id WHERE s.token_hash = $1"
        ))
        .bind(hash.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.sessions.find.failed"))?;
        row.map(|row| row.decode(&self.names)).transpose()
    }

    async fn touch(
        &self,
        id: SessionId,
        last_used_at: Timestamp,
        expires_at: Timestamp,
    ) -> AuthResult<()> {
        sqlx::query("UPDATE auth.sessions SET last_used_at = $2, expires_at = $3 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(last_used_at.sql())
            .bind(expires_at.sql())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.sessions.touch.failed"))?;
        Ok(())
    }

    /// Oldest first.
    async fn list(&self, user: UserId) -> AuthResult<Vec<Session>> {
        let rows: Vec<SessionRow> = sqlx::query_as(concat!(
            "SELECT ",
            session_columns!(),
            " FROM auth.sessions s WHERE s.user_id = $1 ORDER BY s.created_at, s.id"
        ))
        .bind(user.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.sessions.list.failed"))?;
        rows.into_iter().map(Session::try_from).collect()
    }

    async fn delete(&self, user: UserId, id: SessionId) -> AuthResult<bool> {
        let done = sqlx::query("DELETE FROM auth.sessions WHERE id = $1 AND user_id = $2")
            .bind(id.as_uuid())
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.sessions.delete.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// One transaction that holds the account: a session stored meanwhile would be missed.
    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> AuthResult<u64> {
        const KEY: &str = "rsauth.sessions.delete-all.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        let ended = delete_sessions(&mut tx, user, except, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(ended)
    }

    async fn purge_expired(&self, before: Timestamp) -> AuthResult<u64> {
        // A locked session is being ended or used right now: a later cleanup takes it.
        let done = sqlx::query(
            "DELETE FROM auth.sessions WHERE id IN (SELECT id FROM auth.sessions \
             WHERE expires_at <= $1 FOR UPDATE SKIP LOCKED)",
        )
        .bind(before.sql())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.sessions.purge.failed"))?;
        Ok(done.rows_affected())
    }

    async fn prove(&self, user: UserId, session: SessionId, at: Timestamp) -> AuthResult<bool> {
        let done =
            sqlx::query("UPDATE auth.sessions SET proven_at = $3 WHERE id = $2 AND user_id = $1")
                .bind(user.as_uuid())
                .bind(session.as_uuid())
                .bind(at.sql())
                .execute(&self.pool)
                .await
                .map_err(internal("rsauth.sessions.prove.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn proven(&self, session: SessionId, since: Timestamp) -> AuthResult<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM auth.sessions WHERE id = $1 AND proven_at >= $2)",
        )
        .bind(session.as_uuid())
        .bind(since.sql())
        .fetch_one(&self.pool)
        .await
        .map_err(internal("rsauth.sessions.proven.failed"))
    }
}

/// Stores `session` and ends the account's sessions beyond [`MAX_SESSIONS`], those unused for
/// longest first. Device authorization inserts inside the transaction that consumes the grant.
pub(crate) async fn insert(
    conn: &mut sqlx::PgConnection,
    session: &Session,
    via_device: bool,
) -> AuthResult<()> {
    let methods: Vec<&str> = session
        .methods
        .iter()
        .map(rsauth_core::AuthMethod::as_str)
        .collect();
    sqlx::query(concat!(
        "INSERT INTO auth.sessions (created_at, last_used_at, expires_at, id, user_id, ",
        "token_hash, assurance, ip, user_agent, methods, stepped_up_at, via_device) ",
        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8::inet, $9, $10, $11, $12)"
    ))
    .bind(session.created_at.sql())
    .bind(session.last_used_at.sql())
    .bind(session.expires_at.sql())
    .bind(session.id.as_uuid())
    .bind(session.user_id.as_uuid())
    .bind(session.token_hash.as_bytes().as_slice())
    .bind(session.assurance.as_str())
    .bind(session.ip.map(|ip| ip.to_string()))
    .bind(&session.user_agent)
    .bind(methods)
    .bind(session.stepped_up_at.sql())
    .bind(via_device)
    .execute(&mut *conn)
    .await
    .map_err(|error| {
        if orphaned(&error) {
            AuthError::not_found("User")
        } else {
            AuthError::internal("rsauth.sessions.insert.failed", error)
        }
    })?;
    // A locked session is being ended or used right now: a later sign-in takes it.
    sqlx::query(
        "DELETE FROM auth.sessions WHERE id IN (SELECT id FROM auth.sessions WHERE id IN (\
         SELECT id FROM auth.sessions WHERE user_id = $1 AND id <> $2 \
         ORDER BY last_used_at DESC, created_at DESC, id DESC OFFSET $3) FOR UPDATE SKIP LOCKED)",
    )
    .bind(session.user_id.as_uuid())
    .bind(session.id.as_uuid())
    .bind(i64::from(MAX_SESSIONS - 1))
    .execute(conn)
    .await
    .map_err(internal("rsauth.sessions.insert.failed"))?;
    Ok(())
}
