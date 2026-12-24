//! `SqlxAccessTokenRepository`: personal access tokens in `auth.access_tokens`, looked up by
//! token hash (ADR-022).

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AccessToken, AccessTokenId, AccessTokenRepository, AuthError, AuthResult, Caller, Names, Scope,
    TokenHash, User, UserId,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories::rows::{UserRow, user_columns};
use crate::repositories::shared::{FromSql, ToSql};
use crate::repositories::shared::{admit, internal, orphaned};

/// Aliased so they can sit next to [`user_columns`] in one joined row.
macro_rules! token_columns {
    () => {
        "t.id AS token_id, t.user_id AS token_user_id, t.token_hash, t.name, t.scopes, \
         t.created_at AS token_created_at, t.expires_at, t.last_used_at"
    };
}

/// [`AccessTokenRepository`] on Postgres. `find` runs on every request that presents a token:
/// one indexed lookup by token hash, joined with the user.
#[derive(Clone, Debug)]
pub struct SqlxAccessTokenRepository {
    pool: PgPool,
    names: Names,
}

impl SqlxAccessTokenRepository {
    pub fn new(pool: PgPool, names: Names) -> Self {
        Self { pool, names }
    }
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    token_id: Uuid,
    token_user_id: Uuid,
    token_hash: Vec<u8>,
    name: String,
    scopes: Vec<String>,
    token_created_at: jiff_sqlx::Timestamp,
    expires_at: jiff_sqlx::Timestamp,
    last_used_at: Option<jiff_sqlx::Timestamp>,
}

#[derive(sqlx::FromRow)]
struct TokenUserRow {
    #[sqlx(flatten)]
    token: TokenRow,
    #[sqlx(flatten)]
    user: UserRow,
}

fn decode_error(error: impl Into<rsauth_core::BoxError>) -> AuthError {
    AuthError::internal("rsauth.access-tokens.decode.failed", error)
}

impl TryFrom<TokenRow> for AccessToken {
    type Error = AuthError;

    fn try_from(row: TokenRow) -> AuthResult<Self> {
        let scopes = row
            .scopes
            .iter()
            .map(|scope| scope.parse::<Scope>().map_err(decode_error))
            .collect::<AuthResult<_>>()?;
        Ok(Self {
            id: row.token_id.into(),
            user_id: row.token_user_id.into(),
            token_hash: TokenHash::try_from(row.token_hash.as_slice()).map_err(decode_error)?,
            name: row.name,
            scopes,
            created_at: row.token_created_at.jiff(),
            expires_at: row.expires_at.jiff(),
            last_used_at: row.last_used_at.jiff(),
        })
    }
}

#[async_trait]
impl AccessTokenRepository for SqlxAccessTokenRepository {
    /// One transaction under the account's row lock, so two requests cannot both pass the count.
    async fn insert(&self, caller: &Caller, token: &AccessToken, max: usize) -> AuthResult<bool> {
        let key = "rsauth.access-tokens.insert.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        sqlx::query("SELECT 1 FROM auth.users WHERE id = $1 FOR NO KEY UPDATE")
            .bind(token.user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        admit(&mut tx, caller, key).await?;
        let held: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM auth.access_tokens WHERE user_id = $1 AND expires_at > $2",
        )
        .bind(token.user_id.as_uuid())
        .bind(token.created_at.sql())
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(key))?;
        if usize::try_from(held).unwrap_or(usize::MAX) >= max {
            return Ok(false);
        }
        let scopes: Vec<&str> = token.scopes.iter().map(Scope::as_str).collect();
        sqlx::query(concat!(
            "INSERT INTO auth.access_tokens (created_at, expires_at, last_used_at, id, user_id, ",
            "token_hash, name, scopes) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        ))
        .bind(token.created_at.sql())
        .bind(token.expires_at.sql())
        .bind(token.last_used_at.sql())
        .bind(token.id.as_uuid())
        .bind(token.user_id.as_uuid())
        .bind(token.token_hash.as_bytes().as_slice())
        .bind(&token.name)
        .bind(scopes)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal(key, error)
            }
        })?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(AccessToken, User)>> {
        let row: Option<TokenUserRow> = sqlx::query_as(concat!(
            "SELECT ",
            token_columns!(),
            ", ",
            user_columns!(),
            " FROM auth.access_tokens t JOIN auth.users u ON u.id = t.user_id ",
            "WHERE t.token_hash = $1"
        ))
        .bind(hash.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.access-tokens.find.failed"))?;
        row.map(|row| {
            Ok((
                AccessToken::try_from(row.token)?,
                row.user.decode(&self.names)?,
            ))
        })
        .transpose()
    }

    async fn touch(&self, id: AccessTokenId, at: Timestamp) -> AuthResult<()> {
        sqlx::query("UPDATE auth.access_tokens SET last_used_at = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(at.sql())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.access-tokens.touch.failed"))?;
        Ok(())
    }

    /// Oldest first.
    async fn list(&self, user: UserId) -> AuthResult<Vec<AccessToken>> {
        let rows: Vec<TokenRow> = sqlx::query_as(concat!(
            "SELECT ",
            token_columns!(),
            " FROM auth.access_tokens t WHERE t.user_id = $1 ORDER BY t.created_at, t.id"
        ))
        .bind(user.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.access-tokens.list.failed"))?;
        rows.into_iter().map(AccessToken::try_from).collect()
    }

    async fn delete(&self, user: UserId, id: AccessTokenId) -> AuthResult<bool> {
        let done = sqlx::query("DELETE FROM auth.access_tokens WHERE id = $1 AND user_id = $2")
            .bind(id.as_uuid())
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.access-tokens.delete.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn delete_all(&self, user: UserId) -> AuthResult<u64> {
        let done = sqlx::query("DELETE FROM auth.access_tokens WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.access-tokens.delete-all.failed"))?;
        Ok(done.rows_affected())
    }

    async fn purge_expired(&self, before: Timestamp) -> AuthResult<u64> {
        let done = sqlx::query("DELETE FROM auth.access_tokens WHERE expires_at <= $1")
            .bind(before.sql())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.access-tokens.purge.failed"))?;
        Ok(done.rows_affected())
    }
}
