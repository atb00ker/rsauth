//! Lock sharing writes in order and issue one commit-ordered position per change.

use rsauth_core::AuthResult;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::repositories::shared::internal;

pub(super) async fn write(conn: &mut PgConnection, key: &'static str) -> AuthResult<()> {
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(conn)
        .await
        .map_err(internal(key))?;
    Ok(())
}

pub(super) async fn lock_groups(
    conn: &mut PgConnection,
    ids: &[Uuid],
    key: &'static str,
) -> AuthResult<Vec<Uuid>> {
    let mut locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM auth.sharing_groups WHERE id = ANY($1) AND parent_id IS NULL ORDER BY id FOR UPDATE",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    let inner: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM auth.sharing_groups WHERE (id = ANY($1) OR parent_id = ANY($1)) AND id <> ALL($2)
         ORDER BY id FOR UPDATE",
    )
    .bind(ids)
    .bind(&locked)
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    locked.extend(inner);
    Ok(locked)
}

pub(super) async fn lock_people(
    conn: &mut PgConnection,
    users: &[Uuid],
    key: &'static str,
) -> AuthResult<usize> {
    let rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM auth.sharing_keys WHERE user_id = ANY($1) ORDER BY user_id FOR KEY SHARE",
    )
    .bind(users)
    .fetch_all(conn)
    .await
    .map_err(internal(key))?;
    Ok(rows.len())
}

/// Account removal must take the sharing key before the group/user/vault rows, too.
pub(super) async fn lock_person(
    conn: &mut PgConnection,
    user: Uuid,
    key: &'static str,
) -> AuthResult<bool> {
    let found: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM auth.sharing_keys WHERE user_id = $1 FOR UPDATE")
            .bind(user)
            .fetch_optional(conn)
            .await
            .map_err(internal(key))?;
    Ok(found.is_some())
}

/// Lock an account's groups before an account change can cascade through its memberships.
pub(super) async fn lock_memberships(
    conn: &mut PgConnection,
    user: Uuid,
    key: &'static str,
) -> AuthResult<()> {
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT group_id FROM auth.sharing_members WHERE user_id = $1")
            .bind(user)
            .fetch_all(&mut *conn)
            .await
            .map_err(internal(key))?;
    lock_groups(conn, &ids, key).await?;
    Ok(())
}

pub(super) async fn tick(conn: &mut PgConnection, key: &'static str) -> AuthResult<i64> {
    sqlx::query_scalar("UPDATE auth.sharing_clock SET position = position + 1 RETURNING position")
        .fetch_one(conn)
        .await
        .map_err(internal(key))
}
