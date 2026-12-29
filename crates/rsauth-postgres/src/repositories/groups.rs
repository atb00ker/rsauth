//! Lock sharing writes in order and issue one commit-ordered position per change.

mod batch;
mod batch_writes;
pub(super) mod transaction;

pub use crate::repositories::groups::batch::change_groups;
pub(super) use crate::repositories::groups::batch::save as save_group_changes;
pub use crate::repositories::groups::transaction::{
    accept, leave, lock, memberships, rejoin, remove,
};

use rsauth_core::{AuthError, AuthResult, PublicKey, UserId};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::repositories::shared::internal;

fn require_transaction(conn: &PgConnection, key: &'static str) -> AuthResult<()> {
    if !conn.is_in_transaction() {
        return Err(AuthError::internal(
            key,
            "sharing requires a SQLx transaction",
        ));
    }
    Ok(())
}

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
    let inner: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, parent_id IS NULL FROM auth.sharing_groups
         WHERE (id = ANY($1) OR parent_id = ANY($1)) AND id <> ALL($2)
         ORDER BY id FOR UPDATE",
    )
    .bind(ids)
    .bind(&locked)
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    // A row that became a root while waiting must be locked in the first pass on retry.
    if inner.iter().any(|(_, root)| *root) {
        return Err(AuthError::SharingConflict);
    }
    locked.extend(inner.into_iter().map(|(id, _)| id));
    Ok(locked)
}

pub(super) async fn lock_people(
    conn: &mut PgConnection,
    users: &[Uuid],
    key: &'static str,
) -> AuthResult<usize> {
    Ok(locked_people(conn, users, key).await?.len())
}

async fn locked_people(
    conn: &mut PgConnection,
    users: &[Uuid],
    key: &'static str,
) -> AuthResult<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT user_id FROM auth.sharing_keys WHERE user_id = ANY($1) ORDER BY user_id FOR KEY SHARE",
    )
    .bind(users)
    .fetch_all(conn)
    .await
    .map_err(internal(key))
}

/// Account changes take an exclusive lock on the sharing key before the group, user or vault
/// rows. While this lock is held, no group change can add this account.
pub(super) async fn lock_account(
    conn: &mut PgConnection,
    user: Uuid,
    key: &'static str,
) -> AuthResult<Option<(String, String, String)>> {
    sqlx::query_as(
        "SELECT scheme, encryption, signing FROM auth.sharing_keys WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user)
    .fetch_optional(conn)
    .await
    .map_err(internal(key))
}

pub(super) fn key_changed(stored: &(String, String, String), next: &PublicKey) -> bool {
    stored.0 != next.scheme
        || stored.1 != next.encryption.as_str()
        || stored.2 != next.signing.as_str()
}

/// Read groups only after locking the account's sharing key.
pub(super) async fn groups_of(
    conn: &mut PgConnection,
    user: Uuid,
    key: &'static str,
) -> AuthResult<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM auth.sharing_groups WHERE owner_id = $1
         UNION SELECT group_id FROM auth.sharing_members WHERE user_id = $1",
    )
    .bind(user)
    .fetch_all(conn)
    .await
    .map_err(internal(key))
}

/// Notify the other members of an account change before the membership rows disappear.
pub(super) async fn stamp(
    conn: &mut PgConnection,
    position: i64,
    user: Uuid,
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(
        "UPDATE auth.sharing_groups SET position = $1
         WHERE id IN (SELECT group_id FROM auth.sharing_members WHERE user_id = $2)",
    )
    .bind(position)
    .bind(user)
    .execute(conn)
    .await
    .map_err(internal(key))?;
    Ok(())
}

pub(super) async fn delete_unreachable(
    conn: &mut PgConnection,
    locked: &[Uuid],
    user: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM auth.sharing_groups AS g WHERE g.id = ANY($1) AND g.epoch > 0 AND NOT EXISTS (
           SELECT 1 FROM auth.sharing_members AS m
           WHERE m.user_id <> $2 AND (m.group_id = g.id OR m.group_id = g.parent_id)
         )",
    )
    .bind(locked)
    .bind(user)
    .execute(conn)
    .await?;
    Ok(())
}

pub(super) async fn tick(conn: &mut PgConnection, key: &'static str) -> AuthResult<i64> {
    sqlx::query_scalar("UPDATE auth.sharing_clock SET position = position + 1 RETURNING position")
        .fetch_one(conn)
        .await
        .map_err(internal(key))
}

/// Serialize managed-group creates and prevent an account change during a job write.
pub(super) async fn lock_manager(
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

pub(super) async fn legacy_write(
    conn: &mut PgConnection,
    id: Uuid,
    key: &'static str,
) -> AuthResult<bool> {
    let locked = lock_groups(conn, &[id], key).await?;
    if !locked.contains(&id) {
        return Ok(false);
    }
    if locked.len() != 1 {
        return Err(AuthError::SharingConflict);
    }
    let standalone: bool = sqlx::query_scalar(
        "SELECT g.parent_id IS NULL AND g.owner_id IS NULL AND NOT EXISTS (
             SELECT 1 FROM auth.sharing_groups AS child WHERE child.parent_id = g.id
         ) FROM auth.sharing_groups AS g WHERE g.id = $1",
    )
    .bind(id)
    .fetch_one(conn)
    .await
    .map_err(internal(key))?;
    if !standalone {
        return Err(AuthError::SharingConflict);
    }
    Ok(true)
}
