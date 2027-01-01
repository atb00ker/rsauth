//! Lock sharing writes in order and issue one commit-ordered position per change.

mod batch;
mod batch_writes;
pub(super) mod transaction;

pub use crate::repositories::groups::batch::change_groups;
pub(super) use crate::repositories::groups::batch::save as save_group_changes;
pub use crate::repositories::groups::transaction::{
    accept, decline_all, leave, lock, memberships, rejoin, remove,
};

use rsauth_core::{AuthError, AuthResult, PublicKey};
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
    let roots = group_roots(conn, ids, key).await?;
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM auth.sharing_groups WHERE id = ANY($1) AND parent_id IS NULL ORDER BY id FOR UPDATE",
    )
    .bind(&roots)
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    // A group can cross roots while waiting. Retry without taking roots out of order.
    if locked != group_roots(conn, ids, key).await? {
        return Err(AuthError::SharingConflict);
    }
    let subtree = sqlx::query_scalar(
        "WITH RECURSIVE subtree(id) AS (
             SELECT unnest($1::uuid[])
             UNION SELECT child.id FROM auth.sharing_groups AS child
                 JOIN subtree ON child.parent_id = subtree.id
         )
         SELECT g.id FROM auth.sharing_groups AS g
         LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
         WHERE g.id IN (SELECT id FROM subtree)
         ORDER BY (g.parent_id IS NOT NULL), (parent.parent_id IS NOT NULL), g.id FOR UPDATE OF g",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    if locked != group_roots(conn, ids, key).await? {
        return Err(AuthError::SharingConflict);
    }
    Ok(subtree)
}

async fn group_roots(
    conn: &mut PgConnection,
    ids: &[Uuid],
    key: &'static str,
) -> AuthResult<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT DISTINCT COALESCE(parent.parent_id, g.parent_id, g.id) AS root
         FROM auth.sharing_groups AS g
         LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
         WHERE g.id = ANY($1) ORDER BY root",
    )
    .bind(ids)
    .fetch_all(conn)
    .await
    .map_err(internal(key))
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

/// The groups an account is in, and those with an open invitation from it, which its deletion
/// changes too. Read them only after locking the account's sharing key.
pub(super) async fn groups_of(
    conn: &mut PgConnection,
    user: Uuid,
    key: &'static str,
) -> AuthResult<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM auth.sharing_groups WHERE owner_id = $1
         UNION SELECT group_id FROM auth.sharing_members WHERE user_id = $1 OR invited_by = $1",
    )
    .bind(user)
    .fetch_all(conn)
    .await
    .map_err(internal(key))
}

/// The groups `user` is a member of or invited to, to [`stamp_groups`] after those rows are gone.
pub(super) async fn member_groups(
    conn: &mut PgConnection,
    user: Uuid,
    key: &'static str,
) -> AuthResult<Vec<Uuid>> {
    sqlx::query_scalar("SELECT group_id FROM auth.sharing_members WHERE user_id = $1")
        .bind(user)
        .fetch_all(conn)
        .await
        .map_err(internal(key))
}

/// Marks `groups` as changed at `position`, so that their members read them again. A deletion
/// calls this last: the position is one row for every change of any group.
pub(super) async fn stamp_groups(
    conn: &mut PgConnection,
    position: i64,
    groups: &[Uuid],
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(
        "WITH RECURSIVE changed(id) AS (
             SELECT unnest($2::uuid[])
             UNION SELECT child.id FROM auth.sharing_groups AS child
                 JOIN changed ON child.parent_id = changed.id
         )
         UPDATE auth.sharing_groups SET position = $1 WHERE id IN (SELECT id FROM changed)",
    )
    .bind(position)
    .bind(groups)
    .execute(conn)
    .await
    .map_err(internal(key))?;
    Ok(())
}

/// Notify the other members of an account change before the membership rows disappear.
pub(super) async fn stamp(
    conn: &mut PgConnection,
    position: i64,
    user: Uuid,
    key: &'static str,
) -> AuthResult<()> {
    let groups = member_groups(conn, user, key).await?;
    stamp_groups(conn, position, &groups, key).await
}

/// Deletes those of the locked groups that nobody accepted, directly or through the parent, or is
/// invited to manage: a manager who has not answered yet can still take a group over. Everybody else
/// who was invited to such a group is returned as (account, group), to [`tell_gone`]. `going` is an account whose places are
/// all about to disappear, so they do not count. After leaving or declining it is `None`, because the
/// places that the account still has keep their groups.
pub(super) async fn delete_unreachable(
    conn: &mut PgConnection,
    locked: &[Uuid],
    going: Option<Uuid>,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "WITH lost AS (
           DELETE FROM auth.sharing_groups AS g WHERE g.id = ANY($1) AND g.epoch > 0 AND NOT EXISTS (
             SELECT 1 FROM auth.sharing_members AS m
             WHERE m.user_id IS DISTINCT FROM $2 AND (m.accepted OR m.manager)
               AND m.group_id IN (g.id, g.parent_id, (SELECT parent_id FROM auth.sharing_groups WHERE id = g.parent_id))
           ) RETURNING g.id
         )
         SELECT m.user_id, m.group_id
           FROM auth.sharing_members AS m JOIN lost ON lost.id = m.group_id
          WHERE m.user_id IS DISTINCT FROM $2",
    )
    .bind(locked)
    .bind(going)
    .fetch_all(conn)
    .await
}

/// Records at `position` that each (account, group) of `lost` is gone.
pub(super) async fn tell_gone(
    conn: &mut PgConnection,
    position: i64,
    lost: &[(Uuid, Uuid)],
) -> Result<(), sqlx::Error> {
    let (users, groups): (Vec<Uuid>, Vec<Uuid>) = lost.iter().copied().unzip();
    sqlx::query(
        "INSERT INTO auth.sharing_gone (position, user_id, group_id)
         SELECT $1, * FROM unnest($2::uuid[], $3::uuid[])
         ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
    )
    .bind(position)
    .bind(users)
    .bind(groups)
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
