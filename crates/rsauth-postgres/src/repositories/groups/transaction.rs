use std::collections::BTreeSet;

use rsauth_core::{AuthError, AuthResult, GroupId, Kid, Leaving, Membership, UserId};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::repositories::groups::{
    delete_unreachable, group_roots, lock_groups, require_transaction, stamp_groups, tell_gone,
    tick,
};
use crate::repositories::shared::{retry_auth, retryable};

/// Accepts an invitation in the caller's transaction.
pub async fn accept(conn: &mut PgConnection, group: GroupId, user: UserId) -> AuthResult<bool> {
    let key = "rsauth.sharing.accept.failed";
    require_transaction(conn, key)?;
    let group = group.as_uuid();
    let user = user.as_uuid();
    let locked = lock_groups(conn, &[group], key).await.map_err(retry_auth)?;
    if !locked.contains(&group) {
        return Ok(false);
    }
    let accepted: Option<bool> = sqlx::query_scalar(
        "SELECT accepted FROM auth.sharing_members WHERE group_id = $1 AND user_id = $2",
    )
    .bind(group)
    .bind(user)
    .fetch_optional(&mut *conn)
    .await
    .map_err(retryable(key))?;
    match accepted {
        None => return Ok(false),
        Some(true) => return Ok(true),
        Some(false) => (),
    }
    let position = tick(conn, key).await.map_err(retry_auth)?;
    sqlx::query(
            "UPDATE auth.sharing_members SET accepted = true, invited_by = NULL, position = $3 WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group)
        .bind(user)
        .bind(position)
        .execute(&mut *conn)
        .await
        .map_err(retryable(key))?;
    stamp_groups(conn, position, &[group], key)
        .await
        .map_err(retry_auth)?;
    sqlx::query(
        "WITH RECURSIVE visible(id) AS (
             SELECT $1::uuid
             UNION SELECT child.id FROM auth.sharing_groups AS child
                 JOIN visible ON child.parent_id = visible.id
         )
         DELETE FROM auth.sharing_gone WHERE user_id = $2 AND group_id IN (SELECT id FROM visible)",
    )
    .bind(group)
    .bind(user)
    .execute(&mut *conn)
    .await
    .map_err(retryable(key))?;
    Ok(true)
}

/// Clears a recorded departure in the caller's transaction.
pub async fn rejoin(conn: &mut PgConnection, group: GroupId, user: UserId) -> AuthResult<bool> {
    let key = "rsauth.sharing.rejoin.failed";
    require_transaction(conn, key)?;
    let forgotten =
        sqlx::query("DELETE FROM auth.sharing_departures WHERE group_id = $1 AND user_id = $2")
            .bind(group.as_uuid())
            .bind(user.as_uuid())
            .execute(conn)
            .await
            .map_err(retryable(key))?
            .rows_affected();
    Ok(forgotten > 0)
}

/// Records a departure in the caller's transaction.
pub async fn leave(conn: &mut PgConnection, group: GroupId, user: UserId) -> AuthResult<bool> {
    let key = "rsauth.sharing.leave.failed";
    require_transaction(conn, key)?;
    let group = group.as_uuid();
    let user = user.as_uuid();
    let locked = lock_groups(conn, &[group], key).await.map_err(retry_auth)?;
    if !locked.contains(&group) {
        return Ok(false);
    }
    let state: Option<(bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT m.manager, m.accepted, g.parent_id IS NULL,
                EXISTS (SELECT 1 FROM auth.sharing_members AS other
                        WHERE other.group_id = $1 AND other.user_id <> $2
                          AND other.manager AND other.accepted)
             FROM auth.sharing_members AS m JOIN auth.sharing_groups AS g ON g.id = m.group_id
             WHERE m.group_id = $1 AND m.user_id = $2",
    )
    .bind(group)
    .bind(user)
    .fetch_optional(&mut *conn)
    .await
    .map_err(retryable(key))?;
    let Some((manager, accepted, standalone, successor)) = state else {
        return Ok(false);
    };
    Leaving {
        standalone,
        manager,
        accepted,
        successor,
    }
    .check()?;
    depart(conn, &locked, &[group], user, key).await?;
    Ok(true)
}

/// Declines every open invitation in the caller's transaction and returns how many there were.
pub async fn decline_all(conn: &mut PgConnection, user: UserId) -> AuthResult<usize> {
    const OPEN: &str =
        "SELECT group_id FROM auth.sharing_members WHERE user_id = $1 AND NOT accepted
           AND ($2::uuid[] IS NULL OR group_id = ANY($2))";
    let key = "rsauth.sharing.decline.failed";
    require_transaction(conn, key)?;
    let user = user.as_uuid();
    let found: Vec<Uuid> = sqlx::query_scalar(OPEN)
        .bind(user)
        .bind(None::<Vec<Uuid>>)
        .fetch_all(&mut *conn)
        .await
        .map_err(retryable(key))?;
    let locked = lock_groups(conn, &found, key).await.map_err(retry_auth)?;
    // One of them can have been answered or withdrawn before the lock.
    let open: Vec<Uuid> = sqlx::query_scalar(OPEN)
        .bind(user)
        .bind(&locked)
        .fetch_all(&mut *conn)
        .await
        .map_err(retryable(key))?;
    if !open.is_empty() {
        depart(conn, &locked, &open, user, key).await?;
    }
    Ok(open.len())
}

/// Takes `user` out of `groups`, all of them locked with the groups inside them.
async fn depart(
    conn: &mut PgConnection,
    locked: &[Uuid],
    groups: &[Uuid],
    user: Uuid,
    key: &'static str,
) -> AuthResult<()> {
    let position = tick(conn, key).await.map_err(retry_auth)?;
    sqlx::query(
        "WITH RECURSIVE lost(id, inherited) AS (
             SELECT g.id, m.accepted FROM auth.sharing_groups AS g
             JOIN auth.sharing_members AS m ON m.group_id = g.id AND m.user_id = $2
             WHERE g.id = ANY($1)
             UNION SELECT child.id, true FROM auth.sharing_groups AS child
                 JOIN lost ON child.parent_id = lost.id AND lost.inherited
         )
         INSERT INTO auth.sharing_gone (position, user_id, group_id)
         SELECT DISTINCT $3::bigint, $2::uuid, id FROM lost
         ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
    )
    .bind(groups)
    .bind(user)
    .bind(position)
    .execute(&mut *conn)
    .await
    .map_err(retryable(key))?;
    sqlx::query("DELETE FROM auth.sharing_members WHERE group_id = ANY($1) AND user_id = $2")
        .bind(groups)
        .bind(user)
        .execute(&mut *conn)
        .await
        .map_err(retryable(key))?;
    sqlx::query(
        "INSERT INTO auth.sharing_departures (left_at, group_id, user_id)
         SELECT now(), id, $2 FROM unnest($1::uuid[]) AS id
         ON CONFLICT (group_id, user_id) DO NOTHING",
    )
    .bind(groups)
    .bind(user)
    .execute(&mut *conn)
    .await
    .map_err(retryable(key))?;
    stamp_groups(conn, position, groups, key)
        .await
        .map_err(retry_auth)?;
    sqlx::query(
        "DELETE FROM auth.sharing_gone AS gone USING (
            SELECT group_id, user_id FROM auth.sharing_members WHERE group_id = ANY($1)
            UNION
            SELECT g.id, m.user_id FROM auth.sharing_groups AS g
            LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
            JOIN auth.sharing_members AS m
              ON m.group_id IN (g.parent_id, parent.parent_id) AND m.accepted
            WHERE g.id = ANY($1)
         ) AS sees
         WHERE gone.user_id = $2 AND gone.user_id = sees.user_id AND gone.group_id = sees.group_id",
    )
    .bind(locked)
    .bind(user)
    .execute(&mut *conn)
    .await
    .map_err(retryable(key))?;
    let lost = delete_unreachable(conn, locked, None)
        .await
        .map_err(retryable(key))?;
    tell_gone(conn, position, &lost)
        .await
        .map_err(retryable(key))
}

/// Holds the named group rows against changes until the caller finishes its transaction.
pub async fn lock(conn: &mut PgConnection, groups: &[GroupId]) -> AuthResult<()> {
    let key = "rsauth.sharing.lock.failed";
    require_transaction(conn, key)?;
    let mut ids: Vec<_> = groups.iter().map(GroupId::as_uuid).collect();
    ids.sort_unstable();
    ids.dedup();
    let roots = group_roots(conn, &ids, key).await.map_err(retry_auth)?;
    let held: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM auth.sharing_groups WHERE id = ANY($1) AND parent_id IS NULL ORDER BY id FOR SHARE",
    )
    .bind(&roots)
    .fetch_all(&mut *conn)
    .await
    .map_err(retryable(key))?;
    if held != group_roots(conn, &ids, key).await.map_err(retry_auth)? {
        return Err(AuthError::SharingConflict);
    }
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT g.id FROM auth.sharing_groups AS g
         LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
         WHERE g.id = ANY($1)
         ORDER BY (g.parent_id IS NOT NULL), (parent.parent_id IS NOT NULL), g.id FOR SHARE OF g",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(retryable(key))?;
    if locked.len() != ids.len()
        || held != group_roots(conn, &ids, key).await.map_err(retry_auth)?
    {
        return Err(AuthError::SharingConflict);
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct MembershipRow {
    id: Uuid,
    kid: String,
    epoch: i64,
    through: Option<Uuid>,
    accepted: bool,
    manager: bool,
}

pub(in crate::repositories) async fn membership_rows(
    conn: &mut PgConnection,
    user: UserId,
    groups: &[GroupId],
) -> AuthResult<Vec<Membership>> {
    let key = "rsauth.sharing.memberships.failed";
    let ids: Vec<_> = groups.iter().map(GroupId::as_uuid).collect();
    let rows: Vec<MembershipRow> = sqlx::query_as(
        "SELECT g.id, g.kid, g.epoch, CASE WHEN up.accepted THEN g.parent_id END AS through,
                g.owner_id IS NOT NULL OR up.accepted OR COALESCE(m.accepted, false) AS accepted,
                g.owner_id IS NOT NULL OR CASE
                    WHEN g.parent_id IS NULL THEN COALESCE(m.manager AND m.accepted, false)
                    ELSE COALESCE(root_seat.manager AND root_seat.accepted, false)
                END AS manager
         FROM auth.sharing_groups AS g
         LEFT JOIN auth.sharing_members AS m ON m.group_id = g.id AND m.user_id = $1
         LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
         LEFT JOIN auth.sharing_members AS root_seat
             ON root_seat.group_id = COALESCE(parent.parent_id, g.parent_id) AND root_seat.user_id = $1
         CROSS JOIN LATERAL (
             SELECT EXISTS (SELECT 1 FROM auth.sharing_members AS seat
                 WHERE seat.group_id IN (g.parent_id, parent.parent_id)
                   AND seat.user_id = $1 AND seat.accepted) AS accepted
         ) AS up
         WHERE g.id = ANY($2) AND (g.owner_id = $1 OR
           (g.owner_id IS NULL AND (m.user_id IS NOT NULL OR up.accepted)))
         ORDER BY g.id",
    )
    .bind(user.as_uuid())
    .bind(ids)
    .fetch_all(conn)
    .await
    .map_err(retryable(key))?;
    rows.into_iter()
        .map(|row| {
            Ok(Membership {
                group: GroupId::from(row.id),
                kid: Kid::parse(&row.kid, "kid")
                    .map_err(|error| AuthError::internal(key, error))?,
                epoch: row.epoch,
                through: row.through.map(GroupId::from),
                accepted: row.accepted,
                manager: row.manager,
            })
        })
        .collect()
}

/// Reads accepted places in the named groups from the caller's transaction.
pub async fn memberships(
    conn: &mut PgConnection,
    user: UserId,
    groups: &[GroupId],
) -> AuthResult<Vec<Membership>> {
    require_transaction(conn, "rsauth.sharing.memberships.failed")?;
    let mut places = membership_rows(conn, user, groups).await?;
    places.retain(|place| place.accepted);
    Ok(places)
}

/// Permanently deletes the named groups. Each descendant must also be named.
pub async fn remove(conn: &mut PgConnection, groups: &[GroupId]) -> AuthResult<usize> {
    let key = "rsauth.sharing.remove.failed";
    require_transaction(conn, key)?;
    let named: BTreeSet<_> = groups.iter().map(GroupId::as_uuid).collect();
    if named.is_empty() {
        return Ok(0);
    }
    let ids: Vec<_> = named.iter().copied().collect();
    let locked = lock_groups(conn, &ids, key).await.map_err(retry_auth)?;
    if locked.iter().any(|id| !named.contains(id)) {
        return Err(AuthError::SharingConflict);
    }
    if locked.is_empty() {
        return Ok(0);
    }
    let unfinished: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth.sharing_groups
                         WHERE parent_id = ANY($1) AND id <> ALL($1))",
    )
    .bind(&locked)
    .fetch_one(&mut *conn)
    .await
    .map_err(retryable(key))?;
    if unfinished {
        return Err(AuthError::SharingConflict);
    }
    let position = tick(conn, key).await.map_err(retry_auth)?;
    sqlx::query(
        "INSERT INTO auth.sharing_gone (position, user_id, group_id)
         SELECT $2, seen.user_id, seen.group_id FROM (
             SELECT g.owner_id AS user_id, g.id AS group_id FROM auth.sharing_groups AS g
              WHERE g.id = ANY($1) AND g.owner_id IS NOT NULL
             UNION
             SELECT m.user_id, m.group_id FROM auth.sharing_members AS m WHERE m.group_id = ANY($1)
             UNION
             SELECT m.user_id, g.id FROM auth.sharing_groups AS g
              LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
            JOIN auth.sharing_members AS m
              ON m.group_id IN (g.parent_id, parent.parent_id) AND m.accepted
              WHERE g.id = ANY($1)
         ) AS seen
         ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
    )
    .bind(&locked)
    .bind(position)
    .execute(&mut *conn)
    .await
    .map_err(retryable(key))?;
    let deleted = sqlx::query("DELETE FROM auth.sharing_groups WHERE id = ANY($1)")
        .bind(&locked)
        .execute(conn)
        .await
        .map_err(retryable(key))?
        .rows_affected();
    usize::try_from(deleted).map_err(|error| AuthError::internal(key, error))
}
