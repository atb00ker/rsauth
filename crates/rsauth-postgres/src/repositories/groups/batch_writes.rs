use jiff::Timestamp;
use rsauth_core::{
    AuthError, AuthResult, GroupId, GroupRow, GroupWrites, MemberRow, SealedGrant, SealedOwnSlot,
    SealedParentSlot, UserId,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::repositories::groups::batch::database_error;
use crate::repositories::shared::ToSql;

pub(super) async fn apply(
    conn: &mut PgConnection,
    writes: &GroupWrites,
    actor: Uuid,
    at: Timestamp,
    position: i64,
) -> AuthResult<()> {
    gone(conn, &writes.gone, position).await?;
    groups(conn, writes, at, position).await?;
    keys(conn, writes, at, position).await?;
    members(conn, writes, at, actor, position).await?;
    if !writes.delete.is_empty() {
        let deleted: Vec<_> = writes.delete.iter().map(GroupId::as_uuid).collect();
        sqlx::query("DELETE FROM auth.sharing_groups WHERE id = ANY($1)")
            .bind(&deleted)
            .execute(&mut *conn)
            .await
            .map_err(database_error)?;
    }
    if !writes.back.is_empty() {
        let (people, groups) = visibility(&writes.back);
        sqlx::query(
            "DELETE FROM auth.sharing_gone AS gone
             USING unnest($1::uuid[], $2::uuid[]) AS found (user_id, group_id)
             WHERE gone.user_id = found.user_id AND gone.group_id = found.group_id",
        )
        .bind(&people)
        .bind(&groups)
        .execute(&mut *conn)
        .await
        .map_err(database_error)?;
    }
    if let Some((revision, trust)) = &writes.trust {
        let updated = sqlx::query(
            "UPDATE auth.sharing_keys SET updated_at = $1, revision = $2, trust = $3
             WHERE user_id = $4 AND revision = $2 - 1",
        )
        .bind(at.sql())
        .bind(revision)
        .bind(trust.as_str())
        .bind(actor)
        .execute(conn)
        .await
        .map_err(database_error)?;
        if updated.rows_affected() != 1 {
            return Err(AuthError::SharingConflict);
        }
    }
    Ok(())
}

fn visibility(rows: &[(UserId, GroupId)]) -> (Vec<Uuid>, Vec<Uuid>) {
    rows.iter()
        .map(|(person, group)| (person.as_uuid(), group.as_uuid()))
        .unzip()
}

async fn gone(
    conn: &mut PgConnection,
    rows: &[(UserId, GroupId)],
    position: i64,
) -> AuthResult<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let (people, groups) = visibility(rows);
    sqlx::query(
        "INSERT INTO auth.sharing_gone (position, user_id, group_id)
         SELECT $1, lost.user_id, lost.group_id
         FROM unnest($2::uuid[], $3::uuid[]) AS lost (user_id, group_id)
         ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
    )
    .bind(position)
    .bind(&people)
    .bind(&groups)
    .execute(conn)
    .await
    .map_err(database_error)?;
    Ok(())
}

async fn groups(
    conn: &mut PgConnection,
    writes: &GroupWrites,
    at: Timestamp,
    position: i64,
) -> AuthResult<()> {
    const CREATE: &str =
        "INSERT INTO auth.sharing_groups
             (created_at, updated_at, epoch, position, placed, id, parent_id, owner_id, kid, own, slot)
         SELECT $1, $1, new.epoch, $2, $2, new.id, new.parent_id, new.owner_id, new.kid, new.own, new.slot
         FROM unnest($3::bigint[], $4::uuid[], $5::uuid[], $6::uuid[], $7::text[], $8::text[], $9::text[])
             AS new (epoch, id, parent_id, owner_id, kid, own, slot)
         ON CONFLICT (id) DO NOTHING";
    const CHANGE: &str =
        "UPDATE auth.sharing_groups AS g SET updated_at = $1, epoch = new.epoch, position = $2,
             placed = CASE WHEN g.parent_id IS DISTINCT FROM new.parent_id THEN $2 ELSE g.placed END,
             parent_id = new.parent_id, owner_id = new.owner_id, kid = new.kid, own = new.own,
             slot = CASE WHEN new.owner_id IS NULL AND new.parent_id IS NOT NULL
                         THEN COALESCE(new.slot, g.slot) END
         FROM unnest($3::bigint[], $4::uuid[], $5::uuid[], $6::uuid[], $7::text[], $8::text[], $9::text[])
             AS new (epoch, id, parent_id, owner_id, kid, own, slot)
         WHERE g.id = new.id";

    for (statement, rows) in [(CREATE, &writes.create), (CHANGE, &writes.change)] {
        if rows.is_empty() {
            continue;
        }
        let columns = GroupColumns::from_rows(rows);
        let done = sqlx::query(statement)
            .bind(at.sql())
            .bind(position)
            .bind(columns.epochs)
            .bind(columns.ids)
            .bind(columns.parents)
            .bind(columns.owners)
            .bind(columns.kids)
            .bind(columns.owns)
            .bind(columns.slots)
            .execute(&mut *conn)
            .await
            .map_err(database_error)?;
        // A missing id had no row to lock, so another request can create it first.
        if usize::try_from(done.rows_affected()).ok() != Some(rows.len()) {
            return Err(AuthError::SharingConflict);
        }
    }
    Ok(())
}

#[derive(Default)]
struct GroupColumns<'a> {
    epochs: Vec<i64>,
    ids: Vec<Uuid>,
    parents: Vec<Option<Uuid>>,
    owners: Vec<Option<Uuid>>,
    kids: Vec<&'a str>,
    owns: Vec<Option<&'a str>>,
    slots: Vec<Option<&'a str>>,
}

impl<'a> GroupColumns<'a> {
    fn from_rows(rows: &'a [GroupRow]) -> Self {
        let mut columns = Self::default();
        for row in rows {
            columns.epochs.push(row.epoch);
            columns.ids.push(row.id.as_uuid());
            columns
                .parents
                .push(row.parent.as_ref().map(GroupId::as_uuid));
            columns.owners.push(row.owner.as_ref().map(UserId::as_uuid));
            columns.kids.push(row.kid.as_str());
            columns
                .owns
                .push(row.own.as_ref().map(SealedOwnSlot::as_str));
            columns
                .slots
                .push(row.slot.as_ref().map(SealedParentSlot::as_str));
        }
        columns
    }
}

async fn keys(
    conn: &mut PgConnection,
    writes: &GroupWrites,
    at: Timestamp,
    position: i64,
) -> AuthResult<()> {
    if !writes.headers.is_empty() {
        let ids: Vec<_> = writes.headers.iter().map(|(id, ..)| id.as_uuid()).collect();
        let epochs: Vec<_> = writes.headers.iter().map(|(_, epoch, _)| *epoch).collect();
        let headers: Vec<_> = writes
            .headers
            .iter()
            .map(|(_, _, header)| header.header.as_str())
            .collect();
        let signatures: Vec<_> = writes
            .headers
            .iter()
            .map(|(_, _, header)| header.signature.as_str())
            .collect();
        sqlx::query(
            "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, signature)
             SELECT $1, new.epoch, $2, new.id, new.header, new.signature
             FROM unnest($3::bigint[], $4::uuid[], $5::text[], $6::text[]) AS new (epoch, id, header, signature)",
        )
        .bind(at.sql())
        .bind(position)
        .bind(&epochs)
        .bind(&ids)
        .bind(&headers)
        .bind(&signatures)
        .execute(&mut *conn)
        .await
        .map_err(database_error)?;
    }
    if !writes.past.is_empty() {
        let ids: Vec<_> = writes.past.iter().map(|(id, _)| id.as_uuid()).collect();
        let kids: Vec<_> = writes
            .past
            .iter()
            .map(|(_, past)| past.kid.as_str())
            .collect();
        let next: Vec<_> = writes
            .past
            .iter()
            .map(|(_, past)| past.next_kid.as_str())
            .collect();
        let wraps: Vec<_> = writes
            .past
            .iter()
            .map(|(_, past)| past.wrap.as_str())
            .collect();
        sqlx::query(
            "INSERT INTO auth.sharing_past_keys (retired_at, position, group_id, kid, next_kid, wrap)
             SELECT $1, $2, old.id, old.kid, old.next_kid, old.wrap
             FROM unnest($3::uuid[], $4::text[], $5::text[], $6::text[]) AS old (id, kid, next_kid, wrap)",
        )
        .bind(at.sql())
        .bind(position)
        .bind(&ids)
        .bind(&kids)
        .bind(&next)
        .bind(&wraps)
        .execute(conn)
        .await
        .map_err(database_error)?;
    }
    Ok(())
}

#[derive(Default)]
struct MemberColumns<'a> {
    epochs: Vec<i64>,
    groups: Vec<Uuid>,
    people: Vec<Uuid>,
    managers: Vec<bool>,
    accepted: Vec<bool>,
    sealed: Vec<Option<&'a str>>,
}

impl<'a> MemberColumns<'a> {
    fn from_rows(rows: &'a [MemberRow]) -> Self {
        let mut columns = Self::default();
        for row in rows {
            columns.epochs.push(row.epoch);
            columns.groups.push(row.group.as_uuid());
            columns.people.push(row.user.as_uuid());
            columns.managers.push(row.manager);
            columns.accepted.push(row.accepted);
            columns
                .sealed
                .push(row.grant.as_ref().map(SealedGrant::as_str));
        }
        columns
    }
}

async fn members(
    conn: &mut PgConnection,
    writes: &GroupWrites,
    at: Timestamp,
    actor: Uuid,
    position: i64,
) -> AuthResult<()> {
    let shared: Vec<_> = writes
        .change
        .iter()
        .filter(|row| row.owner.is_none())
        .map(|row| row.id.as_uuid())
        .collect();
    let keep = MemberColumns::from_rows(&writes.keep);
    let add = MemberColumns::from_rows(&writes.add);
    if !shared.is_empty() {
        let (groups, people): (Vec<_>, Vec<_>) = keep
            .groups
            .iter()
            .chain(&add.groups)
            .copied()
            .zip(keep.people.iter().chain(&add.people).copied())
            .unzip();
        sqlx::query(
            "DELETE FROM auth.sharing_members AS m WHERE m.group_id = ANY($1) AND NOT EXISTS (
                 SELECT 1 FROM unnest($2::uuid[], $3::uuid[]) AS stay (group_id, user_id)
                 WHERE stay.group_id = m.group_id AND stay.user_id = m.user_id
             )",
        )
        .bind(&shared)
        .bind(&groups)
        .bind(&people)
        .execute(&mut *conn)
        .await
        .map_err(database_error)?;
    }
    if !keep.groups.is_empty() {
        sqlx::query(
            "UPDATE auth.sharing_members AS m SET manager = stay.manager, sealed = COALESCE(stay.sealed, m.sealed),
                 accepted = stay.accepted,
                 invited_by = CASE WHEN NOT stay.accepted THEN m.invited_by END,
                 position = CASE WHEN stay.accepted AND NOT m.accepted THEN $1 ELSE m.position END
             FROM unnest($2::uuid[], $3::uuid[], $4::boolean[], $5::boolean[], $6::text[])
                 AS stay (group_id, user_id, manager, accepted, sealed)
             WHERE m.group_id = stay.group_id AND m.user_id = stay.user_id",
        )
        .bind(position)
        .bind(&keep.groups)
        .bind(&keep.people)
        .bind(&keep.managers)
        .bind(&keep.accepted)
        .bind(&keep.sealed)
        .execute(&mut *conn)
        .await
        .map_err(database_error)?;
    }
    if !add.groups.is_empty() {
        sqlx::query(
            "INSERT INTO auth.sharing_members
                 (joined_at, joined_epoch, position, group_id, user_id, invited_by, manager, accepted, sealed)
             SELECT $1, new.epoch, $2, new.group_id, new.user_id, CASE WHEN NOT new.accepted THEN $3 END, new.manager, new.accepted, new.sealed
             FROM unnest($4::bigint[], $5::uuid[], $6::uuid[], $7::boolean[], $8::boolean[], $9::text[])
                 AS new (epoch, group_id, user_id, manager, accepted, sealed)",
        )
        .bind(at.sql())
        .bind(position)
        .bind(actor)
        .bind(&add.epochs)
        .bind(&add.groups)
        .bind(&add.people)
        .bind(&add.managers)
        .bind(&add.accepted)
        .bind(&add.sealed)
        .execute(conn)
        .await
        .map_err(database_error)?;
    }
    Ok(())
}
