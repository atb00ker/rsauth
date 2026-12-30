use std::collections::BTreeMap;

use rsauth_core::{
    AuthResult, GroupAccess, GroupId, GroupItem, GroupPage, GroupPerson, Kid, OwnSlot, PageEntry,
    SealedGrant, SealedOwnSlot, SealedParentSlot, Signature, SigningKey, Since, UserId,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::shared::internal;
use crate::repositories::sharing::{HeaderRow, PastRow, decode};

const READ_FAILED: &str = "rsauth.sharing.page.failed";

#[derive(sqlx::FromRow)]
struct Visible {
    id: Uuid,
    latest: i64,
    began: i64,
    through: bool,
    lost: bool,
}

#[derive(sqlx::FromRow)]
struct GroupRow {
    id: Uuid,
    epoch: i64,
    kid: String,
    parent_id: Option<Uuid>,
    own: Option<String>,
    slot: Option<String>,
    joined_epoch: Option<i64>,
    accepted: Option<bool>,
    sealed: Option<String>,
}

impl TryFrom<GroupRow> for GroupItem {
    type Error = rsauth_core::AuthError;

    fn try_from(row: GroupRow) -> AuthResult<Self> {
        let own = row
            .own
            .map(|sealed| -> AuthResult<_> {
                Ok(OwnSlot {
                    kid: Kid::parse(&row.kid, "kid").map_err(decode)?,
                    sealed: SealedOwnSlot::parse(&sealed, "own").map_err(decode)?,
                    parent: row.parent_id.map(GroupId::from),
                })
            })
            .transpose()?;
        Ok(Self {
            id: GroupId::from(row.id),
            own,
            headers: Vec::new(),
            grant: row
                .sealed
                .map(|sealed| SealedGrant::parse(&sealed, "sealed").map_err(decode))
                .transpose()?,
            slot: row
                .slot
                .map(|slot| SealedParentSlot::parse(&slot, "slot").map_err(decode))
                .transpose()?,
            past: Vec::new(),
            accepted: row.accepted.unwrap_or(true),
            members: Vec::new(),
        })
    }
}

pub(crate) async fn read(
    pool: &PgPool,
    user: UserId,
    since: Since,
    limit: usize,
) -> AuthResult<Option<GroupPage>> {
    let mut tx = pool.begin().await.map_err(internal(READ_FAILED))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(internal(READ_FAILED))?;
    let page = snapshot(&mut tx, user.as_uuid(), since, limit).await?;
    tx.commit().await.map_err(internal(READ_FAILED))?;
    Ok(page)
}

async fn snapshot(
    db: &mut PgConnection,
    user: Uuid,
    since: Since,
    limit: usize,
) -> AuthResult<Option<GroupPage>> {
    let clock: Option<(i64, Uuid, String, i64)> = sqlx::query_as(
        "SELECT clock.position, clock.history, vault.kid, own.revision
           FROM auth.sharing_clock AS clock
           JOIN auth.vaults AS vault ON vault.user_id = $1
           JOIN auth.sharing_keys AS own ON own.user_id = vault.user_id",
    )
    .bind(user)
    .fetch_optional(&mut *db)
    .await
    .map_err(internal(READ_FAILED))?;
    let Some((position, history, kid, revision)) = clock else {
        return Ok(None);
    };
    let mut page = GroupPage {
        position,
        history,
        kid: Kid::parse(&kid, "kid").map_err(decode)?,
        revision,
        more: false,
        after_group: None,
        groups: Vec::new(),
        gone: Vec::new(),
    };
    let (after, after_group) = since.cursor();
    if after > position || (after == position && since.after_group.is_none()) {
        return Ok(Some(page));
    }

    // One entry more than the page holds tells whether another page follows.
    let rows = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let entries: Vec<Visible> = sqlx::query_as(ENTRIES)
        .bind(user)
        .bind(since.since)
        .bind(rows)
        .bind(after)
        .bind(after_group)
        .fetch_all(&mut *db)
        .await
        .map_err(internal(READ_FAILED))?;
    let mut keys = Vec::with_capacity(entries.len());
    let mut visible = Vec::new();
    for row in entries {
        keys.push((row.latest, row.id, row.lost));
        if !row.lost {
            visible.push(row);
        }
    }
    let mut groups: BTreeMap<Uuid, GroupItem> = if visible.is_empty() {
        BTreeMap::new()
    } else {
        read_groups(db, user, since, visible)
            .await?
            .into_iter()
            .map(|group| (group.id.as_uuid(), group))
            .collect()
    };
    let entries = keys.into_iter().filter_map(|(position, id, lost)| {
        let group = groups.remove(&id);
        (lost || group.is_some()).then(|| PageEntry {
            position,
            id: GroupId::from(id),
            group,
        })
    });
    page.fill(entries, limit);
    Ok(Some(page))
}

/// The groups the account `$1` sees and those it lost since `$2`, after `($4, $5)` in the order
/// of position and group, at most `$3`.
const ENTRIES: &str = "WITH visible AS (
       SELECT id, position AS latest, position AS began, false AS through
         FROM auth.sharing_groups WHERE owner_id = $1 AND position >= $4
       UNION ALL
       SELECT id, max(latest), min(began), bool_or(through) FROM (
         SELECT g.id, g.position AS latest, m.position AS began, false AS through
           FROM auth.sharing_members AS m JOIN auth.sharing_groups AS g ON g.id = m.group_id
           WHERE m.user_id = $1 AND g.owner_id IS NULL
         UNION ALL
         SELECT g.id, GREATEST(g.position, m.position), GREATEST(g.placed, m.position), true
           FROM auth.sharing_members AS m JOIN auth.sharing_groups AS g ON g.parent_id = m.group_id
           WHERE m.user_id = $1 AND m.accepted AND g.owner_id IS NULL
       ) AS shared GROUP BY id HAVING max(latest) >= $4
     ), entries AS (
       SELECT id, latest, began, through, false AS lost FROM visible
       UNION ALL
       SELECT group_id, position, 0, false, true FROM auth.sharing_gone AS gone
         WHERE user_id = $1 AND position > $2 AND position >= $4
           AND NOT EXISTS (SELECT 1 FROM visible WHERE visible.id = gone.group_id)
     )
     SELECT id, latest, began, through, lost FROM entries
       WHERE (latest, id) > ($4, $5) ORDER BY latest, id LIMIT $3";

async fn read_groups(
    db: &mut PgConnection,
    user: Uuid,
    since: Since,
    visible: Vec<Visible>,
) -> AuthResult<Vec<GroupItem>> {
    let ids: Vec<_> = visible.iter().map(|row| row.id).collect();
    let known: BTreeMap<Uuid, i64> = match since.seen {
        Some(seen) => sqlx::query_as(
            "SELECT group_id, max(epoch) FROM auth.sharing_headers
               WHERE group_id = ANY($1) AND position <= $2 GROUP BY group_id",
        )
        .bind(&ids)
        .bind(seen)
        .fetch_all(&mut *db)
        .await
        .map_err(internal(READ_FAILED))?
        .into_iter()
        .collect(),
        None => BTreeMap::new(),
    };
    let access: BTreeMap<_, _> = visible.into_iter().map(|row| (row.id, row)).collect();
    assemble_groups(db, user, &ids, |row| {
        let access = &access[&row.id];
        let first = since.first_header(
            &GroupAccess {
                began: access.began,
                through: access.through,
                joined: row.joined_epoch,
                epoch: row.epoch,
            },
            known.get(&row.id).copied(),
        );
        (first, since.past_after(access.began), access.through)
    })
    .await
}

pub(crate) async fn view(
    pool: &PgPool,
    id: GroupId,
    user: UserId,
    from: Option<i64>,
) -> AuthResult<Option<GroupItem>> {
    let mut tx = pool.begin().await.map_err(internal(READ_FAILED))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(internal(READ_FAILED))?;
    let id = id.as_uuid();
    let user = user.as_uuid();
    let through: Option<bool> = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM auth.sharing_members AS m
             WHERE m.group_id = g.parent_id AND m.user_id = $2 AND m.accepted
         )
           FROM auth.sharing_groups AS g WHERE g.id = $1 AND (
             g.owner_id = $2 OR (g.owner_id IS NULL AND EXISTS (
               SELECT 1 FROM auth.sharing_members AS m WHERE m.user_id = $2
                 AND (m.group_id = g.id OR (m.group_id = g.parent_id AND m.accepted))
             ))
           )",
    )
    .bind(id)
    .bind(user)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal(READ_FAILED))?;
    let Some(through) = through else {
        return Ok(None);
    };
    let mut groups = assemble_groups(&mut tx, user, &[id], |row| {
        let first =
            from.unwrap_or_else(|| Since::first_view_header(row.joined_epoch, through, row.epoch));
        (first, i64::MIN, through)
    })
    .await?;
    tx.commit().await.map_err(internal(READ_FAILED))?;
    Ok(groups.pop())
}

async fn assemble_groups(
    db: &mut PgConnection,
    user: Uuid,
    ids: &[Uuid],
    bounds: impl Fn(&GroupRow) -> (i64, i64, bool),
) -> AuthResult<Vec<GroupItem>> {
    let rows: Vec<GroupRow> = sqlx::query_as(
        "SELECT g.id, g.epoch, g.kid, g.parent_id, g.own, g.slot, m.joined_epoch, m.accepted, m.sealed
           FROM auth.sharing_groups AS g
           LEFT JOIN auth.sharing_members AS m ON m.group_id = g.id AND m.user_id = $1
           WHERE g.id = ANY($2)",
    )
    .bind(user)
    .bind(ids)
    .fetch_all(&mut *db)
    .await
    .map_err(internal(READ_FAILED))?;
    let mut rows: BTreeMap<_, _> = rows.into_iter().map(|row| (row.id, row)).collect();
    let mut items = BTreeMap::new();
    let mut header_starts = Vec::with_capacity(ids.len());
    let mut past_starts = Vec::with_capacity(ids.len());
    let mut shared_epochs = Vec::new();
    for id in ids {
        let mut row = rows
            .remove(id)
            .ok_or_else(|| internal(READ_FAILED)(sqlx::Error::RowNotFound))?;
        let (header_start, past_after, through) = bounds(&row);
        if row.own.is_none() && header_start <= row.epoch {
            shared_epochs.push((row.id, row.epoch));
        }
        if !through {
            row.slot = None;
        }
        header_starts.push(header_start);
        past_starts.push(past_after);
        items.insert(*id, GroupItem::try_from(row)?);
    }
    let last_epochs = add_headers(db, &mut items, ids, &header_starts).await?;
    if shared_epochs
        .into_iter()
        .any(|(id, epoch)| last_epochs.get(&id) != Some(&epoch))
    {
        return Err(internal(READ_FAILED)(sqlx::Error::RowNotFound));
    }
    add_past(db, &mut items, ids, &past_starts).await?;
    add_members(db, &mut items, ids).await?;
    ids.iter()
        .map(|id| {
            items
                .remove(id)
                .ok_or_else(|| internal(READ_FAILED)(sqlx::Error::RowNotFound))
        })
        .collect()
}

#[derive(sqlx::FromRow)]
struct GroupHeaderRow {
    group_id: Uuid,
    epoch: i64,
    #[sqlx(flatten)]
    header: HeaderRow,
}

async fn add_headers(
    db: &mut PgConnection,
    items: &mut BTreeMap<Uuid, GroupItem>,
    ids: &[Uuid],
    starts: &[i64],
) -> AuthResult<BTreeMap<Uuid, i64>> {
    let rows: Vec<GroupHeaderRow> = sqlx::query_as(
        "SELECT h.group_id, h.epoch, h.header, h.signature FROM auth.sharing_headers AS h
           JOIN unnest($1::uuid[], $2::bigint[]) AS want (id, start)
             ON h.group_id = want.id AND h.epoch >= want.start
           ORDER BY h.group_id, h.epoch",
    )
    .bind(ids)
    .bind(starts)
    .fetch_all(db)
    .await
    .map_err(internal(READ_FAILED))?;
    let mut last_epochs = BTreeMap::new();
    for row in rows {
        if let Some(item) = items.get_mut(&row.group_id)
            && item.own.is_none()
        {
            last_epochs.insert(row.group_id, row.epoch);
            item.headers.push(row.header.try_into()?);
        }
    }
    Ok(last_epochs)
}

#[derive(sqlx::FromRow)]
struct GroupPastRow {
    group_id: Uuid,
    #[sqlx(flatten)]
    past: PastRow,
}

async fn add_past(
    db: &mut PgConnection,
    items: &mut BTreeMap<Uuid, GroupItem>,
    ids: &[Uuid],
    starts: &[i64],
) -> AuthResult<()> {
    let rows: Vec<GroupPastRow> = sqlx::query_as(
        "SELECT p.group_id, p.kid, p.next_kid, p.wrap FROM auth.sharing_past_keys AS p
           JOIN unnest($1::uuid[], $2::bigint[]) AS want (id, after)
             ON p.group_id = want.id AND p.position > want.after
           ORDER BY p.group_id, p.position",
    )
    .bind(ids)
    .bind(starts)
    .fetch_all(db)
    .await
    .map_err(internal(READ_FAILED))?;
    for row in rows {
        if let Some(item) = items.get_mut(&row.group_id) {
            item.past.push(row.past.try_into()?);
        }
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct PersonRow {
    group_id: Uuid,
    user_id: Uuid,
    accepted: bool,
    signing: String,
    vouch: Option<String>,
    open: bool,
}

async fn add_members(
    db: &mut PgConnection,
    items: &mut BTreeMap<Uuid, GroupItem>,
    ids: &[Uuid],
) -> AuthResult<()> {
    let rows: Vec<PersonRow> = sqlx::query_as(
        "SELECT m.group_id, m.user_id, m.accepted, k.signing, k.vouch, EXISTS (
           SELECT 1 FROM auth.vault_slots AS s WHERE s.user_id = m.user_id AND s.kind = 'server'
         ) AS open
           FROM auth.sharing_members AS m JOIN auth.sharing_keys AS k ON k.user_id = m.user_id
           WHERE m.group_id = ANY($1) ORDER BY m.group_id, m.user_id",
    )
    .bind(ids)
    .fetch_all(db)
    .await
    .map_err(internal(READ_FAILED))?;
    for row in rows {
        if let Some(item) = items.get_mut(&row.group_id)
            && item.own.is_none()
        {
            item.members.push(GroupPerson {
                account: UserId::from(row.user_id),
                accepted: row.accepted,
                open: row.open,
                signing: SigningKey::parse(&row.signing, "signing").map_err(decode)?,
                vouch: row
                    .vouch
                    .map(|vouch| Signature::parse(&vouch, "vouch"))
                    .transpose()
                    .map_err(decode)?,
            });
        }
    }
    Ok(())
}
