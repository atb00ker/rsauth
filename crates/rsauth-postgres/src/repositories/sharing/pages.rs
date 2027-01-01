use std::collections::BTreeMap;

use rsauth_core::{
    AuthResult, Fingerprint, GroupAccess, GroupId, GroupItem, GroupPage, GroupPerson, GroupRest,
    Kid, OwnSlot, PageEntry, PastKey, SHARING_GROUPS_BYTES, SealedGrant, SealedOwnSlot,
    SealedParentSlot, Signature, SignedHeader, SigningKey, Since, UserId,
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
    joined: Option<i64>,
    epoch: i64,
    lost: bool,
}

/// What of one group an answer is to hold.
#[derive(Clone, Copy)]
struct Bounds {
    /// The first header epoch.
    first: i64,
    /// The position after which past keys are wanted.
    past: i64,
    /// Whether the caller has accepted membership in the parent group.
    through: bool,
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
            rest: None,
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
    let mut entries: Vec<Visible> = sqlx::query_as(ENTRIES)
        .bind(user)
        .bind(since.since)
        .bind(rows)
        .bind(after)
        .bind(after_group)
        .fetch_all(&mut *db)
        .await
        .map_err(internal(READ_FAILED))?;
    let bounds = page_bounds(db, since, &entries).await?;
    let taken = count_fitting(db, &entries, &bounds).await?;
    let more = taken < entries.len();
    entries.truncate(taken);
    let ids: Vec<_> = entries
        .iter()
        .filter(|row| !row.lost)
        .map(|row| row.id)
        .collect();
    let mut groups = BTreeMap::new();
    if !ids.is_empty() {
        for mut group in assemble_groups(db, user, &ids, |row| bounds[&row.id]).await? {
            let id = group.id.as_uuid();
            if group.rest.is_some() || group.size() > SHARING_GROUPS_BYTES {
                let Bounds { first, past, .. } = bounds[&id];
                group.defer(GroupRest { from: first, past });
            }
            groups.insert(id, group);
        }
    }
    let entries = entries.into_iter().filter_map(|row| {
        let group = groups.remove(&row.id);
        (row.lost || group.is_some()).then(|| PageEntry {
            position: row.latest,
            id: GroupId::from(row.id),
            group,
        })
    });
    page.fill(entries, limit, more);
    Ok(Some(page))
}

/// The groups the account `$1` sees and those it lost since `$2`, after `($4, $5)` in the order
/// of position and group, at most `$3`.
const ENTRIES: &str = "WITH RECURSIVE mine AS MATERIALIZED (
       SELECT group_id, position, joined_epoch, accepted FROM auth.sharing_members
         WHERE user_id = $1
     ), inherited(id, latest, began, depth) AS (
       SELECT g.id, GREATEST(g.position, m.position), GREATEST(g.placed, m.position), 1
         FROM mine AS m JOIN auth.sharing_groups AS g ON g.parent_id = m.group_id
         WHERE m.accepted AND g.owner_id IS NULL
       UNION ALL
       SELECT g.id, GREATEST(g.position, up.began), GREATEST(g.placed, up.began), up.depth + 1
         FROM inherited AS up JOIN auth.sharing_groups AS g ON g.parent_id = up.id
         WHERE up.depth < 2 AND g.owner_id IS NULL
     ), visible AS (
       SELECT id, position AS latest, position AS began, false AS through, NULL::bigint AS joined
         FROM auth.sharing_groups WHERE owner_id = $1 AND position >= $4
       UNION ALL
       SELECT id, max(latest), min(began), bool_or(through), max(joined) FROM (
         SELECT g.id, g.position AS latest, m.position AS began, false AS through,
                m.joined_epoch AS joined
           FROM mine AS m JOIN auth.sharing_groups AS g ON g.id = m.group_id
           WHERE g.owner_id IS NULL
         UNION ALL
         SELECT id, latest, began, true, NULL FROM inherited
       ) AS shared GROUP BY id HAVING max(latest) >= $4
     ), entries AS (
       SELECT id, latest, began, through, joined, false AS lost FROM visible
       UNION ALL
       SELECT group_id, position, 0, false, NULL, true FROM auth.sharing_gone AS gone
         WHERE user_id = $1 AND position > $2 AND position >= $4
           AND NOT EXISTS (SELECT 1 FROM visible WHERE visible.id = gone.group_id)
     )
     SELECT entry.id, entry.latest, entry.began, entry.through, entry.joined,
            COALESCE(g.epoch, 0) AS epoch, entry.lost
       FROM entries AS entry LEFT JOIN auth.sharing_groups AS g ON g.id = entry.id
       WHERE (entry.latest, entry.id) > ($4, $5) ORDER BY entry.latest, entry.id LIMIT $3";

/// Where the headers and past keys of each group a page may hold start.
async fn page_bounds(
    db: &mut PgConnection,
    since: Since,
    entries: &[Visible],
) -> AuthResult<BTreeMap<Uuid, Bounds>> {
    let visible = || entries.iter().filter(|row| !row.lost);
    let known: BTreeMap<Uuid, i64> = match since.seen {
        Some(seen) => sqlx::query_as(
            "SELECT group_id, max(epoch) FROM auth.sharing_headers
               WHERE group_id = ANY($1) AND position <= $2 GROUP BY group_id",
        )
        .bind(visible().map(|row| row.id).collect::<Vec<_>>())
        .bind(seen)
        .fetch_all(db)
        .await
        .map_err(internal(READ_FAILED))?
        .into_iter()
        .collect(),
        None => BTreeMap::new(),
    };
    Ok(visible()
        .map(|row| {
            let access = GroupAccess {
                began: row.began,
                through: row.through,
                joined: row.joined,
                epoch: row.epoch,
            };
            let bounds = Bounds {
                first: since.first_header(&access, known.get(&row.id).copied()),
                past: since.past_after(row.began),
                through: row.through,
            };
            (row.id, bounds)
        })
        .collect())
}

/// How many of `entries` a page takes, by the stored size of what each one sends and a running
/// total in one query. At least one. The member rows are not read for it: the current header
/// lists every member, in about as many bytes as the answer does, and stands for them.
async fn count_fitting(
    db: &mut PgConnection,
    entries: &[Visible],
    bounds: &BTreeMap<Uuid, Bounds>,
) -> AuthResult<usize> {
    let ids: Vec<_> = entries.iter().map(|row| row.id).collect();
    let firsts: Vec<_> = ids
        .iter()
        .map(|id| bounds.get(id).map(|bounds| bounds.first))
        .collect();
    let pasts: Vec<_> = ids
        .iter()
        .map(|id| bounds.get(id).map(|bounds| bounds.past))
        .collect();
    let room = i64::try_from(SHARING_GROUPS_BYTES)
        .map_err(|error| rsauth_core::AuthError::internal(READ_FAILED, error.to_string()))?;
    let taken: i64 = sqlx::query_scalar(
        "WITH RECURSIVE wanted AS MATERIALIZED (
           SELECT * FROM unnest($1::uuid[], $2::bigint[], $3::bigint[])
             WITH ORDINALITY AS wanted (id, first, after, number)
         ), walk (number, total) AS (
           SELECT 0::bigint, 0::bigint
           UNION ALL
           SELECT wanted.number, walk.total + entry.bytes
             FROM walk
             JOIN wanted ON wanted.number = walk.number + 1
             CROSS JOIN LATERAL (
               SELECT CASE WHEN wanted.first IS NULL THEN 39 ELSE (
                 SELECT 192 + COALESCE(octet_length(g.own), 1600) + COALESCE(octet_length(g.slot), 0)
                   + COALESCE((SELECT sum(octet_length(h.header) * 9 / 8 + 128)
                       FROM auth.sharing_headers AS h
                       WHERE h.group_id = g.id AND h.epoch >= wanted.first), 0)
                   + COALESCE((SELECT octet_length(h.header) FROM auth.sharing_headers AS h
                       WHERE h.group_id = g.id AND h.epoch = g.epoch), 0)
                   + COALESCE((SELECT sum(octet_length(p.wrap) + 96)
                       FROM auth.sharing_past_keys AS p
                       WHERE p.group_id = g.id AND p.position > wanted.after), 0)
                   FROM auth.sharing_groups AS g WHERE g.id = wanted.id
               ) END::bigint AS bytes OFFSET 0
             ) AS entry
             WHERE walk.total <= $4
         )
         SELECT count(*) FROM walk WHERE number = 1 OR (number > 1 AND total <= $4)",
    )
    .bind(&ids)
    .bind(firsts)
    .bind(pasts)
    .bind(room)
    .fetch_one(db)
    .await
    .map_err(internal(READ_FAILED))?;
    usize::try_from(taken)
        .map_err(|error| rsauth_core::AuthError::internal(READ_FAILED, error.to_string()))
}

pub(crate) async fn view(
    pool: &PgPool,
    id: GroupId,
    user: UserId,
    from: Option<i64>,
    past: Option<i64>,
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
             WHERE m.group_id IN (g.parent_id, parent.parent_id) AND m.user_id = $2 AND m.accepted
         )
           FROM auth.sharing_groups AS g
           LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
           WHERE g.id = $1 AND (
             g.owner_id = $2 OR (g.owner_id IS NULL AND EXISTS (
               SELECT 1 FROM auth.sharing_members AS m WHERE m.user_id = $2
                 AND (m.group_id = g.id OR (m.group_id IN (g.parent_id, parent.parent_id) AND m.accepted))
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
    let mut groups = assemble_groups(&mut tx, user, &[id], |row| Bounds {
        first: from
            .unwrap_or_else(|| Since::first_view_header(row.joined_epoch, through, row.epoch)),
        past: past.unwrap_or(0),
        through,
    })
    .await?;
    tx.commit().await.map_err(internal(READ_FAILED))?;
    Ok(groups.pop())
}

/// The named groups, each cut at what one answer holds, with [`GroupItem::rest`] set then.
async fn assemble_groups(
    db: &mut PgConnection,
    user: Uuid,
    ids: &[Uuid],
    bounds: impl Fn(&GroupRow) -> Bounds,
) -> AuthResult<Vec<GroupItem>> {
    let rows: Vec<GroupRow> = sqlx::query_as(
        "SELECT g.id, g.epoch, g.kid, g.parent_id, g.own, g.slot, m.joined_epoch, m.accepted, m.sealed
           FROM auth.sharing_groups AS g
           LEFT JOIN auth.sharing_members AS m
             ON m.group_id = ANY($2) AND m.group_id = g.id AND m.user_id = $1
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
    let mut epochs = BTreeMap::new();
    for id in ids {
        let mut row = rows
            .remove(id)
            .ok_or_else(|| internal(READ_FAILED)(sqlx::Error::RowNotFound))?;
        let wanted = bounds(&row);
        if !wanted.through {
            row.slot = None;
        }
        header_starts.push(wanted.first);
        past_starts.push(wanted.past);
        epochs.insert(row.id, (row.epoch, wanted));
        items.insert(*id, GroupItem::try_from(row)?);
    }
    // Members first: headers and past keys fill what they leave.
    add_members(db, &mut items, ids).await?;
    let mut headers = read_headers(db, ids, &header_starts).await?;
    let mut past = read_past(db, ids, &past_starts).await?;
    ids.iter()
        .map(|id| {
            let mut item = items
                .remove(id)
                .ok_or_else(|| internal(READ_FAILED)(sqlx::Error::RowNotFound))?;
            let (epoch, wanted) = epochs[id];
            let headers = headers.remove(id).unwrap_or_default();
            let past = past.remove(id).unwrap_or_default();
            fill_group(&mut item, epoch, wanted, headers, past)?;
            Ok(item)
        })
        .collect()
}

/// Adds as many headers, then past keys, as one answer holds, and at least one of them.
fn fill_group(
    item: &mut GroupItem,
    epoch: i64,
    wanted: Bounds,
    headers: Vec<(i64, SignedHeader)>,
    past: Vec<(i64, PastKey)>,
) -> AuthResult<()> {
    let mut used = item.size();
    let mut fits = |bytes: usize, first: bool| {
        used += bytes;
        first || used <= SHARING_GROUPS_BYTES
    };
    let mut rest = GroupRest {
        from: wanted.first,
        past: wanted.past,
    };
    if item.own.is_none() {
        for (number, header) in headers {
            if !fits(header.size(), item.headers.is_empty()) {
                item.rest = Some(rest);
                return Ok(());
            }
            rest.from = number + 1;
            item.headers.push(header);
        }
        // The current header is missing from the store.
        if wanted.first <= epoch && rest.from <= epoch {
            if item.headers.is_empty() || item.size() <= SHARING_GROUPS_BYTES {
                return Err(internal(READ_FAILED)(sqlx::Error::RowNotFound));
            }
            item.rest = Some(rest);
            return Ok(());
        }
    }
    for (position, key) in past {
        if !fits(key.size(), item.headers.is_empty() && item.past.is_empty()) {
            item.rest = Some(rest);
            return Ok(());
        }
        rest.past = position;
        item.past.push(key);
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct GroupHeaderRow {
    group_id: Uuid,
    epoch: i64,
    #[sqlx(flatten)]
    header: HeaderRow,
}

/// The headers of each group from its start, oldest first, up to the one that fills an answer by
/// its stored size.
async fn read_headers(
    db: &mut PgConnection,
    ids: &[Uuid],
    starts: &[i64],
) -> AuthResult<BTreeMap<Uuid, Vec<(i64, SignedHeader)>>> {
    let rows: Vec<GroupHeaderRow> = sqlx::query_as(
        "SELECT group_id, epoch, header, signature FROM (
           SELECT h.group_id, h.epoch, h.header, h.signature,
                  sum(octet_length(h.header)) OVER (PARTITION BY h.group_id ORDER BY h.epoch)
                    - octet_length(h.header) AS before
             FROM auth.sharing_headers AS h
             JOIN unnest($1::uuid[], $2::bigint[]) AS want (id, start)
               ON h.group_id = want.id AND h.epoch >= want.start
         ) AS stored WHERE before < $3 ORDER BY group_id, epoch",
    )
    .bind(ids)
    .bind(starts)
    .bind(SHARING_GROUPS_BYTES as i64)
    .fetch_all(db)
    .await
    .map_err(internal(READ_FAILED))?;
    let mut headers: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in rows {
        headers
            .entry(row.group_id)
            .or_default()
            .push((row.epoch, row.header.try_into()?));
    }
    Ok(headers)
}

#[derive(sqlx::FromRow)]
struct GroupPastRow {
    group_id: Uuid,
    position: i64,
    #[sqlx(flatten)]
    past: PastRow,
}

/// The past keys of each group after its position, oldest first, up to the one that fills an
/// answer by its stored size.
async fn read_past(
    db: &mut PgConnection,
    ids: &[Uuid],
    starts: &[i64],
) -> AuthResult<BTreeMap<Uuid, Vec<(i64, PastKey)>>> {
    let rows: Vec<GroupPastRow> = sqlx::query_as(
        "SELECT group_id, position, kid, next_kid, wrap FROM (
           SELECT p.group_id, p.position, p.kid, p.next_kid, p.wrap,
                  sum(octet_length(p.wrap)) OVER (PARTITION BY p.group_id ORDER BY p.position)
                    - octet_length(p.wrap) AS before
             FROM auth.sharing_past_keys AS p
             JOIN unnest($1::uuid[], $2::bigint[]) AS want (id, after)
               ON p.group_id = want.id AND p.position > want.after
         ) AS stored WHERE before < $3 ORDER BY group_id, position",
    )
    .bind(ids)
    .bind(starts)
    .bind(SHARING_GROUPS_BYTES as i64)
    .fetch_all(db)
    .await
    .map_err(internal(READ_FAILED))?;
    let mut past: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in rows {
        past.entry(row.group_id)
            .or_default()
            .push((row.position, row.past.try_into()?));
    }
    Ok(past)
}

#[derive(sqlx::FromRow)]
struct PersonRow {
    group_id: Uuid,
    user_id: Uuid,
    accepted: bool,
    signing: String,
    fingerprint: String,
    vouch: Option<String>,
    open: bool,
}

async fn add_members(
    db: &mut PgConnection,
    items: &mut BTreeMap<Uuid, GroupItem>,
    ids: &[Uuid],
) -> AuthResult<()> {
    let rows: Vec<PersonRow> = sqlx::query_as(
        "SELECT m.group_id, m.user_id, m.accepted, k.signing, k.fingerprint, k.vouch, EXISTS (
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
                fingerprint: Fingerprint::parse(&row.fingerprint, "fingerprint").map_err(decode)?,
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
