use std::collections::{BTreeMap, BTreeSet};

use rsauth_core::{
    AuthError, AuthResult, Changed, GroupChanges, GroupId, Kid, StoredGroup, StoredGroups,
    StoredVault, UserId, Verifier,
};
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::groups::batch_writes::apply;
use crate::repositories::groups::{lock_groups, lock_manager, locked_people, write};
use crate::repositories::shared::retry;

const FAILED: &str = "rsauth.sharing.change-groups.failed";

pub(super) fn database_error(error: sqlx::Error) -> AuthError {
    if retry(&error) {
        AuthError::SharingConflict
    } else {
        AuthError::internal(FAILED, error)
    }
}

fn lock_error(error: AuthError) -> AuthError {
    if let AuthError::Internal {
        source: Some(source),
        ..
    } = &error
        && source.downcast_ref::<sqlx::Error>().is_some_and(retry)
    {
        return AuthError::SharingConflict;
    }
    error
}

pub(in crate::repositories) async fn save(
    pool: &PgPool,
    changes: &GroupChanges,
) -> AuthResult<Changed> {
    let mut tx = pool.begin().await.map_err(database_error)?;
    write(&mut tx, FAILED).await.map_err(lock_error)?;
    let result = change_groups(&mut tx, changes).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(result)
}

/// Checks and saves a batch inside a read-committed transaction opened with SQLx.
/// Roll back the transaction if the batch fails.
pub async fn change_groups(conn: &mut PgConnection, changes: &GroupChanges) -> AuthResult<Changed> {
    if !conn.is_in_transaction() {
        return Err(AuthError::internal(
            FAILED,
            "a group batch requires a SQLx transaction",
        ));
    }
    let actor = changes.actor();
    let accounts: Vec<_> = changes.accounts().iter().map(UserId::as_uuid).collect();
    let named: Vec<_> = changes.named().iter().map(GroupId::as_uuid).collect();

    let people: BTreeSet<_> = locked_people(conn, &accounts, FAILED)
        .await
        .map_err(lock_error)?
        .into_iter()
        .collect();
    let locked: BTreeSet<_> = lock_groups(conn, &named, FAILED)
        .await
        .map_err(lock_error)?
        .into_iter()
        .collect();
    lock_manager(conn, actor, FAILED)
        .await
        .map_err(lock_error)?;

    let stored = snapshot(conn, changes, &named, &accounts).await?;
    let writes = changes.check(&stored)?;
    // A group or sharing key can appear after the locks when its row was absent.
    if named
        .iter()
        .any(|id| !locked.contains(id) && stored.groups.contains_key(&GroupId::from(*id)))
        || stored
            .active
            .iter()
            .any(|id| !people.contains(&id.as_uuid()))
    {
        return Err(AuthError::SharingConflict);
    }
    let (position, history): (i64, Uuid) = sqlx::query_as(
        "UPDATE auth.sharing_clock SET position = position + 1 RETURNING position, history",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(database_error)?;
    apply(conn, &writes, actor.as_uuid(), changes.at(), position).await?;
    Ok(Changed {
        history,
        position,
        revision: writes.trust.map(|(revision, _)| revision),
    })
}

async fn snapshot(
    conn: &mut PgConnection,
    changes: &GroupChanges,
    named: &[Uuid],
    accounts: &[Uuid],
) -> AuthResult<StoredGroups> {
    let actor = changes.actor().as_uuid();
    let vault = vault(conn, actor).await?;
    let groups = group_state(conn, named, accounts).await?;
    let replaced = replaced_keys(conn, changes).await?;
    let active: Vec<Uuid> = sqlx::query_scalar(
        "SELECT keys.user_id FROM auth.sharing_keys AS keys
           JOIN auth.users AS users ON users.id = keys.user_id
         WHERE keys.user_id = ANY($1) AND users.disabled_at IS NULL AND users.pending_since IS NULL",
    )
    .bind(accounts)
    .fetch_all(&mut *conn)
    .await
    .map_err(database_error)?;
    let (owned, managed, revision): (i64, i64, Option<i64>) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM auth.sharing_groups WHERE owner_id = $1),
                (SELECT count(*) FROM auth.sharing_members WHERE user_id = $1 AND manager AND accepted),
                (SELECT revision FROM auth.sharing_keys WHERE user_id = $1)",
    )
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(database_error)?;
    Ok(StoredGroups {
        vault,
        groups,
        replaced,
        active: active.into_iter().map(UserId::from).collect(),
        owned: usize::try_from(owned).map_err(|error| AuthError::internal(FAILED, error))?,
        managed: usize::try_from(managed).map_err(|error| AuthError::internal(FAILED, error))?,
        revision,
    })
}

async fn vault(conn: &mut PgConnection, actor: Uuid) -> AuthResult<Option<StoredVault>> {
    let row: Option<(String, i64, String)> =
        sqlx::query_as("SELECT kid, epoch, verifier FROM auth.vaults WHERE user_id = $1 FOR SHARE")
            .bind(actor)
            .fetch_optional(&mut *conn)
            .await
            .map_err(database_error)?;
    let Some((kid, epoch, verifier)) = row else {
        return Ok(None);
    };
    let server = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth.vault_slots WHERE user_id = $1 AND kind = 'server')",
    )
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(database_error)?;
    Ok(Some(StoredVault {
        kid: Kid::parse(&kid, "kid").map_err(decode)?,
        epoch,
        verifier: Verifier::parse(&verifier, "verifier").map_err(decode)?,
        server,
    }))
}

#[derive(sqlx::FromRow)]
struct StoredRow {
    id: Uuid,
    epoch: i64,
    kid: String,
    parent_id: Option<Uuid>,
    owner_id: Option<Uuid>,
    header: Option<String>,
}

async fn group_state(
    conn: &mut PgConnection,
    named: &[Uuid],
    accounts: &[Uuid],
) -> AuthResult<BTreeMap<GroupId, StoredGroup>> {
    let rows: Vec<StoredRow> = sqlx::query_as(
        "SELECT g.id, g.epoch, g.kid, g.parent_id, g.owner_id, h.header
           FROM auth.sharing_groups AS g
           LEFT JOIN auth.sharing_headers AS h ON h.group_id = g.id AND h.epoch = g.epoch
         WHERE g.id = ANY($1) OR g.parent_id = ANY($1)
            OR g.id IN (SELECT parent_id FROM auth.sharing_groups WHERE id = ANY($1))",
    )
    .bind(named)
    .fetch_all(&mut *conn)
    .await
    .map_err(database_error)?;

    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let mut groups = BTreeMap::new();
    for row in rows {
        groups.insert(
            GroupId::from(row.id),
            StoredGroup {
                epoch: row.epoch,
                kid: Kid::parse(&row.kid, "kid").map_err(decode)?,
                parent: row.parent_id.map(GroupId::from),
                owner: row.owner_id.map(UserId::from),
                header: row.header,
                members: BTreeMap::new(),
                left: BTreeSet::new(),
            },
        );
    }
    if ids.is_empty() {
        return Ok(groups);
    }
    let members: Vec<(Uuid, Uuid, bool, bool)> = sqlx::query_as(
        "SELECT group_id, user_id, manager, accepted FROM auth.sharing_members WHERE group_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(database_error)?;
    for (group, user, manager, accepted) in members {
        group_mut(&mut groups, group)?
            .members
            .insert(UserId::from(user), (manager, accepted));
    }
    // Only incoming accounts can be re-added, regardless of earlier membership churn.
    let departures: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT group_id, user_id FROM auth.sharing_departures
         WHERE group_id = ANY($1) AND user_id = ANY($2)",
    )
    .bind(&ids)
    .bind(accounts)
    .fetch_all(&mut *conn)
    .await
    .map_err(database_error)?;
    for (group, user) in departures {
        group_mut(&mut groups, group)?
            .left
            .insert(UserId::from(user));
    }
    Ok(groups)
}

fn group_mut(
    groups: &mut BTreeMap<GroupId, StoredGroup>,
    id: Uuid,
) -> AuthResult<&mut StoredGroup> {
    groups
        .get_mut(&GroupId::from(id))
        .ok_or_else(|| AuthError::internal(FAILED, sqlx::Error::RowNotFound))
}

async fn replaced_keys(
    conn: &mut PgConnection,
    changes: &GroupChanges,
) -> AuthResult<BTreeSet<GroupId>> {
    let (ids, kids): (Vec<_>, Vec<_>) = changes
        .keys()
        .into_iter()
        .map(|(id, kid)| (id.as_uuid(), kid.as_str()))
        .unzip();
    if ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let groups: Vec<Uuid> = sqlx::query_scalar(
        "SELECT past.group_id FROM auth.sharing_past_keys AS past
           JOIN unnest($1::uuid[], $2::text[]) AS new (id, kid)
             ON past.group_id = new.id AND past.kid = new.kid",
    )
    .bind(&ids)
    .bind(&kids)
    .fetch_all(conn)
    .await
    .map_err(database_error)?;
    Ok(groups.into_iter().map(GroupId::from).collect())
}

fn decode(error: AuthError) -> AuthError {
    AuthError::internal(FAILED, error)
}
