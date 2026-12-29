//! `SqlxSharingRepository`: sharing keys in `auth.sharing_keys`, and groups in
//! `auth.sharing_groups` with their headers, members, departures, and past keys (ADR-024).

mod pages;

use async_trait::async_trait;
use rsauth_core::{
    AuthError, AuthResult, EncryptionKey, Group, GroupId, GroupMember, GroupPage, GroupUpdate,
    GroupView, Kid, MAX_GROUPS, Membership, PastKey, PublicKey, RetiredWrap, SealedGrant,
    SealedIdentity, SealedTrust, SharingKey, SharingRepository, Signature, SignedHeader,
    SigningKey, Since, Update, UserId, VaultStatus,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::groups::{
    groups_of, key_changed, lock_account, lock_groups, lock_people, stamp, tick, write,
};
use crate::repositories::shared::{FromSql, ToSql};
use crate::repositories::shared::{internal, orphaned};

/// [`SharingRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxSharingRepository {
    pool: PgPool,
}

impl SqlxSharingRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SqlxSharingRepository {
    async fn insert_group(
        &self,
        group: &GroupUpdate,
        manager: Option<(UserId, Option<&VaultStatus>)>,
    ) -> AuthResult<bool> {
        let key = "rsauth.sharing.create.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        write(&mut tx, key).await?;
        let members = member_ids(group);
        if lock_people(&mut tx, &members, key).await? != members.len() {
            return Ok(false);
        }
        let id = group.id.as_uuid();
        if lock_groups(&mut tx, &[id], key).await?.contains(&id) {
            return Ok(false);
        }
        if let Some((user, vault)) = manager {
            if let Some(vault) = vault {
                check_job(&mut tx, user, vault, key).await?;
            } else {
                lock_manager(&mut tx, user, key).await?;
            }
            let managed: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM auth.sharing_members WHERE user_id = $1 AND manager AND accepted",
            )
            .bind(user.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(key))?;
            if usize::try_from(managed).unwrap_or(usize::MAX) >= MAX_GROUPS {
                return Err(AuthError::validation(
                    "header",
                    format!("You manage {MAX_GROUPS} groups already."),
                ));
            }
        }
        let position = tick(&mut tx, key).await?;
        let created = sqlx::query(
            "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, position, placed, id, kid)
             VALUES ($1, $1, $2, $3, $3, $4, $5) ON CONFLICT (id) DO NOTHING",
        )
        .bind(group.at.sql())
        .bind(group.epoch)
        .bind(position)
        .bind(id)
        .bind(group.kid.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if created == 0 || !write_members(&mut tx, group, position, key).await? {
            return Ok(false);
        }
        insert_header(&mut tx, group, position, key).await?;
        clear_gone(&mut tx, id, &members, key).await?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn update_group(
        &self,
        update: &GroupUpdate,
        job: Option<(UserId, &VaultStatus)>,
    ) -> AuthResult<bool> {
        let key = "rsauth.sharing.change.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        write(&mut tx, key).await?;
        let members = member_ids(update);
        if lock_people(&mut tx, &members, key).await? != members.len() {
            return Ok(false);
        }
        let id = update.id.as_uuid();
        if !lock_groups(&mut tx, &[id], key).await?.contains(&id) {
            return Ok(false);
        }
        if let Some((user, vault)) = job {
            check_job(&mut tx, user, vault, key).await?;
            let manages: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM auth.sharing_members
                WHERE group_id = $1 AND user_id = $2 AND manager AND accepted)",
            )
            .bind(update.id.as_uuid())
            .bind(user.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(key))?;
            if !manages {
                return Err(AuthError::forbidden(AuthError::FORBIDDEN));
            }
        }
        let position = tick(&mut tx, key).await?;
        let updated = sqlx::query(
            "UPDATE auth.sharing_groups SET epoch = $2, kid = $3, updated_at = $4, position = $5 \
             WHERE id = $1 AND epoch = $2 - 1 AND NOT EXISTS \
             (SELECT 1 FROM auth.sharing_past_keys WHERE group_id = $1 AND kid = $3)",
        )
        .bind(update.id.as_uuid())
        .bind(update.epoch)
        .bind(update.kid.as_str())
        .bind(update.at.sql())
        .bind(position)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if updated == 0 {
            return Ok(false);
        }
        sqlx::query(
            "WITH removed AS (
                DELETE FROM auth.sharing_members WHERE group_id = $1 AND user_id <> ALL($2)
                RETURNING user_id
             )
             INSERT INTO auth.sharing_gone (position, user_id, group_id)
             SELECT $3, user_id, $1 FROM removed
             ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
        )
        .bind(id)
        .bind(&members)
        .bind(position)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        if !write_members(&mut tx, update, position, key).await? {
            return Ok(false);
        }
        insert_header(&mut tx, update, position, key).await?;
        clear_gone(&mut tx, id, &members, key).await?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }
}

fn member_ids(update: &GroupUpdate) -> Vec<Uuid> {
    update
        .members
        .iter()
        .map(|(member, _)| member.user_id.as_uuid())
        .collect()
}

async fn clear_gone(
    conn: &mut PgConnection,
    group: Uuid,
    members: &[Uuid],
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query("DELETE FROM auth.sharing_gone WHERE group_id = $1 AND user_id = ANY($2)")
        .bind(group)
        .bind(members)
        .execute(conn)
        .await
        .map_err(internal(key))?;
    Ok(())
}

/// Serialize managed-group creates and prevent an account change during a job write.
async fn lock_manager(conn: &mut PgConnection, user: UserId, key: &'static str) -> AuthResult<()> {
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

/// Lock the actor and vault until the group write commits. A vault rotation or removal
/// of server access takes the same vault row lock.
async fn check_job(
    conn: &mut PgConnection,
    user: UserId,
    expected: &VaultStatus,
    key: &'static str,
) -> AuthResult<()> {
    lock_manager(conn, user, key).await?;
    let vault: Option<(String, i64)> =
        sqlx::query_as("SELECT kid, epoch FROM auth.vaults WHERE user_id = $1 FOR NO KEY UPDATE")
            .bind(user.as_uuid())
            .fetch_optional(&mut *conn)
            .await
            .map_err(internal(key))?;
    let (kid, epoch) = vault.ok_or(AuthError::VaultMissing)?;
    let server_slot: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth.vault_slots WHERE user_id = $1 AND kind = 'server')",
    )
    .bind(user.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .map_err(internal(key))?;
    if !server_slot {
        return Err(AuthError::VaultClosed);
    }
    if kid != expected.kid.as_str() || epoch != expected.epoch {
        return Err(AuthError::VaultConflict);
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    user_id: Uuid,
    revision: i64,
    kid: String,
    scheme: String,
    encryption: String,
    signing: String,
    sealed: String,
    trust: String,
    created_at: jiff_sqlx::Timestamp,
    updated_at: jiff_sqlx::Timestamp,
}

#[derive(sqlx::FromRow)]
struct PublicRow {
    user_id: Uuid,
    scheme: String,
    encryption: String,
    signing: String,
}

#[derive(sqlx::FromRow)]
struct MembershipRow {
    id: Uuid,
    kid: String,
    epoch: i64,
    manager: bool,
    accepted: bool,
}

#[derive(sqlx::FromRow)]
struct HeaderRow {
    epoch: i64,
    header: String,
    signature: String,
}

#[derive(sqlx::FromRow)]
struct PastRow {
    kid: String,
    next_kid: String,
    wrap: String,
}

fn decode(error: AuthError) -> AuthError {
    AuthError::internal("rsauth.sharing.decode.failed", error.to_string())
}

fn public(scheme: String, encryption: &str, signing: &str) -> AuthResult<PublicKey> {
    Ok(PublicKey {
        scheme,
        encryption: EncryptionKey::parse(encryption, "encryption").map_err(decode)?,
        signing: SigningKey::parse(signing, "signing").map_err(decode)?,
    })
}

impl TryFrom<KeyRow> for SharingKey {
    type Error = AuthError;

    fn try_from(row: KeyRow) -> AuthResult<Self> {
        Ok(Self {
            user_id: UserId::from(row.user_id),
            revision: row.revision,
            kid: Kid::parse(&row.kid, "kid").map_err(decode)?,
            public_key: public(row.scheme, &row.encryption, &row.signing)?,
            sealed: SealedIdentity::parse(&row.sealed, "sealed").map_err(decode)?,
            trust: SealedTrust::parse(&row.trust, "trust").map_err(decode)?,
            created_at: row.created_at.jiff(),
            updated_at: row.updated_at.jiff(),
        })
    }
}

impl TryFrom<MembershipRow> for Membership {
    type Error = AuthError;

    fn try_from(row: MembershipRow) -> AuthResult<Self> {
        Ok(Self {
            group: GroupId::from(row.id),
            kid: Kid::parse(&row.kid, "kid").map_err(decode)?,
            epoch: row.epoch,
            manager: row.manager,
            accepted: row.accepted,
        })
    }
}

impl TryFrom<HeaderRow> for SignedHeader {
    type Error = AuthError;

    fn try_from(row: HeaderRow) -> AuthResult<Self> {
        Ok(Self {
            header: row.header,
            signature: Signature::parse(&row.signature, "signature").map_err(decode)?,
        })
    }
}

impl TryFrom<PastRow> for PastKey {
    type Error = AuthError;

    fn try_from(row: PastRow) -> AuthResult<Self> {
        Ok(Self {
            kid: Kid::parse(&row.kid, "kid").map_err(decode)?,
            next_kid: Kid::parse(&row.next_kid, "next_kid").map_err(decode)?,
            wrap: RetiredWrap::parse(&row.wrap, "wrap").map_err(decode)?,
        })
    }
}

/// The group with its members and its headers from `from` on (always with the last one), read on
/// the transaction of `conn`.
async fn read(
    conn: &mut PgConnection,
    id: GroupId,
    from: i64,
    key: &'static str,
) -> AuthResult<Option<(Group, Vec<SignedHeader>)>> {
    let found: Option<(String, i64)> =
        sqlx::query_as("SELECT kid, epoch FROM auth.sharing_groups WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(&mut *conn)
            .await
            .map_err(internal(key))?;
    let Some((kid, epoch)) = found else {
        return Ok(None);
    };
    let members: Vec<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT user_id, manager, accepted FROM auth.sharing_members WHERE group_id = $1 ORDER BY user_id",
    )
    .bind(id.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    let rows: Vec<HeaderRow> = sqlx::query_as(
        "SELECT epoch, header, signature FROM auth.sharing_headers \
         WHERE group_id = $1 AND epoch >= $2 ORDER BY epoch",
    )
    .bind(id.as_uuid())
    .bind(from.min(epoch))
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    let mut headers = Vec::with_capacity(rows.len());
    let mut last = None;
    for row in rows {
        let asked = row.epoch >= from;
        let header = SignedHeader::try_from(row)?;
        last = Some(header.clone());
        if asked {
            headers.push(header);
        }
    }
    let header = last.ok_or_else(|| AuthError::internal(key, "the group has no header"))?;
    let group = Group {
        id,
        epoch,
        kid: Kid::parse(&kid, "kid").map_err(decode)?,
        header,
        members: members
            .into_iter()
            .map(|(user, manager, accepted)| GroupMember {
                user_id: UserId::from(user),
                manager,
                accepted,
            })
            .collect(),
    };
    Ok(Some((group, headers)))
}

/// Stores the header of `update`, and the key it replaces, on `conn`.
async fn insert_header(
    conn: &mut PgConnection,
    update: &GroupUpdate,
    position: i64,
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(
        "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, signature) \
         VALUES ($1, $2, $6, $3, $4, $5)",
    )
    .bind(update.at.sql())
    .bind(update.epoch)
    .bind(update.id.as_uuid())
    .bind(&update.header.header)
    .bind(update.header.signature.as_str())
    .bind(position)
    .execute(&mut *conn)
    .await
    .map_err(internal(key))?;
    if let Some(past) = &update.past {
        sqlx::query(
            "INSERT INTO auth.sharing_past_keys \
             (retired_at, position, group_id, kid, next_kid, wrap) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(update.at.sql())
        .bind(position)
        .bind(update.id.as_uuid())
        .bind(past.kid.as_str())
        .bind(past.next_kid.as_str())
        .bind(past.wrap.as_str())
        .execute(&mut *conn)
        .await
        .map_err(internal(key))?;
    }
    Ok(())
}

/// Applies the members of `update` on `conn`; `false` when one is not inside or outside the
/// group as it says, or has no sharing key.
async fn write_members(
    conn: &mut PgConnection,
    update: &GroupUpdate,
    position: i64,
    key: &'static str,
) -> AuthResult<bool> {
    for (member, change) in &update.members {
        if matches!(change, Update::Add(_)) {
            let left: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM auth.sharing_departures \
                 WHERE group_id = $1 AND user_id = $2)",
            )
            .bind(update.id.as_uuid())
            .bind(member.user_id.as_uuid())
            .fetch_one(&mut *conn)
            .await
            .map_err(internal(key))?;
            if left {
                return Err(AuthError::validation("header", AuthError::LEFT_GROUP));
            }
        }
        let (query, sealed) = match change {
            Update::Add(sealed) => (
                "INSERT INTO auth.sharing_members \
                 (joined_at, joined_epoch, position, group_id, user_id, manager, accepted, sealed) \
                 VALUES ($5, $6, $8, $1, $2, $3, $7, $4) ON CONFLICT (group_id, user_id) DO NOTHING",
                Some(sealed.as_str()),
            ),
            Update::Renew(sealed) => (
                "UPDATE auth.sharing_members SET manager = $3, sealed = $4 \
                 WHERE group_id = $1 AND user_id = $2",
                Some(sealed.as_str()),
            ),
            Update::Keep => (
                "UPDATE auth.sharing_members SET manager = $3 WHERE group_id = $1 AND user_id = $2",
                None,
            ),
        };
        let mut query = sqlx::query(query)
            .bind(update.id.as_uuid())
            .bind(member.user_id.as_uuid())
            .bind(member.manager);
        if let Some(sealed) = sealed {
            query = query.bind(sealed);
        }
        if matches!(change, Update::Add(_)) {
            query = query
                .bind(update.at.sql())
                .bind(update.epoch)
                .bind(member.accepted)
                .bind(position);
        }
        let written = match query.execute(&mut *conn).await {
            Err(error) if orphaned(&error) => return Ok(false),
            written => written.map_err(internal(key))?.rows_affected(),
        };
        if written == 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

#[async_trait]
impl SharingRepository for SqlxSharingRepository {
    async fn page(&self, user: UserId, since: Since, limit: i64) -> AuthResult<Option<GroupPage>> {
        if limit <= 0 {
            return Err(AuthError::validation("limit", "Must be greater than zero."));
        }
        pages::read(&self.pool, user, since, limit).await
    }

    async fn find(&self, user: UserId) -> AuthResult<Option<SharingKey>> {
        let row: Option<KeyRow> = sqlx::query_as(
            "SELECT user_id, revision, kid, scheme, encryption, signing, sealed, trust, \
             created_at, updated_at FROM auth.sharing_keys WHERE user_id = $1",
        )
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.sharing.find.failed"))?;
        row.map(SharingKey::try_from).transpose()
    }

    async fn save(&self, key: &SharingKey) -> AuthResult<bool> {
        const LOG: &str = "rsauth.sharing.save.failed";
        let mut tx = self.pool.begin().await.map_err(internal(LOG))?;
        write(&mut tx, LOG).await?;
        let user = key.user_id.as_uuid();
        let Some(stored) = lock_account(&mut tx, user, LOG).await? else {
            return Ok(false);
        };
        let changed = key_changed(&stored, &key.public_key);
        if changed {
            let ids = groups_of(&mut tx, user, LOG).await?;
            lock_groups(&mut tx, &ids, LOG).await?;
        }
        let saved = sqlx::query(
            "UPDATE auth.sharing_keys AS stored SET updated_at = $2, revision = $3, kid = $5, \
             scheme = $6, encryption = $7, signing = $8, sealed = $9, trust = $10 \
             FROM auth.vaults AS vault WHERE stored.user_id = $4 AND stored.revision = $3 - 1 \
             AND stored.created_at = $1 AND vault.user_id = stored.user_id AND vault.kid = $5",
        )
        .bind(key.created_at.sql())
        .bind(key.updated_at.sql())
        .bind(key.revision)
        .bind(user)
        .bind(key.kid.as_str())
        .bind(&key.public_key.scheme)
        .bind(key.public_key.encryption.as_str())
        .bind(key.public_key.signing.as_str())
        .bind(key.sealed.as_str())
        .bind(key.trust.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(LOG))?
        .rows_affected();
        if saved == 0 {
            return Ok(false);
        }
        if changed {
            let position = tick(&mut tx, LOG).await?;
            stamp(&mut tx, position, user, LOG).await?;
        }
        tx.commit().await.map_err(internal(LOG))?;
        Ok(true)
    }

    async fn public_keys(&self, users: &[UserId]) -> AuthResult<Vec<(UserId, PublicKey)>> {
        let users: Vec<Uuid> = users.iter().map(UserId::as_uuid).collect();
        let rows: Vec<PublicRow> = sqlx::query_as(
            "SELECT keys.user_id, keys.scheme, keys.encryption, keys.signing \
             FROM auth.sharing_keys AS keys JOIN auth.users AS users ON users.id = keys.user_id \
             WHERE keys.user_id = ANY($1) AND users.disabled_at IS NULL \
             AND users.pending_since IS NULL ORDER BY keys.user_id",
        )
        .bind(users)
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.sharing.public-keys.failed"))?;
        rows.into_iter()
            .map(|row| {
                let key = public(row.scheme, &row.encryption, &row.signing)?;
                Ok((UserId::from(row.user_id), key))
            })
            .collect()
    }

    async fn memberships(&self, user: UserId) -> AuthResult<Vec<Membership>> {
        let rows: Vec<MembershipRow> = sqlx::query_as(
            "SELECT groups.id, groups.kid, groups.epoch, members.manager, members.accepted \
             FROM auth.sharing_members AS members \
             JOIN auth.sharing_groups AS groups ON groups.id = members.group_id \
             WHERE members.user_id = $1 ORDER BY groups.id",
        )
        .bind(user.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.sharing.memberships.failed"))?;
        rows.into_iter().map(Membership::try_from).collect()
    }

    async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>> {
        let row: Option<MembershipRow> = sqlx::query_as(
            "SELECT groups.id, groups.kid, groups.epoch, members.manager, members.accepted \
             FROM auth.sharing_members AS members \
             JOIN auth.sharing_groups AS groups ON groups.id = members.group_id \
             WHERE members.group_id = $1 AND members.user_id = $2",
        )
        .bind(group.as_uuid())
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.sharing.membership.failed"))?;
        row.map(Membership::try_from).transpose()
    }

    async fn group(&self, id: GroupId) -> AuthResult<Option<Group>> {
        let key = "rsauth.sharing.group.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        let found = read(&mut tx, id, i64::MAX, key).await?;
        tx.commit().await.map_err(internal(key))?;
        Ok(found.map(|(group, _)| group))
    }

    async fn view(
        &self,
        id: GroupId,
        user: UserId,
        from: Option<i64>,
    ) -> AuthResult<Option<GroupView>> {
        let key = "rsauth.sharing.view.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        let member: Option<(i64, String)> = sqlx::query_as(
            "SELECT joined_epoch, sealed FROM auth.sharing_members \
             WHERE group_id = $1 AND user_id = $2",
        )
        .bind(id.as_uuid())
        .bind(user.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(key))?;
        let Some((joined, sealed)) = member else {
            return Ok(None);
        };
        let Some((group, headers)) = read(&mut tx, id, from.unwrap_or(joined), key).await? else {
            return Ok(None);
        };
        let past: Vec<PastRow> = sqlx::query_as(
            "SELECT kid, next_kid, wrap FROM auth.sharing_past_keys \
             WHERE group_id = $1 ORDER BY position",
        )
        .bind(id.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(key))?;
        let open_to_server: Vec<Uuid> = sqlx::query_scalar(
            "SELECT members.user_id FROM auth.sharing_members AS members \
             JOIN auth.vault_slots AS slots ON slots.user_id = members.user_id \
             WHERE members.group_id = $1 AND slots.kind = 'server' ORDER BY members.user_id",
        )
        .bind(id.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(key))?;
        tx.commit().await.map_err(internal(key))?;
        Ok(Some(GroupView {
            group,
            open_to_server: open_to_server.into_iter().map(UserId::from).collect(),
            headers,
            grant: SealedGrant::parse(&sealed, "sealed").map_err(decode)?,
            past: past
                .into_iter()
                .map(PastKey::try_from)
                .collect::<AuthResult<_>>()?,
        }))
    }

    async fn create_group(&self, group: &GroupUpdate) -> AuthResult<bool> {
        self.insert_group(group, None).await
    }

    async fn create_managed_group(&self, group: &GroupUpdate, manager: UserId) -> AuthResult<bool> {
        self.insert_group(group, Some((manager, None))).await
    }

    async fn change_group(&self, update: &GroupUpdate) -> AuthResult<bool> {
        self.update_group(update, None).await
    }

    async fn create_job_group(
        &self,
        group: &GroupUpdate,
        user: UserId,
        vault: &VaultStatus,
    ) -> AuthResult<bool> {
        self.insert_group(group, Some((user, Some(vault)))).await
    }

    async fn change_job_group(
        &self,
        group: &GroupUpdate,
        user: UserId,
        vault: &VaultStatus,
    ) -> AuthResult<bool> {
        self.update_group(group, Some((user, vault))).await
    }

    async fn accept(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let key = "rsauth.sharing.accept.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        write(&mut tx, key).await?;
        let group = group.as_uuid();
        let user = user.as_uuid();
        lock_groups(&mut tx, &[group], key).await?;
        let accepted: Option<bool> = sqlx::query_scalar(
            "SELECT accepted FROM auth.sharing_members WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group)
        .bind(user)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(key))?;
        match accepted {
            None => return Ok(false),
            Some(true) => return Ok(true),
            Some(false) => (),
        }
        let position = tick(&mut tx, key).await?;
        sqlx::query(
            "UPDATE auth.sharing_members SET accepted = true, position = $3 WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group)
        .bind(user)
        .bind(position)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        mark_position(&mut tx, group, position, key).await?;
        sqlx::query(
            "DELETE FROM auth.sharing_gone WHERE user_id = $2
             AND group_id IN (SELECT id FROM auth.sharing_groups WHERE parent_id = $1)",
        )
        .bind(group)
        .bind(user)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn rejoin(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let forgotten =
            sqlx::query("DELETE FROM auth.sharing_departures WHERE group_id = $1 AND user_id = $2")
                .bind(group.as_uuid())
                .bind(user.as_uuid())
                .execute(&self.pool)
                .await
                .map_err(internal("rsauth.sharing.rejoin.failed"))?
                .rows_affected();
        Ok(forgotten > 0)
    }

    async fn leave(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let key = "rsauth.sharing.leave.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        write(&mut tx, key).await?;
        let group = group.as_uuid();
        let user = user.as_uuid();
        let locked = lock_groups(&mut tx, &[group], key).await?;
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
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(key))?;
        let Some((manager, accepted, standalone, successor)) = state else {
            return Ok(false);
        };
        if standalone && manager && accepted && !successor {
            return Err(AuthError::LastManager);
        }
        let position = tick(&mut tx, key).await?;
        sqlx::query(
            "INSERT INTO auth.sharing_gone (position, user_id, group_id)
             SELECT $3, $2, g.id FROM auth.sharing_groups AS g
             WHERE g.id = $1 OR (g.parent_id = $1 AND EXISTS (
                 SELECT 1 FROM auth.sharing_members AS m WHERE m.group_id = $1 AND m.user_id = $2 AND m.accepted))
             ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
        )
        .bind(group)
        .bind(user)
        .bind(position)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        sqlx::query("DELETE FROM auth.sharing_members WHERE group_id = $1 AND user_id = $2")
            .bind(group)
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        sqlx::query(
            "INSERT INTO auth.sharing_departures (left_at, group_id, user_id)
             VALUES (now(), $1, $2) ON CONFLICT (group_id, user_id) DO NOTHING",
        )
        .bind(group)
        .bind(user)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        mark_position(&mut tx, group, position, key).await?;
        sqlx::query(
            "DELETE FROM auth.sharing_gone AS gone USING (
                SELECT group_id, user_id FROM auth.sharing_members WHERE group_id = ANY($1)
                UNION
                SELECT g.id, m.user_id FROM auth.sharing_groups AS g
                JOIN auth.sharing_members AS m ON m.group_id = g.parent_id AND m.accepted
                WHERE g.id = ANY($1)
             ) AS sees
             WHERE gone.user_id = $2 AND gone.user_id = sees.user_id AND gone.group_id = sees.group_id",
        )
        .bind(&locked)
        .bind(user)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        sqlx::query(
            "DELETE FROM auth.sharing_groups AS g WHERE g.id = ANY($1) AND g.epoch > 0 AND NOT EXISTS (
                 SELECT 1 FROM auth.sharing_members AS m WHERE m.group_id = g.id OR m.group_id = g.parent_id)",
        )
        .bind(&locked)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn delete_group(&self, id: GroupId) -> AuthResult<bool> {
        let key = "rsauth.sharing.delete.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        write(&mut tx, key).await?;
        let id = id.as_uuid();
        let locked = lock_groups(&mut tx, &[id], key).await?;
        if !locked.contains(&id) {
            return Ok(false);
        }
        if locked.len() > 1 {
            return Err(AuthError::SharingConflict);
        }
        let position = tick(&mut tx, key).await?;
        sqlx::query(
            "INSERT INTO auth.sharing_gone (position, user_id, group_id)
             SELECT $2, user_id, $1 FROM auth.sharing_members WHERE group_id = $1
             ON CONFLICT (user_id, group_id) DO UPDATE SET position = EXCLUDED.position",
        )
        .bind(id)
        .bind(position)
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?;
        sqlx::query("DELETE FROM auth.sharing_groups WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }
}

async fn mark_position(
    conn: &mut PgConnection,
    group: Uuid,
    position: i64,
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query("UPDATE auth.sharing_groups SET position = $2 WHERE id = $1")
        .bind(group)
        .bind(position)
        .execute(conn)
        .await
        .map_err(internal(key))?;
    Ok(())
}
