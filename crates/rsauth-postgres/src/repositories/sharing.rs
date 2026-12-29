//! `SqlxSharingRepository`: sharing keys in `auth.sharing_keys`, and groups in
//! `auth.sharing_groups` with their headers, members, departures, and past keys (ADR-024).

use async_trait::async_trait;
use rsauth_core::{
    AuthError, AuthResult, EncryptionKey, Group, GroupId, GroupMember, GroupUpdate, GroupView, Kid,
    MAX_GROUPS, Membership, PastKey, PublicKey, RetiredWrap, SealedGrant, SealedIdentity,
    SealedTrust, SharingKey, SharingRepository, Signature, SignedHeader, SigningKey, Update,
    UserId, VaultStatus,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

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
        if manager.is_some() {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *tx)
                .await
                .map_err(internal(key))?;
        }
        let created = sqlx::query(
            "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, id, kid) \
             VALUES ($1, $1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
        )
        .bind(group.at.sql())
        .bind(group.epoch)
        .bind(group.id.as_uuid())
        .bind(group.kid.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if created == 0 {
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
        if !write_members(&mut tx, group, key).await? {
            return Ok(false);
        }
        insert_header(&mut tx, group, key).await?;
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
        if job.is_some() {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *tx)
                .await
                .map_err(internal(key))?;
        }
        // The guarded update locks the group, so concurrent changes run one after the other and
        // the later one sees the moved epoch.
        let updated = sqlx::query(
            "UPDATE auth.sharing_groups SET epoch = $2, kid = $3, updated_at = $4 \
             WHERE id = $1 AND epoch = $2 - 1 AND NOT EXISTS \
             (SELECT 1 FROM auth.sharing_past_keys WHERE group_id = $1 AND kid = $3)",
        )
        .bind(update.id.as_uuid())
        .bind(update.epoch)
        .bind(update.kid.as_str())
        .bind(update.at.sql())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if updated == 0 {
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
        let members: Vec<Uuid> = update
            .members
            .iter()
            .map(|(member, _)| member.user_id.as_uuid())
            .collect();
        sqlx::query("DELETE FROM auth.sharing_members WHERE group_id = $1 AND user_id <> ALL($2)")
            .bind(update.id.as_uuid())
            .bind(members)
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        if !write_members(&mut tx, update, key).await? {
            return Ok(false);
        }
        insert_header(&mut tx, update, key).await?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }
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
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(
        "INSERT INTO auth.sharing_headers (created_at, epoch, group_id, header, signature) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(update.at.sql())
    .bind(update.epoch)
    .bind(update.id.as_uuid())
    .bind(&update.header.header)
    .bind(update.header.signature.as_str())
    .execute(&mut *conn)
    .await
    .map_err(internal(key))?;
    if let Some(past) = &update.past {
        sqlx::query(
            "INSERT INTO auth.sharing_past_keys \
             (retired_at, epoch, group_id, kid, next_kid, wrap) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(update.at.sql())
        .bind(update.epoch)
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
                 (joined_at, joined_epoch, group_id, user_id, manager, accepted, sealed) \
                 VALUES ($5, $6, $1, $2, $3, $7, $4) ON CONFLICT (group_id, user_id) DO NOTHING",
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
                .bind(member.accepted);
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
        // The vault's key is read too, so a sharing key is never stored under a data key that a
        // rotation replaced before it. The rotation writes this row, so one waits for the other.
        let saved = sqlx::query(
            "UPDATE auth.sharing_keys AS stored SET updated_at = $2, revision = $3, kid = $5, \
             scheme = $6, encryption = $7, signing = $8, sealed = $9, trust = $10 \
             FROM auth.vaults AS vault WHERE stored.user_id = $4 AND stored.revision = $3 - 1 \
             AND stored.created_at = $1 AND vault.user_id = stored.user_id AND vault.kid = $5",
        )
        .bind(key.created_at.sql())
        .bind(key.updated_at.sql())
        .bind(key.revision)
        .bind(key.user_id.as_uuid())
        .bind(key.kid.as_str())
        .bind(&key.public_key.scheme)
        .bind(key.public_key.encryption.as_str())
        .bind(key.public_key.signing.as_str())
        .bind(key.sealed.as_str())
        .bind(key.trust.as_str())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.sharing.save.failed"))?
        .rows_affected();
        Ok(saved > 0)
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
             WHERE group_id = $1 ORDER BY epoch",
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
        let accepted = sqlx::query(
            "UPDATE auth.sharing_members SET accepted = true WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group.as_uuid())
        .bind(user.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.sharing.accept.failed"))?
        .rows_affected();
        Ok(accepted > 0)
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
        // The lock on the group keeps two managers from leaving at once.
        sqlx::query("SELECT 1 FROM auth.sharing_groups WHERE id = $1 FOR UPDATE")
            .bind(group.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        let members: Vec<(Uuid, bool, bool)> = sqlx::query_as(
            "SELECT user_id, manager, accepted FROM auth.sharing_members WHERE group_id = $1",
        )
        .bind(group.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(key))?;
        let user = user.as_uuid();
        let Some(&(_, manager, accepted)) = members.iter().find(|(id, ..)| *id == user) else {
            return Ok(false);
        };
        if members.len() == 1 {
            sqlx::query("DELETE FROM auth.sharing_groups WHERE id = $1")
                .bind(group.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(key))?;
        } else {
            let managed = members
                .iter()
                .any(|&(id, manager, accepted)| id != user && manager && accepted);
            if manager && accepted && !managed {
                return Err(AuthError::LastManager);
            }
            sqlx::query("DELETE FROM auth.sharing_members WHERE group_id = $1 AND user_id = $2")
                .bind(group.as_uuid())
                .bind(user)
                .execute(&mut *tx)
                .await
                .map_err(internal(key))?;
            sqlx::query(
                "INSERT INTO auth.sharing_departures (left_at, group_id, user_id) \
                 VALUES (now(), $1, $2) ON CONFLICT (group_id, user_id) DO NOTHING",
            )
            .bind(group.as_uuid())
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        }
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn delete_group(&self, id: GroupId) -> AuthResult<bool> {
        let deleted = sqlx::query("DELETE FROM auth.sharing_groups WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.sharing.delete.failed"))?
            .rows_affected();
        Ok(deleted > 0)
    }
}
