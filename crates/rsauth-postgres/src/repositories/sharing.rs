//! `SqlxSharingRepository`: sharing keys in `auth.sharing_keys`, and groups in
//! `auth.sharing_groups` with their headers, members, departures, and past keys (ADR-024).

mod pages;

use async_trait::async_trait;
use rsauth_core::{
    AuthError, AuthResult, Changed, EncryptionKey, Fingerprint, GroupChanges, GroupId, GroupItem,
    GroupPage, Kid, MANAGERS_PAGE, Membership, PastKey, PersonKey, PublicKey, RetiredWrap,
    SealedIdentity, SealedTrust, SharingKey, SharingRepository, Signature, SignedHeader,
    SigningKey, Since, UserId,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories::groups::{
    groups_of, key_changed, lock_account, lock_groups, save_group_changes, stamp, tick,
    transaction, write,
};
use crate::repositories::shared::{FromSql, ToSql};
use crate::repositories::shared::{internal, retry_auth, retryable};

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

#[derive(sqlx::FromRow)]
struct KeyRow {
    user_id: Uuid,
    revision: i64,
    kid: String,
    scheme: String,
    encryption: String,
    signing: String,
    fingerprint: String,
    sealed: String,
    trust: String,
    vouch: Option<String>,
    created_at: jiff_sqlx::Timestamp,
    updated_at: jiff_sqlx::Timestamp,
}

#[derive(sqlx::FromRow)]
struct PublicRow {
    user_id: Uuid,
    scheme: String,
    encryption: String,
    signing: String,
    vouch: Option<String>,
}

#[derive(sqlx::FromRow)]
struct HeaderRow {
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

fn vouch(text: Option<String>) -> AuthResult<Option<Signature>> {
    text.map(|vouch| Signature::parse(&vouch, "vouch"))
        .transpose()
        .map_err(decode)
}

impl TryFrom<KeyRow> for SharingKey {
    type Error = AuthError;

    fn try_from(row: KeyRow) -> AuthResult<Self> {
        Ok(Self {
            user_id: UserId::from(row.user_id),
            revision: row.revision,
            kid: Kid::parse(&row.kid, "kid").map_err(decode)?,
            public_key: public(row.scheme, &row.encryption, &row.signing)?,
            fingerprint: Fingerprint::parse(&row.fingerprint, "fingerprint").map_err(decode)?,
            vouch: vouch(row.vouch)?,
            sealed: SealedIdentity::parse(&row.sealed, "sealed").map_err(decode)?,
            trust: SealedTrust::parse(&row.trust, "trust").map_err(decode)?,
            created_at: row.created_at.jiff(),
            updated_at: row.updated_at.jiff(),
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

/// The group and its current header and memberships from one snapshot.
#[async_trait]
impl SharingRepository for SqlxSharingRepository {
    async fn change_groups(&self, changes: &GroupChanges) -> AuthResult<Changed> {
        save_group_changes(&self.pool, changes).await
    }

    async fn page(
        &self,
        user: UserId,
        since: Since,
        limit: usize,
    ) -> AuthResult<Option<GroupPage>> {
        if limit == 0 {
            return Err(AuthError::validation("limit", "Must be greater than zero."));
        }
        pages::read(&self.pool, user, since, limit).await
    }

    async fn due(
        &self,
        since: i64,
        after: Option<UserId>,
        except: &[UserId],
    ) -> AuthResult<(i64, Vec<UserId>)> {
        const FAILED: &str = "rsauth.sharing.due.failed";
        // Sample before selecting managers so concurrent writes remain visible on the next scan.
        let position = sqlx::query_scalar("SELECT position FROM auth.sharing_clock")
            .fetch_one(&self.pool)
            .await
            .map_err(internal(FAILED))?;
        let managers: Vec<Uuid> = sqlx::query_scalar(
            "WITH RECURSIVE changed AS (
                 SELECT id FROM auth.sharing_groups WHERE position > $1
             ), candidates AS (
                 SELECT id FROM changed
                 UNION
                 SELECT child.id FROM candidates
                     JOIN auth.sharing_groups AS child ON child.parent_id = candidates.id
             ), due AS (
                 SELECT DISTINCT COALESCE(parent.parent_id, g.parent_id, g.id) AS id
                 FROM candidates
                 JOIN auth.sharing_groups AS g ON g.id = candidates.id
                 LEFT JOIN auth.sharing_groups AS parent ON parent.id = g.parent_id
                 JOIN auth.sharing_headers AS h ON h.group_id = g.id AND h.epoch = g.epoch
                 -- Reads objects only: one other element would fail the scan for every account.
                 CROSS JOIN LATERAL jsonb_to_recordset(jsonb_path_query_array(
                         h.header::jsonb, '$.members[*] ? (@.type() == \"object\")'))
                     AS listed (account uuid, signing text, inherited boolean)
                 LEFT JOIN auth.sharing_members AS seat
                     ON seat.group_id = g.id AND seat.user_id = listed.account
                 LEFT JOIN auth.sharing_keys AS key ON key.user_id = listed.account
                 WHERE NOT COALESCE(listed.inherited, false)
                     AND (seat.user_id IS NULL OR key.signing <> listed.signing)
             ), chosen AS (
                 SELECT DISTINCT ON (due.id) boss.user_id FROM due
                 JOIN auth.sharing_members AS boss
                     ON boss.group_id = due.id AND boss.manager AND boss.accepted
                 JOIN auth.vault_slots AS slot ON slot.user_id = boss.user_id AND slot.kind = 'server'
                 JOIN auth.users AS users ON users.id = boss.user_id
                     AND users.pending_since IS NULL
                 WHERE boss.user_id <> ALL($4)
                 ORDER BY due.id, users.disabled_at IS NOT NULL, boss.user_id
             )
             SELECT DISTINCT user_id FROM chosen WHERE $2::uuid IS NULL OR user_id > $2
             ORDER BY user_id LIMIT $3",
        )
        .bind(since)
        .bind(after.map(|user| user.as_uuid()))
        .bind(i64::from(MANAGERS_PAGE))
        .bind(except.iter().map(UserId::as_uuid).collect::<Vec<_>>())
        .fetch_all(&self.pool)
        .await
        .map_err(internal(FAILED))?;
        Ok((position, managers.into_iter().map(UserId::from).collect()))
    }

    async fn find(&self, user: UserId) -> AuthResult<Option<SharingKey>> {
        let row: Option<KeyRow> = sqlx::query_as(
            "SELECT user_id, revision, kid, scheme, encryption, signing, fingerprint, sealed, \
             trust, vouch, created_at, updated_at FROM auth.sharing_keys WHERE user_id = $1",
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
             scheme = $6, encryption = $7, signing = $8, sealed = $9, trust = $10, vouch = $11, \
             fingerprint = $12 \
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
        .bind(key.vouch.as_ref().map(Signature::as_str))
        .bind(key.fingerprint.as_str())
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

    async fn public_keys(&self, users: &[UserId]) -> AuthResult<Vec<PersonKey>> {
        let users: Vec<Uuid> = users.iter().map(UserId::as_uuid).collect();
        let rows: Vec<PublicRow> = sqlx::query_as(
            "SELECT keys.user_id, keys.scheme, keys.encryption, keys.signing, keys.vouch \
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
                Ok(PersonKey {
                    account: UserId::from(row.user_id),
                    public_key: public(row.scheme, &row.encryption, &row.signing)?,
                    vouch: vouch(row.vouch)?,
                })
            })
            .collect()
    }

    async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(retryable("rsauth.sharing.memberships.failed"))?;
        Ok(transaction::membership_rows(&mut conn, user, &[group])
            .await?
            .pop())
    }

    async fn view(
        &self,
        id: GroupId,
        user: UserId,
        from: Option<i64>,
        past: Option<i64>,
    ) -> AuthResult<Option<GroupItem>> {
        pages::view(&self.pool, id, user, from, past).await
    }

    async fn accept(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let key = "rsauth.sharing.accept.failed";
        let mut tx = self.pool.begin().await.map_err(retryable(key))?;
        write(&mut tx, key).await.map_err(retry_auth)?;
        let changed = transaction::accept(&mut tx, group, user).await?;
        tx.commit().await.map_err(retryable(key))?;
        Ok(changed)
    }

    async fn rejoin(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let key = "rsauth.sharing.rejoin.failed";
        let mut tx = self.pool.begin().await.map_err(retryable(key))?;
        write(&mut tx, key).await.map_err(retry_auth)?;
        let changed = transaction::rejoin(&mut tx, group, user).await?;
        tx.commit().await.map_err(retryable(key))?;
        Ok(changed)
    }

    async fn leave(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let key = "rsauth.sharing.leave.failed";
        let mut tx = self.pool.begin().await.map_err(retryable(key))?;
        write(&mut tx, key).await.map_err(retry_auth)?;
        let changed = transaction::leave(&mut tx, group, user).await?;
        tx.commit().await.map_err(retryable(key))?;
        Ok(changed)
    }

    async fn decline_all(&self, user: UserId) -> AuthResult<usize> {
        let key = "rsauth.sharing.decline.failed";
        let mut tx = self.pool.begin().await.map_err(retryable(key))?;
        write(&mut tx, key).await.map_err(retry_auth)?;
        let declined = transaction::decline_all(&mut tx, user).await?;
        tx.commit().await.map_err(retryable(key))?;
        Ok(declined)
    }

    async fn remove(&self, groups: &[GroupId]) -> AuthResult<usize> {
        let key = "rsauth.sharing.remove.failed";
        let mut tx = self.pool.begin().await.map_err(retryable(key))?;
        write(&mut tx, key).await.map_err(retry_auth)?;
        let removed = transaction::remove(&mut tx, groups).await?;
        tx.commit().await.map_err(retryable(key))?;
        Ok(removed)
    }
}
