//! `SqlxVaultRepository`: end-to-end encryption vaults in `auth.vaults` and their slots in
//! `auth.vault_slots`, the server's copies of their keys in `auth.vault_server_keys`, and the keys
//! they no longer use in `auth.vault_retired_keys`.
//!
//! Stored values are read strictly: a slot of a kind this release does not know fails with
//! `rsauth.vaults.decode.failed` instead of being skipped, since a later save replaces the whole
//! slot set and would delete it.

mod transfer;

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AuthError, AuthResult, CredentialId, KdfParams, KeySlot, Kid, Label, PrfSalt,
    RETIRED_KEYS_PAGE, Replaced, RetiredKey, RetiredSummary, RetiredWrap, RpId, STARTED_OVER_PAGE,
    Salt, Seal, ServerCopy, SharingKey, Signature, SlotId, SlotKind, StartedOver, StoredVault,
    Successor, UserId, Vault, VaultRepository, VaultScheme, VaultStatus, VaultTransferOp,
    VaultTransferReply, VaultTransferSession, Verifier, Wrap,
};
use sqlx::{PgConnection, PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::repositories::groups::{
    delete_unreachable, groups_of, key_changed, lock_account, lock_groups, member_groups, stamp,
    stamp_groups, tell_gone, tick, write,
};
use crate::repositories::shared::{FromSql, ToSql};
use crate::repositories::shared::{internal, lock_active_account, orphaned, refer};

pub(super) async fn lock_vault(
    conn: &mut PgConnection,
    user: UserId,
    key: &'static str,
) -> AuthResult<Option<StoredVault>> {
    let row: Option<(String, i64, String)> =
        sqlx::query_as("SELECT kid, epoch, verifier FROM auth.vaults WHERE user_id = $1 FOR SHARE")
            .bind(user.as_uuid())
            .fetch_optional(&mut *conn)
            .await
            .map_err(internal(key))?;
    let Some((kid, epoch, verifier)) = row else {
        return Ok(None);
    };
    let server = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth.vault_slots WHERE user_id = $1 AND kind = 'server')",
    )
    .bind(user.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .map_err(internal(key))?;
    Ok(Some(StoredVault {
        kid: Kid::parse(&kid, "kid").map_err(decode)?,
        epoch,
        verifier: Verifier::parse(&verifier, "verifier").map_err(decode)?,
        server,
    }))
}

/// Rechecks a vault job and returns its current key lineage on the caller's transaction.
pub async fn check_vault_job(
    tx: &mut Transaction<'_, Postgres>,
    user: UserId,
    expected: &VaultStatus,
) -> AuthResult<Vec<RetiredKey>> {
    const FAILED: &str = "rsauth.vaults.check-job.failed";
    lock_active_account(tx, user, FAILED).await?;
    let vault = lock_vault(tx, user, FAILED)
        .await?
        .ok_or(AuthError::VaultMissing)?;
    if !vault.server {
        return Err(AuthError::VaultClosed);
    }
    if vault.kid != expected.kid || vault.epoch != expected.epoch {
        return Err(AuthError::VaultConflict);
    }

    let rows = retired_rows(&mut **tx, user, expected.epoch).await?;
    let mut successor = expected.kid.to_string();
    let mut epoch = expected.epoch;
    let mut lineage = Vec::new();
    for row in rows.into_iter().rev() {
        if row.epoch < epoch && row.next_kid.as_deref() == Some(successor.as_str()) {
            successor.clone_from(&row.kid);
            epoch = row.epoch;
            lineage.push(RetiredKey::try_from(row)?);
        }
    }
    Ok(lineage)
}

async fn reseal_groups(
    conn: &mut PgConnection,
    vault: &Vault,
    replaced: Replaced<'_>,
    key: &'static str,
) -> AuthResult<()> {
    let user = vault.user_id.as_uuid();
    let stored: Vec<(Uuid, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, kid, parent_id FROM auth.sharing_groups WHERE owner_id = $1 ORDER BY id",
    )
    .bind(user)
    .fetch_all(&mut *conn)
    .await
    .map_err(internal(key))?;
    let mut own: Vec<_> = replaced.own.iter().collect();
    own.sort_unstable_by_key(|(id, _)| id.as_uuid());
    if stored.len() != own.len()
        || stored
            .iter()
            .zip(&own)
            .any(|((id, kid, parent), (next_id, slot))| {
                *id != next_id.as_uuid()
                    || kid != slot.kid.as_str()
                    || *parent != slot.parent.map(|id| id.as_uuid())
            })
    {
        return Err(AuthError::SharingConflict);
    }
    if own.is_empty() {
        return Ok(());
    }
    let ids: Vec<_> = own.iter().map(|(id, _)| id.as_uuid()).collect();
    let slots: Vec<_> = own.iter().map(|(_, slot)| slot.sealed.as_str()).collect();
    sqlx::query(
        "UPDATE auth.sharing_groups AS g SET updated_at = $4, own = replacement.own
         FROM unnest($2::uuid[], $3::text[]) AS replacement (id, own)
         WHERE g.id = replacement.id AND g.owner_id = $1",
    )
    .bind(user)
    .bind(ids)
    .bind(slots)
    .bind(vault.updated_at.sql())
    .execute(conn)
    .await
    .map_err(internal(key))?;
    Ok(())
}

/// [`VaultRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxVaultRepository {
    pool: PgPool,
}

impl SqlxVaultRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct VaultRow {
    user_id: Uuid,
    scheme: String,
    kid: String,
    epoch: i64,
    verifier: String,
    seal: String,
    created_at: jiff_sqlx::Timestamp,
    updated_at: jiff_sqlx::Timestamp,
}

#[derive(sqlx::FromRow)]
struct SlotRow {
    id: Uuid,
    kind: String,
    scheme: String,
    label: String,
    kdf_alg: Option<String>,
    kdf_memory: Option<i32>,
    kdf_passes: Option<i32>,
    kdf_lanes: Option<i32>,
    kdf_salt: Option<String>,
    prf_salt: Option<String>,
    credential_id: Option<String>,
    rp_id: Option<String>,
    salt: Option<String>,
    password_record: Option<Vec<u8>>,
    wrap: Option<String>,
    last_used_at: Option<jiff_sqlx::Timestamp>,
    created_at: jiff_sqlx::Timestamp,
    updated_at: jiff_sqlx::Timestamp,
}

#[derive(sqlx::FromRow)]
struct RetiredRow {
    user_id: Uuid,
    kid: String,
    epoch: i64,
    seal: Option<String>,
    next_kid: Option<String>,
    wrap: Option<String>,
    retired_at: jiff_sqlx::Timestamp,
}

const DECODE: &str = "rsauth.vaults.decode.failed";

fn decode(error: AuthError) -> AuthError {
    AuthError::internal(DECODE, error.to_string())
}

fn unsigned(value: Option<i32>) -> AuthResult<u32> {
    value
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| AuthError::internal(DECODE, "missing or negative KDF parameter"))
}

impl TryFrom<SlotRow> for KeySlot {
    type Error = AuthError;

    fn try_from(row: SlotRow) -> AuthResult<Self> {
        let mut slot = Self::new(
            SlotId::from(row.id),
            SlotKind::parse(&row.kind, "kind").map_err(decode)?,
            VaultScheme::parse(&row.scheme, "scheme").map_err(decode)?,
            Label::parse(&row.label, "label").map_err(decode)?,
            row.wrap
                .as_deref()
                .map(|wrap| Wrap::parse(wrap, "wrap").map_err(decode))
                .transpose()?,
            row.created_at.jiff(),
        )
        .stamped(
            row.last_used_at.jiff(),
            row.created_at.jiff(),
            row.updated_at.jiff(),
        );
        if let (Some(alg), Some(salt)) = (&row.kdf_alg, &row.kdf_salt) {
            let kdf = KdfParams::parse(
                alg,
                unsigned(row.kdf_memory)?,
                unsigned(row.kdf_passes)?,
                unsigned(row.kdf_lanes)?,
                salt,
                "kdf",
            )
            .map_err(decode)?;
            slot = slot.kdf(kdf);
        }
        if let (Some(salt), Some(credential)) = (&row.prf_salt, &row.credential_id) {
            slot = slot.security_key(
                PrfSalt::parse(salt, "prf_salt").map_err(decode)?,
                CredentialId::parse(credential, "credential_id").map_err(decode)?,
            );
        }
        if let Some(rp_id) = &row.rp_id {
            slot = slot.rp_id(RpId::parse(rp_id, "rp_id").map_err(decode)?);
        }
        if let (Some(salt), Some(record)) = (&row.salt, row.password_record) {
            slot = slot.password(Salt::parse(salt, "salt").map_err(decode)?, record);
        }
        Ok(slot)
    }
}

fn vault(row: VaultRow, slots: Vec<SlotRow>) -> AuthResult<Vault> {
    let slots = slots
        .into_iter()
        .map(KeySlot::try_from)
        .collect::<AuthResult<Vec<_>>>()?;
    Ok(Vault::new(
        UserId::from(row.user_id),
        VaultScheme::parse(&row.scheme, "scheme").map_err(decode)?,
        Kid::parse(&row.kid, "kid").map_err(decode)?,
        Verifier::parse(&row.verifier, "verifier").map_err(decode)?,
        Seal::parse(&row.seal, "seal").map_err(decode)?,
        slots,
        row.created_at.jiff(),
    )
    .stamped(row.epoch, row.created_at.jiff(), row.updated_at.jiff()))
}

impl TryFrom<RetiredRow> for RetiredKey {
    type Error = AuthError;

    fn try_from(row: RetiredRow) -> AuthResult<Self> {
        let next = match (&row.next_kid, &row.seal, &row.wrap) {
            (Some(kid), Some(seal), Some(wrap)) => Some(Successor {
                kid: Kid::parse(kid, "next_kid").map_err(decode)?,
                seal: Seal::parse(seal, "seal").map_err(decode)?,
                wrap: RetiredWrap::parse(wrap, "wrap").map_err(decode)?,
            }),
            _ => None,
        };
        Ok(Self::stored(
            UserId::from(row.user_id),
            Kid::parse(&row.kid, "kid").map_err(decode)?,
            row.epoch,
            next,
            row.retired_at.jiff(),
        ))
    }
}

/// Stores a retired key on `conn`.
async fn insert_retired(conn: &mut PgConnection, retired: &RetiredKey) -> AuthResult<()> {
    let next = retired.next.as_ref();
    sqlx::query(
        "INSERT INTO auth.vault_retired_keys \
         (retired_at, epoch, user_id, kid, seal, next_kid, wrap) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(retired.retired_at.sql())
    .bind(retired.epoch)
    .bind(retired.user_id.as_uuid())
    .bind(retired.kid.as_str())
    .bind(next.map(|next| next.seal.as_str()))
    .bind(next.map(|next| next.kid.as_str()))
    .bind(next.map(|next| next.wrap.as_str()))
    .execute(&mut *conn)
    .await
    .map_err(internal("rsauth.vaults.retire.failed"))?;
    Ok(())
}

fn integer(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// Inserts every slot of `vault` on `conn`.
async fn insert_slots(conn: &mut PgConnection, vault: &Vault, key: &'static str) -> AuthResult<()> {
    for slot in &vault.slots {
        let kdf = slot.kdf.as_ref();
        sqlx::query(
            "INSERT INTO auth.vault_slots (created_at, updated_at, last_used_at, kdf_memory, \
             kdf_passes, kdf_lanes, id, user_id, kind, scheme, label, kdf_alg, kdf_salt, \
             prf_salt, credential_id, wrap, rp_id, salt, password_record) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
             $18, $19)",
        )
        .bind(slot.created_at.sql())
        .bind(slot.updated_at.sql())
        .bind(slot.last_used_at.sql())
        .bind(kdf.map(|kdf| integer(kdf.memory)))
        .bind(kdf.map(|kdf| integer(kdf.passes)))
        .bind(kdf.map(|kdf| integer(kdf.lanes)))
        .bind(slot.id.as_uuid())
        .bind(vault.user_id.as_uuid())
        .bind(slot.kind.as_str())
        .bind(slot.scheme.as_str())
        .bind(slot.label.as_str())
        .bind(kdf.map(|kdf| kdf.alg.as_str()))
        .bind(kdf.map(|kdf| kdf.salt.as_str()))
        .bind(slot.prf_salt.as_ref().map(PrfSalt::as_str))
        .bind(slot.credential_id.as_ref().map(CredentialId::as_str))
        .bind(slot.wrap.as_ref().map(Wrap::as_str))
        .bind(slot.rp_id.as_ref().map(RpId::as_str))
        .bind(slot.salt.as_ref().map(Salt::as_str))
        .bind(slot.password_record.as_deref())
        .execute(&mut *conn)
        .await
        .map_err(internal(key))?;
    }
    Ok(())
}

/// An application reference refuses the delete of a vault, at once or (deferred) at commit.
fn in_use(key: &'static str) -> impl Fn(sqlx::Error) -> AuthError {
    move |error| {
        if orphaned(&error) {
            AuthError::VaultInUse
        } else {
            AuthError::internal(key, error)
        }
    }
}

/// Stores `sharing` over the revision before it; `false` when that is not the stored one.
async fn replace_sharing(conn: &mut PgConnection, sharing: &SharingKey) -> AuthResult<bool> {
    let updated = sqlx::query(
        "UPDATE auth.sharing_keys SET updated_at = $2, revision = $3, kid = $4, scheme = $5, \
         encryption = $6, signing = $7, sealed = $8, trust = $9, vouch = $10, \
         fingerprint = $11 \
         WHERE user_id = $1 AND revision = $3 - 1",
    )
    .bind(sharing.user_id.as_uuid())
    .bind(sharing.updated_at.sql())
    .bind(sharing.revision)
    .bind(sharing.kid.as_str())
    .bind(&sharing.public_key.scheme)
    .bind(sharing.public_key.encryption.as_str())
    .bind(sharing.public_key.signing.as_str())
    .bind(sharing.sealed.as_str())
    .bind(sharing.trust.as_str())
    .bind(sharing.vouch.as_ref().map(Signature::as_str))
    .bind(sharing.fingerprint.as_str())
    .execute(conn)
    .await
    .map_err(internal("rsauth.vaults.save.failed"))?;
    Ok(updated.rows_affected() > 0)
}

/// Stores the first sharing key of an account, which comes with its vault.
async fn insert_sharing(
    conn: &mut PgConnection,
    sharing: &SharingKey,
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(
        "INSERT INTO auth.sharing_keys (created_at, updated_at, revision, user_id, kid, scheme, \
         encryption, signing, sealed, trust, vouch, fingerprint) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(sharing.created_at.sql())
    .bind(sharing.updated_at.sql())
    .bind(sharing.revision)
    .bind(sharing.user_id.as_uuid())
    .bind(sharing.kid.as_str())
    .bind(&sharing.public_key.scheme)
    .bind(sharing.public_key.encryption.as_str())
    .bind(sharing.public_key.signing.as_str())
    .bind(sharing.sealed.as_str())
    .bind(sharing.trust.as_str())
    .bind(sharing.vouch.as_ref().map(Signature::as_str))
    .bind(sharing.fingerprint.as_str())
    .execute(conn)
    .await
    .map_err(internal(key))?;
    Ok(())
}

/// Stores the server's copy of the data key of `vault` on `conn`, whose transaction wrote it.
async fn write_copy(
    conn: &mut PgConnection,
    vault: &Vault,
    sealed: &[u8],
    key: &'static str,
) -> AuthResult<()> {
    sqlx::query(
        "INSERT INTO auth.vault_server_keys (created_at, user_id, sealed) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id) DO UPDATE \
         SET created_at = EXCLUDED.created_at, sealed = EXCLUDED.sealed",
    )
    .bind(vault.updated_at.sql())
    .bind(vault.user_id.as_uuid())
    .bind(sealed)
    .execute(conn)
    .await
    .map_err(internal(key))?;
    Ok(())
}

#[async_trait]
impl VaultRepository for SqlxVaultRepository {
    async fn relay_transfer(
        &self,
        session: VaultTransferSession<'_>,
        operation: VaultTransferOp<'_>,
    ) -> AuthResult<VaultTransferReply> {
        transfer::relay(&self.pool, session, operation).await
    }

    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>> {
        // Both reads in one transaction, so the header and the slots come from one snapshot.
        let key = "rsauth.vaults.find.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        let row: Option<VaultRow> = sqlx::query_as(
            "SELECT user_id, scheme, kid, epoch, verifier, seal, created_at, updated_at \
             FROM auth.vaults WHERE user_id = $1",
        )
        .bind(user.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(key))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let slots: Vec<SlotRow> = sqlx::query_as(
            "SELECT id, kind, scheme, label, kdf_alg, kdf_memory, kdf_passes, kdf_lanes, \
             kdf_salt, prf_salt, credential_id, rp_id, salt, password_record, wrap, last_used_at, \
             created_at, updated_at FROM auth.vault_slots WHERE user_id = $1 ORDER BY id",
        )
        .bind(user.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(key))?;
        tx.commit().await.map_err(internal(key))?;
        vault(row, slots).map(Some)
    }

    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>> {
        let row: Option<(String, i64)> =
            sqlx::query_as("SELECT kid, epoch FROM auth.vaults WHERE user_id = $1")
                .bind(user.as_uuid())
                .fetch_optional(&self.pool)
                .await
                .map_err(internal("rsauth.vaults.status.failed"))?;
        row.map(|(kid, epoch)| {
            Ok(VaultStatus::new(
                Kid::parse(&kid, "kid").map_err(decode)?,
                epoch,
            ))
        })
        .transpose()
    }

    async fn insert(
        &self,
        vault: &Vault,
        sharing: &SharingKey,
        server_key: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let key = "rsauth.vaults.insert.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        let inserted = sqlx::query(
            "INSERT INTO auth.vaults \
             (created_at, updated_at, epoch, user_id, kid, verifier, seal, scheme) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(vault.created_at.sql())
        .bind(vault.updated_at.sql())
        .bind(vault.epoch)
        .bind(vault.user_id.as_uuid())
        .bind(vault.kid.as_str())
        .bind(vault.verifier.as_str())
        .bind(vault.seal.as_str())
        .bind(vault.scheme.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if inserted == 0 {
            return Ok(false);
        }
        insert_slots(&mut tx, vault, key).await?;
        insert_sharing(&mut tx, sharing, key).await?;
        if let Some(sealed) = server_key {
            write_copy(&mut tx, vault, sealed, key).await?;
        }
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn save(
        &self,
        vault: &Vault,
        epoch: i64,
        replaced: Option<Replaced<'_>>,
        server_key: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let key = "rsauth.vaults.save.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        write(&mut tx, key).await?;
        let user = vault.user_id.as_uuid();
        let stored_key = lock_account(&mut tx, user, key).await?;
        let was_open: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM auth.vault_slots WHERE user_id = $1 AND kind = 'server')",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(key))?;
        let changed = was_open != vault.server_can_open()
            || replaced
                .zip(stored_key.as_ref())
                .is_some_and(|(next, stored)| key_changed(stored, &next.sharing.public_key));
        if changed || replaced.is_some() {
            let ids = groups_of(&mut tx, user, key).await?;
            lock_groups(&mut tx, &ids, key).await?;
        }
        // The guarded update locks the vault row, so concurrent saves run one after the other
        // and the later one sees the moved epoch.
        let updated = sqlx::query(
            "UPDATE auth.vaults SET kid = $3, epoch = $4, verifier = $5, seal = $6, \
             updated_at = $7, scheme = $9 WHERE user_id = $1 AND epoch = $2 AND created_at = $8",
        )
        .bind(vault.user_id.as_uuid())
        .bind(epoch)
        .bind(vault.kid.as_str())
        .bind(vault.epoch)
        .bind(vault.verifier.as_str())
        .bind(vault.seal.as_str())
        .bind(vault.updated_at.sql())
        .bind(vault.created_at.sql())
        .bind(vault.scheme.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if updated == 0 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM auth.vault_slots WHERE user_id = $1")
            .bind(vault.user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        insert_slots(&mut tx, vault, key).await?;
        if let Some(replaced) = replaced {
            insert_retired(&mut tx, replaced.retired).await?;
            if !replace_sharing(&mut tx, replaced.sharing).await? {
                return Ok(false);
            }
            reseal_groups(&mut tx, vault, replaced, key).await?;
        }
        if let Some(sealed) = server_key {
            write_copy(&mut tx, vault, sealed, key).await?;
        } else if !vault.server_can_open() {
            sqlx::query("DELETE FROM auth.vault_server_keys WHERE user_id = $1")
                .bind(vault.user_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(key))?;
        }
        if changed {
            let position = tick(&mut tx, key).await?;
            stamp(&mut tx, position, user, key).await?;
        }
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn delete(&self, retired: &RetiredKey, created_at: Timestamp) -> AuthResult<bool> {
        const KEY: &str = "rsauth.vaults.delete.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        write(&mut tx, KEY).await?;
        let user = retired.user_id.as_uuid();
        lock_account(&mut tx, user, KEY).await?;
        let ids = groups_of(&mut tx, user, KEY).await?;
        let locked = lock_groups(&mut tx, &ids, KEY).await?;
        // Before the vault: the retired key refers to the account, whose password may be
        // changing, which ends sessions that waiting devices hang on.
        refer(&mut tx, retired.user_id, KEY).await?;
        let current: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM auth.vaults WHERE user_id = $1 AND epoch = $2 AND created_at = $3 FOR UPDATE",
        )
        .bind(user)
        .bind(retired.epoch)
        .bind(created_at.sql())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if current.is_none() {
            return Ok(false);
        }
        let joined = member_groups(&mut tx, user, KEY).await?;
        let lost = delete_unreachable(&mut tx, &locked, Some(user))
            .await
            .map_err(in_use(KEY))?;
        sqlx::query("DELETE FROM auth.sharing_gone WHERE user_id = $1")
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(in_use(KEY))?;
        sqlx::query("DELETE FROM auth.vaults WHERE user_id = $1")
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(in_use(KEY))?;
        insert_retired(&mut tx, retired).await?;
        // Last: every group change waits for the position, and the account's records take long.
        let position = tick(&mut tx, KEY).await?;
        stamp_groups(&mut tx, position, &joined, KEY).await?;
        tell_gone(&mut tx, position, &lost)
            .await
            .map_err(in_use(KEY))?;
        tx.commit().await.map_err(in_use(KEY))?;
        Ok(true)
    }

    async fn server_copy(&self, user: UserId) -> AuthResult<Option<ServerCopy>> {
        let row: Option<(String, String, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT vault.kid, vault.verifier, copy.sealed FROM auth.vaults AS vault \
             JOIN auth.vault_slots AS slot ON slot.user_id = vault.user_id \
             LEFT JOIN auth.vault_server_keys AS copy ON copy.user_id = vault.user_id \
             WHERE vault.user_id = $1 AND slot.kind = 'server'",
        )
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.server-copy.failed"))?;
        row.map(|(kid, verifier, sealed)| {
            Ok(ServerCopy::new(
                Kid::parse(&kid, "kid").map_err(decode)?,
                Verifier::parse(&verifier, "verifier").map_err(decode)?,
                sealed,
            ))
        })
        .transpose()
    }

    async fn restore_server_copy(
        &self,
        user: UserId,
        kid: &Kid,
        sealed: &[u8],
    ) -> AuthResult<bool> {
        // The lock waits for a rotation in progress, after which the key id no longer fits. A vault
        // keeps its server slot for as long as it keeps its key.
        let stored = sqlx::query(
            "INSERT INTO auth.vault_server_keys (created_at, user_id, sealed) \
             SELECT now(), user_id, $3 FROM auth.vaults AS vault \
             WHERE user_id = $1 AND kid = $2 AND EXISTS (SELECT 1 FROM auth.vault_slots AS slot \
             WHERE slot.user_id = vault.user_id AND slot.kind = 'server') FOR SHARE OF vault \
             ON CONFLICT (user_id) DO UPDATE \
             SET created_at = EXCLUDED.created_at, sealed = EXCLUDED.sealed",
        )
        .bind(user.as_uuid())
        .bind(kid.as_str())
        .bind(sealed)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.restore-copy.failed"))?;
        Ok(stored.rows_affected() > 0)
    }

    async fn started_over(
        &self,
        since: Timestamp,
        after: Option<UserId>,
    ) -> AuthResult<Vec<StartedOver>> {
        let rows: Vec<(Uuid, jiff_sqlx::Timestamp)> = sqlx::query_as(
            "SELECT user_id, retired_at FROM auth.vault_retired_keys \
             WHERE next_kid IS NULL AND retired_at >= $1 \
             AND ($2::uuid IS NULL OR (retired_at, user_id) > ($1, $2)) \
             ORDER BY retired_at, user_id LIMIT $3",
        )
        .bind(since.sql())
        .bind(after.map(|user| user.as_uuid()))
        .bind(i64::from(STARTED_OVER_PAGE))
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.started-over.failed"))?;
        Ok(rows
            .into_iter()
            .map(|(user, at)| StartedOver::new(UserId::from(user), at.jiff()))
            .collect())
    }

    async fn retired_after(&self, user: UserId, after: i64) -> AuthResult<Vec<RetiredKey>> {
        let rows: Vec<RetiredRow> = sqlx::query_as(
            "SELECT user_id, kid, epoch, seal, next_kid, wrap, retired_at \
             FROM auth.vault_retired_keys WHERE user_id = $1 AND epoch > $2 \
             ORDER BY epoch LIMIT $3",
        )
        .bind(user.as_uuid())
        .bind(after)
        .bind(i64::from(RETIRED_KEYS_PAGE))
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.retired.failed"))?;
        rows.into_iter().map(RetiredKey::try_from).collect()
    }

    async fn retired_summary(&self, user: UserId, kid: Option<&Kid>) -> AuthResult<RetiredSummary> {
        let (last_epoch, used) = sqlx::query_as(
            "SELECT COALESCE(MAX(epoch), 0), COALESCE(BOOL_OR(kid = $2), false) \
             FROM auth.vault_retired_keys WHERE user_id = $1",
        )
        .bind(user.as_uuid())
        .bind(kid.map(Kid::as_str))
        .fetch_one(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.retired.failed"))?;
        Ok(RetiredSummary { last_epoch, used })
    }

    async fn touch(&self, user: UserId, slot: SlotId, at: Timestamp) -> AuthResult<bool> {
        let touched = sqlx::query(
            "UPDATE auth.vault_slots SET last_used_at = $3 WHERE user_id = $1 AND id = $2",
        )
        .bind(user.as_uuid())
        .bind(slot.as_uuid())
        .bind(at.sql())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.touch.failed"))?
        .rows_affected();
        Ok(touched > 0)
    }
}

async fn retired_rows<'a>(
    executor: impl PgExecutor<'a>,
    user: UserId,
    before: i64,
) -> AuthResult<Vec<RetiredRow>> {
    sqlx::query_as(
        "SELECT user_id, kid, epoch, seal, next_kid, wrap, retired_at
         FROM auth.vault_retired_keys
         WHERE user_id = $1 AND epoch < $2 AND epoch > COALESCE((
             SELECT MAX(epoch) FROM auth.vault_retired_keys
             WHERE user_id = $1 AND next_kid IS NULL AND epoch < $2
         ), 0)
         ORDER BY epoch, retired_at",
    )
    .bind(user.as_uuid())
    .bind(before)
    .fetch_all(executor)
    .await
    .map_err(internal("rsauth.vaults.retired.failed"))
}
