use rsauth_core::{
    AuthError, AuthMethod, AuthResult, EncryptionKey, HeldSession, Kid, PublicKey, SHARING_SCHEME,
    SessionId, SigningKey, StoredTransfer, TransferVault, UserId, VaultStatus, VaultTransferOp,
    VaultTransferReply, VaultTransferSession,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::shared::{FromSql, ToSql, internal, lock_active_account};
use crate::repositories::vaults::lock_vault;

const FAILED: &str = "rsauth.vault.transfer-store.failed";

fn decode(error: AuthError) -> AuthError {
    AuthError::internal(FAILED, error.to_string())
}

#[derive(sqlx::FromRow)]
struct Request {
    request_id: Uuid,
    origin: String,
    expires_at: jiff_sqlx::Timestamp,
    next_poll: jiff_sqlx::Timestamp,
    epoch: i64,
    recipient: Uuid,
    approver: Option<Uuid>,
    attempts: i32,
    spent: bool,
    kid: String,
    encryption: String,
    signing: String,
    sealed: Option<String>,
}

impl Request {
    fn decode(self, user: UserId) -> AuthResult<StoredTransfer> {
        Ok(StoredTransfer {
            request_id: self.request_id,
            account: user,
            origin: self.origin,
            recipient: SessionId::from(self.recipient),
            recipient_public: PublicKey {
                scheme: SHARING_SCHEME.to_owned(),
                encryption: EncryptionKey::parse(&self.encryption, "encryption").map_err(decode)?,
                signing: SigningKey::parse(&self.signing, "signing").map_err(decode)?,
            },
            status: VaultStatus::new(Kid::parse(&self.kid, "kid").map_err(decode)?, self.epoch),
            expires_at: self.expires_at.jiff(),
            next_poll: self.next_poll.jiff(),
            approver: self.approver.map(SessionId::from),
            attempts: self.attempts,
            spent: self.spent,
            sealed: self.sealed,
        })
    }
}

/// Locks the account, the vault, the transfer and its sessions, applies the core's rules, and
/// saves the result in one transaction.
pub(super) async fn relay(
    pool: &PgPool,
    caller: VaultTransferSession<'_>,
    operation: VaultTransferOp<'_>,
) -> AuthResult<VaultTransferReply> {
    let user = caller.user;
    let mut tx = pool.begin().await.map_err(internal(FAILED))?;
    lock_active_account(&mut tx, user, FAILED).await?;
    let vault = lock_vault(&mut tx, user, FAILED)
        .await?
        .ok_or(AuthError::VaultMissing)?;
    let vault = TransferVault {
        status: VaultStatus::new(vault.kid, vault.epoch),
        server: vault.server,
    };
    vault.relayable()?;
    let reply = if let VaultTransferOp::Begin(offer) = operation {
        caller.check_offer(&vault, offer)?;
        let required = [caller.session];
        let now = caller.admit(&sessions(&mut tx, user, &required).await?, &required)?;
        let transfer = StoredTransfer::begin(offer, caller.session, now)?;
        replace(&mut tx, &transfer, &vault, now).await?;
        VaultTransferReply::Stored
    } else {
        let id = match operation {
            VaultTransferOp::Offer(id)
            | VaultTransferOp::CheckApproval(id)
            | VaultTransferOp::Collect(id)
            | VaultTransferOp::Approve { request_id: id, .. } => id,
            VaultTransferOp::Begin(_) => return Err(StoredTransfer::missing()),
        };
        let mut transfer = sqlx::query_as::<_, Request>(
            "SELECT request_id, origin, expires_at, next_poll, epoch, recipient, approver,
                    attempts, spent, kid, encryption, signing, sealed
             FROM auth.vault_transfers
             WHERE user_id = $1 AND request_id = $2 AND origin = $3
             FOR UPDATE",
        )
        .bind(user.as_uuid())
        .bind(id)
        .bind(caller.origin)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(FAILED))?
        .ok_or_else(StoredTransfer::missing)?
        .decode(user)?;
        transfer.check(&vault)?;
        let required = transfer.sessions(caller.session);
        let now = caller.admit(&sessions(&mut tx, user, &required).await?, &required)?;
        let reply = transfer.advance(caller.session, now, &operation)?;
        save(&mut tx, &transfer).await?;
        reply
    };
    tx.commit().await.map_err(internal(FAILED))?;
    Ok(reply)
}

/// Locks the caller's sessions among `required`, ordered by id. A session that another
/// transaction changes answers `VaultConflict` rather than waiting.
async fn sessions(
    conn: &mut PgConnection,
    user: UserId,
    required: &[SessionId],
) -> AuthResult<Vec<HeldSession>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        created_at: jiff_sqlx::Timestamp,
        expires_at: jiff_sqlx::Timestamp,
        methods: Vec<String>,
        via_device: bool,
        access_ended_at: Option<jiff_sqlx::Timestamp>,
    }
    let ids: Vec<Uuid> = required.iter().map(SessionId::as_uuid).collect();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.created_at, s.expires_at, s.methods, s.via_device, u.access_ended_at
         FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id
         WHERE s.user_id = $1 AND s.id = ANY($2)
         ORDER BY s.id FOR SHARE OF s NOWAIT",
    )
    .bind(user.as_uuid())
    .bind(&ids)
    .fetch_all(conn)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
            == Some("55P03")
        {
            AuthError::VaultConflict
        } else {
            AuthError::internal(FAILED, error)
        }
    })?;
    Ok(rows
        .into_iter()
        .map(|row| HeldSession {
            id: SessionId::from(row.id),
            created_at: row.created_at.jiff(),
            expires_at: row.expires_at.jiff(),
            methods: row
                .methods
                .iter()
                .map(|method| AuthMethod::stored(method))
                .collect(),
            via_device: row.via_device,
            ended: row.access_ended_at.map(FromSql::jiff),
        })
        .collect())
}

/// Stores a new transfer in place of the account's earlier one, which the core's rules allow.
/// The vault's lock keeps two offers of one account apart.
async fn replace(
    conn: &mut PgConnection,
    transfer: &StoredTransfer,
    vault: &TransferVault,
    now: jiff::Timestamp,
) -> AuthResult<()> {
    let stored = sqlx::query_as::<_, Request>(
        "SELECT request_id, origin, expires_at, next_poll, epoch, recipient, approver, attempts,
                spent, kid, encryption, signing, sealed
         FROM auth.vault_transfers WHERE user_id = $1 FOR UPDATE",
    )
    .bind(transfer.account.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .map_err(internal(FAILED))?;
    if let Some(stored) = stored {
        stored.decode(transfer.account)?.check_replace(
            transfer.request_id,
            transfer.recipient,
            vault,
            now,
        )?;
        sqlx::query("DELETE FROM auth.vault_transfers WHERE user_id = $1")
            .bind(transfer.account.as_uuid())
            .execute(&mut *conn)
            .await
            .map_err(internal(FAILED))?;
    }
    let inserted = sqlx::query(
        "INSERT INTO auth.vault_transfers
         (request_id, user_id, recipient, expires_at, next_poll, origin, epoch, kid, encryption, signing)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING",
    )
    .bind(transfer.request_id)
    .bind(transfer.account.as_uuid())
    .bind(transfer.recipient.as_uuid())
    .bind(transfer.expires_at.sql())
    .bind(transfer.next_poll.sql())
    .bind(&transfer.origin)
    .bind(transfer.status.epoch)
    .bind(transfer.status.kid.as_str())
    .bind(transfer.recipient_public.encryption.as_str())
    .bind(transfer.recipient_public.signing.as_str())
    .execute(conn)
    .await
    .map_err(internal(FAILED))?;
    if inserted.rows_affected() == 0 {
        return Err(AuthError::VaultConflict);
    }
    Ok(())
}

/// Writes what [`StoredTransfer::advance`] may change.
async fn save(conn: &mut PgConnection, transfer: &StoredTransfer) -> AuthResult<()> {
    sqlx::query(
        "UPDATE auth.vault_transfers
         SET next_poll = $2, approver = $3, attempts = $4, spent = $5, sealed = $6
         WHERE request_id = $1",
    )
    .bind(transfer.request_id)
    .bind(transfer.next_poll.sql())
    .bind(transfer.approver.as_ref().map(SessionId::as_uuid))
    .bind(transfer.attempts)
    .bind(transfer.spent)
    .bind(transfer.sealed.as_deref())
    .execute(conn)
    .await
    .map_err(internal(FAILED))?;
    Ok(())
}
