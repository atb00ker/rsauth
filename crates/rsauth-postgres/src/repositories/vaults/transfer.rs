use jiff::{SignedDuration, Timestamp};
use rsauth_core::{
    AuthError, AuthMethod, AuthResult, SHARING_SCHEME, Session, UserId, VaultTransferOffer,
    VaultTransferOp, VaultTransferReply, VaultTransferSession,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::shared::{FromSql, ToSql, internal, lock_active_account};
use crate::repositories::vaults::lock_vault;

const FAILED: &str = "rsauth.vault.transfer-store.failed";
const POLL_SECONDS: u64 = 3;
const MAX_ATTEMPTS: i32 = 5;

#[derive(sqlx::FromRow)]
struct Request {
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

pub(super) async fn relay(
    pool: &PgPool,
    caller: VaultTransferSession<'_>,
    operation: VaultTransferOp<'_>,
) -> AuthResult<VaultTransferReply> {
    let user = caller.user;
    let origin = caller.origin;
    let mut tx = pool.begin().await.map_err(internal(FAILED))?;
    lock_active_account(&mut tx, user, FAILED).await?;
    let vault = lock_vault(&mut tx, user, FAILED)
        .await?
        .ok_or(AuthError::VaultMissing)?;
    if vault.server {
        return Err(AuthError::VaultConflict);
    }
    let session = caller.session.as_uuid();
    let result = if let VaultTransferOp::Begin(offer) = operation {
        if offer.status.kid != vault.kid || offer.status.epoch != vault.epoch {
            return Err(AuthError::VaultConflict);
        }
        let now = sessions(&mut tx, caller, &[session]).await?;
        if offer.expires_at <= now {
            return Err(missing());
        }
        start(&mut tx, offer, session, now).await?
    } else {
        let id = match operation {
            VaultTransferOp::Offer(id)
            | VaultTransferOp::CheckApproval(id)
            | VaultTransferOp::Collect(id)
            | VaultTransferOp::Approve { request_id: id, .. } => id,
            VaultTransferOp::Begin(_) => unreachable!(),
        };
        let request = sqlx::query_as::<_, Request>(
            "SELECT expires_at, next_poll, epoch, recipient, approver, attempts, spent,
                    kid, encryption, signing, sealed
             FROM auth.vault_transfers
             WHERE user_id = $1 AND request_id = $2 AND origin = $3",
        )
        .bind(user.as_uuid())
        .bind(id)
        .bind(origin)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(FAILED))?
        .ok_or_else(missing)?;
        if request.spent || request.kid != vault.kid.as_str() || request.epoch != vault.epoch {
            return Err(missing());
        }
        let mut participating = vec![session, request.recipient];
        participating.extend(request.approver);
        participating.sort_unstable();
        participating.dedup();
        let now = sessions(&mut tx, caller, &participating).await?;
        if request.expires_at.jiff() <= now {
            return Err(missing());
        }
        advance(&mut tx, user, session, origin, now, id, request, operation).await?
    };
    tx.commit().await.map_err(internal(FAILED))?;
    Ok(result)
}

async fn sessions(
    conn: &mut PgConnection,
    caller: VaultTransferSession<'_>,
    required: &[Uuid],
) -> AuthResult<Timestamp> {
    #[derive(sqlx::FromRow)]
    struct FullSession {
        id: Uuid,
        created_at: jiff_sqlx::Timestamp,
        expires_at: jiff_sqlx::Timestamp,
        methods: Vec<String>,
    }
    let held: Vec<FullSession> = sqlx::query_as(
        "SELECT s.id, s.created_at, s.expires_at, s.methods
         FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id
         WHERE s.user_id = $1 AND s.id = ANY($2) AND NOT s.via_device
           AND (u.access_ended_at IS NULL OR s.created_at > u.access_ended_at)
         ORDER BY s.id FOR SHARE OF s NOWAIT",
    )
    .bind(caller.user.as_uuid())
    .bind(required)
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
    let now = caller.clock.now();
    let issued_after = now
        .checked_sub(caller.session_max)
        .map_err(|error| AuthError::internal(FAILED, error))?;
    let full = held.len() == required.len()
        && held.iter().zip(required).all(|(session, expected)| {
            let methods: Option<Vec<_>> = session
                .methods
                .iter()
                .map(|method| AuthMethod::stored(method))
                .collect();
            session.id == *expected
                && session.created_at.jiff() > issued_after
                && session.expires_at.jiff() > now
                && methods.is_some_and(|methods| {
                    Session::enabled_method(&methods, caller.methods).is_some()
                })
        });
    if full {
        Ok(now)
    } else {
        Err(AuthError::Unauthorized)
    }
}

async fn start(
    conn: &mut PgConnection,
    offer: &VaultTransferOffer,
    session: Uuid,
    now: Timestamp,
) -> AuthResult<VaultTransferReply> {
    sqlx::query("DELETE FROM auth.vault_transfers WHERE user_id = $1 AND expires_at <= $2")
        .bind(offer.account.as_uuid())
        .bind(now.sql())
        .execute(&mut *conn)
        .await
        .map_err(internal(FAILED))?;
    let inserted = sqlx::query(
        "INSERT INTO auth.vault_transfers
         (request_id, user_id, recipient, expires_at, next_poll, origin, epoch, kid, encryption, signing)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING",
    )
    .bind(offer.request_id)
    .bind(offer.account.as_uuid())
    .bind(session)
    .bind(offer.expires_at.sql())
    .bind(now.sql())
    .bind(&offer.origin)
    .bind(offer.status.epoch)
    .bind(offer.status.kid.as_str())
    .bind(offer.recipient_public.encryption.as_str())
    .bind(offer.recipient_public.signing.as_str())
    .execute(conn)
    .await
    .map_err(internal(FAILED))?;
    if inserted.rows_affected() == 0 {
        return Err(AuthError::VaultConflict);
    }
    Ok(VaultTransferReply::Stored)
}

#[expect(
    clippy::too_many_arguments,
    reason = "passes the guarded transaction context explicitly"
)]
async fn advance(
    conn: &mut PgConnection,
    user: UserId,
    session: Uuid,
    origin: &str,
    now: Timestamp,
    id: Uuid,
    request: Request,
    operation: VaultTransferOp<'_>,
) -> AuthResult<VaultTransferReply> {
    if matches!(operation, VaultTransferOp::Collect(_)) {
        if session != request.recipient {
            return Err(missing());
        }
        if request.next_poll.jiff() > now {
            return Err(AuthError::RateLimited {
                retry_after_secs: POLL_SECONDS,
            });
        }
        let next_poll = now
            .checked_add(SignedDuration::from_secs(3))
            .map_err(|error| AuthError::internal(FAILED, error))?;
        sqlx::query(
            "UPDATE auth.vault_transfers SET next_poll = $2, spent = sealed IS NOT NULL,
                    sealed = NULL WHERE request_id = $1",
        )
        .bind(id)
        .bind(next_poll.sql())
        .execute(conn)
        .await
        .map_err(internal(FAILED))?;
        return Ok(request
            .sealed
            .map_or(VaultTransferReply::Pending, VaultTransferReply::Sealed));
    }
    if session == request.recipient || request.approver.is_some() {
        return Err(missing());
    }
    match operation {
        VaultTransferOp::Offer(_) | VaultTransferOp::CheckApproval(_) => {
            if request.attempts >= MAX_ATTEMPTS {
                return Err(missing());
            }
            if matches!(operation, VaultTransferOp::CheckApproval(_)) {
                sqlx::query(
                    "UPDATE auth.vault_transfers SET attempts = attempts + 1 WHERE request_id = $1",
                )
                .bind(id)
                .execute(conn)
                .await
                .map_err(internal(FAILED))?;
            }
            let offer = VaultTransferOffer::parse(
                &id.to_string(),
                SHARING_SCHEME,
                &request.encryption,
                &request.signing,
                &user.to_string(),
                origin.to_owned(),
                &request.kid,
                request.epoch,
                request.expires_at.jiff().as_second(),
            )
            .map_err(|error| AuthError::internal(FAILED, error))?;
            Ok(VaultTransferReply::Offer(Box::new(offer)))
        }
        VaultTransferOp::Approve { status, sealed, .. } => {
            if request.kid != status.kid.as_str()
                || request.epoch != status.epoch
                || request.attempts == 0
            {
                return Err(missing());
            }
            sqlx::query(
                "UPDATE auth.vault_transfers SET approver = $2, sealed = $3 WHERE request_id = $1",
            )
            .bind(id)
            .bind(session)
            .bind(sealed)
            .execute(conn)
            .await
            .map_err(internal(FAILED))?;
            Ok(VaultTransferReply::Stored)
        }
        _ => Err(missing()),
    }
}

fn missing() -> AuthError {
    AuthError::not_found("vault transfer")
}
