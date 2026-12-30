//! A grant stays on the database server so a different application instance may answer any
//! request. No transaction stays open while the person signs in or between polls.

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AuthResult, Caller, DeviceClient, DevicePoll, DeviceRepository, DeviceTiming, Session,
    TokenHash, User,
};
use uuid::Uuid;

use crate::repositories::rows::{SignedInRow, session_columns, user_columns};
use crate::repositories::sessions::{SqlxSessionRepository, insert};
use crate::repositories::shared::{FromSql, ToSql, admit, delete_unlocked, internal};

const FAILED: &str = "rsauth.devices.store.failed";

#[derive(sqlx::FromRow)]
struct Request {
    expires_at: jiff_sqlx::Timestamp,
    next_poll: jiff_sqlx::Timestamp,
    interval_seconds: i32,
    approved_by: Option<Uuid>,
    refused: bool,
}

#[async_trait]
impl DeviceRepository for SqlxSessionRepository {
    async fn issue(
        &self,
        client: &DeviceClient,
        device: TokenHash,
        user: TokenHash,
        timing: DeviceTiming,
        now: Timestamp,
    ) -> AuthResult<bool> {
        sqlx::query(delete_unlocked!("auth.device_requests", "expires_at <= $1"))
            .bind(now.sql())
            .execute(&self.pool)
            .await
            .map_err(internal(FAILED))?;
        let result = sqlx::query(
            "INSERT INTO auth.device_requests (expires_at, next_poll, interval_seconds,
             device_hash, user_hash, client_id, verification_uri) VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT DO NOTHING",
        )
        .bind(timing.expires_at.sql())
        .bind(timing.next_poll.sql())
        .bind(timing.interval)
        .bind(device.as_bytes().as_slice())
        .bind(user.as_bytes().as_slice())
        .bind(&client.id)
        .bind(&client.verification_uri)
        .execute(&self.pool)
        .await
        .map_err(internal(FAILED))?;
        Ok(result.rows_affected() == 1)
    }

    async fn decide(
        &self,
        client: &DeviceClient,
        code: TokenHash,
        caller: &Caller,
        approve: bool,
        now: Timestamp,
    ) -> AuthResult<bool> {
        let Some(session) = caller.session_id else {
            return Ok(false);
        };
        let mut tx = self.pool.begin().await.map_err(internal(FAILED))?;
        admit(&mut tx, caller, FAILED).await?;
        let result = sqlx::query(
            "UPDATE auth.device_requests SET approved_by = $1, refused = $2
             WHERE user_hash = $3 AND client_id = $4 AND verification_uri = $5
             AND expires_at > $6 AND approved_by IS NULL AND NOT refused
             AND EXISTS (SELECT 1 FROM auth.sessions WHERE id = $7 AND expires_at > $6 AND NOT via_device)",
        )
        .bind(approve.then_some(session.as_uuid()))
        .bind(!approve)
        .bind(code.as_bytes().as_slice())
        .bind(&client.id)
        .bind(&client.verification_uri)
        .bind(now.sql())
        .bind(session.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(internal(FAILED))?;
        tx.commit().await.map_err(internal(FAILED))?;
        Ok(result.rows_affected() == 1)
    }

    async fn poll(
        &self,
        client: &DeviceClient,
        device: TokenHash,
        now: Timestamp,
    ) -> AuthResult<DevicePoll<Box<(Session, User)>>> {
        let mut tx = self.pool.begin().await.map_err(internal(FAILED))?;
        let request = sqlx::query_as::<_, Request>(
            "SELECT expires_at, next_poll, interval_seconds, approved_by, refused
             FROM auth.device_requests WHERE device_hash = $1 AND client_id = $2
             AND verification_uri = $3 AND expires_at > $4 FOR UPDATE",
        )
        .bind(device.as_bytes().as_slice())
        .bind(&client.id)
        .bind(&client.verification_uri)
        .bind(now.sql())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(FAILED))?;
        let Some(request) = request else {
            return Ok(DevicePoll::Expired);
        };
        if request.refused {
            return Ok(DevicePoll::Denied);
        }
        let mut timing = DeviceTiming {
            expires_at: request.expires_at.jiff(),
            next_poll: request.next_poll.jiff(),
            interval: request.interval_seconds,
        };
        let ready = timing.advance(now);
        sqlx::query(
            "UPDATE auth.device_requests SET next_poll = $1, interval_seconds = $2
             WHERE device_hash = $3",
        )
        .bind(timing.next_poll.sql())
        .bind(timing.interval)
        .bind(device.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .map_err(internal(FAILED))?;
        tx.commit().await.map_err(internal(FAILED))?;
        if !ready {
            return Ok(DevicePoll::SlowDown);
        }
        let Some(session) = request.approved_by else {
            return Ok(DevicePoll::Pending);
        };
        let row = sqlx::query_as::<_, SignedInRow>(concat!(
            "SELECT ",
            session_columns!(),
            ", ",
            user_columns!(),
            " FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id WHERE s.id = $1"
        ))
        .bind(session)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal(FAILED))?;
        match row {
            Some(row) => Ok(DevicePoll::Approved(Box::new(row.decode(&self.names)?))),
            None => Ok(DevicePoll::Expired),
        }
    }

    async fn exchange(
        &self,
        client: &DeviceClient,
        device: TokenHash,
        caller: &Caller,
        session: &Session,
        now: Timestamp,
    ) -> AuthResult<bool> {
        let Some(browser) = caller.session_id else {
            return Ok(false);
        };
        let mut tx = self.pool.begin().await.map_err(internal(FAILED))?;
        admit(&mut tx, caller, FAILED).await?;
        let result = sqlx::query(
            "DELETE FROM auth.device_requests d USING auth.sessions s, auth.users u
             WHERE d.device_hash = $1 AND d.client_id = $2 AND d.verification_uri = $3
             AND d.approved_by = $4 AND d.expires_at > $5 AND s.id = d.approved_by
             AND s.expires_at > $5 AND NOT s.via_device AND u.id = s.user_id AND u.pending_since IS NULL
             AND (u.access_ended_at IS NULL OR u.access_ended_at < s.created_at)",
        )
        .bind(device.as_bytes().as_slice())
        .bind(&client.id)
        .bind(&client.verification_uri)
        .bind(browser.as_uuid())
        .bind(now.sql())
        .execute(&mut *tx)
        .await
        .map_err(internal(FAILED))?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
        insert(&mut tx, session, true).await?;
        tx.commit().await.map_err(internal(FAILED))?;
        Ok(true)
    }

    async fn cancel(&self, client: &DeviceClient, device: TokenHash) -> AuthResult<()> {
        sqlx::query(
            "DELETE FROM auth.device_requests WHERE device_hash = $1 AND client_id = $2
             AND verification_uri = $3",
        )
        .bind(device.as_bytes().as_slice())
        .bind(&client.id)
        .bind(&client.verification_uri)
        .execute(&self.pool)
        .await
        .map_err(internal(FAILED))?;
        Ok(())
    }
}
