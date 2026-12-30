//! Storage for short-lived device authorizations (RFC 8628).

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use crate::entities::{Caller, Session, User};
use crate::error::{AuthError, AuthResult};
use crate::values::TokenHash;

/// A registered public client at one server and verification path.
#[derive(Clone, Debug)]
pub struct DeviceClient {
    pub id: String,
    pub verification_uri: String,
}

impl DeviceClient {
    /// The public registration and verification page expected by both participants.
    pub fn new(origin: &str, id: String, path: &str) -> AuthResult<Self> {
        if !crate::config::origin(origin)
            || id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            || !path.starts_with('/')
            || path.len() > 512
            || path[1..].split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            })
        {
            return Err(AuthError::validation(
                "deviceClient",
                "Set an origin, client id and local verification path.",
            ));
        }
        Ok(Self {
            id,
            verification_uri: format!("{origin}{path}"),
        })
    }
}

/// Polling times shared between all instances of the server.
#[derive(Clone, Copy, Debug)]
pub struct DeviceTiming {
    pub expires_at: Timestamp,
    pub next_poll: Timestamp,
    pub interval: i32,
}

impl DeviceTiming {
    /// An early poll permanently increases this request's interval by five seconds (RFC 8628 §3.5).
    pub fn advance(&mut self, now: Timestamp) -> bool {
        let early = now < self.next_poll;
        if early {
            self.interval = self.interval.saturating_add(5);
        }
        self.next_poll = now + SignedDuration::from_secs(i64::from(self.interval));
        !early
    }
}

/// The state visible to the client. Approval is only final after the atomic exchange.
#[derive(Debug)]
#[non_exhaustive]
pub enum DevicePoll<T> {
    Pending,
    SlowDown,
    Denied,
    Expired,
    Approved(T),
}

/// A pending grant is identified by two independent values. Only their hashes reach storage.
#[async_trait]
pub trait DeviceRepository: Send + Sync {
    async fn issue(
        &self,
        client: &DeviceClient,
        device: TokenHash,
        user: TokenHash,
        timing: DeviceTiming,
        now: Timestamp,
    ) -> AuthResult<bool>;

    /// Set the decision once on an unexpired pending grant. Verify the caller's interactive
    /// session in the same write. A session issued by `exchange` must never decide a grant.
    async fn decide(
        &self,
        client: &DeviceClient,
        code: TokenHash,
        caller: &Caller,
        approve: bool,
        now: Timestamp,
    ) -> AuthResult<bool>;

    /// Advance the polling interval under a lock and return the approving session if ready.
    async fn poll(
        &self,
        client: &DeviceClient,
        device: TokenHash,
        now: Timestamp,
    ) -> AuthResult<DevicePoll<Box<(Session, User)>>>;

    /// Delete the approval and insert the new session together, checking the interactive
    /// caller again. Record that the new session came from a device grant until it ends.
    async fn exchange(
        &self,
        client: &DeviceClient,
        device: TokenHash,
        caller: &Caller,
        session: &Session,
        now: Timestamp,
    ) -> AuthResult<bool>;

    async fn cancel(&self, client: &DeviceClient, device: TokenHash) -> AuthResult<()>;
}
