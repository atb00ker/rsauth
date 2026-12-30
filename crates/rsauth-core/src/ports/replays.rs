//! `ReplayRepository`: what may be used once and was used, shared by every instance: the ID
//! tokens OpenID Connect sign-in exchanged and the captcha answers of requests for mails.

use async_trait::async_trait;
use jiff::Timestamp;

use crate::error::AuthResult;
use crate::values::TokenHash;

/// Storage of used ID tokens and captcha answers by hash (`auth.replays`). `OidcService` uses it
/// while a method with ID tokens is enabled, and `EmailService` while its captcha is on.
#[async_trait]
pub trait ReplayRepository: Send + Sync {
    /// Records `hash` as used until `until`, atomically: `true` when it was not recorded
    /// (or its record ended at or before `now`), `false` when another use holds it. Of
    /// concurrent calls with one hash, on any instance, exactly one gets `true`.
    async fn take(&self, hash: &TokenHash, until: Timestamp, now: Timestamp) -> AuthResult<bool>;

    /// Forgets `hash`, after a use that failed, so it may be tried again.
    async fn release(&self, hash: &TokenHash) -> AuthResult<()>;

    /// Deletes records that ended before `before`; returns how many.
    async fn purge(&self, before: Timestamp) -> AuthResult<u64>;
}
