//! `AccessTokenRepository`: personal access tokens, looked up by token hash (ADR-022).

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{AccessToken, Caller, User};
use crate::error::AuthResult;
use crate::values::{AccessTokenId, TokenHash, UserId};

/// Storage for personal access tokens, looked up by token hash.
/// A write that takes a [`Caller`] checks it in its own transaction ([`Caller::admit`]).
#[async_trait]
pub trait AccessTokenRepository: Send + Sync {
    /// Stores the token unless its account already holds `max` unexpired tokens at the token's
    /// `created_at` (counted in the same transaction, under a lock on the account); `false` when
    /// it holds that many.
    async fn insert(&self, caller: &Caller, token: &AccessToken, max: usize) -> AuthResult<bool>;

    /// The token with this hash and its account (one joined query, on every request that
    /// presents a token). `None` when either is missing.
    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(AccessToken, User)>>;

    /// Sets `last_used_at`.
    async fn touch(&self, id: AccessTokenId, at: Timestamp) -> AuthResult<()>;

    /// Every stored token of the account, expired ones included.
    async fn list(&self, user: UserId) -> AuthResult<Vec<AccessToken>>;

    /// Deletes one token of the account; `false` when it does not exist or belongs to someone
    /// else.
    async fn delete(&self, user: UserId, id: AccessTokenId) -> AuthResult<bool>;

    /// Deletes every token of the account; returns how many.
    async fn delete_all(&self, user: UserId) -> AuthResult<u64>;

    /// Deletes tokens whose `expires_at` is at or before `before`; returns how many.
    async fn purge_expired(&self, before: Timestamp) -> AuthResult<u64>;
}
