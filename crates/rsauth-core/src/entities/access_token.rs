//! `AccessToken`: a personal access token of a service client (ADR-022).

use jiff::Timestamp;

use crate::values::{AccessTokenId, Scope, TokenHash, UserId};

/// The most personal access tokens one account holds, expired ones included until purged.
pub const MAX_ACCESS_TOKENS: usize = 50;

/// The most characters of a token's name.
pub const MAX_TOKEN_NAME_CHARS: usize = 64;

/// The text every personal access token starts with, so a token never reaches the session lookup
/// and secret scanners can recognize a leaked one.
pub const ACCESS_TOKEN_PREFIX: &str = "rsauth_pat_";

/// What an added or removed second factor does with the account's personal access tokens.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AccessTokenChoice {
    /// They end with the account's other sessions.
    End,
    /// They keep working.
    Keep,
}

/// A personal access token: a credential a person creates for a service client (an MCP client,
/// a script), with its own scopes and a fixed expiry. Only its hash is stored; the token is shown
/// once, when it is created.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessToken {
    pub id: AccessTokenId,
    pub user_id: UserId,
    pub token_hash: TokenHash,
    /// What the person called it, to recognize it in the list (1 to 64 characters).
    pub name: String,
    /// At least one, each once, sorted.
    pub scopes: Vec<Scope>,
    pub created_at: Timestamp,
    /// Fixed at creation; the token never slides.
    pub expires_at: Timestamp,
    /// Written at most once per touch interval (an hour by default); `None` before first use.
    pub last_used_at: Option<Timestamp>,
}

impl AccessToken {
    /// Whether the token still verifies at `now`.
    pub fn is_active(&self, now: Timestamp) -> bool {
        now < self.expires_at
    }

    /// Whether the token holds `scope`.
    pub fn allows(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }
}
