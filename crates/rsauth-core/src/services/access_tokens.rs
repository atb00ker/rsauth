//! `AccessTokenService`: personal access tokens for service clients (ADR-022).
//!
//! Built by `AuthService::new` only while `AUTH_ACCESS_TOKENS` is on. A person creates a token
//! from a signed-in session, names its scopes and its expiry, and sees it once; a service route
//! then admits that token, and only a token, holding the scope it names. Every request loads the
//! token and its account, so revocation, expiry, and a disabled, pending, or deleted account take
//! effect at once.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use crate::config::AuthConfig;
use crate::entities::{
    ACCESS_TOKEN_PREFIX, AccessToken, MAX_ACCESS_TOKENS, MAX_TOKEN_NAME_CHARS, Principal,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{AccessTokenRepository, Clock, Ports, TokenIssuer, UserRepository};
use crate::services::stepup::StepUp;
use crate::values::{AccessTokenId, Role, Scope, SessionToken, UserId};

/// What a person asks for when creating a personal access token.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NewAccessToken {
    /// 1 to 64 characters after trimming, no control characters.
    pub name: String,
    /// At least one; duplicates are dropped.
    pub scopes: Vec<Scope>,
    /// 1 to `AUTH_ACCESS_TOKEN_MAX_DAYS`.
    pub expires_in_days: u32,
}

impl NewAccessToken {
    pub fn new(name: impl Into<String>, scopes: Vec<Scope>, expires_in_days: u32) -> Self {
        Self {
            name: name.into(),
            scopes,
            expires_in_days,
        }
    }
}

/// A token just created: the secret, shown once and never stored, and the stored record.
#[derive(Clone, Debug)]
pub struct CreatedAccessToken {
    pub token: SessionToken,
    pub access_token: AccessToken,
}

/// Personal access tokens for service clients (ADR-022), while `AUTH_ACCESS_TOKENS` is on: create,
/// list, revoke, and verify them.
pub struct AccessTokenService {
    tokens: Arc<dyn AccessTokenRepository>,
    issuer: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    step: StepUp,
    max: SignedDuration,
    recent: SignedDuration,
    touch: SignedDuration,
}

name_only_debug!(AccessTokenService);

impl AccessTokenService {
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let Some(tokens) = ports.access_tokens.clone() else {
            return Err(AuthError::internal(
                "rsauth.access-tokens.ports-missing",
                "personal access tokens need Ports::access_tokens",
            ));
        };
        Ok(Self {
            tokens,
            issuer: ports.tokens.clone(),
            clock: ports.clock.clone(),
            step: StepUp::new(ports, config),
            max: config.access_token_max(),
            recent: config.recent_sign_in(),
            touch: config.touch_interval(),
        })
    }

    /// Creates a token for the caller. Only a signed-in session may (a token never makes
    /// another), of an approved account, signed in or stepped up within
    /// `AUTH_RECENT_SIGNIN_MINUTES` (`ReauthRequired`), past the step-up check while `AUTH_MFA`
    /// is on. `Validation` for a bad name, no scope, an expiry outside 1 to
    /// `AUTH_ACCESS_TOKEN_MAX_DAYS`, or an account that already holds 50 tokens.
    pub async fn create(
        &self,
        principal: &Principal,
        input: NewAccessToken,
    ) -> AuthResult<CreatedAccessToken> {
        session(principal)?;
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        let now = self.clock.now();
        if !principal.signed_in_within(self.recent, now) {
            tracing::info!(user_id = %principal.user_id, "rsauth.access-token.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        self.step.check(principal).await?;
        let name = name(&input.name)?;
        let mut scopes = input.scopes;
        scopes.sort_unstable();
        scopes.dedup();
        if scopes.is_empty() {
            return Err(AuthError::validation(
                "scopes",
                "Choose at least one scope.",
            ));
        }
        let days = SignedDuration::from_hours(24 * i64::from(input.expires_in_days));
        if input.expires_in_days == 0 || days > self.max {
            return Err(AuthError::validation(
                "expiresInDays",
                format!("Must be between 1 and {} days.", self.max.as_hours() / 24),
            ));
        }
        let (secret, _) = self.issuer.issue();
        let token = SessionToken::new(format!("{ACCESS_TOKEN_PREFIX}{}", secret.expose()));
        let access_token = AccessToken {
            id: AccessTokenId::generate(),
            user_id: principal.user_id,
            token_hash: self.issuer.hash(token.expose()),
            name,
            scopes,
            created_at: now,
            expires_at: now + days,
            last_used_at: None,
        };
        let caller = principal.caller(Role::User);
        if !self
            .tokens
            .insert(&caller, &access_token, MAX_ACCESS_TOKENS)
            .await?
        {
            return Err(AuthError::validation(
                "name",
                format!(
                    "You can have at most {MAX_ACCESS_TOKENS} access tokens. Revoke one first."
                ),
            ));
        }
        tracing::info!(
            user_id = %principal.user_id,
            token_id = %access_token.id,
            "rsauth.access-token.created"
        );
        Ok(CreatedAccessToken {
            token,
            access_token,
        })
    }

    /// The caller's tokens that have not expired, newest first. Only a signed-in session may
    /// list them.
    pub async fn list(&self, principal: &Principal) -> AuthResult<Vec<AccessToken>> {
        session(principal)?;
        let now = self.clock.now();
        let mut tokens: Vec<AccessToken> = self
            .tokens
            .list(principal.user_id)
            .await?
            .into_iter()
            .filter(|token| token.is_active(now))
            .collect();
        tokens.sort_by_key(|token| std::cmp::Reverse(token.created_at));
        Ok(tokens)
    }

    /// Revokes one of the caller's tokens (`NotFound` if it is not theirs). Only a signed-in
    /// session may; a leaked token cannot keep itself alive, and its owner revokes it here.
    pub async fn revoke(&self, principal: &Principal, id: AccessTokenId) -> AuthResult<()> {
        session(principal)?;
        if !self.tokens.delete(principal.user_id, id).await? {
            return Err(AuthError::not_found("Access token"));
        }
        tracing::info!(user_id = %principal.user_id, token_id = %id, "rsauth.access-token.revoked");
        Ok(())
    }

    /// Checks a personal access token for a route that needs `scope`: hashes it, loads it with
    /// its account, and refuses (`Unauthorized`) anything that is not an access token, an
    /// unknown, expired, or revoked token, one made before the account's access was last ended
    /// ([`crate::User::admits`]), and a disabled account; a pending account gets
    /// `AccountPending`, and a token without `scope` `Forbidden`. `last_used_at` is written at
    /// most once per touch interval.
    pub async fn verify(&self, bearer: &str, scope: Scope) -> AuthResult<Principal> {
        if !bearer.starts_with(ACCESS_TOKEN_PREFIX) {
            return Err(AuthError::Unauthorized);
        }
        let hash = self.issuer.hash(bearer);
        let Some((token, user)) = self.tokens.find(&hash).await? else {
            return Err(AuthError::Unauthorized);
        };
        let now = self.clock.now();
        if !token.is_active(now) || user.is_disabled() {
            return Err(AuthError::Unauthorized);
        }
        if user.is_pending() {
            return Err(AuthError::AccountPending);
        }
        // A reset that ran while access tokens were off left the token behind.
        if !user.admits(token.created_at) {
            return Err(AuthError::Unauthorized);
        }
        if token
            .last_used_at
            .is_none_or(|at| now.duration_since(at) >= self.touch)
            // A failed touch only delays the record; the request itself is valid.
            && let Err(error) = self.tokens.touch(token.id, now).await
        {
            tracing::warn!(error = %error, token_id = %token.id, "rsauth.access-token.touch-failed");
        }
        let principal =
            Principal::access_token(user.id, user.username, user.role, token.id, token.scopes);
        principal.require_scope(scope)?;
        Ok(principal)
    }

    /// Deletes expired tokens; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.tokens.purge_expired(self.clock.now()).await
    }
}

/// Ends what outlives a session when an account's credentials are reset for security reasons:
/// password recovery, and an administrator's password reset or change of the account (a new
/// password and an administrator's reset of second factors end it in their own transaction). A token or an application's own credential made by
/// someone who held the old password must not outlive the reset. Revoking sessions from the
/// session list does not call it; the token list revokes tokens.
#[derive(Clone)]
pub(crate) struct AccessRevoker {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    /// `None` while `AUTH_ACCESS_TOKENS` is off.
    tokens: Option<Arc<dyn AccessTokenRepository>>,
}

impl AccessRevoker {
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> Self {
        Self {
            users: ports.users.clone(),
            clock: ports.clock.clone(),
            tokens: if config.access_tokens() {
                ports.access_tokens.clone()
            } else {
                None
            },
        }
    }

    /// Deletes every token of `user` and stores the time for the application's own credentials
    /// ([`crate::User::admits`]), which it returns. Call it after the sessions are deleted, so
    /// that a session cannot make a credential which counts as newer.
    pub(crate) async fn revoke(&self, user: UserId) -> AuthResult<Timestamp> {
        if let Some(tokens) = &self.tokens {
            let revoked = tokens.delete_all(user).await?;
            if revoked > 0 {
                tracing::info!(user_id = %user, revoked, "rsauth.access-token.revoked-all");
            }
        }
        let now = self.clock.now();
        self.users.end_access(user, now).await?;
        Ok(now)
    }
}

/// Refuses every caller but a signed-in session: an access token manages no tokens, and an
/// identity provider's token on every request has no sign-in time to check.
fn session(principal: &Principal) -> AuthResult<()> {
    if principal.access.is_some() || principal.session_id.is_none() {
        return Err(AuthError::forbidden(
            "Manage access tokens from a signed-in session.",
        ));
    }
    Ok(())
}

fn name(value: &str) -> AuthResult<String> {
    let name = value.trim();
    let count = name.chars().count();
    if count == 0 || count > MAX_TOKEN_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(AuthError::validation(
            "name",
            format!("Must be 1 to {MAX_TOKEN_NAME_CHARS} characters without control characters."),
        ));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests;
