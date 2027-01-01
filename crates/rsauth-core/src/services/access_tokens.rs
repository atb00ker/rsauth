//! Scoped bearer credentials for service clients (ADR-022).

use std::sync::Arc;

use jiff::SignedDuration;

use crate::config::AuthConfig;
use crate::entities::{
    ACCESS_TOKEN_PREFIX, AccessToken, MAX_ACCESS_TOKENS, MAX_TOKEN_NAME_CHARS, Principal,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{AccessTokenRepository, Clock, Ports, TokenIssuer};
use crate::services::stepup::StepUp;
use crate::values::{AccessTokenId, Role, Scope, SessionToken};

/// Input for issuing a scoped credential.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NewAccessToken {
    /// 1 to 64 characters after trimming, no control characters.
    pub name: String,
    /// Personal tokens require at least one scope. Read credentials require exactly `[Scope::Read]`.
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

/// Manages personal access tokens and delegated read credentials for service clients.
pub struct AccessTokenService {
    tokens: Arc<dyn AccessTokenRepository>,
    issuer: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    step: StepUp,
    personal_enabled: bool,
    read_enabled: bool,
    max: SignedDuration,
    recent: SignedDuration,
    touch: SignedDuration,
}

pub(crate) const READ_CREDENTIAL_PREFIX: &str = "rsauth_read_";

name_only_debug!(AccessTokenService);

impl AccessTokenService {
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let Some(tokens) = ports.access_tokens.clone() else {
            return Err(AuthError::internal(
                "rsauth.access-tokens.ports-missing",
                "scoped credentials need Ports::access_tokens",
            ));
        };
        Ok(Self {
            tokens,
            issuer: ports.tokens.clone(),
            clock: ports.clock.clone(),
            step: StepUp::new(ports, config),
            personal_enabled: config.access_tokens(),
            read_enabled: config.read_credentials(),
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
        if !self.personal_enabled {
            return Err(AuthError::Unauthorized);
        }
        self.issue(principal, input, ACCESS_TOKEN_PREFIX).await
    }

    /// Issues a read-only credential from a recent full session, subject to the usual MFA and
    /// expiry checks. The credential may revoke itself.
    pub async fn create_read_credential(
        &self,
        principal: &Principal,
        input: NewAccessToken,
    ) -> AuthResult<CreatedAccessToken> {
        if !self.read_enabled {
            return Err(AuthError::Unauthorized);
        }
        if input.scopes != [Scope::Read] {
            return Err(AuthError::validation(
                "scopes",
                "Only the read scope is allowed.",
            ));
        }
        self.issue(principal, input, READ_CREDENTIAL_PREFIX).await
    }

    async fn issue(
        &self,
        principal: &Principal,
        input: NewAccessToken,
        prefix: &str,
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
        let token = SessionToken::new(format!("{prefix}{}", secret.expose()));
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
        if !self.personal_enabled {
            return Err(AuthError::Unauthorized);
        }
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
        if !self.personal_enabled {
            return Err(AuthError::Unauthorized);
        }
        session(principal)?;
        if !self.tokens.delete(principal.user_id, id).await? {
            return Err(AuthError::not_found("Access token"));
        }
        tracing::info!(user_id = %principal.user_id, token_id = %id, "rsauth.access-token.revoked");
        Ok(())
    }

    /// Checks a scoped credential for a route that needs `scope`: hashes it, loads it with
    /// its account, and refuses (`Unauthorized`) anything that is not an access token, an
    /// unknown, expired, or revoked token, one made before the account's access was last ended
    /// ([`crate::User::admits`]), and a disabled account; a pending account gets
    /// `AccountPending`, and a token without `scope` `Forbidden`. `last_used_at` is written at
    /// most once per touch interval.
    pub async fn verify(&self, bearer: &str, scope: Scope) -> AuthResult<Principal> {
        let personal = self.personal_enabled && bearer.starts_with(ACCESS_TOKEN_PREFIX);
        let delegated = self.read_enabled && bearer.starts_with(READ_CREDENTIAL_PREFIX);
        if !personal && !delegated {
            return Err(AuthError::Unauthorized);
        }
        let hash = self.issuer.hash(bearer);
        let Some((token, user)) = self.tokens.find(&hash).await? else {
            return Err(AuthError::Unauthorized);
        };
        let now = self.clock.now();
        if !token.is_active(now)
            || user.is_disabled()
            || (delegated && token.scopes != [Scope::Read])
        {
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

    /// Revokes only the read credential identified by this bearer, without a session or
    /// caller-selected token ID.
    pub async fn revoke_read_credential(&self, bearer: &str) -> AuthResult<()> {
        if !self.read_enabled || !bearer.starts_with(READ_CREDENTIAL_PREFIX) {
            return Err(AuthError::Unauthorized);
        }
        let principal = self.verify(bearer, Scope::Read).await?;
        let access = principal.access.as_ref().ok_or(AuthError::Unauthorized)?;
        if !self
            .tokens
            .delete(principal.user_id, access.token_id)
            .await?
        {
            return Err(AuthError::Unauthorized);
        }
        tracing::info!(user_id = %principal.user_id, token_id = %access.token_id, "rsauth.access-token.revoked");
        Ok(())
    }

    /// Deletes expired tokens; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.tokens.purge_expired(self.clock.now()).await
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
