//! `Setup`: the first-run setup token. While no active administrator exists, the first one
//! presents it with whichever sign-in method is enabled (password registration, or the method's
//! setup route).

use std::sync::Arc;

use crate::config::AuthConfig;
use crate::entities::{Principal, User};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, Ports, TokenIssuer, UserRepository};
use crate::values::{AuthMethod, TokenHash};

pub(crate) struct Setup {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    tokens: Arc<dyn TokenIssuer>,
    /// Hash of the setup token (configured or generated), compared in constant time.
    hash: TokenHash,
}

impl Setup {
    /// Hashes the configured setup token, or generates one. A generated token is logged once
    /// (`rsauth.setup.token-issued`) while no active administrator exists, so the operator can
    /// create the first one. With several instances, configure `AUTH_SETUP_TOKEN` instead: each
    /// instance would generate its own.
    pub(crate) async fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let tokens = ports.tokens.clone();
        let hash = if let Some(token) = config.setup_token() {
            tokens.hash(token)
        } else {
            let (token, hash) = tokens.issue();
            if ports.users.administrators().await? == 0 {
                tracing::info!(setup_token = token.expose(), "rsauth.setup.token-issued");
            }
            hash
        };
        Ok(Self {
            users: ports.users.clone(),
            clock: ports.clock.clone(),
            tokens,
            hash,
        })
    }

    /// Whether `token` is the setup token.
    pub(crate) fn accepts(&self, token: Option<&str>) -> bool {
        token.is_some_and(|token| self.tokens.hash(token).matches(&self.hash))
    }

    /// First-run setup with `method`, which has no password: when `token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in with `method`, which `sign_in` names in the message.
    #[cfg_attr(
        not(any(
            feature = "email",
            feature = "forward",
            feature = "id-token",
            feature = "microsoft"
        )),
        expect(dead_code, reason = "password registration checks the token itself")
    )]
    pub(crate) async fn claim(
        &self,
        principal: &Principal,
        method: AuthMethod,
        sign_in: &str,
        token: Option<&str>,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        if principal.method != method {
            return Err(AuthError::forbidden(format!(
                "Setup on this route needs {sign_in}."
            )));
        }
        if !self.accepts(token) {
            return Err(AuthError::SetupRequired);
        }
        let user = self
            .users
            .claim(principal.user_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %user.id, "rsauth.setup.claimed");
        Ok(user)
    }
}
