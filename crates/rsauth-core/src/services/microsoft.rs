//! `MicrosoftService`: the `microsoft` sign-in method. Every request presents a Microsoft Entra ID
//! access token; the [`IdentityVerifier`] checks it, and the account linked to the person's
//! tenant and object id is loaded, or created on their first sign-in (pending unless
//! `AUTH_MICROSOFT_NEW_ACCOUNTS=active`, so the application decides what a new person may do).
//!
//! Built by `AuthService::new` only while `microsoft` is enabled (`AUTH_METHODS`). While it is
//! not, nothing in this module runs: no route reaches it, no signing keys are fetched, and JSON
//! Web Tokens are refused before they are read.

use std::sync::Arc;

use crate::config::{MicrosoftConfig, NewAccounts};
use crate::entities::{Principal, User};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, IdentityRepository, IdentityVerifier, Ports};
use crate::services::provision::provision;
use crate::services::setup::Setup;
use crate::values::AuthMethod;

/// Microsoft sign-in: checks a Microsoft Entra ID access token on every request and finds or
/// creates its account.
pub struct MicrosoftService {
    verifier: Arc<dyn IdentityVerifier>,
    identities: Arc<dyn IdentityRepository>,
    clock: Arc<dyn Clock>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    new_accounts: NewAccounts,
}

name_only_debug!(MicrosoftService);

impl MicrosoftService {
    /// Needs [`Ports::microsoft`] (the token verifier) and [`Ports::identities`].
    pub(crate) fn new(
        ports: &Ports,
        config: &MicrosoftConfig,
        setup: Arc<Setup>,
    ) -> AuthResult<Self> {
        let (Some(verifier), Some(identities)) =
            (ports.microsoft.clone(), ports.identities.clone())
        else {
            return Err(AuthError::internal(
                "rsauth.microsoft.ports-missing",
                "Microsoft sign-in needs Ports::microsoft and Ports::identities",
            ));
        };
        Ok(Self {
            verifier,
            identities,
            clock: ports.clock.clone(),
            setup,
            new_accounts: config.new_accounts(),
        })
    }

    /// Checks a Microsoft access token and returns the caller. An invalid token fails with
    /// `Unauthorized`; a disabled account with `Forbidden`. The first token of someone without
    /// an account creates one (role `user`), linked to their tenant and object id; the principal
    /// is marked pending while the account waits for approval.
    pub async fn verify(&self, token: &str) -> AuthResult<Principal> {
        let now = self.clock.now();
        let identity = self.verifier.verify(token, now).await?;
        let pending = self.new_accounts == NewAccounts::Pending;
        let user = if let Some(user) = self.identities.find(&identity.key).await? {
            user
        } else {
            provision(
                self.identities.as_ref(),
                &identity,
                AuthMethod::Microsoft,
                pending,
                now,
            )
            .await?
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let waiting = user.is_pending();
        let mut principal =
            Principal::external(user.id, user.username, user.role, AuthMethod::Microsoft)
                .pending(waiting);
        if let Some(at) = identity.signed_in_at {
            principal = principal.signed_in(at);
        }
        Ok(principal)
    }

    /// First-run setup with Microsoft sign-in: when `setup_token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in with Microsoft.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        if principal.method != AuthMethod::Microsoft {
            return Err(AuthError::forbidden(
                "Setup on this route needs a Microsoft sign-in.",
            ));
        }
        if !self.setup.accepts(setup_token) {
            return Err(AuthError::SetupRequired);
        }
        let user = self
            .identities
            .claim(principal.user_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %user.id, "rsauth.setup.claimed");
        Ok(user)
    }
}

#[cfg(test)]
mod tests;
