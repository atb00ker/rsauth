//! `ForwardService`: the `forward` sign-in method (ADR-021). A reverse proxy in front of the
//! application (Authelia, and others) signs the person in and names them in a header; the
//! application passes that header, with the address of the peer the request arrived from, to
//! [`ForwardService::sign_in`]. Only a peer in `AUTH_FORWARD_PROXIES` is believed, and only one
//! unambiguous value. The account linked to the provider name and the asserted user is loaded,
//! or created on the first sign-in (pending unless `AUTH_FORWARD_NEW_ACCOUNTS=active`), and an
//! RSAuth session is issued, which the client then uses like a password session.
//!
//! Built by `AuthService::new` only while `forward` is enabled (`AUTH_METHODS`). While it is
//! not, nothing here runs: no route reaches it, no header is read, and the sessions it issued no
//! longer verify.

use std::net::IpAddr;
use std::sync::Arc;

use crate::config::{ForwardConfig, NewAccounts};
use crate::entities::{Identity, IdentityKey, Principal, Provider, User};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, IdentityRepository, Ports};
use crate::services::inputs::SignedIn;
use crate::services::provision::provision;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::values::{AuthMethod, ClientInfo};

/// Longest user or name value accepted, in characters.
const MAX_VALUE_CHARS: usize = 255;

/// Forward-auth sign-in: exchanges the user a trusted reverse proxy names for a session (ADR-021).
pub struct ForwardService {
    identities: Arc<dyn IdentityRepository>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    config: ForwardConfig,
}

name_only_debug!(ForwardService);

impl ForwardService {
    /// Needs [`Ports::identities`].
    pub(crate) fn new(
        ports: &Ports,
        config: &ForwardConfig,
        sessions: Arc<SessionService>,
        setup: Arc<Setup>,
    ) -> AuthResult<Self> {
        let Some(identities) = ports.identities.clone() else {
            return Err(AuthError::internal(
                "rsauth.forward.ports-missing",
                "forward-auth sign-in needs Ports::identities",
            ));
        };
        Ok(Self {
            identities,
            clock: ports.clock.clone(),
            sessions,
            setup,
            config: config.clone(),
        })
    }

    /// The proxies, headers, and provider name.
    pub fn config(&self) -> &ForwardConfig {
        &self.config
    }

    /// Exchanges the identity a trusted reverse proxy asserts for an RSAuth session. `peer` is
    /// the address of the connection the request arrived on (never one read from
    /// `X-Forwarded-For`); `users` and `names` are every value of the request's
    /// [`ForwardConfig::user_header`] and [`ForwardConfig::name_header`] headers, as bytes.
    ///
    /// Fails with `Unauthorized` unless `peer` lies in `AUTH_FORWARD_PROXIES` and there is
    /// exactly one user value (UTF-8, 1 to 255 characters, no control characters, commas, or
    /// surrounding spaces) and at most one name value of the same form; a disabled account fails
    /// with `Forbidden`. The first sign-in of someone without an account creates one (role
    /// `user`), linked to the provider name and the user; the session's principal is marked
    /// pending while the account waits for approval.
    pub async fn sign_in(
        &self,
        peer: Option<IpAddr>,
        users: &[&[u8]],
        names: &[&[u8]],
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let identity = match self.admit(peer, users, names) {
            Ok(identity) => identity,
            Err(reason) => {
                tracing::info!(reason, peer = ?peer, "rsauth.forward.rejected");
                return Err(AuthError::Unauthorized);
            }
        };
        let now = self.clock.now();
        let pending = self.config.new_accounts() == NewAccounts::Pending;
        let user = if let Some(user) = self.identities.find(&identity.key).await? {
            user
        } else {
            provision(
                self.identities.as_ref(),
                &identity,
                AuthMethod::Forward,
                pending,
                now,
            )
            .await?
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let signed = self
            .sessions
            .start(user, AuthMethod::Forward, client)
            .await?;
        tracing::info!(
            user_id = %signed.user.id,
            ip = ?client.ip(),
            "rsauth.forward.signed-in"
        );
        Ok(signed)
    }

    /// The identity the request asserts, or why it is not believed.
    fn admit(
        &self,
        peer: Option<IpAddr>,
        users: &[&[u8]],
        names: &[&[u8]],
    ) -> Result<Identity, &'static str> {
        let trusted = peer.is_some_and(|peer| {
            self.config
                .proxies()
                .iter()
                .any(|range| range.contains(peer))
        });
        if !trusted {
            return Err("untrusted peer");
        }
        let subject = match users {
            [] => return Err("no user"),
            [user] => value(user).ok_or("malformed user")?,
            _ => return Err("several users"),
        };
        let name = match names {
            [] => None,
            [[]] => None,
            [name] => Some(value(name).ok_or("malformed name")?),
            _ => return Err("several names"),
        };
        let key = IdentityKey {
            provider: Provider::Forward,
            tenant: self.config.provider().to_owned(),
            subject: subject.clone(),
        };
        Ok(Identity::new(key, None, name).preferred_username(Some(subject)))
    }

    /// First-run setup with forward auth: when `setup_token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in with forward auth.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        if principal.method != AuthMethod::Forward {
            return Err(AuthError::forbidden(
                "Setup on this route needs a sign-in through the reverse proxy.",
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

/// One header value as text, when it can only mean one thing: UTF-8, 1 to 255 characters, no
/// control characters, no commas (a list), and no surrounding whitespace.
fn value(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let length = text.chars().count();
    ((1..=MAX_VALUE_CHARS).contains(&length)
        && text.trim() == text
        && !text.chars().any(|char| char.is_control() || char == ','))
    .then(|| text.to_owned())
}

#[cfg(test)]
mod tests;
