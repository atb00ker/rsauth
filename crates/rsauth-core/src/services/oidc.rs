//! `OidcService`: the sign-in methods that exchange an ID token for a session, one instance per
//! method: `oidc` (any OpenID Connect provider), `google`, `apple`, `okta`, and `auth0`. The
//! application's front end signs the person in at the provider (authorization code flow with PKCE,
//! or the provider's own SDK) and hands the ID token it got, with the value it made the
//! nonce from, to [`OidcService::sign_in`]. The [`IdentityVerifier`] checks the token; the account linked
//! to the provider, issuer, and subject is loaded, or created on the first sign-in (pending unless
//! the method's `NEW_ACCOUNTS` setting is `active`); and an RSAuth session is issued, which the
//! client then uses like a password session.
//!
//! Built by `AuthService::new` only for the enabled methods (`AUTH_METHODS`). For a method that
//! is not enabled nothing here runs: no route reaches it, no provider metadata or keys are
//! fetched, and the sessions it issued no longer verify.

use std::sync::Arc;
use tracing::Instrument;

use jiff::{SignedDuration, Timestamp};

use crate::config::{NewAccounts, OidcConfig};
use crate::entities::{Identity, Principal, User};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{
    Clock, IdentityRepository, IdentityVerifier, Ports, ReplayRepository, TokenIssuer,
};
use crate::request::MAX_TOKEN_BYTES;
use crate::services::inputs::SignedIn;
use crate::services::provision::provision;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::shared::server_bound;
use crate::values::{AuthMethod, ClientInfo, base64};

/// Longest nonce accepted from a client.
const MAX_NONCE_CHARS: usize = 512;

/// Sign-in with an ID token: exchanges one from an OpenID Connect provider, Google, Apple, Okta, or
/// Auth0 for a session.
pub struct OidcService {
    /// The method this instance serves (`oidc`, `google`, `apple`, `okta`, or `auth0`).
    method: AuthMethod,
    verifier: Arc<dyn IdentityVerifier>,
    identities: Arc<dyn IdentityRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    config: OidcConfig,
    /// `AUTH_PUBLIC_URL`, which the nonce of a sign-in was made for.
    address: String,
    /// The ID tokens already exchanged, on any instance, so each is accepted once.
    replays: Arc<dyn ReplayRepository>,
}

name_only_debug!(OidcService);

impl OidcService {
    /// Serves `method` with the ID token verifier of its port ([`Ports::oidc`],
    /// [`Ports::google`], [`Ports::apple`], [`Ports::okta`], or [`Ports::auth0`]); needs
    /// [`Ports::identities`] and [`Ports::replays`] too.
    pub(crate) fn new(
        ports: &Ports,
        method: AuthMethod,
        config: &OidcConfig,
        address: &str,
        sessions: Arc<SessionService>,
        setup: Arc<Setup>,
    ) -> AuthResult<Self> {
        let verifier = match method {
            AuthMethod::Google => ports.google.clone(),
            AuthMethod::Apple => ports.apple.clone(),
            AuthMethod::Okta => ports.okta.clone(),
            AuthMethod::Auth0 => ports.auth0.clone(),
            _ => ports.oidc.clone(),
        };
        let (Some(verifier), Some(identities), Some(replays)) =
            (verifier, ports.identities.clone(), ports.replays.clone())
        else {
            return Err(AuthError::internal(
                "rsauth.oidc.ports-missing",
                format!(
                    "{method} sign-in needs its verifier port, Ports::identities, and Ports::replays"
                ),
            ));
        };
        Ok(Self {
            method,
            verifier,
            identities,
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            sessions,
            setup,
            config: config.clone(),
            address: address.to_owned(),
            replays,
        })
    }

    /// The method this instance serves.
    pub fn method(&self) -> AuthMethod {
        self.method
    }

    /// The provider's settings: issuer, client id, and the name for sign-in screens.
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Exchanges an ID token for an RSAuth session. `nonce` is the random value the client made
    /// the nonce of its authorization request from: the token's `nonce` claim must be the
    /// base64url SHA-256 of [`AuthConfig::public_url`](crate::AuthConfig::public_url), a line
    /// feed, and `nonce` (ADR-027). An invalid token, a
    /// nonce that does not match, or a token already exchanged (on any instance: the record is
    /// in [`ReplayRepository`]) fails with `Unauthorized`; a disabled account with `Forbidden`;
    /// a missing or oversized `id_token` or `nonce` with a validation error. The first sign-in
    /// of someone without an account creates one (role `user`), linked to the issuer and
    /// subject; the session's principal is marked pending while the account waits for approval.
    pub async fn sign_in(
        &self,
        id_token: &str,
        nonce: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        if id_token.is_empty() || id_token.len() > MAX_TOKEN_BYTES {
            return Err(AuthError::validation(
                "idToken",
                "ID token is missing or too long.",
            ));
        }
        if nonce.is_empty() || nonce.chars().count() > MAX_NONCE_CHARS {
            return Err(AuthError::validation(
                "nonce",
                "Nonce is missing or too long.",
            ));
        }
        let now = self.clock.now();
        // The verifier's refusals carry the method and the address through this span.
        let span =
            tracing::info_span!("rsauth.oidc.sign-in", method = %self.method, ip = ?client.ip());
        let identity = self.verifier.verify(id_token, now).instrument(span).await?;
        if let Err(reason) = self.admit(&identity, nonce) {
            tracing::info!(
                reason,
                method = %self.method,
                ip = ?client.ip(),
                "rsauth.oidc.token-rejected"
            );
            return Err(AuthError::Unauthorized);
        }
        let signed = self.exchange(id_token, &identity, now, client).await?;
        tracing::info!(
            user_id = %signed.user.id,
            method = %self.method,
            ip = ?client.ip(),
            "rsauth.oidc.signed-in"
        );
        Ok(signed)
    }

    /// Records the token as exchanged, then signs the verified `identity` in. Each ID token is
    /// exchanged once in the whole deployment: a copy that leaks after the exchange (logs,
    /// browser history, a proxy) mints no further sessions on any instance. Recording and
    /// checking are one atomic step in shared storage, before the session is created, so of
    /// concurrent exchanges of one token exactly one proceeds.
    async fn exchange(
        &self,
        id_token: &str,
        identity: &Identity,
        now: Timestamp,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        // A signed token (`header.claims.signature`) is keyed by its signed part, not the whole
        // text: an ECDSA signature has a second valid form (`s` and `n - s`), so a copy with the
        // other form would otherwise count as a new token.
        let signed_part = match id_token.rsplit_once('.') {
            Some((signed, _)) if signed.matches('.').count() == 1 => signed,
            _ => id_token,
        };
        let hash = self.tokens.hash(signed_part);
        if !self
            .replays
            .take(&hash, now + self.retention(), now)
            .await?
        {
            tracing::info!(
                reason = "already exchanged",
                method = %self.method,
                ip = ?client.ip(),
                "rsauth.oidc.token-rejected"
            );
            return Err(AuthError::Unauthorized);
        }
        match self.start(identity, now, client).await {
            Ok(signed) => Ok(signed),
            Err(error) => {
                // A token whose exchange failed afterwards is released, so it may be tried
                // again. If the release fails too, the token stays spent: the client starts a
                // new sign-in.
                if let Err(release) = self.replays.release(&hash).await {
                    tracing::warn!(error = %release, "rsauth.oidc.release-failed");
                }
                Err(error)
            }
        }
    }

    /// Whether a verified `identity` may sign in, or why not: it belongs to the configured
    /// provider and issuer and its `nonce` claim is `nonce`.
    fn admit(&self, identity: &Identity, nonce: &str) -> Result<(), &'static str> {
        // A verifier of the application's own must still name an identity of this provider,
        // so a sign-in can never select an account linked to another one.
        if identity.key.provider != self.config.provider()
            || identity.key.tenant != self.config.issuer()
        {
            return Err("wrong provider");
        }
        // The claim must be the nonce made for this server. Compared as hashes, in constant time.
        let expected = server_bound(self.tokens.as_ref(), &self.address, nonce);
        let expected = self.tokens.hash(&base64::encode(expected.as_bytes()));
        let matches = identity
            .nonce
            .as_deref()
            .is_some_and(|claim| self.tokens.hash(claim).matches(&expected));
        if !matches {
            return Err("nonce mismatch");
        }
        Ok(())
    }

    /// The account of a verified `identity` (created on the first sign-in) and its new session.
    async fn start(
        &self,
        identity: &Identity,
        now: Timestamp,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let pending = self.config.new_accounts() == NewAccounts::Pending;
        let user = if let Some(user) = self.identities.find(&identity.key).await? {
            user
        } else {
            provision(
                self.identities.as_ref(),
                identity,
                self.method,
                pending,
                now,
            )
            .await?
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        self.sessions.start(user, self.method, client).await
    }

    /// How long an exchanged ID token is remembered: as long as the verifier could still accept
    /// it (`iat` up to the clock skew ahead, and `max_age` plus the skew old).
    fn retention(&self) -> SignedDuration {
        self.config.max_age() + self.config.clock_skew() + self.config.clock_skew()
    }

    /// Deletes the records of exchanged ID tokens that the verifier could no longer accept
    /// anyway; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.replays.purge(self.clock.now()).await
    }

    /// First-run setup with this method: when `setup_token` matches and no active administrator
    /// exists yet, the caller's account becomes an approved administrator. Fails with
    /// `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or when
    /// the caller did not sign in with this method.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        principal.require_sign_in()?;
        if principal.method != self.method {
            return Err(AuthError::forbidden(format!(
                "Setup on this route needs a sign-in with {}.",
                self.config.name()
            )));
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

#[cfg(all(test, feature = "apple"))]
mod apple;
#[cfg(all(test, feature = "auth0"))]
mod auth0;
#[cfg(all(test, feature = "google"))]
mod google;
#[cfg(all(test, feature = "okta"))]
mod okta;
#[cfg(all(test, feature = "oidc"))]
mod tests;
