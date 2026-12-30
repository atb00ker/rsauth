//! `OidcVerifier`: checks OpenID Connect ID tokens against the provider's signing keys and the
//! configured client, and returns the identity they name.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::request::MAX_TOKEN_BYTES;
use rsauth_core::{
    AuthError, AuthResult, Identity, IdentityKey, IdentityVerifier, OidcConfig, Provider,
};
use rsauth_https::jws::{self, Reason};

use crate::fetch::{DocumentSource, HttpsDocuments};
use crate::keys::{self, Keys, Timing};
use crate::token::Claims;

/// Longest subject accepted (OpenID Connect Core limits `sub` to 255 ASCII characters).
const MAX_SUBJECT_CHARS: usize = 255;
/// Longest preferred username, name, or email kept from a token.
const MAX_HINT_CHARS: usize = 320;

/// Checks ID tokens of the configured clients at one provider:
///
/// - the signature: one of [`OidcConfig::algorithms`] (never `none` or HMAC), with the key the
///   header's `kid` names in the provider's key set;
/// - `iss` the configured issuer, exactly, or one of [`OidcConfig::aliases`];
/// - `aud` contains one of [`OidcConfig::clients`]; with several audiences `azp` must be set, and
///   an `azp` that is present must always be one of them (Google's Android tokens name
///   the web client in `aud` and their own client in `azp`);
/// - `exp`, `nbf`, and `iat` with [`OidcConfig::clock_skew`], and `iat` no older than
///   [`OidcConfig::max_age`];
/// - `sub`, 1 to 255 characters without control characters;
/// - `hd` one of [`OidcConfig::domains`] (in any letter case), when any are configured.
///
/// The identity is linked under [`OidcConfig::provider`] and the issuer. The `nonce` claim is
/// returned with the identity; `OidcService` compares it with the client's.
/// Any failure is `AuthError::Unauthorized`, logged as `rsauth.oidc.token-rejected` with a reason
/// and never with the token: at info level, but at debug level for a token that is only too old. The claims are read only
/// after the signature checks out.
pub struct OidcVerifier {
    provider: Provider,
    keys: Keys,
    issuer: String,
    aliases: Vec<String>,
    domains: Vec<String>,
    clients: Vec<String>,
    algorithms: Vec<String>,
    skew: i64,
    max_age: i64,
}

impl fmt::Debug for OidcVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcVerifier")
            .finish_non_exhaustive()
    }
}

impl OidcVerifier {
    /// A verifier for `config` that fetches the provider's documents over HTTPS
    /// ([`HttpsDocuments`]). Fails with `rsauth.oidc.client-failed` when the HTTPS client cannot
    /// be built. Nothing is fetched until the first token arrives. `hybrid_only` is
    /// [`HttpsDocuments::new`]'s.
    pub fn new(config: &OidcConfig, hybrid_only: bool) -> AuthResult<Self> {
        let source = HttpsDocuments::new(hybrid_only)
            .map_err(|error| AuthError::internal("rsauth.oidc.client-failed", error))?;
        Ok(Self::with_source(config, Arc::new(source)))
    }

    /// A verifier for `config` that gets the provider's documents from `source` (a client of the
    /// application's own, or fixed documents).
    pub fn with_source(config: &OidcConfig, source: Arc<dyn DocumentSource>) -> Self {
        Self::with_timing(config, source, Timing::default())
    }

    pub(crate) fn with_timing(
        config: &OidcConfig,
        source: Arc<dyn DocumentSource>,
        timing: Timing,
    ) -> Self {
        let provider = keys::Provider {
            issuer: config.issuer().to_owned(),
            discovery_url: config.discovery_url(),
            keys_url: config.keys_url().map(str::to_owned),
        };
        Self {
            provider: config.provider(),
            keys: Keys::new(source, provider, timing),
            issuer: config.issuer().to_owned(),
            aliases: config.aliases().to_vec(),
            domains: config.domains().to_vec(),
            clients: config.clients().to_vec(),
            algorithms: config.algorithms().to_vec(),
            skew: config.clock_skew().as_secs(),
            max_age: config.max_age().as_secs(),
        }
    }

    /// The identity of verified `claims`, or why they do not qualify at Unix time `now`.
    fn check(&self, claims: Claims, now: i64) -> Result<Identity, Reason> {
        let issuer = claims.iss.as_deref().ok_or("no issuer")?;
        if issuer != self.issuer && !self.aliases.iter().any(|alias| alias == issuer) {
            return Err("wrong issuer");
        }
        let audience = claims.aud.as_ref().ok_or("no audience")?;
        if !audience.any(&self.clients) {
            return Err("wrong audience");
        }
        match claims.azp.as_deref() {
            Some(azp) if !self.clients.iter().any(|client| client == azp) => {
                return Err("wrong authorized party");
            }
            None if audience.many() => return Err("no authorized party"),
            _ => {}
        }
        let expires = claims.exp.ok_or("no expiry")?;
        if now >= expires.saturating_add(self.skew) {
            return Err("expired");
        }
        if claims
            .nbf
            .is_some_and(|not_before| now.saturating_add(self.skew) < not_before)
        {
            return Err("not yet valid");
        }
        let issued = claims.iat.ok_or("no issue time")?;
        if issued > now.saturating_add(self.skew) {
            return Err("issued in the future");
        }
        if now.saturating_sub(issued) > self.max_age.saturating_add(self.skew) {
            return Err("issued too long ago");
        }
        let subject = claims
            .sub
            .filter(|sub| {
                !sub.is_empty()
                    && sub.chars().count() <= MAX_SUBJECT_CHARS
                    && !sub.chars().any(char::is_control)
            })
            .ok_or("no subject")?;
        if !self.domains.is_empty() {
            let domain = claims.hd.as_deref().ok_or("no hosted domain")?;
            if !self
                .domains
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(domain))
            {
                return Err("wrong hosted domain");
            }
        }
        let hint = |value: Option<String>| {
            value
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty() && value.chars().count() <= MAX_HINT_CHARS)
        };
        let key = IdentityKey {
            provider: self.provider,
            tenant: self.issuer.clone(),
            subject,
        };
        let email = hint(claims.email).filter(|email| email.contains('@'));
        Ok(Identity::new(key, email, hint(claims.name))
            .preferred_username(hint(claims.preferred_username))
            .nonce(claims.nonce))
    }
}

#[async_trait]
impl IdentityVerifier for OidcVerifier {
    async fn verify(&self, token: &str, now: Timestamp) -> AuthResult<Identity> {
        let parts = jws::split(token, &self.algorithms, MAX_TOKEN_BYTES).map_err(reject)?;
        let Some(key) = self.keys.get(&parts.kid).await? else {
            return Err(reject("unknown signing key"));
        };
        if !key.verify(&parts.alg, parts.signed.as_bytes(), &parts.signature) {
            return Err(reject("bad signature"));
        }
        let claims = jws::claims(parts.payload).map_err(reject)?;
        self.check(claims, now.as_second()).map_err(reject)
    }
}

fn reject(reason: Reason) -> AuthError {
    // Anybody who keeps a token long enough can present an expired one.
    if matches!(reason, "expired" | "issued too long ago") {
        tracing::debug!(reason, "rsauth.oidc.token-rejected");
    } else {
        tracing::info!(reason, "rsauth.oidc.token-rejected");
    }
    AuthError::Unauthorized
}

#[cfg(test)]
mod tests;
