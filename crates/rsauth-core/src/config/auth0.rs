//! Auth0 sign-in settings: an [`OidcConfig`] for an Auth0 tenant, whose issuer follows from its
//! domain, read from the `AUTH_AUTH0_*` variables only while `auth0` is in `AUTH_METHODS`.

use crate::config::microsoft::NewAccounts;
use crate::config::oidc::{Names, domain_name};
use crate::config::{OidcBuilder, OidcConfig, Reader};
use crate::entities::Provider;

pub(crate) const DOMAIN: &str = "AUTH_AUTH0_DOMAIN";
pub(crate) const CLIENT_ID: &str = "AUTH_AUTH0_CLIENT_ID";
pub(crate) const CLIENTS: &str = "AUTH_AUTH0_CLIENTS";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_AUTH0_NEW_ACCOUNTS";
/// Builder-only settings: fixed for Auth0, so these fail only when changed by hand.
pub(crate) const NAME: &str = "auth0.name";
pub(crate) const ALGORITHMS: &str = "auth0.algorithms";
pub(crate) const CLOCK_SKEW: &str = "auth0.clock_skew";
pub(crate) const KEYS_URL: &str = "auth0.keys_url";
pub(crate) const ALIASES: &str = "auth0.aliases";
pub(crate) const HOSTED_DOMAINS: &str = "auth0.domains";
pub(crate) const MAX_AGE: &str = "auth0.max_age";

const NAMES: Names = Names {
    issuer: DOMAIN,
    client_id: CLIENT_ID,
    clients: CLIENTS,
    name: NAME,
    algorithms: ALGORITHMS,
    clock_skew: CLOCK_SKEW,
    keys_url: KEYS_URL,
    aliases: ALIASES,
    domains: HOSTED_DOMAINS,
    max_age: MAX_AGE,
};

/// The algorithm Auth0 signs an application's ID tokens with by default. An application set to
/// HS256 cannot sign in: its tokens are signed with the client secret, which RSAuth never holds.
const ALGORITHM: &str = "RS256";

impl OidcConfig {
    /// Auth0 sign-in at the tenant `domain` for the application `client_id`: RS256 only, name
    /// `Auth0`. The domain is the one the client signs in with, as the application's settings
    /// show it (`example.eu.auth0.com`) or the tenant's custom domain, in any letter case and
    /// without a scheme or path. The issuer is `https://<domain>/`, with the trailing slash that
    /// Auth0 writes in its tokens. Accounts are linked under [`Provider::Auth0`], the issuer,
    /// and the token's `sub`.
    pub fn auth0(domain: impl AsRef<str>, client_id: impl Into<String>) -> OidcBuilder {
        let domain = domain.as_ref().trim().to_ascii_lowercase();
        // `build` refuses an empty issuer and names the domain variable.
        let issuer = if domain_name(&domain) {
            format!("https://{domain}/")
        } else {
            String::new()
        };
        Self::builder(issuer, client_id)
            .preset(Provider::Auth0, NAMES)
            .name("Auth0")
            .algorithms(vec![ALGORITHM.to_owned()])
    }
}

/// Reads the `AUTH_AUTH0_*` variables; `None` when any is invalid (each is reported to
/// `reader`).
pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<OidcConfig> {
    let domain = reader.text(DOMAIN);
    if domain.is_none() {
        reader.reject(DOMAIN);
    }
    let client_id = reader.text(CLIENT_ID);
    if client_id.is_none() {
        reader.reject(CLIENT_ID);
    }
    let clients = reader.list::<String>(CLIENTS);
    let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
    OidcConfig::auth0(domain?, client_id?)
        .clients(clients)
        .new_accounts(new_accounts)
        .read(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_the_issuer_from_the_domain() {
        let config = OidcConfig::auth0(" Example.EU.auth0.com ", "web")
            .clients(vec!["android".to_owned()])
            .build()
            .expect("valid");
        assert_eq!(config.provider(), Provider::Auth0);
        assert_eq!(config.issuer(), "https://example.eu.auth0.com/");
        assert!(config.aliases().is_empty());
        assert_eq!(config.keys_url(), None);
        assert_eq!(config.algorithms(), [ALGORITHM]);
        assert_eq!(config.name(), "Auth0");
        assert_eq!(config.clients(), ["web", "android"]);
        assert_eq!(
            config.discovery_url(),
            "https://example.eu.auth0.com/.well-known/openid-configuration"
        );
    }

    #[test]
    fn refuses_anything_but_a_domain() {
        for domain in [
            "",
            "https://example.auth0.com",
            "example.auth0.com/",
            "example.auth0.com/path",
            "example.auth0.com:8443",
            "user@example.auth0.com",
            "example.auth0.com?x=1",
            "a b.auth0.com",
        ] {
            let error = OidcConfig::auth0(domain, "web").build().expect_err(domain);
            assert_eq!(error.fields, [DOMAIN], "{domain}");
        }
    }

    #[test]
    fn errors_name_auth0_variables() {
        let error = OidcConfig::auth0("https://example.auth0.com/", "my app")
            .clients(vec!["a b".to_owned()])
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [DOMAIN, CLIENT_ID, CLIENTS]);
    }
}
