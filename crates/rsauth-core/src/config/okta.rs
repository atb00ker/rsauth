//! Okta sign-in settings: an [`OidcConfig`] for an Okta organization with its algorithm fixed,
//! read from the `AUTH_OKTA_*` variables only while `okta` is in `AUTH_METHODS`.

use crate::config::microsoft::NewAccounts;
use crate::config::oidc::Names;
use crate::config::{OidcBuilder, OidcConfig, Reader};
use crate::entities::Provider;

pub(crate) const ISSUER: &str = "AUTH_OKTA_ISSUER";
pub(crate) const CLIENT_ID: &str = "AUTH_OKTA_CLIENT_ID";
pub(crate) const CLIENTS: &str = "AUTH_OKTA_CLIENTS";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_OKTA_NEW_ACCOUNTS";
/// Builder-only settings: fixed for Okta, so these fail only when changed by hand.
pub(crate) const NAME: &str = "okta.name";
pub(crate) const ALGORITHMS: &str = "okta.algorithms";
pub(crate) const CLOCK_SKEW: &str = "okta.clock_skew";
pub(crate) const KEYS_URL: &str = "okta.keys_url";
pub(crate) const ALIASES: &str = "okta.aliases";
pub(crate) const DOMAINS: &str = "okta.domains";
pub(crate) const MAX_AGE: &str = "okta.max_age";

const NAMES: Names = Names {
    issuer: ISSUER,
    client_id: CLIENT_ID,
    clients: CLIENTS,
    name: NAME,
    algorithms: ALGORITHMS,
    clock_skew: CLOCK_SKEW,
    keys_url: KEYS_URL,
    aliases: ALIASES,
    domains: DOMAINS,
    max_age: MAX_AGE,
};

/// The only algorithm Okta signs ID tokens with.
const ALGORITHM: &str = "RS256";

impl OidcConfig {
    /// Okta sign-in at `issuer` for the application `client_id`: RS256 only, name `Okta`. The
    /// issuer is the one the client signs in with, exactly as the ID tokens write it: the
    /// organization (`https://example.okta.com`, or its custom domain) or one of its custom
    /// authorization servers (`https://example.okta.com/oauth2/default`). Accounts are linked
    /// under [`Provider::Okta`], the issuer, and the token's `sub`.
    pub fn okta(issuer: impl Into<String>, client_id: impl Into<String>) -> OidcBuilder {
        Self::builder(issuer, client_id)
            .preset(Provider::Okta, NAMES)
            .name("Okta")
            .algorithms(vec![ALGORITHM.to_owned()])
    }
}

/// Reads the `AUTH_OKTA_*` variables; `None` when any is invalid (each is reported to `reader`).
pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<OidcConfig> {
    let issuer = reader.text(ISSUER);
    if issuer.is_none() {
        reader.reject(ISSUER);
    }
    let client_id = reader.text(CLIENT_ID);
    if client_id.is_none() {
        reader.reject(CLIENT_ID);
    }
    let clients = reader.list::<String>(CLIENTS);
    let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
    OidcConfig::okta(issuer?, client_id?)
        .clients(clients)
        .new_accounts(new_accounts)
        .read(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_issuer_and_fixes_the_rest() {
        for issuer in [
            "https://example.okta.com",
            "https://example.okta.com/oauth2/default",
            "https://login.example.com",
        ] {
            let config = OidcConfig::okta(issuer, "web")
                .clients(vec!["android".to_owned()])
                .build()
                .expect("valid");
            assert_eq!(config.provider(), Provider::Okta);
            assert_eq!(config.issuer(), issuer);
            assert!(config.aliases().is_empty());
            assert_eq!(config.keys_url(), None);
            assert_eq!(config.algorithms(), [ALGORITHM]);
            assert_eq!(config.name(), "Okta");
            assert_eq!(config.clients(), ["web", "android"]);
            assert_eq!(
                config.discovery_url(),
                format!("{issuer}/.well-known/openid-configuration")
            );
        }
    }

    #[test]
    fn errors_name_okta_variables() {
        let error = OidcConfig::okta("example.okta.com", "my app")
            .clients(vec!["a b".to_owned()])
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [ISSUER, CLIENT_ID, CLIENTS]);
    }
}
