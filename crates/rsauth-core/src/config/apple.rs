//! Sign in with Apple settings: an [`OidcConfig`] with Apple's issuer and algorithm fixed, read
//! from the `AUTH_APPLE_*` variables only while `apple` is in `AUTH_METHODS`.

use crate::config::microsoft::NewAccounts;
use crate::config::oidc::Names;
use crate::config::{OidcBuilder, OidcConfig, Reader};
use crate::entities::Provider;

pub(crate) const CLIENT_ID: &str = "AUTH_APPLE_CLIENT_ID";
pub(crate) const CLIENTS: &str = "AUTH_APPLE_CLIENTS";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_APPLE_NEW_ACCOUNTS";
/// Builder-only settings: Apple's are fixed, so these fail only when changed by hand.
pub(crate) const ISSUER: &str = "apple.issuer";
pub(crate) const NAME: &str = "apple.name";
pub(crate) const ALGORITHMS: &str = "apple.algorithms";
pub(crate) const CLOCK_SKEW: &str = "apple.clock_skew";
pub(crate) const KEYS_URL: &str = "apple.keys_url";
pub(crate) const ALIASES: &str = "apple.aliases";
pub(crate) const DOMAINS: &str = "apple.domains";
pub(crate) const MAX_AGE: &str = "apple.max_age";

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

/// Apple's issuer, as its discovery document and identity tokens write it. Its key set
/// (`/auth/keys`) is on the same origin.
pub const APPLE_ISSUER: &str = "https://appleid.apple.com";
/// The only algorithm Apple signs identity tokens with.
const ALGORITHM: &str = "RS256";

impl OidcConfig {
    /// Sign in with Apple for `client_id`: the Services ID of a web app, or the bundle id of an
    /// app on an Apple platform (identity tokens name it in `aud`). Issuer [`APPLE_ISSUER`],
    /// RS256 only, name `Apple`. Accounts are linked under [`Provider::Apple`] and the token's
    /// `sub`.
    pub fn apple(client_id: impl Into<String>) -> OidcBuilder {
        Self::builder(APPLE_ISSUER, client_id)
            .preset(Provider::Apple, NAMES)
            .name("Apple")
            .algorithms(vec![ALGORITHM.to_owned()])
    }
}

/// Reads the `AUTH_APPLE_*` variables; `None` when any is invalid (each is reported to
/// `reader`).
pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<OidcConfig> {
    let client_id = reader.text(CLIENT_ID);
    if client_id.is_none() {
        reader.reject(CLIENT_ID);
    }
    let clients = reader.list::<String>(CLIENTS);
    let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
    OidcConfig::apple(client_id?)
        .clients(clients)
        .new_accounts(new_accounts)
        .read(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes_apple_settings() {
        let config = OidcConfig::apple("com.example.web")
            .clients(vec!["com.example.app".to_owned()])
            .build()
            .expect("valid");
        assert_eq!(config.provider(), Provider::Apple);
        assert_eq!(config.issuer(), APPLE_ISSUER);
        assert!(config.aliases().is_empty());
        assert_eq!(config.keys_url(), None);
        assert_eq!(config.algorithms(), [ALGORITHM]);
        assert_eq!(config.name(), "Apple");
        assert_eq!(config.clients(), ["com.example.web", "com.example.app"]);
        assert_eq!(
            config.discovery_url(),
            "https://appleid.apple.com/.well-known/openid-configuration"
        );
    }

    #[test]
    fn errors_name_apple_variables() {
        let error = OidcConfig::apple("my app")
            .clients(vec!["a b".to_owned()])
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [CLIENT_ID, CLIENTS]);
    }
}
