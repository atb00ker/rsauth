//! Google sign-in settings: an [`OidcConfig`] with Google's issuer, key set, and algorithm fixed,
//! read from the `AUTH_GOOGLE_*` variables only while `google` is in `AUTH_METHODS`.

use crate::config::microsoft::NewAccounts;
use crate::config::oidc::Names;
use crate::config::{OidcBuilder, OidcConfig, Reader};
use crate::entities::Provider;

pub(crate) const CLIENT_ID: &str = "AUTH_GOOGLE_CLIENT_ID";
pub(crate) const CLIENTS: &str = "AUTH_GOOGLE_CLIENTS";
pub(crate) const HOSTED_DOMAINS: &str = "AUTH_GOOGLE_HOSTED_DOMAINS";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_GOOGLE_NEW_ACCOUNTS";
/// Builder-only settings: Google's are fixed, so these fail only when changed by hand.
pub(crate) const ISSUER: &str = "google.issuer";
pub(crate) const NAME: &str = "google.name";
pub(crate) const ALGORITHMS: &str = "google.algorithms";
pub(crate) const CLOCK_SKEW: &str = "google.clock_skew";
pub(crate) const KEYS_URL: &str = "google.keys_url";
pub(crate) const ALIASES: &str = "google.aliases";
pub(crate) const MAX_AGE: &str = "google.max_age";

const NAMES: Names = Names {
    issuer: ISSUER,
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

/// Google's issuer, as its discovery document and ID tokens write it.
pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
/// Google's signing keys, on another origin than the issuer (its discovery document names them).
pub const GOOGLE_KEYS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
/// The other form of the issuer that Google writes in some ID tokens.
const ALIAS: &str = "accounts.google.com";
/// The only algorithm Google signs ID tokens with.
const ALGORITHM: &str = "RS256";

impl OidcConfig {
    /// Google sign-in for the OAuth client `client_id` (the web client of the Google Cloud
    /// project, which Android and iOS tokens name in `aud`): issuer [`GOOGLE_ISSUER`] (and
    /// `accounts.google.com`), keys at [`GOOGLE_KEYS_URL`], RS256 only, name `Google`.
    /// Accounts are linked under [`Provider::Google`] and the token's `sub`.
    pub fn google(client_id: impl Into<String>) -> OidcBuilder {
        Self::builder(GOOGLE_ISSUER, client_id)
            .preset(Provider::Google, NAMES)
            .name("Google")
            .algorithms(vec![ALGORITHM.to_owned()])
            .keys_url(GOOGLE_KEYS_URL)
            .aliases(vec![ALIAS.to_owned()])
    }
}

/// Reads the `AUTH_GOOGLE_*` variables; `None` when any is invalid (each is reported to
/// `reader`).
pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<OidcConfig> {
    let client_id = reader.text(CLIENT_ID);
    if client_id.is_none() {
        reader.reject(CLIENT_ID);
    }
    let clients = reader.list::<String>(CLIENTS);
    let domains = reader.list::<String>(HOSTED_DOMAINS);
    let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
    OidcConfig::google(client_id?)
        .clients(clients)
        .domains(domains)
        .new_accounts(new_accounts)
        .read(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes_google_settings() {
        let config = OidcConfig::google("web.apps.googleusercontent.com")
            .clients(vec!["android.apps.googleusercontent.com".to_owned()])
            .build()
            .expect("valid");
        assert_eq!(config.provider(), Provider::Google);
        assert_eq!(config.issuer(), GOOGLE_ISSUER);
        assert_eq!(config.aliases(), [ALIAS]);
        assert_eq!(config.keys_url(), Some(GOOGLE_KEYS_URL));
        assert_eq!(config.algorithms(), [ALGORITHM]);
        assert_eq!(config.name(), "Google");
        assert_eq!(config.client_id(), "web.apps.googleusercontent.com");
        assert_eq!(
            config.clients(),
            [
                "web.apps.googleusercontent.com",
                "android.apps.googleusercontent.com"
            ]
        );
    }

    #[test]
    fn errors_name_google_variables() {
        let error = OidcConfig::google("my app")
            .clients(vec!["a b".to_owned()])
            .domains(vec!["*.example.com".to_owned()])
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [CLIENT_ID, CLIENTS, HOSTED_DOMAINS]);
    }
}
