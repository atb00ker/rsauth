//! `OidcConfig`: the settings of sign-in with an ID token exchanged once for a session. The
//! `oidc` method reads them from the `AUTH_OIDC_*` variables (any standards-compliant provider);
//! `google`, `apple`, `okta`, and `auth0` start from presets such as [`OidcConfig::google`] (see
//! `crate::config::google`). Each is read only while its method is in `AUTH_METHODS`.

use std::net::Ipv6Addr;

use jiff::SignedDuration;

use crate::config::microsoft::NewAccounts;
use crate::config::{ConfigError, Reader};
use crate::entities::Provider;

pub(crate) const ISSUER: &str = "AUTH_OIDC_ISSUER";
pub(crate) const CLIENT_ID: &str = "AUTH_OIDC_CLIENT_ID";
pub(crate) const CLIENTS: &str = "AUTH_OIDC_CLIENTS";
pub(crate) const NAME: &str = "AUTH_OIDC_NAME";
pub(crate) const ALGORITHMS: &str = "AUTH_OIDC_ALGORITHMS";
pub(crate) const CLOCK_SKEW_SECS: &str = "AUTH_OIDC_CLOCK_SKEW_SECS";
pub(crate) const KEYS_URL: &str = "AUTH_OIDC_KEYS_URL";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_OIDC_NEW_ACCOUNTS";
pub(crate) const ISSUER_ALIASES: &str = "AUTH_OIDC_ISSUER_ALIASES";
pub(crate) const HOSTED_DOMAINS: &str = "AUTH_OIDC_HOSTED_DOMAINS";
/// Builder-only: how old an ID token may be when it is exchanged.
pub(crate) const MAX_AGE: &str = "oidc.max_age";

/// The settings errors name, per provider: the variables of the `oidc` method.
pub(crate) const NAMES: Names = Names {
    issuer: ISSUER,
    client_id: CLIENT_ID,
    clients: CLIENTS,
    name: NAME,
    algorithms: ALGORITHMS,
    clock_skew: CLOCK_SKEW_SECS,
    keys_url: KEYS_URL,
    aliases: ISSUER_ALIASES,
    domains: HOSTED_DOMAINS,
    max_age: MAX_AGE,
};

/// The variable (or builder setting) each field of an [`OidcBuilder`] is read from, so that
/// [`OidcBuilder::build`] errors name what the operator set.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Names {
    pub(crate) issuer: &'static str,
    pub(crate) client_id: &'static str,
    pub(crate) clients: &'static str,
    pub(crate) name: &'static str,
    pub(crate) algorithms: &'static str,
    pub(crate) clock_skew: &'static str,
    pub(crate) keys_url: &'static str,
    pub(crate) aliases: &'static str,
    pub(crate) domains: &'static str,
    pub(crate) max_age: &'static str,
}

/// The signature algorithms an ID token may use, by their JOSE names; the ML-DSA ones are those
/// of RFC 9964 (FIPS 204). HMAC (`HS*`) and `none` are never accepted: an HMAC key would be the
/// client secret, and a public client has none.
pub const OIDC_ALGORITHMS: [&str; 12] = [
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
];
/// The algorithms accepted by default: what common providers sign ID tokens with.
const DEFAULT_ALGORITHMS: [&str; 2] = ["RS256", "ES256"];
const DEFAULT_NAME: &str = "OpenID Connect";
const DEFAULT_SKEW_SECS: u32 = 60;
/// Most clock skew accepted, in seconds.
const MAX_SKEW_SECS: u32 = 600;
/// How old an ID token may be by default: the client exchanges it right after the sign-in.
const DEFAULT_MAX_AGE_MINUTES: i64 = 10;
/// Longest issuer, URL, or client id accepted.
const MAX_URL_CHARS: usize = 512;
const MAX_VALUE_CHARS: usize = 256;
const MAX_NAME_CHARS: usize = 64;
/// Most issuer aliases accepted.
const MAX_ALIASES: usize = 4;
/// Most client ids accepted besides the first.
const MAX_CLIENTS: usize = 16;
/// Most hosted domains accepted.
const MAX_DOMAINS: usize = 32;
/// Longest domain name (RFC 1035).
const MAX_DOMAIN_CHARS: usize = 253;

/// Settings of sign-in with an ID token: which provider (by its issuer URL) and which clients'
/// ID tokens are accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcConfig {
    provider: Provider,
    issuer: String,
    /// The accepted client ids, the main one first.
    clients: Vec<String>,
    name: String,
    algorithms: Vec<String>,
    clock_skew: SignedDuration,
    max_age: SignedDuration,
    keys_url: Option<String>,
    new_accounts: NewAccounts,
    aliases: Vec<String>,
    domains: Vec<String>,
}

impl OidcConfig {
    /// Starts from the defaults for the provider at `issuer` (exactly as its ID tokens write
    /// `iss`) and the client (`aud`) with `client_id`.
    pub fn builder(issuer: impl Into<String>, client_id: impl Into<String>) -> OidcBuilder {
        OidcBuilder {
            names: NAMES,
            provider: Provider::Oidc,
            issuer: issuer.into(),
            client_id: client_id.into(),
            clients: Vec::new(),
            name: DEFAULT_NAME.to_owned(),
            algorithms: DEFAULT_ALGORITHMS.map(str::to_owned).to_vec(),
            clock_skew: SignedDuration::from_secs(DEFAULT_SKEW_SECS.into()),
            max_age: SignedDuration::from_mins(DEFAULT_MAX_AGE_MINUTES),
            keys_url: None,
            new_accounts: NewAccounts::default(),
            aliases: Vec::new(),
            domains: Vec::new(),
        }
    }

    /// The provider that accounts are linked under: [`Provider::Oidc`] for the `oidc` method,
    /// [`Provider::Google`] for [`OidcConfig::google`], and so on for the other presets.
    pub fn provider(&self) -> Provider {
        self.provider
    }

    /// The issuer URL, compared exactly with the discovery document's `issuer` and each ID
    /// token's `iss`.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The main client id: what a sign-in screen starts the sign-in with.
    pub fn client_id(&self) -> &str {
        &self.clients[0]
    }

    /// Every accepted client id, the main one first ([`OidcBuilder::clients`] adds the others):
    /// an ID token must name one in `aud`, and its `azp`, when set, must be one too.
    pub fn clients(&self) -> &[String] {
        &self.clients
    }

    /// The provider's name for sign-in screens (`AUTH_OIDC_NAME`). Default `OpenID Connect`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The accepted signature algorithms, by their JOSE names. Default `RS256` and `ES256`.
    pub fn algorithms(&self) -> &[String] {
        &self.algorithms
    }

    /// Clock skew tolerated on `exp`, `nbf`, and `iat`. Default 60 seconds.
    pub fn clock_skew(&self) -> SignedDuration {
        self.clock_skew
    }

    /// How long after `iat` an ID token may still be exchanged for a session. Default 10
    /// minutes.
    pub fn max_age(&self) -> SignedDuration {
        self.max_age
    }

    /// The key set URL the discovery document must name when the provider publishes its keys on
    /// another origin than the issuer (`AUTH_OIDC_KEYS_URL`). `None` (the default) requires the
    /// same origin.
    pub fn keys_url(&self) -> Option<&str> {
        self.keys_url.as_deref()
    }

    /// What the first sign-in of someone without an account creates. Default
    /// [`NewAccounts::Pending`].
    pub fn new_accounts(&self) -> NewAccounts {
        self.new_accounts
    }

    /// Other `iss` values accepted in ID tokens besides [`OidcConfig::issuer`]
    /// (`AUTH_OIDC_ISSUER_ALIASES`), for providers that write their issuer in more than one form
    /// (Google: `accounts.google.com` and `https://accounts.google.com`). The discovery document
    /// must still name the issuer itself, and accounts are linked under the issuer. Default none.
    pub fn aliases(&self) -> &[String] {
        &self.aliases
    }

    /// The hosted domains an ID token's `hd` claim must name, in lowercase
    /// (`AUTH_OIDC_HOSTED_DOMAINS`). Empty (the default) does not read `hd`; otherwise a token
    /// without `hd`, or with another domain, is refused. Google sets `hd` to the Workspace (or
    /// Cloud Identity) domain of the account and leaves it out for consumer accounts.
    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// Where the provider publishes its metadata: the issuer plus
    /// `/.well-known/openid-configuration`.
    pub fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        )
    }

    /// Reads the `AUTH_OIDC_*` variables; `None` when any is invalid (each is reported to
    /// `reader`).
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let issuer = reader.text(ISSUER);
        let client_id = reader.text(CLIENT_ID);
        let clients = reader.list::<String>(CLIENTS);
        if issuer.is_none() {
            reader.reject(ISSUER);
        }
        if client_id.is_none() {
            reader.reject(CLIENT_ID);
        }
        let name = reader.text(NAME);
        let algorithms = reader.list::<String>(ALGORITHMS);
        // 0 is allowed: no tolerance for a clock that differs.
        let skew = reader.count(CLOCK_SKEW_SECS, DEFAULT_SKEW_SECS, MAX_SKEW_SECS);
        let keys_url = reader.text(KEYS_URL);
        let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
        let aliases = reader.list::<String>(ISSUER_ALIASES);
        let domains = reader.list::<String>(HOSTED_DOMAINS);
        let mut builder = Self::builder(issuer?, client_id?)
            .clients(clients)
            .clock_skew(SignedDuration::from_secs(skew.into()))
            .new_accounts(new_accounts)
            .aliases(aliases)
            .domains(domains);
        if let Some(name) = name {
            builder = builder.name(name);
        }
        if !algorithms.is_empty() {
            builder = builder.algorithms(algorithms);
        }
        if let Some(url) = keys_url {
            builder = builder.keys_url(url);
        }
        builder.read(reader)
    }
}

/// Builds an [`OidcConfig`]; [`OidcBuilder::build`] validates it, and its errors name the
/// matching `AUTH_OIDC_*` variables.
#[derive(Clone, Debug)]
pub struct OidcBuilder {
    names: Names,
    provider: Provider,
    issuer: String,
    client_id: String,
    clients: Vec<String>,
    name: String,
    algorithms: Vec<String>,
    clock_skew: SignedDuration,
    max_age: SignedDuration,
    keys_url: Option<String>,
    new_accounts: NewAccounts,
    aliases: Vec<String>,
    domains: Vec<String>,
}

impl OidcBuilder {
    /// A builder for `provider` whose errors name `names`.
    pub(crate) fn preset(mut self, provider: Provider, names: Names) -> Self {
        self.provider = provider;
        self.names = names;
        self
    }

    /// Other client ids to accept besides the main one, at most 16, each 1 to 256 characters
    /// without whitespace, control characters, or commas: the other apps of the same deployment
    /// (for Google, the Android client, whose tokens name the web client in `aud` and
    /// themselves in `azp`). Duplicates and the main one are dropped.
    #[must_use]
    pub fn clients(mut self, clients: Vec<String>) -> Self {
        self.clients = clients;
        self
    }

    /// Builds, reporting every invalid field to `reader`.
    pub(crate) fn read(self, reader: &mut Reader<'_>) -> Option<OidcConfig> {
        match self.build() {
            Ok(config) => Some(config),
            Err(error) => {
                for field in error.fields {
                    reader.reject(field);
                }
                None
            }
        }
    }

    /// The provider's name for sign-in screens, 1 to 64 characters.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// The accepted signature algorithms, in any letter case, from [`OIDC_ALGORITHMS`]. At
    /// least one.
    #[must_use]
    pub fn algorithms(mut self, algorithms: Vec<String>) -> Self {
        self.algorithms = algorithms;
        self
    }

    /// Clock skew tolerated on `exp`, `nbf`, and `iat`: 0 to 600 seconds.
    #[must_use]
    pub fn clock_skew(mut self, skew: SignedDuration) -> Self {
        self.clock_skew = skew;
        self
    }

    /// How long after `iat` an ID token may still be exchanged: 1 second to 1 day.
    #[must_use]
    pub fn max_age(mut self, max_age: SignedDuration) -> Self {
        self.max_age = max_age;
        self
    }

    /// The key set URL the discovery document must name, for a provider that publishes its keys
    /// on another origin than the issuer. Same scheme rules as the issuer.
    #[must_use]
    pub fn keys_url(mut self, url: impl Into<String>) -> Self {
        self.keys_url = Some(url.into());
        self
    }

    #[must_use]
    pub fn new_accounts(mut self, new_accounts: NewAccounts) -> Self {
        self.new_accounts = new_accounts;
        self
    }

    /// Other `iss` values to accept, at most 4, each 1 to 256 characters without whitespace,
    /// control characters, or commas. Duplicates and the issuer itself are dropped.
    #[must_use]
    pub fn aliases(mut self, aliases: Vec<String>) -> Self {
        self.aliases = aliases;
        self
    }

    /// The hosted domains the `hd` claim must name, at most 32 domain names (letters, digits,
    /// hyphens, and dots, in any letter case). Empty does not check `hd`.
    #[must_use]
    pub fn domains(mut self, domains: Vec<String>) -> Self {
        self.domains = domains;
        self
    }

    pub fn build(self) -> Result<OidcConfig, ConfigError> {
        let algorithms: Option<Vec<String>> = self
            .algorithms
            .iter()
            .map(|algorithm| {
                OIDC_ALGORITHMS
                    .iter()
                    .find(|known| known.eq_ignore_ascii_case(algorithm.trim()))
                    .map(|known| (*known).to_owned())
            })
            .collect();
        let algorithms = algorithms.filter(|algorithms| !algorithms.is_empty());
        let plain = |value: &str| {
            !value.is_empty()
                && value.chars().count() <= MAX_VALUE_CHARS
                && !value
                    .chars()
                    .any(|char| char.is_whitespace() || char.is_control() || char == ',')
        };
        let name = self.name.trim().to_owned();
        let aliases = unique(
            self.aliases
                .iter()
                .map(|alias| alias.trim().to_owned())
                .filter(|alias| *alias != self.issuer)
                .collect(),
        );
        let domains = unique(
            self.domains
                .iter()
                .map(|domain| domain.trim().to_ascii_lowercase())
                .collect(),
        );
        let clients = unique(
            std::iter::once(self.client_id.clone())
                .chain(self.clients.iter().map(|client| client.trim().to_owned()))
                .collect(),
        );
        let names = self.names;
        let checks = [
            (names.issuer, url(&self.issuer)),
            (names.client_id, plain(&self.client_id)),
            (
                names.clients,
                clients.len() <= MAX_CLIENTS + 1 && clients[1..].iter().all(|client| plain(client)),
            ),
            (
                names.name,
                !name.is_empty()
                    && name.chars().count() <= MAX_NAME_CHARS
                    && !name.chars().any(char::is_control),
            ),
            (names.algorithms, algorithms.is_some()),
            (
                names.clock_skew,
                self.clock_skew >= SignedDuration::ZERO
                    && self.clock_skew <= SignedDuration::from_secs(MAX_SKEW_SECS.into()),
            ),
            (names.keys_url, self.keys_url.as_deref().is_none_or(url)),
            (
                names.aliases,
                aliases.len() <= MAX_ALIASES && aliases.iter().all(|alias| plain(alias)),
            ),
            (
                names.domains,
                domains.len() <= MAX_DOMAINS && domains.iter().all(|domain| domain_name(domain)),
            ),
            (
                names.max_age,
                self.max_age >= SignedDuration::from_secs(1)
                    && self.max_age <= SignedDuration::from_hours(24),
            ),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(field, _)| field)
            .collect();
        match algorithms {
            Some(algorithms) if fields.is_empty() => Ok(OidcConfig {
                provider: self.provider,
                issuer: self.issuer,
                clients,
                name,
                algorithms: unique(algorithms),
                clock_skew: self.clock_skew,
                max_age: self.max_age,
                keys_url: self.keys_url,
                new_accounts: self.new_accounts,
                aliases,
                domains,
            }),
            _ => Err(ConfigError::new(fields)),
        }
    }
}

/// `values` without repeats, in their first order.
fn unique(values: Vec<String>) -> Vec<String> {
    let mut unique = Vec::with_capacity(values.len());
    for value in values {
        if !unique.contains(&value) {
            unique.push(value);
        }
    }
    unique
}

/// Whether `value` is a domain name: dot-separated labels of 1 to 63 lowercase letters, digits,
/// and inner hyphens, at most 253 characters.
pub(crate) fn domain_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_DOMAIN_CHARS
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|char| char.is_ascii_lowercase() || char.is_ascii_digit() || char == '-')
        })
}

/// Whether `value` is an origin exactly as browsers write it (`new URL(value).origin`), since
/// clients hash that text: a [`url`] of a lowercase ASCII host (`xn--` for other scripts) or a
/// shortened IPv6 address, and a port only when it is not the scheme's default.
pub(crate) fn origin(value: &str) -> bool {
    let Some((scheme, authority)) = value.split_once("://") else {
        return false;
    };
    // The colons of an IPv6 address are inside its brackets.
    let split = authority
        .rfind(':')
        .filter(|at| !authority[*at..].contains(']'));
    let (host, port) = split.map_or((authority, None), |at| {
        (&authority[..at], Some(&authority[at + 1..]))
    });
    let default = if scheme == "https" { 443 } else { 80 };
    let port_ok = port.is_none_or(|text| {
        text.parse::<u16>()
            .is_ok_and(|port| port != default && port.to_string() == text)
    });
    let host_ok = match host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        Some(address) => address
            .parse::<Ipv6Addr>()
            .is_ok_and(|parsed| parsed.to_string() == address),
        None => host
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_')),
    };
    url(value) && host_ok && port_ok
}

/// Whether `value` is an issuer or key set URL RSAuth fetches from: `https://` with a host, or
/// `http://` to the loopback host (`localhost`, `127.0.0.1`, `[::1]`) for local providers and
/// tests; no user info, query, or fragment; no whitespace or control characters.
pub(crate) fn url(value: &str) -> bool {
    if value.is_empty()
        || value.chars().count() > MAX_URL_CHARS
        || value
            .chars()
            .any(|char| char.is_whitespace() || char.is_control())
        || value.contains(['?', '#'])
    {
        return false;
    }
    let (secure, rest) = if let Some(rest) = value.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (false, rest)
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((host, port)) if port.is_empty() || port.starts_with(':') => host,
            _ => return false,
        },
        None => authority.split(':').next().unwrap_or_default(),
    };
    if host.is_empty() {
        return false;
    }
    secure
        || matches!(
            host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER_URL: &str = "https://auth.example.com";

    #[test]
    fn applies_the_defaults() {
        let config = OidcConfig::builder(ISSUER_URL, "my-app")
            .build()
            .expect("valid");
        assert_eq!(config.issuer(), ISSUER_URL);
        assert_eq!(config.client_id(), "my-app");
        assert_eq!(config.name(), "OpenID Connect");
        assert_eq!(config.algorithms(), ["RS256", "ES256"]);
        assert_eq!(config.clock_skew(), SignedDuration::from_secs(60));
        assert_eq!(config.max_age(), SignedDuration::from_mins(10));
        assert_eq!(config.keys_url(), None);
        assert_eq!(config.new_accounts(), NewAccounts::Pending);
        assert!(config.aliases().is_empty());
        assert!(config.domains().is_empty());
        assert_eq!(
            config.discovery_url(),
            "https://auth.example.com/.well-known/openid-configuration"
        );
        let slash = OidcConfig::builder("https://example.com/realms/a/", "my-app")
            .build()
            .expect("valid");
        assert_eq!(
            slash.discovery_url(),
            "https://example.com/realms/a/.well-known/openid-configuration"
        );
    }

    #[test]
    fn accepts_https_issuers_and_loopback_http() {
        for issuer in [
            "https://auth.example.com",
            "https://auth.example.com:8443/path",
            "http://localhost:9091",
            "http://127.0.0.1:9091",
            "http://[::1]:9091",
            "https://[2001:db8::1]",
        ] {
            assert!(url(issuer), "{issuer}");
        }
        for issuer in [
            "http://auth.example.com",
            "http://localhost.example.com",
            "ftp://auth.example.com",
            "https://",
            "https://user@auth.example.com",
            "https://auth.example.com?x=1",
            "https://auth.example.com#x",
            "https://auth .example.com",
            "auth.example.com",
            "https://[::1",
            "",
        ] {
            assert!(!url(issuer), "{issuer}");
        }
    }

    #[test]
    fn algorithms_come_from_the_asymmetric_set() {
        let config = OidcConfig::builder(ISSUER_URL, "my-app")
            .algorithms(vec![
                "rs256".to_owned(),
                "eddsa".to_owned(),
                "RS256".to_owned(),
            ])
            .build()
            .expect("valid");
        assert_eq!(config.algorithms(), ["RS256", "EdDSA"]);
        for bad in [vec![], vec!["none".to_owned()], vec!["HS256".to_owned()]] {
            let error = OidcConfig::builder(ISSUER_URL, "my-app")
                .algorithms(bad)
                .build()
                .expect_err("invalid");
            assert_eq!(error.fields, [ALGORITHMS]);
        }
    }

    #[test]
    fn keeps_aliases_and_lowercase_domains() {
        let config = OidcConfig::builder("https://accounts.example.com", "my-app")
            .aliases(vec![
                "accounts.example.com".to_owned(),
                " accounts.example.com ".to_owned(),
                "https://accounts.example.com".to_owned(),
            ])
            .domains(vec![
                "Example.COM".to_owned(),
                "example.com".to_owned(),
                "sub-1.example.org".to_owned(),
            ])
            .build()
            .expect("valid");
        assert_eq!(config.aliases(), ["accounts.example.com"]);
        assert_eq!(config.domains(), ["example.com", "sub-1.example.org"]);
    }

    #[test]
    fn refuses_bad_aliases_and_domains() {
        for (aliases, domains) in [
            (vec!["a b".to_owned()], vec![]),
            (vec!["a,b".to_owned()], vec![]),
            (
                (0..5).map(|index| format!("alias-{index}")).collect(),
                vec![],
            ),
        ] {
            let error = OidcConfig::builder(ISSUER_URL, "my-app")
                .aliases(aliases)
                .domains(domains)
                .build()
                .expect_err("invalid");
            assert_eq!(error.fields, [ISSUER_ALIASES]);
        }
        for domain in [
            "",
            "example..com",
            "-example.com",
            "example-.com",
            "exa mple.com",
            "*.example.com",
            "example.com.",
            &format!("{}.com", "a".repeat(64)),
        ] {
            let error = OidcConfig::builder(ISSUER_URL, "my-app")
                .domains(vec![domain.to_owned()])
                .build()
                .expect_err(domain);
            assert_eq!(error.fields, [HOSTED_DOMAINS], "{domain}");
        }
    }

    #[test]
    fn accepts_more_clients() {
        let config = OidcConfig::builder(ISSUER_URL, "web")
            .clients(vec![
                " android ".to_owned(),
                "web".to_owned(),
                "android".to_owned(),
            ])
            .build()
            .expect("valid");
        assert_eq!(config.client_id(), "web");
        assert_eq!(config.clients(), ["web", "android"]);
        assert_eq!(config.provider(), Provider::Oidc);
        for bad in [
            vec!["a b".to_owned()],
            (0..17).map(|index| format!("client-{index}")).collect(),
        ] {
            let error = OidcConfig::builder(ISSUER_URL, "web")
                .clients(bad)
                .build()
                .expect_err("invalid");
            assert_eq!(error.fields, [CLIENTS]);
        }
    }

    #[test]
    fn reports_every_invalid_setting() {
        let error = OidcConfig::builder("http://auth.example.com", "my app")
            .name(" ")
            .clock_skew(SignedDuration::from_secs(601))
            .max_age(SignedDuration::ZERO)
            .keys_url("keys")
            .build()
            .expect_err("invalid");
        assert_eq!(
            error.fields,
            [ISSUER, CLIENT_ID, NAME, CLOCK_SKEW_SECS, KEYS_URL, MAX_AGE]
        );
    }
}
