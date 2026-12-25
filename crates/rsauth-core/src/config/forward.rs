//! `ForwardConfig`: the settings of forward-auth sign-in (ADR-021), read from the
//! `AUTH_FORWARD_*` variables only while `forward` is in `AUTH_METHODS`.

use crate::config::{ConfigError, NewAccounts, Reader};
use crate::values::IpRange;

pub(crate) const PROVIDER: &str = "AUTH_FORWARD_PROVIDER";
pub(crate) const PROXIES: &str = "AUTH_FORWARD_PROXIES";
pub(crate) const USER_HEADER: &str = "AUTH_FORWARD_USER_HEADER";
pub(crate) const NAME_HEADER: &str = "AUTH_FORWARD_NAME_HEADER";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_FORWARD_NEW_ACCOUNTS";

/// The header the proxy names the signed-in user in, by default (Authelia, and others).
const DEFAULT_USER_HEADER: &str = "remote-user";
/// The header the proxy names the person's display name in, by default.
const DEFAULT_NAME_HEADER: &str = "remote-name";
const MAX_PROVIDER_CHARS: usize = 64;
const MAX_HEADER_CHARS: usize = 64;
/// Most proxy ranges accepted.
const MAX_PROXIES: usize = 16;
/// Headers that carry something else and must never be read as an identity.
const RESERVED: [&str; 8] = [
    "authorization",
    "connection",
    "content-length",
    "content-type",
    "cookie",
    "host",
    "x-forwarded-for",
    "x-request-id",
];

/// Settings of forward-auth sign-in: which reverse proxies may assert an identity, in which
/// headers, and under which provider name accounts are linked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardConfig {
    provider: String,
    proxies: Vec<IpRange>,
    user_header: String,
    name_header: String,
    new_accounts: NewAccounts,
}

impl ForwardConfig {
    /// Starts from the defaults with the provider name accounts are linked under
    /// (`AUTH_FORWARD_PROVIDER`, for example `authelia`) and the addresses of the reverse proxies
    /// that may assert an identity (`AUTH_FORWARD_PROXIES`): the peer of the connection itself,
    /// never an address read from `X-Forwarded-For`.
    pub fn builder(provider: impl Into<String>, proxies: Vec<IpRange>) -> ForwardBuilder {
        ForwardBuilder {
            config: Self {
                provider: provider.into(),
                proxies,
                user_header: DEFAULT_USER_HEADER.to_owned(),
                name_header: DEFAULT_NAME_HEADER.to_owned(),
                new_accounts: NewAccounts::default(),
            },
        }
    }

    /// The provider name accounts are linked under (the identity key's `tenant`). Changing it
    /// links everyone to new accounts.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The peers whose identity headers are read (`AUTH_FORWARD_PROXIES`).
    pub fn proxies(&self) -> &[IpRange] {
        &self.proxies
    }

    /// The header that names the signed-in user, lowercase (`AUTH_FORWARD_USER_HEADER`, default
    /// `remote-user`). Its value is the stable subject accounts are linked by.
    pub fn user_header(&self) -> &str {
        &self.user_header
    }

    /// The header that names the person's display name, lowercase (`AUTH_FORWARD_NAME_HEADER`,
    /// default `remote-name`). It only seeds a new account's display name.
    pub fn name_header(&self) -> &str {
        &self.name_header
    }

    /// What the first sign-in of someone without an account creates
    /// (`AUTH_FORWARD_NEW_ACCOUNTS`, default `pending`).
    pub fn new_accounts(&self) -> NewAccounts {
        self.new_accounts
    }

    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        // A missing provider builds as empty, so the builder names it with everything else.
        let provider = reader.text(PROVIDER).unwrap_or_default();
        let proxies = reader.list::<IpRange>(PROXIES);
        let user_header = reader.text(USER_HEADER);
        let name_header = reader.text(NAME_HEADER);
        let new_accounts = reader.choice(NEW_ACCOUNTS, NewAccounts::default());
        let mut builder = Self::builder(provider, proxies).new_accounts(new_accounts);
        if let Some(header) = user_header {
            builder = builder.user_header(header);
        }
        if let Some(header) = name_header {
            builder = builder.name_header(header);
        }
        match builder.build() {
            Ok(config) => Some(config),
            Err(error) => {
                for field in error.fields {
                    reader.reject(field);
                }
                None
            }
        }
    }
}

/// Builds a [`ForwardConfig`]; [`ForwardBuilder::build`] validates it, and its errors name the
/// matching `AUTH_FORWARD_*` variables.
#[derive(Clone, Debug)]
pub struct ForwardBuilder {
    config: ForwardConfig,
}

impl ForwardBuilder {
    /// The header that names the signed-in user (any letter case).
    pub fn user_header(mut self, header: impl Into<String>) -> Self {
        self.config.user_header = header.into();
        self
    }

    /// The header that names the person's display name (any letter case).
    pub fn name_header(mut self, header: impl Into<String>) -> Self {
        self.config.name_header = header.into();
        self
    }

    pub fn new_accounts(mut self, new_accounts: NewAccounts) -> Self {
        self.config.new_accounts = new_accounts;
        self
    }

    /// The provider name has 1 to 64 lowercase letters, digits, `.`, `_`, or `-`; there are 1 to
    /// 16 proxy ranges, none of them a whole address family (`/0`); and the two headers are
    /// distinct HTTP header names that carry nothing else (not `Authorization`, `Cookie`,
    /// `Host`, `X-Forwarded-For`, and the like).
    pub fn build(mut self) -> Result<ForwardConfig, ConfigError> {
        let config = &mut self.config;
        config.user_header = config.user_header.trim().to_ascii_lowercase();
        config.name_header = config.name_header.trim().to_ascii_lowercase();
        let provider = !config.provider.is_empty()
            && config.provider.len() <= MAX_PROVIDER_CHARS
            && config.provider.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            });
        let proxies = (1..=MAX_PROXIES).contains(&config.proxies.len())
            && config.proxies.iter().all(|range| range.prefix() > 0);
        let user = header(&config.user_header);
        let name = header(&config.name_header) && config.name_header != config.user_header;
        let fields: Vec<&'static str> = [
            (PROVIDER, provider),
            (PROXIES, proxies),
            (USER_HEADER, user),
            (NAME_HEADER, name),
        ]
        .into_iter()
        .filter(|(_, ok)| !ok)
        .map(|(field, _)| field)
        .collect();
        if fields.is_empty() {
            Ok(self.config)
        } else {
            Err(ConfigError::new(fields))
        }
    }
}

/// Whether `name` (lowercase) is an HTTP header name (RFC 9110 token characters) that carries
/// nothing but an identity.
fn header(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_CHARS
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        && !RESERVED.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies(values: &[&str]) -> Vec<IpRange> {
        values
            .iter()
            .map(|value| value.parse().expect("valid range"))
            .collect()
    }

    #[test]
    fn applies_the_defaults() {
        let config = ForwardConfig::builder("authelia", proxies(&["172.18.0.2"]))
            .build()
            .expect("valid");
        assert_eq!(config.provider(), "authelia");
        assert_eq!(config.user_header(), "remote-user");
        assert_eq!(config.name_header(), "remote-name");
        assert_eq!(config.new_accounts(), NewAccounts::Pending);
    }

    #[test]
    fn lowercases_the_headers() {
        let config = ForwardConfig::builder("sso", proxies(&["10.0.0.0/8"]))
            .user_header("X-Auth-User ")
            .name_header("X-Auth-Name")
            .new_accounts(NewAccounts::Active)
            .build()
            .expect("valid");
        assert_eq!(config.user_header(), "x-auth-user");
        assert_eq!(config.name_header(), "x-auth-name");
        assert_eq!(config.new_accounts(), NewAccounts::Active);
    }

    #[test]
    fn refuses_unsafe_settings() {
        let fields = |provider: &str, ranges: &[&str], user: &str, name: &str| {
            ForwardConfig::builder(provider, proxies(ranges))
                .user_header(user)
                .name_header(name)
                .build()
                .map(|_| ())
                .expect_err("invalid")
                .fields
        };
        assert_eq!(
            fields("Authelia", &["10.0.0.1"], "remote-user", "remote-name"),
            [PROVIDER]
        );
        assert_eq!(
            fields("", &["10.0.0.1"], "remote-user", "remote-name"),
            [PROVIDER]
        );
        assert_eq!(
            fields("authelia", &[], "remote-user", "remote-name"),
            [PROXIES]
        );
        assert_eq!(
            fields("authelia", &["0.0.0.0/0"], "remote-user", "remote-name"),
            [PROXIES]
        );
        assert_eq!(
            fields("authelia", &["::/0"], "remote-user", "remote-name"),
            [PROXIES]
        );
        assert_eq!(
            fields("authelia", &["10.0.0.1"], "Authorization", "remote-name"),
            [USER_HEADER]
        );
        assert_eq!(
            fields("authelia", &["10.0.0.1"], "remote user", "remote-name"),
            [USER_HEADER]
        );
        assert_eq!(
            fields("authelia", &["10.0.0.1"], "remote-user", "Remote-User"),
            [NAME_HEADER]
        );
        assert_eq!(
            fields("authelia", &["10.0.0.1"], "remote-user", "cookie"),
            [NAME_HEADER]
        );
    }
}
