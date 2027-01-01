//! Reading the `AUTH_*` variables into the typed settings of [`crate::config`].

use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};
use std::str::FromStr;

use jiff::SignedDuration;

use crate::config::{
    AuthConfig, AuthConfigBuilder, ConfigError, DEFAULT_ACCESS_TOKEN_DAYS, EmailConfig,
    EncryptionConfig, ForwardConfig, Ignored, MAX_LOCKOUT_MINUTES, MAX_RECENT_SIGNIN_MINUTES,
    MAX_SESSION_DAYS, MfaConfig, MicrosoftConfig, OidcConfig, OpaqueSetup, SignupConfig, apple,
    auth0, email, encryption, forward, google, mfa, microsoft, oidc, okta, opaque, signup,
    webauthn,
};
use crate::values::{AuthMethod, IpRange, Password};

pub(super) const METHODS: &str = "AUTH_METHODS";
pub(super) const REGISTRATION: &str = "AUTH_REGISTRATION";
pub(super) const ACCESS_TOKENS: &str = "AUTH_ACCESS_TOKENS";
const READ_CREDENTIALS: &str = "AUTH_READ_CREDENTIALS";
pub(super) const ACCESS_TOKEN_MAX_DAYS: &str = "AUTH_ACCESS_TOKEN_MAX_DAYS";
pub(super) const FACTORS_END_TOKENS: &str = "AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE";
pub(super) const SETUP_TOKEN: &str = "AUTH_SETUP_TOKEN";
pub(super) const PUBLIC_URL: &str = "AUTH_PUBLIC_URL";
pub(super) const SESSION_TTL_DAYS: &str = "AUTH_SESSION_TTL_DAYS";
pub(super) const SESSION_MAX_DAYS: &str = "AUTH_SESSION_MAX_DAYS";
pub(super) const TRUSTED_PROXIES: &str = "AUTH_TRUSTED_PROXIES";
pub(super) const LOCKOUT_THRESHOLD: &str = "AUTH_LOCKOUT_THRESHOLD";
pub(super) const LOCKOUT_MINUTES: &str = "AUTH_LOCKOUT_MINUTES";
pub(super) const LOCKOUT_MAX_MINUTES: &str = "AUTH_LOCKOUT_MAX_MINUTES";
pub(super) const IP_FAILURE_LIMIT: &str = "AUTH_IP_FAILURE_LIMIT";
pub(super) const RATE_LIMIT_PER_MINUTE: &str = "AUTH_RATE_LIMIT_PER_MINUTE";
pub(super) const PASSWORD_MIN_LENGTH: &str = "AUTH_PASSWORD_MIN_LENGTH";
pub(super) const RECENT_SIGNIN_MINUTES: &str = "AUTH_RECENT_SIGNIN_MINUTES";
pub(super) const TLS_HYBRID_ONLY: &str = "AUTH_TLS_HYBRID_ONLY";
pub(super) const END_TO_END_BY_DEFAULT: &str = "AUTH_END_TO_END_BY_DEFAULT";
/// Builder-only settings have no variable; errors name the builder method instead.
pub(super) const FAILURE_WINDOW: &str = "failure_window";
pub(super) const TOUCH_INTERVAL: &str = "touch_interval";
/// The order errors list fields in: the variables as documented, then builder-only settings.
pub(super) const ORDER: &[&str] = &[
    METHODS,
    PUBLIC_URL,
    opaque::KEY,
    opaque::KEY_PREVIOUS,
    opaque::ENROLL_HOURS,
    REGISTRATION,
    ACCESS_TOKENS,
    READ_CREDENTIALS,
    ACCESS_TOKEN_MAX_DAYS,
    FACTORS_END_TOKENS,
    SETUP_TOKEN,
    SESSION_TTL_DAYS,
    SESSION_MAX_DAYS,
    TRUSTED_PROXIES,
    LOCKOUT_THRESHOLD,
    LOCKOUT_MINUTES,
    LOCKOUT_MAX_MINUTES,
    IP_FAILURE_LIMIT,
    RATE_LIMIT_PER_MINUTE,
    PASSWORD_MIN_LENGTH,
    RECENT_SIGNIN_MINUTES,
    TLS_HYBRID_ONLY,
    END_TO_END_BY_DEFAULT,
    microsoft::TENANT_ID,
    microsoft::CLIENT_ID,
    microsoft::CLOUD,
    microsoft::AUDIENCES,
    microsoft::CLIENTS,
    microsoft::SCOPE,
    microsoft::NEW_ACCOUNTS,
    oidc::ISSUER,
    oidc::CLIENT_ID,
    oidc::CLIENTS,
    oidc::NAME,
    oidc::ALGORITHMS,
    oidc::CLOCK_SKEW_SECS,
    oidc::KEYS_URL,
    oidc::NEW_ACCOUNTS,
    oidc::ISSUER_ALIASES,
    oidc::HOSTED_DOMAINS,
    oidc::MAX_AGE,
    google::CLIENT_ID,
    google::CLIENTS,
    google::HOSTED_DOMAINS,
    google::NEW_ACCOUNTS,
    apple::CLIENT_ID,
    apple::CLIENTS,
    apple::NEW_ACCOUNTS,
    okta::ISSUER,
    okta::CLIENT_ID,
    okta::CLIENTS,
    okta::NEW_ACCOUNTS,
    auth0::DOMAIN,
    auth0::CLIENT_ID,
    auth0::CLIENTS,
    auth0::NEW_ACCOUNTS,
    email::LINK_URL,
    email::SECRET,
    email::SECRET_PREVIOUS,
    email::PRODUCT,
    email::RECOVERY_URL,
    email::NEW_ACCOUNTS,
    email::TTL_MINUTES,
    email::PER_HOUR,
    email::IP_PER_HOUR,
    email::CAPTCHA,
    email::MAX_ATTEMPTS,
    forward::PROVIDER,
    forward::PROXIES,
    forward::USER_HEADER,
    forward::NAME_HEADER,
    forward::NEW_ACCOUNTS,
    signup::LINK_URL,
    signup::NOTIFY,
    signup::TTL_DAYS,
    signup::PER_HOUR,
    signup::IP_PER_HOUR,
    mfa::MFA,
    mfa::KEY,
    mfa::KEY_PREVIOUS,
    mfa::ISSUER,
    mfa::REQUIRED_ROLES,
    mfa::CHALLENGE_MINUTES,
    mfa::TOTP_SKEW,
    mfa::MAX_FAILURES,
    mfa::LOCK_MINUTES,
    mfa::ADMIN_RESET,
    encryption::KEY,
    encryption::KEY_PREVIOUS,
    webauthn::WEBAUTHN,
    webauthn::RP_ID,
    webauthn::RP_NAME,
    webauthn::ORIGINS,
    FAILURE_WINDOW,
    TOUCH_INTERVAL,
    google::ISSUER,
    google::NAME,
    google::ALGORITHMS,
    google::CLOCK_SKEW,
    google::KEYS_URL,
    google::ALIASES,
    google::MAX_AGE,
    apple::ISSUER,
    apple::NAME,
    apple::ALGORITHMS,
    apple::CLOCK_SKEW,
    apple::KEYS_URL,
    apple::ALIASES,
    apple::DOMAINS,
    apple::MAX_AGE,
    okta::NAME,
    okta::ALGORITHMS,
    okta::CLOCK_SKEW,
    okta::KEYS_URL,
    okta::ALIASES,
    okta::DOMAINS,
    okta::MAX_AGE,
    auth0::NAME,
    auth0::ALGORITHMS,
    auth0::CLOCK_SKEW,
    auth0::KEYS_URL,
    auth0::ALIASES,
    auth0::HOSTED_DOMAINS,
    auth0::MAX_AGE,
];

/// Variables of `rsauth-smtp`, which reads them itself.
const ELSEWHERE: &[&str] = &[
    "AUTH_SMTP_URL",
    "AUTH_SMTP_FROM",
    "AUTH_SMTP_REPLY_TO",
    "AUTH_SMTP_TIMEOUT_SECONDS",
    "AUTH_SMTP_CHECK",
    "AUTH_SMTP_ALLOW_PLAIN",
    "AUTH_SMTP_LOG",
];

/// Every variable RSAuth knows: the part of [`ORDER`] before the builder-only settings, and
/// [`ELSEWHERE`].
pub(super) fn variables() -> impl Iterator<Item = &'static str> {
    let own = ORDER.iter().take_while(|name| **name != FAILURE_WINDOW);
    own.chain(ELSEWHERE).copied()
}

/// Whether a container platform sets `name` for a service called `auth` or `auth-...`: Kubernetes
/// gives every pod `AUTH_SERVICE_HOST`, `AUTH_SERVICE_PORT`, `AUTH_PORT`, and
/// `AUTH_PORT_80_TCP_ADDR`. Nobody chose them, and no setting is called like them. A plain
/// `AUTH_..._PORT` is one only with an address like `tcp://10.0.0.1:80`, not with a number.
fn service_link(name: &str, value: &str) -> bool {
    name.ends_with("_SERVICE_HOST")
        || name.contains("_SERVICE_PORT")
        || (name.ends_with("_PORT") && value.contains("://"))
        || name
            .split_once("_PORT_")
            .is_some_and(|(_, rest)| rest.starts_with(|first: char| first.is_ascii_digit()))
}

/// The number of one-character edits that turn `from` into `to`.
fn distance(from: &str, to: &str) -> usize {
    let mut row: Vec<usize> = (0..=to.len()).collect();
    for (i, a) in from.bytes().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in to.bytes().enumerate() {
            let next = (diagonal + usize::from(a != b))
                .min(row[j] + 1)
                .min(row[j + 1] + 1);
            diagonal = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[to.len()]
}

impl AuthConfig {
    /// Reads the `AUTH_*` variables from a name to value map (for example
    /// `std::env::vars().collect()`). Blank values count as unset. Every invalid variable is
    /// reported in one [`ConfigError`], also one that begins with `AUTH_` and would have no
    /// effect ([`ConfigError::ignored`]). An application with `AUTH_*` variables of its own uses
    /// [`AuthConfig::parse_with`].
    pub fn parse<K, V, S>(env: &HashMap<K, V, S>) -> Result<Self, ConfigError>
    where
        K: Borrow<str> + Eq + Hash,
        V: AsRef<str>,
        S: BuildHasher,
    {
        Self::parse_with(env, &[])
    }

    /// [`AuthConfig::parse`] for an application that reads variables of its own that begin with
    /// `AUTH_`: `own` names them, so they are not refused.
    pub fn parse_with<K, V, S>(env: &HashMap<K, V, S>, own: &[&str]) -> Result<Self, ConfigError>
    where
        K: Borrow<str> + Eq + Hash,
        V: AsRef<str>,
        S: BuildHasher,
    {
        let read = RefCell::new(HashSet::new());
        let mut reader = Reader {
            lookup: &|name: &str| {
                read.borrow_mut().insert(name.to_owned());
                env.get(name).map(AsRef::as_ref)
            },
            invalid: Vec::new(),
        };
        let defaults = Self::default();
        let methods = reader.methods(METHODS, &defaults.methods);
        let settings = Settings::parse(&mut reader, &methods);
        let signup = SignupConfig::parse(&mut reader);
        // The OPAQUE setup is read only while password sign-in is enabled (ADR-011).
        let (opaque_setup, enroll_hours) = if methods.contains(&AuthMethod::Password) {
            let setup = reader.text(opaque::KEY);
            if setup.as_deref().and_then(OpaqueSetup::parse).is_none() {
                reader.reject(opaque::KEY);
            }
            let hours = reader.number(
                opaque::ENROLL_HOURS,
                opaque::DEFAULT_ENROLL_HOURS,
                opaque::MAX_ENROLL_HOURS,
            );
            (setup, hours)
        } else {
            (None, opaque::DEFAULT_ENROLL_HOURS)
        };
        // Read whatever the methods: `build` refuses a previous setup without password sign-in,
        // since it would silently answer nothing.
        let opaque_previous = reader.text(opaque::KEY_PREVIOUS);
        // Only password sign-in registers accounts and locks them.
        let password = methods.contains(&AuthMethod::Password);
        let registration = if password {
            reader.choice(REGISTRATION, defaults.registration)
        } else {
            defaults.registration
        };
        let password_min_length = if password {
            reader.number(
                PASSWORD_MIN_LENGTH,
                Password::DEFAULT_MIN_CHARS,
                Password::HIGHEST_MIN_CHARS,
            )
        } else {
            Password::DEFAULT_MIN_CHARS
        };
        let (lockout_threshold, lockout_minutes, lockout_max_minutes) = if password {
            (
                reader.number(LOCKOUT_THRESHOLD, 5, u32::MAX),
                reader.number(LOCKOUT_MINUTES, 15, MAX_LOCKOUT_MINUTES),
                reader.number(LOCKOUT_MAX_MINUTES, 60, MAX_LOCKOUT_MINUTES),
            )
        } else {
            (5, 15, 60)
        };
        // Microsoft sign-in has no session of RSAuth: its access tokens end by themselves.
        let (session_ttl, session_max) = if methods
            .iter()
            .any(|method| *method != AuthMethod::Microsoft)
        {
            (
                reader.number(SESSION_TTL_DAYS, 30, MAX_SESSION_DAYS),
                reader.number(SESSION_MAX_DAYS, 90, MAX_SESSION_DAYS),
            )
        } else {
            (30, 90)
        };
        // Read only while a method that fetches its provider's keys is on.
        let tls_hybrid_only = methods.iter().any(|method| {
            matches!(
                method,
                AuthMethod::Microsoft
                    | AuthMethod::Oidc
                    | AuthMethod::Google
                    | AuthMethod::Apple
                    | AuthMethod::Okta
                    | AuthMethod::Auth0
            )
        }) && reader.flag(TLS_HYBRID_ONLY, false);
        let access_tokens = reader.flag(ACCESS_TOKENS, defaults.access_tokens);
        let read_credentials = reader.flag(READ_CREDENTIALS, defaults.read_credentials);
        let access_token_days = if access_tokens || read_credentials {
            reader.number(
                ACCESS_TOKEN_MAX_DAYS,
                DEFAULT_ACCESS_TOKEN_DAYS,
                MAX_SESSION_DAYS,
            )
        } else {
            DEFAULT_ACCESS_TOKEN_DAYS
        };
        let factors_end_tokens = !access_tokens || reader.flag(FACTORS_END_TOKENS, true);
        // Two-factor settings are read only while it is on.
        let mfa = if reader.flag(mfa::MFA, false) {
            MfaConfig::parse(&mut reader)
        } else {
            None
        };
        let encryption = EncryptionConfig::parse(&mut reader);
        let setup_token = reader.text(SETUP_TOKEN);
        let public_url = reader.text(PUBLIC_URL);
        let trusted_proxies = reader.list::<IpRange>(TRUSTED_PROXIES);
        let ip_failure_limit = reader.number(IP_FAILURE_LIMIT, 30, u32::MAX);
        let rate_limit_per_minute = reader.number(RATE_LIMIT_PER_MINUTE, 60, u32::MAX);
        let recent_minutes = reader.number(RECENT_SIGNIN_MINUTES, 10, MAX_RECENT_SIGNIN_MINUTES);
        let end_to_end_by_default = reader.flag(END_TO_END_BY_DEFAULT, false);

        let mut builder = Self::builder()
            .methods(methods)
            .opaque_enrollment(SignedDuration::from_hours(enroll_hours.into()))
            .password_min_length(password_min_length)
            .registration(registration)
            .access_tokens(access_tokens)
            .read_credentials(read_credentials)
            .access_token_max(SignedDuration::from_hours(
                24 * i64::from(access_token_days),
            ))
            .factors_end_tokens(factors_end_tokens)
            .session_ttl(SignedDuration::from_hours(24 * i64::from(session_ttl)))
            .session_max(SignedDuration::from_hours(24 * i64::from(session_max)))
            .trusted_proxies(trusted_proxies)
            .lockout_threshold(lockout_threshold)
            .lockout_duration(SignedDuration::from_mins(lockout_minutes.into()))
            .lockout_max(SignedDuration::from_mins(lockout_max_minutes.into()))
            .ip_failure_limit(ip_failure_limit)
            .rate_limit_per_minute(rate_limit_per_minute)
            .recent_sign_in(SignedDuration::from_mins(recent_minutes.into()))
            .tls_hybrid_only(tls_hybrid_only)
            .end_to_end_by_default(end_to_end_by_default);
        if let Some(token) = setup_token {
            builder = builder.setup_token(token);
        }
        if let Some(url) = public_url {
            builder = builder.public_url(url);
        }
        if let Some(setup) = opaque_setup {
            builder = builder.opaque_setup(setup);
        }
        if let Some(previous) = opaque_previous {
            builder = builder.opaque_previous(previous);
        }
        builder = settings.apply(builder);
        if let Some(signup) = signup {
            builder = builder.signup(signup);
        }
        if let Some(mfa) = mfa {
            builder = builder.mfa(mfa);
        }
        if let Some(encryption) = encryption {
            builder = builder.encryption(encryption);
        }
        let mut fields = reader.invalid;
        let read = read.into_inner();
        let mut ignored: Vec<Ignored> = env
            .iter()
            .map(|(name, value)| (name.borrow(), value.as_ref().trim()))
            .filter(|(name, value)| !value.is_empty() && !service_link(name, value))
            .map(|(name, _)| name)
            .filter(|name| name.starts_with("AUTH_") && !read.contains(*name))
            .filter(|name| !ELSEWHERE.contains(name) && !own.contains(name))
            .map(|name| Ignored {
                name: name.to_owned(),
                closest: variables()
                    .all(|known| known != name)
                    .then(|| {
                        variables()
                            .map(|known| -> &str { known })
                            .chain(own.iter().copied())
                            .min_by_key(|known| distance(name, known))
                    })
                    .flatten()
                    .map(str::to_owned),
            })
            .collect();
        let built = builder.build();
        if let Err(error) = &built {
            // The reader already named what is wrong with a registration; the builder would
            // only add that it is missing.
            let registrations = [
                microsoft::TENANT_ID,
                microsoft::CLIENT_ID,
                oidc::ISSUER,
                oidc::CLIENT_ID,
                google::CLIENT_ID,
                apple::CLIENT_ID,
                okta::ISSUER,
                okta::CLIENT_ID,
                auth0::DOMAIN,
                auth0::CLIENT_ID,
                email::LINK_URL,
                email::SECRET,
                forward::PROVIDER,
                forward::PROXIES,
                opaque::KEY,
            ];
            for field in &error.fields {
                if !fields.contains(field) && !registrations.contains(field) {
                    fields.push(field);
                }
            }
            ignored.extend(error.ignored.iter().cloned());
        }
        match built {
            Ok(config) if fields.is_empty() && ignored.is_empty() => Ok(config),
            _ => {
                fields.sort_by_key(|field| ORDER.iter().position(|name| name == field));
                ignored.sort_by(|left, right| left.name.cmp(&right.name));
                Err(ConfigError { fields, ignored })
            }
        }
    }
}

/// The settings of the enabled sign-in methods that have their own; a method that is not enabled
/// has its settings left unread.
struct Settings {
    microsoft: Option<MicrosoftConfig>,
    oidc: Option<OidcConfig>,
    google: Option<OidcConfig>,
    apple: Option<OidcConfig>,
    okta: Option<OidcConfig>,
    auth0: Option<OidcConfig>,
    email: Option<EmailConfig>,
    forward: Option<ForwardConfig>,
}

impl Settings {
    fn parse(reader: &mut Reader<'_>, methods: &[AuthMethod]) -> Self {
        let on = |method| methods.contains(&method);
        Self {
            microsoft: on(AuthMethod::Microsoft)
                .then(|| MicrosoftConfig::parse(reader))
                .flatten(),
            oidc: on(AuthMethod::Oidc)
                .then(|| OidcConfig::parse(reader))
                .flatten(),
            google: on(AuthMethod::Google)
                .then(|| google::parse(reader))
                .flatten(),
            apple: on(AuthMethod::Apple)
                .then(|| apple::parse(reader))
                .flatten(),
            okta: on(AuthMethod::Okta).then(|| okta::parse(reader)).flatten(),
            auth0: on(AuthMethod::Auth0)
                .then(|| auth0::parse(reader))
                .flatten(),
            email: on(AuthMethod::Email)
                .then(|| EmailConfig::parse(reader))
                .flatten(),
            forward: on(AuthMethod::Forward)
                .then(|| ForwardConfig::parse(reader))
                .flatten(),
        }
    }

    fn apply(self, mut builder: AuthConfigBuilder) -> AuthConfigBuilder {
        if let Some(microsoft) = self.microsoft {
            builder = builder.microsoft(microsoft);
        }
        if let Some(oidc) = self.oidc {
            builder = builder.oidc(oidc);
        }
        if let Some(google) = self.google {
            builder = builder.google(google);
        }
        if let Some(apple) = self.apple {
            builder = builder.apple(apple);
        }
        if let Some(okta) = self.okta {
            builder = builder.okta(okta);
        }
        if let Some(auth0) = self.auth0 {
            builder = builder.auth0(auth0);
        }
        if let Some(email) = self.email {
            builder = builder.email(email);
        }
        if let Some(forward) = self.forward {
            builder = builder.forward(forward);
        }
        builder
    }
}

/// Reads variables and collects the names of invalid ones.
pub(crate) struct Reader<'a> {
    lookup: &'a dyn Fn(&str) -> Option<&'a str>,
    invalid: Vec<&'static str>,
}

impl Reader<'_> {
    pub(in crate::config) fn get(&self, name: &str) -> Option<&str> {
        (self.lookup)(name)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    pub(in crate::config) fn reject(&mut self, name: &'static str) {
        if !self.invalid.contains(&name) {
            self.invalid.push(name);
        }
    }

    pub(in crate::config) fn text(&self, name: &'static str) -> Option<String> {
        self.get(name).map(str::to_owned)
    }

    /// One of a fixed set of values (`T::from_str` decides, in any letter case).
    pub(in crate::config) fn choice<T: FromStr>(&mut self, name: &'static str, default: T) -> T {
        match self.get(name).map(str::parse::<T>) {
            None => default,
            Some(Ok(value)) => value,
            Some(Err(_)) => {
                self.reject(name);
                default
            }
        }
    }

    /// Comma-separated sign-in methods, in any letter case: at least one, every one known.
    /// Duplicates are dropped.
    pub(in crate::config) fn methods(
        &mut self,
        name: &'static str,
        default: &[AuthMethod],
    ) -> Vec<AuthMethod> {
        if self.get(name).is_none() {
            return default.to_vec();
        }
        let methods: Vec<String> = self.list(name);
        let parsed: Result<Vec<AuthMethod>, _> = methods
            .iter()
            .map(|method| method.to_ascii_lowercase().parse())
            .collect();
        match parsed {
            Ok(parsed) if !parsed.is_empty() => {
                let mut unique = Vec::with_capacity(parsed.len());
                for method in parsed {
                    if !unique.contains(&method) {
                        unique.push(method);
                    }
                }
                unique
            }
            _ => {
                self.reject(name);
                default.to_vec()
            }
        }
    }

    /// A whole number from 0 to `max`.
    pub(in crate::config) fn count(&mut self, name: &'static str, default: u32, max: u32) -> u32 {
        match self.get(name).map(str::parse::<u32>) {
            None => default,
            Some(Ok(value)) if value <= max => value,
            Some(_) => {
                self.reject(name);
                default
            }
        }
    }

    /// `true` or `false`, in any letter case.
    pub(in crate::config) fn flag(&mut self, name: &'static str, default: bool) -> bool {
        match self.get(name).map(str::to_ascii_lowercase).as_deref() {
            None => default,
            Some("true") => true,
            Some("false") => false,
            Some(_) => {
                self.reject(name);
                default
            }
        }
    }

    /// A whole number from 1 to `max`.
    pub(in crate::config) fn number(&mut self, name: &'static str, default: u32, max: u32) -> u32 {
        match self.get(name).map(str::parse::<u32>) {
            None => default,
            Some(Ok(value)) if (1..=max).contains(&value) => value,
            Some(_) => {
                self.reject(name);
                default
            }
        }
    }

    /// Comma-separated values; empty entries are skipped.
    pub(in crate::config) fn list<T: FromStr>(&mut self, name: &'static str) -> Vec<T> {
        let Some(value) = self.get(name) else {
            return Vec::new();
        };
        let parsed: Result<Vec<T>, _> = value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::parse)
            .collect();
        parsed.unwrap_or_else(|_| {
            self.reject(name);
            Vec::new()
        })
    }
}
