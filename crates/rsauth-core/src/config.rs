//! `AuthConfig`: settings for the services, built by hand with [`AuthConfig::builder`] or parsed
//! from the `AUTH_*` variables with [`AuthConfig::parse`]. The sign-in methods a server accepts
//! (`AUTH_METHODS`) are chosen here, at startup; the settings of a method that is not enabled
//! are not read. A variable that begins with `AUTH_` and is not read, because its feature is off
//! or no setting has that name, stops the parse.

mod apple;
mod auth0;
mod email;
mod encryption;
mod forward;
mod google;
mod mfa;
mod microsoft;
mod oidc;
pub(crate) use crate::config::oidc::origin;
mod okta;
mod opaque;
mod signup;
mod webauthn;

use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::str::FromStr;

use jiff::SignedDuration;

use crate::entities::Provider;
use crate::values::{AuthMethod, IpRange, Password};

pub use crate::config::apple::APPLE_ISSUER;
pub use crate::config::email::{EmailBuilder, EmailConfig, Signups};
pub use crate::config::encryption::EncryptionConfig;
pub use crate::config::forward::{ForwardBuilder, ForwardConfig};
pub use crate::config::google::{GOOGLE_ISSUER, GOOGLE_KEYS_URL};
pub use crate::config::mfa::{DEFAULT_ISSUER, MfaBuilder, MfaConfig};
pub use crate::config::microsoft::{
    MicrosoftBuilder, MicrosoftCloud, MicrosoftConfig, NewAccounts,
};
pub use crate::config::oidc::{OIDC_ALGORITHMS, OidcBuilder, OidcConfig};
pub(crate) use crate::config::opaque::OpaqueSetup;
pub use crate::config::signup::{SignupBuilder, SignupConfig};
pub use crate::config::webauthn::{WebAuthnBuilder, WebAuthnConfig};

const METHODS: &str = "AUTH_METHODS";
const REGISTRATION: &str = "AUTH_REGISTRATION";
const ACCESS_TOKENS: &str = "AUTH_ACCESS_TOKENS";
const ACCESS_TOKEN_MAX_DAYS: &str = "AUTH_ACCESS_TOKEN_MAX_DAYS";
const SETUP_TOKEN: &str = "AUTH_SETUP_TOKEN";
const PUBLIC_URL: &str = "AUTH_PUBLIC_URL";
const SESSION_TTL_DAYS: &str = "AUTH_SESSION_TTL_DAYS";
const SESSION_MAX_DAYS: &str = "AUTH_SESSION_MAX_DAYS";
const TRUSTED_PROXIES: &str = "AUTH_TRUSTED_PROXIES";
const LOCKOUT_THRESHOLD: &str = "AUTH_LOCKOUT_THRESHOLD";
const LOCKOUT_MINUTES: &str = "AUTH_LOCKOUT_MINUTES";
const LOCKOUT_MAX_MINUTES: &str = "AUTH_LOCKOUT_MAX_MINUTES";
const IP_FAILURE_LIMIT: &str = "AUTH_IP_FAILURE_LIMIT";
const RATE_LIMIT_PER_MINUTE: &str = "AUTH_RATE_LIMIT_PER_MINUTE";
const PASSWORD_MIN_LENGTH: &str = "AUTH_PASSWORD_MIN_LENGTH";
const RECENT_SIGNIN_MINUTES: &str = "AUTH_RECENT_SIGNIN_MINUTES";
const TLS_HYBRID_ONLY: &str = "AUTH_TLS_HYBRID_ONLY";
const END_TO_END_BY_DEFAULT: &str = "AUTH_END_TO_END_BY_DEFAULT";
/// Builder-only settings have no variable; errors name the builder method instead.
const FAILURE_WINDOW: &str = "failure_window";
const TOUCH_INTERVAL: &str = "touch_interval";
/// The order errors list fields in: the variables as documented, then builder-only settings.
const ORDER: &[&str] = &[
    METHODS,
    PUBLIC_URL,
    opaque::SETUP,
    opaque::SETUP_PREVIOUS,
    opaque::ENROLL_HOURS,
    REGISTRATION,
    ACCESS_TOKENS,
    ACCESS_TOKEN_MAX_DAYS,
    SETUP_TOKEN,
    SESSION_TTL_DAYS,
    SESSION_MAX_DAYS,
    TRUSTED_PROXIES,
    LOCKOUT_THRESHOLD,
    LOCKOUT_MINUTES,
    LOCKOUT_MAX_MINUTES,
    IP_FAILURE_LIMIT,
    RATE_LIMIT_PER_MINUTE,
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
fn variables() -> impl Iterator<Item = &'static str> {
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

/// Longest session lifetimes accepted (about ten years), which keeps date arithmetic in range.
const MAX_SESSION_DAYS: u32 = 3650;
/// The default longest lifetime of a personal access token (a year).
const DEFAULT_ACCESS_TOKEN_DAYS: u32 = 365;
/// Longest lockout and window accepted (one year).
const MAX_LOCKOUT_MINUTES: u32 = 525_600;
/// Setup tokens shorter than this are too easy to guess.
const MIN_SETUP_TOKEN_CHARS: usize = 16;
/// Longest recent sign-in window accepted (one day).
const MAX_RECENT_SIGNIN_MINUTES: u32 = 1440;

/// Invalid configuration: names every offending variable (or builder setting) at once.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("rsauth.config.invalid {}", self.describe())]
#[non_exhaustive]
pub struct ConfigError {
    /// Settings that are missing or invalid.
    pub fields: Vec<&'static str>,
    /// Settings that would have no effect, by name.
    pub ignored: Vec<Ignored>,
}

/// A setting that would have no effect.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Ignored {
    pub name: String,
    /// The closest known name when no setting is called `name`; `None` when the setting exists,
    /// but nothing that is enabled uses it.
    pub closest: Option<String>,
}

impl ConfigError {
    /// An error that names `fields`.
    pub fn new(fields: Vec<&'static str>) -> Self {
        Self {
            fields,
            ignored: Vec::new(),
        }
    }

    fn describe(&self) -> String {
        let fields = self.fields.iter().map(|field| (*field).to_owned());
        let ignored = self.ignored.iter().map(|ignored| match &ignored.closest {
            Some(closest) => format!("{} (unknown, did you mean {closest}?)", ignored.name),
            None => format!("{} (nothing enabled uses it)", ignored.name),
        });
        fields.chain(ignored).collect::<Vec<_>>().join(", ")
    }
}

/// Settings for the auth services. Defaults match the design; see the table under
/// "Configuration" in `docs/design/rsauth.md`.
#[derive(Clone)]
pub struct AuthConfig {
    methods: Vec<AuthMethod>,
    opaque_setup: Option<OpaqueSetup>,
    /// `AUTH_OPAQUE_SETUP` was given but does not decode (reported by `build`).
    invalid_setup: bool,
    /// The setup before a rotation (`AUTH_OPAQUE_SETUP_PREVIOUS`, ADR-017).
    opaque_previous: Option<OpaqueSetup>,
    /// `AUTH_OPAQUE_SETUP_PREVIOUS` was given but does not decode (reported by `build`).
    invalid_previous: bool,
    opaque_enrollment: SignedDuration,
    password_min_length: u32,
    microsoft: Option<MicrosoftConfig>,
    oidc: Option<OidcConfig>,
    google: Option<OidcConfig>,
    apple: Option<OidcConfig>,
    okta: Option<OidcConfig>,
    auth0: Option<OidcConfig>,
    email: Option<EmailConfig>,
    forward: Option<ForwardConfig>,
    signup: Option<SignupConfig>,
    mfa: Option<MfaConfig>,
    encryption: Option<EncryptionConfig>,
    registration: Signups,
    access_tokens: bool,
    access_token_max: SignedDuration,
    setup_token: Option<String>,
    public_url: Option<String>,
    session_ttl: SignedDuration,
    session_max: SignedDuration,
    trusted_proxies: Vec<IpRange>,
    lockout_threshold: u32,
    lockout_duration: SignedDuration,
    lockout_max: SignedDuration,
    failure_window: SignedDuration,
    ip_failure_limit: u32,
    rate_limit_per_minute: u32,
    touch_interval: SignedDuration,
    recent_sign_in: SignedDuration,
    tls_hybrid_only: bool,
    end_to_end_by_default: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            // Password sign-in where the build has it; a build without it names its methods.
            methods: if cfg!(feature = "password") {
                vec![AuthMethod::Password]
            } else {
                Vec::new()
            },
            opaque_setup: None,
            invalid_setup: false,
            opaque_previous: None,
            invalid_previous: false,
            opaque_enrollment: SignedDuration::from_hours(opaque::DEFAULT_ENROLL_HOURS.into()),
            password_min_length: Password::DEFAULT_MIN_CHARS,
            microsoft: None,
            oidc: None,
            google: None,
            apple: None,
            okta: None,
            auth0: None,
            email: None,
            forward: None,
            signup: None,
            mfa: None,
            encryption: None,
            registration: Signups::Off,
            access_tokens: false,
            access_token_max: SignedDuration::from_hours(24 * i64::from(DEFAULT_ACCESS_TOKEN_DAYS)),
            setup_token: None,
            public_url: None,
            session_ttl: SignedDuration::from_hours(30 * 24),
            session_max: SignedDuration::from_hours(90 * 24),
            trusted_proxies: Vec::new(),
            lockout_threshold: 5,
            lockout_duration: SignedDuration::from_mins(15),
            lockout_max: SignedDuration::from_mins(60),
            failure_window: SignedDuration::from_mins(15),
            ip_failure_limit: 30,
            rate_limit_per_minute: 60,
            touch_interval: SignedDuration::from_hours(1),
            recent_sign_in: SignedDuration::from_mins(10),
            tls_hybrid_only: false,
            end_to_end_by_default: false,
        }
    }
}

impl AuthConfig {
    /// Starts from the defaults.
    pub fn builder() -> AuthConfigBuilder {
        AuthConfigBuilder {
            config: Self::default(),
        }
    }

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
            let setup = reader.text(opaque::SETUP);
            if setup.as_deref().and_then(OpaqueSetup::parse).is_none() {
                reader.reject(opaque::SETUP);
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
        let opaque_previous = reader.text(opaque::SETUP_PREVIOUS);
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
        // Read only while access tokens are on.
        let access_token_days = if access_tokens {
            reader.number(
                ACCESS_TOKEN_MAX_DAYS,
                DEFAULT_ACCESS_TOKEN_DAYS,
                MAX_SESSION_DAYS,
            )
        } else {
            DEFAULT_ACCESS_TOKEN_DAYS
        };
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
            .access_token_max(SignedDuration::from_hours(
                24 * i64::from(access_token_days),
            ))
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
                opaque::SETUP,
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
                ignored.sort_by(|a, b| a.name.cmp(&b.name));
                Err(ConfigError { fields, ignored })
            }
        }
    }

    /// The sign-in methods this server accepts, in the order configured. Default `password`.
    /// A method that is not listed gets no routes and no service, and its tokens are refused
    /// before they are read.
    pub fn methods(&self) -> &[AuthMethod] {
        &self.methods
    }

    /// Whether `method` is enabled.
    pub fn enabled(&self, method: AuthMethod) -> bool {
        self.methods.contains(&method)
    }

    /// How long an enrollment an administrator hands out under OPAQUE stays usable
    /// (`AUTH_OPAQUE_ENROLL_HOURS`, 1 to 720 hours, default 72).
    pub fn opaque_enrollment(&self) -> SignedDuration {
        self.opaque_enrollment
    }

    /// The fewest characters of a new password, which clients check
    /// (`AUTH_PASSWORD_MIN_LENGTH`, 8 to 64, default 15).
    pub fn password_min_length(&self) -> u32 {
        self.password_min_length
    }

    /// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`) while password sign-in is enabled: a root
    /// secret that only the OPAQUE port reads.
    pub(crate) fn opaque_setup(&self) -> Option<&OpaqueSetup> {
        self.opaque_setup
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Password))
    }

    /// The previous OPAQUE server setup (`AUTH_OPAQUE_SETUP_PREVIOUS`) during a rotation
    /// (ADR-017): it answers only the records made under it. A root secret like the current one.
    pub(crate) fn opaque_previous(&self) -> Option<&OpaqueSetup> {
        self.opaque_previous
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Password))
    }

    /// The Microsoft sign-in settings, while `microsoft` is enabled.
    pub fn microsoft(&self) -> Option<&MicrosoftConfig> {
        self.microsoft
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Microsoft))
    }

    /// The OpenID Connect sign-in settings, while `oidc` is enabled.
    pub fn oidc(&self) -> Option<&OidcConfig> {
        self.oidc
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Oidc))
    }

    /// The Google sign-in settings, while `google` is enabled.
    pub fn google(&self) -> Option<&OidcConfig> {
        self.google
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Google))
    }

    /// The Sign in with Apple settings, while `apple` is enabled.
    pub fn apple(&self) -> Option<&OidcConfig> {
        self.apple
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Apple))
    }

    /// The Okta sign-in settings, while `okta` is enabled.
    pub fn okta(&self) -> Option<&OidcConfig> {
        self.okta
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Okta))
    }

    /// The Auth0 sign-in settings, while `auth0` is enabled.
    pub fn auth0(&self) -> Option<&OidcConfig> {
        self.auth0
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Auth0))
    }

    /// The self-signup settings (`AUTH_SIGNUP_LINK_URL` and the rest, ADR-014), while set.
    pub fn signup(&self) -> Option<&SignupConfig> {
        self.signup.as_ref()
    }

    /// The email sign-in settings, while `email` is enabled.
    pub fn email(&self) -> Option<&EmailConfig> {
        self.email
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Email))
    }

    /// The forward-auth sign-in settings, while `forward` is enabled (ADR-021).
    pub fn forward(&self) -> Option<&ForwardConfig> {
        self.forward
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Forward))
    }

    /// Whether password recovery by email is on: `password` and `email` are enabled and
    /// `AUTH_PASSWORD_RECOVERY_URL` is set (which `build` accepts only while `password` is
    /// enabled: recovery registers the new password with OPAQUE).
    pub fn recovery(&self) -> bool {
        self.enabled(AuthMethod::Password)
            && self.email().and_then(EmailConfig::recovery_url).is_some()
    }

    /// Whether a sign-in method that issues RSAuth sessions (`password`, `oidc`, `google`,
    /// `apple`, `okta`, `auth0`, `email`, `passkey`, or `forward`) is enabled: only then are
    /// session tokens looked up and sessions managed.
    pub fn sessions(&self) -> bool {
        self.enabled(AuthMethod::Password)
            || self.enabled(AuthMethod::Oidc)
            || self.enabled(AuthMethod::Google)
            || self.enabled(AuthMethod::Apple)
            || self.enabled(AuthMethod::Okta)
            || self.enabled(AuthMethod::Auth0)
            || self.enabled(AuthMethod::Email)
            || self.enabled(AuthMethod::Passkey)
            || self.enabled(AuthMethod::Forward)
    }

    /// The relying party of passkey sign-in while `passkey` is enabled (ADR-015): the one of
    /// security keys (`AUTH_MFA_WEBAUTHN`), which passkey sign-in needs, since sign-in passkeys
    /// are security keys registered for sign-in. `None` while `passkey` is not enabled.
    pub fn passkey(&self) -> Option<&WebAuthnConfig> {
        self.mfa
            .as_ref()
            .and_then(MfaConfig::webauthn)
            .filter(|_| self.enabled(AuthMethod::Passkey))
    }

    /// Who may register with a password after the first (administrator) account
    /// (`AUTH_REGISTRATION`): nobody (`off`, the default), anyone as a pending account that
    /// waits for approval (`pending`), or anyone as an active account (`open`).
    pub fn registration(&self) -> Signups {
        self.registration
    }

    /// Whether personal access tokens for service clients are on (`AUTH_ACCESS_TOKENS`,
    /// ADR-022). Default `false`: no token service, routes, or storage access, and a presented
    /// token is refused without being read.
    pub fn access_tokens(&self) -> bool {
        self.access_tokens
    }

    /// The longest lifetime a new personal access token may ask for
    /// (`AUTH_ACCESS_TOKEN_MAX_DAYS`, 1 to 3650 days, default 365).
    pub fn access_token_max(&self) -> SignedDuration {
        self.access_token_max
    }

    /// Whether the fetches of the providers' keys refuse a server without the hybrid
    /// post-quantum key exchange (`AUTH_TLS_HYBRID_ONLY`, ADR-010). Default `false`.
    pub fn tls_hybrid_only(&self) -> bool {
        self.tls_hybrid_only
    }

    /// Whether new accounts start with end-to-end encryption (`AUTH_END_TO_END_BY_DEFAULT`):
    /// the first vault of an account has no server slot. Default `false`. It is used once, at
    /// the first vault; nothing turns an account's end-to-end encryption off because of it.
    pub fn end_to_end_by_default(&self) -> bool {
        self.end_to_end_by_default
    }

    /// The two-factor settings while two-factor authentication is on (`AUTH_MFA`, ADR-008).
    /// `None` (the default): no MFA service, routes, second sign-in step, step-up, or storage
    /// access.
    pub fn mfa(&self) -> Option<&MfaConfig> {
        self.mfa.as_ref()
    }

    /// The server key that encrypts data at rest (`AUTH_ENCRYPTION_KEY`, ADR-028): the display
    /// names, and what the application seals with a [`Sealer`](crate::sealer::Sealer). Postgres
    /// storage needs it (the facade refuses to build without). Default `None`.
    pub fn encryption(&self) -> Option<&EncryptionConfig> {
        self.encryption.as_ref()
    }

    /// The address clients reach this server at (`AUTH_PUBLIC_URL`), as an origin such as
    /// `https://auth.example.com`. A sign-in is bound to it (ADR-027), so one made for another
    /// server is refused, and mails with a code or a link name it. Empty when unset, which
    /// [`AuthConfigBuilder::build`] allows only when nothing needs it: Microsoft and forward
    /// sign-in without security keys and self-signup.
    pub fn public_url(&self) -> &str {
        self.public_url.as_deref().unwrap_or_default()
    }

    /// The token the first registration must present. When `None`, the service generates one
    /// at startup and logs it once (`rsauth.setup.token-issued`).
    pub fn setup_token(&self) -> Option<&str> {
        self.setup_token.as_deref()
    }

    /// Sliding session lifetime. Default 30 days.
    pub fn session_ttl(&self) -> SignedDuration {
        self.session_ttl
    }

    /// Absolute session lifetime from creation. Default 90 days.
    pub fn session_max(&self) -> SignedDuration {
        self.session_max
    }

    /// Peers whose `X-Forwarded-For` header is trusted. Default empty.
    pub fn trusted_proxies(&self) -> &[IpRange] {
        &self.trusted_proxies
    }

    /// Wrong passwords in a row (within the failure window) before the account locks. Default 5.
    pub fn lockout_threshold(&self) -> u32 {
        self.lockout_threshold
    }

    /// First lockout length; each consecutive lockout doubles it. Default 15 minutes.
    pub fn lockout_duration(&self) -> SignedDuration {
        self.lockout_duration
    }

    /// Longest lockout. Default 1 hour.
    pub fn lockout_max(&self) -> SignedDuration {
        self.lockout_max
    }

    /// Failures older than this start a new count, for accounts and per client IP. Default 15
    /// minutes.
    pub fn failure_window(&self) -> SignedDuration {
        self.failure_window
    }

    /// Failed sign-ins per client IP per failure window. Default 30.
    pub fn ip_failure_limit(&self) -> u32 {
        self.ip_failure_limit
    }

    /// Requests per client IP per minute to the public auth routes. Default 60.
    pub fn rate_limit_per_minute(&self) -> u32 {
        self.rate_limit_per_minute
    }

    /// How often a used session writes `last_used_at` and slides its expiry. Default 1 hour.
    pub fn touch_interval(&self) -> SignedDuration {
        self.touch_interval
    }

    /// How recent a sign-in must be for operations that need one (confirming a new email
    /// address): the caller's session was created within this window. Default 10 minutes.
    pub fn recent_sign_in(&self) -> SignedDuration {
        self.recent_sign_in
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthConfig")
            .field("methods", &self.methods)
            .field("opaque_setup", &self.opaque_setup)
            .field("opaque_previous", &self.opaque_previous)
            .field("opaque_enrollment", &self.opaque_enrollment)
            .field("password_min_length", &self.password_min_length)
            .field("microsoft", &self.microsoft())
            .field("oidc", &self.oidc())
            .field("google", &self.google())
            .field("apple", &self.apple())
            .field("okta", &self.okta())
            .field("auth0", &self.auth0())
            .field("email", &self.email())
            .field("forward", &self.forward())
            .field("registration", &self.registration)
            .field("signup", &self.signup)
            .field("access_tokens", &self.access_tokens)
            .field("access_token_max", &self.access_token_max)
            .field("mfa", &self.mfa)
            .field("encryption", &self.encryption)
            .field("setup_token", &self.setup_token.as_ref().map(|_| "***"))
            .field("public_url", &self.public_url)
            .field("session_ttl", &self.session_ttl)
            .field("session_max", &self.session_max)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("lockout_threshold", &self.lockout_threshold)
            .field("lockout_duration", &self.lockout_duration)
            .field("lockout_max", &self.lockout_max)
            .field("failure_window", &self.failure_window)
            .field("ip_failure_limit", &self.ip_failure_limit)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("touch_interval", &self.touch_interval)
            .field("recent_sign_in", &self.recent_sign_in)
            .field("tls_hybrid_only", &self.tls_hybrid_only)
            .field("end_to_end_by_default", &self.end_to_end_by_default)
            .finish()
    }
}

/// Builds an [`AuthConfig`] from the defaults. [`AuthConfigBuilder::build`] validates the
/// result; its errors name the matching `AUTH_*` variable, or the builder method for settings
/// without one.
#[derive(Clone, Debug)]
pub struct AuthConfigBuilder {
    config: AuthConfig,
}

impl AuthConfigBuilder {
    /// The sign-in methods to accept; duplicates are dropped. At least one. With
    /// [`AuthMethod::Microsoft`], [`AuthConfigBuilder::microsoft`] is required, and with
    /// [`AuthMethod::Oidc`], [`AuthConfigBuilder::oidc`], with [`AuthMethod::Email`],
    /// [`AuthConfigBuilder::email`], and with [`AuthMethod::Forward`],
    /// [`AuthConfigBuilder::forward`].
    pub fn methods(mut self, methods: Vec<AuthMethod>) -> Self {
        let mut unique = Vec::with_capacity(methods.len());
        for method in methods {
            if !unique.contains(&method) {
                unique.push(method);
            }
        }
        self.config.methods = unique;
        self
    }

    /// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`): base64url, with or without padding, as
    /// `rsauth::opaque::generate_setup` writes it. A root secret: the same on every instance,
    /// kept out of the database, and backed up.
    pub fn opaque_setup(mut self, setup: impl AsRef<str>) -> Self {
        let setup = OpaqueSetup::parse(setup.as_ref());
        self.config.invalid_setup = setup.is_none();
        self.config.opaque_setup = setup;
        self
    }

    /// The OPAQUE server setup before a rotation (`AUTH_OPAQUE_SETUP_PREVIOUS`, ADR-017), in the
    /// form of [`AuthConfigBuilder::opaque_setup`]. Sign-in answers the records made under it
    /// with it and asks their clients to register again under the current setup; new records
    /// always use the current one. Must differ from the current setup and needs password
    /// sign-in. Remove it once [`crate::AdminService::opaque_records`] counts no record under it,
    /// or when the rest may recover their passwords.
    pub fn opaque_previous(mut self, setup: impl AsRef<str>) -> Self {
        let setup = OpaqueSetup::parse(setup.as_ref());
        self.config.invalid_previous = setup.is_none();
        self.config.opaque_previous = setup;
        self
    }

    /// How long an enrollment an administrator hands out under OPAQUE stays usable: 1 hour to
    /// 30 days (`AUTH_OPAQUE_ENROLL_HOURS`).
    pub fn opaque_enrollment(mut self, lifetime: SignedDuration) -> Self {
        self.config.opaque_enrollment = lifetime;
        self
    }

    /// The fewest characters of a new password (`AUTH_PASSWORD_MIN_LENGTH`).
    #[must_use]
    pub fn password_min_length(mut self, characters: u32) -> Self {
        self.config.password_min_length = characters;
        self
    }

    /// The Microsoft sign-in settings, used while [`AuthMethod::Microsoft`] is enabled.
    pub fn microsoft(mut self, microsoft: MicrosoftConfig) -> Self {
        self.config.microsoft = Some(microsoft);
        self
    }

    /// The OpenID Connect sign-in settings, used while [`AuthMethod::Oidc`] is enabled.
    pub fn oidc(mut self, oidc: OidcConfig) -> Self {
        self.config.oidc = Some(oidc);
        self
    }

    /// The Google sign-in settings ([`OidcConfig::google`]), used while [`AuthMethod::Google`]
    /// is enabled.
    pub fn google(mut self, google: OidcConfig) -> Self {
        self.config.google = Some(google);
        self
    }

    /// The Sign in with Apple settings ([`OidcConfig::apple`]), used while
    /// [`AuthMethod::Apple`] is enabled.
    pub fn apple(mut self, apple: OidcConfig) -> Self {
        self.config.apple = Some(apple);
        self
    }

    /// The Okta sign-in settings ([`OidcConfig::okta`]), used while
    /// [`AuthMethod::Okta`] is enabled.
    pub fn okta(mut self, okta: OidcConfig) -> Self {
        self.config.okta = Some(okta);
        self
    }

    /// The Auth0 sign-in settings ([`OidcConfig::auth0`]), used while
    /// [`AuthMethod::Auth0`] is enabled.
    pub fn auth0(mut self, auth0: OidcConfig) -> Self {
        self.config.auth0 = Some(auth0);
        self
    }

    /// The forward-auth sign-in settings, used while [`AuthMethod::Forward`] is enabled.
    pub fn forward(mut self, forward: ForwardConfig) -> Self {
        self.config.forward = Some(forward);
        self
    }

    /// Turns on self-signup notifications and approval links with these settings (ADR-014).
    pub fn signup(mut self, signup: SignupConfig) -> Self {
        self.config.signup = Some(signup);
        self
    }

    /// The email sign-in settings, used while [`AuthMethod::Email`] is enabled.
    pub fn email(mut self, email: EmailConfig) -> Self {
        self.config.email = Some(email);
        self
    }

    /// Who may register with a password after the first account (`AUTH_REGISTRATION`).
    pub fn registration(mut self, registration: Signups) -> Self {
        self.config.registration = registration;
        self
    }

    /// Turns two-factor authentication on with these settings (ADR-008).
    pub fn mfa(mut self, mfa: MfaConfig) -> Self {
        self.config.mfa = Some(mfa);
        self
    }

    /// The server key that encrypts data at rest (ADR-028).
    pub fn encryption(mut self, encryption: EncryptionConfig) -> Self {
        self.config.encryption = Some(encryption);
        self
    }

    /// Turns personal access tokens on or off.
    pub fn access_tokens(mut self, enabled: bool) -> Self {
        self.config.access_tokens = enabled;
        self
    }

    /// The longest lifetime a new personal access token may ask for (1 to 3650 days).
    pub fn access_token_max(mut self, max: SignedDuration) -> Self {
        self.config.access_token_max = max;
        self
    }

    /// At least 16 characters.
    pub fn setup_token(mut self, token: impl Into<String>) -> Self {
        self.config.setup_token = Some(token.into());
        self
    }

    /// The address clients reach this server at (`AUTH_PUBLIC_URL`): an origin in lowercase, as
    /// `new URL(address).origin` writes it, `https://` (or `http://` to the loopback host). A
    /// trailing slash is dropped. Never derived from a request's `Host` header.
    pub fn public_url(mut self, url: impl Into<String>) -> Self {
        let url = url.into();
        self.config.public_url = Some(url.trim().trim_end_matches('/').to_owned());
        self
    }

    pub fn session_ttl(mut self, ttl: SignedDuration) -> Self {
        self.config.session_ttl = ttl;
        self
    }

    /// At least the sliding lifetime.
    pub fn session_max(mut self, max: SignedDuration) -> Self {
        self.config.session_max = max;
        self
    }

    pub fn trusted_proxies(mut self, proxies: Vec<IpRange>) -> Self {
        self.config.trusted_proxies = proxies;
        self
    }

    pub fn lockout_threshold(mut self, threshold: u32) -> Self {
        self.config.lockout_threshold = threshold;
        self
    }

    pub fn lockout_duration(mut self, duration: SignedDuration) -> Self {
        self.config.lockout_duration = duration;
        self
    }

    /// At least the first lockout length.
    pub fn lockout_max(mut self, max: SignedDuration) -> Self {
        self.config.lockout_max = max;
        self
    }

    pub fn failure_window(mut self, window: SignedDuration) -> Self {
        self.config.failure_window = window;
        self
    }

    pub fn ip_failure_limit(mut self, limit: u32) -> Self {
        self.config.ip_failure_limit = limit;
        self
    }

    pub fn rate_limit_per_minute(mut self, limit: u32) -> Self {
        self.config.rate_limit_per_minute = limit;
        self
    }

    pub fn touch_interval(mut self, interval: SignedDuration) -> Self {
        self.config.touch_interval = interval;
        self
    }

    /// How recent a sign-in must be for operations that need one: 1 minute to 1 day.
    pub fn recent_sign_in(mut self, window: SignedDuration) -> Self {
        self.config.recent_sign_in = window;
        self
    }

    /// Limits the fetches of the providers' keys to TLS 1.3 with the hybrid post-quantum key
    /// exchange (`AUTH_TLS_HYBRID_ONLY`). It does not change a key source or verifier of the
    /// application's own.
    #[must_use]
    pub fn tls_hybrid_only(mut self, hybrid_only: bool) -> Self {
        self.config.tls_hybrid_only = hybrid_only;
        self
    }

    /// Starts new accounts with end-to-end encryption (`AUTH_END_TO_END_BY_DEFAULT`). The facade
    /// refuses to start with it on until the application declares that its clients show the
    /// recovery key at sign-up.
    #[must_use]
    pub fn end_to_end_by_default(mut self, on: bool) -> Self {
        self.config.end_to_end_by_default = on;
        self
    }

    pub fn build(self) -> Result<AuthConfig, ConfigError> {
        let config = self.config;
        let sessions = SignedDuration::from_hours(24 * i64::from(MAX_SESSION_DAYS));
        let lockouts = SignedDuration::from_mins(MAX_LOCKOUT_MINUTES.into());
        let within = |value: SignedDuration, max: SignedDuration| {
            value > SignedDuration::ZERO && value <= max
        };
        let microsoft = !config.enabled(AuthMethod::Microsoft) || config.microsoft.is_some();
        let oidc = !config.enabled(AuthMethod::Oidc) || config.oidc.is_some();
        let google = !config.enabled(AuthMethod::Google)
            || config
                .google
                .as_ref()
                .is_some_and(|google| google.provider() == Provider::Google);
        let apple = !config.enabled(AuthMethod::Apple)
            || config
                .apple
                .as_ref()
                .is_some_and(|apple| apple.provider() == Provider::Apple);
        let okta = !config.enabled(AuthMethod::Okta)
            || config
                .okta
                .as_ref()
                .is_some_and(|okta| okta.provider() == Provider::Okta);
        let auth0 = !config.enabled(AuthMethod::Auth0)
            || config
                .auth0
                .as_ref()
                .is_some_and(|auth0| auth0.provider() == Provider::Auth0);
        let email = !config.enabled(AuthMethod::Email) || config.email.is_some();
        let forward = !config.enabled(AuthMethod::Forward) || config.forward.is_some();
        // Sign-in passkeys are security keys registered for sign-in (ADR-015).
        let passkey = !config.enabled(AuthMethod::Passkey)
            || config
                .mfa
                .as_ref()
                .is_some_and(|mfa| mfa.webauthn().is_some());
        // A sign-in is bound to the server's address, and a mail with a link names it.
        let addressed = config.signup.is_some()
            || config
                .mfa
                .as_ref()
                .is_some_and(|mfa| mfa.webauthn().is_some())
            || config
                .methods
                .iter()
                .any(|method| !matches!(method, AuthMethod::Microsoft | AuthMethod::Forward));
        let public_url = config.public_url.as_deref().map_or(!addressed, origin);
        let checks = [
            (PUBLIC_URL, public_url),
            (
                METHODS,
                !config.methods.is_empty()
                    && !config.methods.iter().any(AuthMethod::is_factor)
                    && config.methods.iter().all(AuthMethod::compiled),
            ),
            (
                opaque::SETUP,
                !config.enabled(AuthMethod::Password)
                    || (config.opaque_setup.is_some() && !config.invalid_setup),
            ),
            (
                opaque::SETUP_PREVIOUS,
                !config.invalid_previous
                    && config.opaque_previous.as_ref().is_none_or(|previous| {
                        config.enabled(AuthMethod::Password)
                            && config.opaque_setup.as_ref() != Some(previous)
                    }),
            ),
            (
                PASSWORD_MIN_LENGTH,
                (Password::LOWEST_MIN_CHARS..=Password::HIGHEST_MIN_CHARS)
                    .contains(&config.password_min_length),
            ),
            (
                opaque::ENROLL_HOURS,
                config.opaque_enrollment >= SignedDuration::from_hours(1)
                    && config.opaque_enrollment
                        <= SignedDuration::from_hours(opaque::MAX_ENROLL_HOURS.into()),
            ),
            (microsoft::TENANT_ID, microsoft),
            (microsoft::CLIENT_ID, microsoft),
            (oidc::ISSUER, oidc),
            (oidc::CLIENT_ID, oidc),
            (google::CLIENT_ID, google),
            (apple::CLIENT_ID, apple),
            (okta::ISSUER, okta),
            (okta::CLIENT_ID, okta),
            (auth0::DOMAIN, auth0),
            (auth0::CLIENT_ID, auth0),
            (email::LINK_URL, email),
            (forward::PROVIDER, forward),
            (forward::PROXIES, forward),
            (webauthn::WEBAUTHN, passkey),
            (
                email::RECOVERY_URL,
                config
                    .email
                    .as_ref()
                    .and_then(EmailConfig::recovery_url)
                    .is_none_or(|_| config.enabled(AuthMethod::Password)),
            ),
            (
                SETUP_TOKEN,
                config.setup_token.as_ref().is_none_or(|token| {
                    token.chars().count() >= MIN_SETUP_TOKEN_CHARS
                        && !token.chars().any(char::is_whitespace)
                }),
            ),
            (SESSION_TTL_DAYS, within(config.session_ttl, sessions)),
            (
                ACCESS_TOKEN_MAX_DAYS,
                within(config.access_token_max, sessions),
            ),
            (
                SESSION_MAX_DAYS,
                within(config.session_max, sessions) && config.session_max >= config.session_ttl,
            ),
            (LOCKOUT_THRESHOLD, config.lockout_threshold >= 1),
            (LOCKOUT_MINUTES, within(config.lockout_duration, lockouts)),
            (
                LOCKOUT_MAX_MINUTES,
                within(config.lockout_max, lockouts)
                    && config.lockout_max >= config.lockout_duration,
            ),
            (IP_FAILURE_LIMIT, config.ip_failure_limit >= 1),
            (RATE_LIMIT_PER_MINUTE, config.rate_limit_per_minute >= 1),
            (
                RECENT_SIGNIN_MINUTES,
                config.recent_sign_in >= SignedDuration::from_mins(1)
                    && config.recent_sign_in
                        <= SignedDuration::from_mins(MAX_RECENT_SIGNIN_MINUTES.into()),
            ),
            (FAILURE_WINDOW, within(config.failure_window, lockouts)),
            (TOUCH_INTERVAL, within(config.touch_interval, sessions)),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(field, _)| field)
            .collect();
        // Without a sign-in method that a second factor covers, nobody would be asked for one.
        let uncovered = config
            .mfa
            .as_ref()
            .is_some_and(|mfa| !config.methods.iter().any(|method| mfa.covers(*method)));
        let ignored: Vec<Ignored> = uncovered
            .then(|| Ignored {
                name: mfa::MFA.to_owned(),
                closest: None,
            })
            .into_iter()
            .collect();
        if fields.is_empty() && ignored.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError { fields, ignored })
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
    fn get(&self, name: &str) -> Option<&str> {
        (self.lookup)(name)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    fn reject(&mut self, name: &'static str) {
        if !self.invalid.contains(&name) {
            self.invalid.push(name);
        }
    }

    fn text(&self, name: &'static str) -> Option<String> {
        self.get(name).map(str::to_owned)
    }

    /// One of a fixed set of values (`T::from_str` decides, in any letter case).
    fn choice<T: FromStr>(&mut self, name: &'static str, default: T) -> T {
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
    fn methods(&mut self, name: &'static str, default: &[AuthMethod]) -> Vec<AuthMethod> {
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
    fn count(&mut self, name: &'static str, default: u32, max: u32) -> u32 {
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
    fn flag(&mut self, name: &'static str, default: bool) -> bool {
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
    fn number(&mut self, name: &'static str, default: u32, max: u32) -> u32 {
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
    fn list<T: FromStr>(&mut self, name: &'static str) -> Vec<T> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid `AUTH_OPAQUE_SETUP` (required while password sign-in is on), which `env` adds
    /// unless `pairs` set the variable themselves.
    fn setup() -> String {
        format!("opaque-v1:{}", crate::values::base64::encode(&[7; 128]))
    }

    const SERVER: &str = "https://auth.example";

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        let mut env: HashMap<String, String> = HashMap::new();
        // Unless the pairs list methods without it: the setup is refused then.
        let password = pairs.iter().all(|(name, value)| {
            let value = value.to_ascii_lowercase();
            *name != "AUTH_METHODS"
                || value.contains("password")
                || !value.contains(char::is_alphabetic)
        });
        if password {
            env.insert("AUTH_OPAQUE_SETUP".to_owned(), setup());
        }
        env.insert("AUTH_PUBLIC_URL".to_owned(), SERVER.to_owned());
        env.extend(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        env
    }

    /// The builder with a valid OPAQUE setup.
    fn builder() -> AuthConfigBuilder {
        AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(setup())
    }

    fn fields(pairs: &[(&str, &str)]) -> Vec<&'static str> {
        AuthConfig::parse(&env(pairs)).expect_err("invalid").fields
    }

    /// The names refused because nothing would read them.
    fn ignored(pairs: &[(&str, &str)]) -> Vec<String> {
        let error = AuthConfig::parse(&env(pairs)).expect_err("ignored");
        assert!(error.fields.is_empty(), "{error}");
        error.ignored.into_iter().map(|item| item.name).collect()
    }

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    #[test]
    fn needs_the_public_address_as_an_origin() {
        assert_eq!(fields(&[("AUTH_PUBLIC_URL", " ")]), ["AUTH_PUBLIC_URL"]);
        for wrong in [
            "auth.example",
            "http://auth.example",
            "https://Auth.example",
            "https://auth.example:443",
            "https://auth.example/api",
            "https://auth.example:",
            "https://auth.example:08443",
            "https://auth.example:65536",
            "https://b\u{fc}cher.example",
            "https://auth.example\\api",
            "https://[0:0:0:0:0:0:0:1]:8443",
            "https://[2001:db8::1]:443",
        ] {
            assert_eq!(
                fields(&[("AUTH_PUBLIC_URL", wrong)]),
                ["AUTH_PUBLIC_URL"],
                "{wrong}"
            );
        }
        for right in [
            "https://auth.example/",
            "https://auth.example:8443",
            "https://xn--bcher-kva.example",
            "https://192.0.2.1",
            "https://[2001:db8::1]",
            "https://[::1]:8443",
            "http://localhost:3000",
        ] {
            let config = AuthConfig::parse(&env(&[("AUTH_PUBLIC_URL", right)])).expect("valid");
            assert_eq!(config.public_url(), right.trim_end_matches('/'));
        }
    }

    #[test]
    fn applies_the_defaults() {
        let config = AuthConfig::parse(&env(&[])).expect("valid");
        assert_eq!(config.methods(), [AuthMethod::Password]);
        assert!(config.enabled(AuthMethod::Password));
        assert!(!config.enabled(AuthMethod::Microsoft));
        assert!(config.microsoft().is_none());
        assert_eq!(config.registration(), Signups::Off);
        assert!(!config.access_tokens());
        assert_eq!(
            config.access_token_max(),
            SignedDuration::from_hours(365 * 24)
        );
        assert_eq!(config.setup_token(), None);
        assert_eq!(config.session_ttl(), SignedDuration::from_hours(30 * 24));
        assert_eq!(config.session_max(), SignedDuration::from_hours(90 * 24));
        assert!(config.trusted_proxies().is_empty());
        assert_eq!(config.lockout_threshold(), 5);
        assert_eq!(config.password_min_length(), 15);
        assert_eq!(config.lockout_duration(), SignedDuration::from_mins(15));
        assert_eq!(config.lockout_max(), SignedDuration::from_hours(1));
        assert_eq!(config.failure_window(), SignedDuration::from_mins(15));
        assert_eq!(config.ip_failure_limit(), 30);
        assert_eq!(config.rate_limit_per_minute(), 60);
        assert_eq!(config.touch_interval(), SignedDuration::from_hours(1));
        assert_eq!(config.recent_sign_in(), SignedDuration::from_mins(10));
    }

    #[test]
    fn reads_every_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_REGISTRATION", "PENDING"),
            ("AUTH_ACCESS_TOKENS", "true"),
            ("AUTH_ACCESS_TOKEN_MAX_DAYS", "90"),
            ("AUTH_SETUP_TOKEN", "a-long-enough-setup-token"),
            ("AUTH_SESSION_TTL_DAYS", "7"),
            ("AUTH_SESSION_MAX_DAYS", "14"),
            ("AUTH_TRUSTED_PROXIES", "10.0.0.0/8, ::1,"),
            ("AUTH_LOCKOUT_THRESHOLD", "3"),
            ("AUTH_PASSWORD_MIN_LENGTH", "20"),
            ("AUTH_LOCKOUT_MINUTES", "5"),
            ("AUTH_LOCKOUT_MAX_MINUTES", "60"),
            ("AUTH_IP_FAILURE_LIMIT", "10"),
            ("AUTH_RATE_LIMIT_PER_MINUTE", "120"),
            ("AUTH_RECENT_SIGNIN_MINUTES", "5"),
        ]))
        .expect("valid");
        assert_eq!(config.registration(), Signups::Pending);
        assert!(config.access_tokens());
        assert_eq!(
            config.access_token_max(),
            SignedDuration::from_hours(90 * 24)
        );
        assert_eq!(config.setup_token(), Some("a-long-enough-setup-token"));
        assert_eq!(config.session_ttl(), SignedDuration::from_hours(7 * 24));
        assert_eq!(config.session_max(), SignedDuration::from_hours(14 * 24));
        let proxies: Vec<String> = config
            .trusted_proxies()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(proxies, ["10.0.0.0/8", "::1/128"]);
        assert_eq!(config.lockout_threshold(), 3);
        assert_eq!(config.password_min_length(), 20);
        assert_eq!(config.lockout_duration(), SignedDuration::from_mins(5));
        assert_eq!(config.lockout_max(), SignedDuration::from_mins(60));
        assert_eq!(config.ip_failure_limit(), 10);
        assert_eq!(config.rate_limit_per_minute(), 120);
        assert_eq!(config.recent_sign_in(), SignedDuration::from_mins(5));
    }

    #[test]
    fn reads_the_opaque_setup_while_password_sign_in_is_on() {
        let setup = format!("opaque-v1:{}", crate::values::base64::encode(&[9; 128]));
        let config = AuthConfig::parse(&env(&[("AUTH_OPAQUE_SETUP", &setup)])).expect("valid");
        assert_eq!(
            config.opaque_setup().map(|setup| setup.bytes().len()),
            Some(128)
        );
        assert!(
            !format!("{config:?}").contains(&setup),
            "the setup is redacted"
        );
        assert_eq!(fields(&[("AUTH_OPAQUE_SETUP", "")]), ["AUTH_OPAQUE_SETUP"]);
        assert_eq!(
            fields(&[("AUTH_OPAQUE_SETUP", "short")]),
            ["AUTH_OPAQUE_SETUP"]
        );
        // A setup that names no suite is refused.
        let bare = crate::values::base64::encode(&[9; 128]);
        assert_eq!(
            fields(&[("AUTH_OPAQUE_SETUP", &bare)]),
            ["AUTH_OPAQUE_SETUP"]
        );
        assert_eq!(config.opaque_enrollment(), SignedDuration::from_hours(72));
        let short = AuthConfig::parse(&env(&[("AUTH_OPAQUE_ENROLL_HOURS", "24")])).expect("valid");
        assert_eq!(short.opaque_enrollment(), SignedDuration::from_hours(24));
        for hours in ["0", "721", "soon"] {
            assert_eq!(
                fields(&[("AUTH_OPAQUE_ENROLL_HOURS", hours)]),
                ["AUTH_OPAQUE_ENROLL_HOURS"]
            );
        }
        assert_eq!(
            AuthConfig::builder()
                .public_url(SERVER)
                .opaque_setup(&setup)
                .opaque_enrollment(SignedDuration::from_mins(30))
                .build()
                .expect_err("too short")
                .fields,
            ["AUTH_OPAQUE_ENROLL_HOURS"]
        );
        // Without password sign-in both variables are refused.
        assert_eq!(
            ignored(&[
                ("AUTH_METHODS", "email"),
                ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                ("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"), // gitleaks:allow (made up for this test)
                ("AUTH_OPAQUE_SETUP", "not read"),
                ("AUTH_OPAQUE_ENROLL_HOURS", "0"),
            ]),
            ["AUTH_OPAQUE_ENROLL_HOURS", "AUTH_OPAQUE_SETUP"]
        );
        let built = AuthConfig::builder().public_url(SERVER).build();
        assert_eq!(built.expect_err("no setup").fields, ["AUTH_OPAQUE_SETUP"]);
    }

    #[test]
    fn reads_a_previous_opaque_setup_and_refuses_a_misconfigured_one() {
        let previous = format!("opaque-v1:{}", crate::values::base64::encode(&[8; 128]));
        let config =
            AuthConfig::parse(&env(&[("AUTH_OPAQUE_SETUP_PREVIOUS", &previous)])).expect("valid");
        assert_eq!(
            config.opaque_previous().map(|setup| setup.bytes().to_vec()),
            Some(vec![8; 128])
        );
        assert!(
            !format!("{config:?}").contains(&previous),
            "the previous setup is redacted"
        );
        assert!(
            AuthConfig::parse(&env(&[]))
                .expect("valid")
                .opaque_previous()
                .is_none()
        );
        // Unreadable, or the current setup again.
        for value in ["short", "not base64!", setup().as_str()] {
            assert_eq!(
                fields(&[("AUTH_OPAQUE_SETUP_PREVIOUS", value)]),
                ["AUTH_OPAQUE_SETUP_PREVIOUS"],
                "{value}"
            );
        }
        assert_eq!(
            builder()
                .opaque_previous(setup())
                .build()
                .expect_err("the same setup")
                .fields,
            ["AUTH_OPAQUE_SETUP_PREVIOUS"]
        );
        // Without password sign-in it would answer nothing: refused, unlike the current setup.
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "email"),
                ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                ("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"), // gitleaks:allow (made up for this test)
                ("AUTH_OPAQUE_SETUP_PREVIOUS", &previous),
            ]),
            ["AUTH_OPAQUE_SETUP_PREVIOUS"]
        );
    }

    const MFA_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[test]
    fn reads_the_encryption_key() {
        let off = AuthConfig::parse(&env(&[])).expect("valid");
        assert!(off.encryption().is_none());
        let enabled = AuthConfig::parse(&env(&[("AUTH_ENCRYPTION_KEY", MFA_KEY)])).expect("valid");
        assert!(enabled.encryption().is_some());
        assert!(!format!("{enabled:?}").contains(MFA_KEY));
        assert_eq!(
            fields(&[("AUTH_ENCRYPTION_KEY", "short")]),
            ["AUTH_ENCRYPTION_KEY"]
        );
        for previous in ["short", MFA_KEY] {
            assert_eq!(
                fields(&[
                    ("AUTH_ENCRYPTION_KEY", MFA_KEY),
                    ("AUTH_ENCRYPTION_KEY_PREVIOUS", previous),
                ]),
                ["AUTH_ENCRYPTION_KEY_PREVIOUS"],
                "{previous}"
            );
        }
        assert_eq!(
            ignored(&[("AUTH_ENCRYPTION_KEY_PREVIOUS", MFA_KEY)]),
            ["AUTH_ENCRYPTION_KEY_PREVIOUS"],
            "without a current key"
        );
    }

    #[test]
    fn reads_the_two_factor_settings_only_while_on() {
        assert_eq!(ignored(&[("AUTH_MFA_KEY", "not a key")]), ["AUTH_MFA_KEY"]);
        let enabled = AuthConfig::parse(&env(&[
            ("AUTH_MFA", "true"),
            ("AUTH_MFA_KEY", MFA_KEY),
            ("AUTH_MFA_ISSUER", "Example"),
            ("AUTH_MFA_REQUIRED_ROLES", "Administrator, manager"),
            ("AUTH_MFA_CHALLENGE_MINUTES", "3"),
            ("AUTH_MFA_TOTP_SKEW", "0"),
            ("AUTH_MFA_MAX_FAILURES", "3"),
            ("AUTH_MFA_LOCK_MINUTES", "30"),
        ]))
        .expect("valid");
        let mfa = enabled.mfa().expect("on");
        assert_eq!(mfa.issuer(), "Example");
        assert_eq!(
            mfa.required_roles(),
            [
                crate::values::Role::Administrator,
                crate::values::Role::Manager
            ]
        );
        assert_eq!(mfa.challenge_ttl(), SignedDuration::from_mins(3));
        assert_eq!(mfa.skew(), 0);
        assert_eq!(mfa.max_failures(), 3);
        assert_eq!(mfa.lock(), SignedDuration::from_mins(30));
    }

    #[test]
    fn two_factor_needs_a_valid_key() {
        assert_eq!(fields(&[("AUTH_MFA", "true")]), ["AUTH_MFA_KEY"]);
        assert_eq!(
            fields(&[
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", "short"),
                ("AUTH_MFA_REQUIRED_ROLES", "owner"),
                ("AUTH_MFA_TOTP_SKEW", "6"),
            ]),
            [
                "AUTH_MFA_KEY",
                "AUTH_MFA_REQUIRED_ROLES",
                "AUTH_MFA_TOTP_SKEW"
            ]
        );
        assert_eq!(fields(&[("AUTH_MFA", "maybe")]), ["AUTH_MFA"]);
        assert_eq!(
            fields(&[
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", MFA_KEY),
                ("AUTH_MFA_TOTP_SKEW", "3"),
                ("AUTH_MFA_MAX_FAILURES", "2"),
                ("AUTH_MFA_LOCK_MINUTES", "4"),
            ]),
            [
                "AUTH_MFA_TOTP_SKEW",
                "AUTH_MFA_MAX_FAILURES",
                "AUTH_MFA_LOCK_MINUTES"
            ]
        );
    }

    #[test]
    fn reads_the_relying_party_only_while_security_keys_are_on() {
        let base = [("AUTH_MFA", "true"), ("AUTH_MFA_KEY", MFA_KEY)];
        assert_eq!(
            ignored(&[base[0], base[1], ("AUTH_WEBAUTHN_RP_ID", "not a domain")]),
            ["AUTH_WEBAUTHN_RP_ID"]
        );
        let enabled = AuthConfig::parse(&env(&[
            base[0],
            base[1],
            ("AUTH_MFA_ISSUER", "Example"),
            ("AUTH_MFA_WEBAUTHN", "true"),
            ("AUTH_WEBAUTHN_RP_ID", "example.com"),
            (
                "AUTH_WEBAUTHN_ORIGINS",
                "https://example.com, http://localhost:4000",
            ),
        ]));
        // http is accepted only for localhost, which is not under example.com.
        assert_eq!(
            enabled.expect_err("localhost").fields,
            ["AUTH_WEBAUTHN_ORIGINS"]
        );
        let enabled = AuthConfig::parse(&env(&[
            base[0],
            base[1],
            ("AUTH_MFA_ISSUER", "Example"),
            ("AUTH_MFA_WEBAUTHN", "true"),
            ("AUTH_WEBAUTHN_RP_ID", "example.com"),
            (
                "AUTH_WEBAUTHN_ORIGINS",
                "https://example.com, https://app.example.com",
            ),
        ]))
        .expect("valid");
        let webauthn = enabled
            .mfa()
            .and_then(MfaConfig::webauthn)
            .expect("keys on");
        assert_eq!(webauthn.rp_id(), "example.com");
        assert_eq!(webauthn.rp_name(), "Example");
        assert_eq!(webauthn.origins().len(), 2);
        assert_eq!(
            fields(&[
                base[0],
                ("AUTH_MFA_KEY", "short"),
                ("AUTH_MFA_WEBAUTHN", "true"),
            ]),
            [
                "AUTH_MFA_KEY",
                "AUTH_WEBAUTHN_RP_ID",
                "AUTH_WEBAUTHN_ORIGINS"
            ]
        );
        assert_eq!(
            fields(&[
                base[0],
                base[1],
                ("AUTH_MFA_TOTP_SKEW", "6"),
                ("AUTH_MFA_WEBAUTHN", "true"),
                ("AUTH_WEBAUTHN_RP_ID", "example.com"),
                ("AUTH_WEBAUTHN_ORIGINS", "https://other.org"),
            ]),
            ["AUTH_MFA_TOTP_SKEW", "AUTH_WEBAUTHN_ORIGINS"]
        );
    }

    #[test]
    fn factors_are_not_sign_in_methods() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "password,totp")]),
            ["AUTH_METHODS"]
        );
        let error = builder()
            .methods(vec![AuthMethod::Password, AuthMethod::Totp])
            .build()
            .expect_err("factor");
        assert_eq!(error.fields, ["AUTH_METHODS"]);
    }

    #[test]
    fn treats_blank_values_as_unset() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_SETUP_TOKEN", "   "),
            ("AUTH_SESSION_TTL_DAYS", ""),
        ]))
        .expect("valid");
        assert_eq!(config.setup_token(), None);
        assert_eq!(config.session_ttl(), SignedDuration::from_hours(30 * 24));
    }

    #[test]
    fn reports_every_invalid_variable() {
        assert_eq!(
            fields(&[
                ("AUTH_REGISTRATION", "yes"),
                ("AUTH_ACCESS_TOKENS", "maybe"),
                ("AUTH_SESSION_TTL_DAYS", "0"),
                ("AUTH_TRUSTED_PROXIES", "10.0.0.0/8,proxy.local"),
                ("AUTH_LOCKOUT_THRESHOLD", "-1"),
                ("AUTH_IP_FAILURE_LIMIT", "many"),
                ("AUTH_RATE_LIMIT_PER_MINUTE", "0"),
                ("AUTH_RECENT_SIGNIN_MINUTES", "1441"),
            ]),
            [
                "AUTH_REGISTRATION",
                "AUTH_ACCESS_TOKENS",
                "AUTH_SESSION_TTL_DAYS",
                "AUTH_TRUSTED_PROXIES",
                "AUTH_LOCKOUT_THRESHOLD",
                "AUTH_IP_FAILURE_LIMIT",
                "AUTH_RATE_LIMIT_PER_MINUTE",
                "AUTH_RECENT_SIGNIN_MINUTES",
            ]
        );
    }

    #[test]
    fn requires_the_absolute_lifetime_to_cover_the_sliding_one() {
        assert_eq!(
            fields(&[
                ("AUTH_SESSION_TTL_DAYS", "60"),
                ("AUTH_SESSION_MAX_DAYS", "30")
            ]),
            ["AUTH_SESSION_MAX_DAYS"]
        );
        assert_eq!(
            fields(&[("AUTH_SESSION_MAX_DAYS", "3651")]),
            ["AUTH_SESSION_MAX_DAYS"]
        );
    }

    #[test]
    fn requires_the_longest_lockout_to_cover_the_first() {
        assert_eq!(
            fields(&[
                ("AUTH_LOCKOUT_MINUTES", "30"),
                ("AUTH_LOCKOUT_MAX_MINUTES", "20")
            ]),
            ["AUTH_LOCKOUT_MAX_MINUTES"]
        );
        assert_eq!(
            fields(&[("AUTH_LOCKOUT_MINUTES", "0")]),
            ["AUTH_LOCKOUT_MINUTES"]
        );
    }

    #[test]
    fn rejects_weak_setup_tokens() {
        assert_eq!(
            fields(&[("AUTH_SETUP_TOKEN", "short")]),
            ["AUTH_SETUP_TOKEN"]
        );
        assert_eq!(
            fields(&[("AUTH_SETUP_TOKEN", "has a space in the middle")]),
            ["AUTH_SETUP_TOKEN"]
        );
    }

    #[test]
    fn the_integration_guide_names_every_variable() {
        let guide = include_str!("../../../docs/integration.md");
        let named: HashSet<&str> = guide
            .split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .collect();
        // `ORDER` also places builder-only settings, which have no variable.
        let missing: Vec<_> = variables()
            .filter(|name| name.starts_with("AUTH_") && !named.contains(name))
            .collect();
        assert_eq!(
            missing,
            Vec::<&str>::new(),
            "add them to docs/integration.md"
        );
    }

    #[test]
    fn error_message_is_a_dotted_key_with_the_variables() {
        let error = AuthConfig::parse(&env(&[
            ("AUTH_LOCKOUT_THRESHOLD", "0"),
            ("AUTH_SETUP_TOKEN", "short"),
        ]))
        .expect_err("invalid");
        assert_eq!(
            error.to_string(),
            "rsauth.config.invalid AUTH_SETUP_TOKEN, AUTH_LOCKOUT_THRESHOLD"
        );
    }

    #[test]
    fn reads_the_enabled_methods() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "Microsoft, password,microsoft"),
            ("AUTH_MICROSOFT_TENANT_ID", TENANT),
            ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
        ]))
        .expect("valid");
        assert_eq!(
            config.methods(),
            [AuthMethod::Microsoft, AuthMethod::Password]
        );
        let microsoft = config.microsoft().expect("enabled");
        assert_eq!(microsoft.tenant_id(), TENANT);
        assert_eq!(microsoft.new_accounts(), NewAccounts::Pending);
    }

    #[test]
    fn reads_every_microsoft_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "microsoft"),
            ("AUTH_MICROSOFT_TENANT_ID", TENANT),
            ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
            ("AUTH_MICROSOFT_CLOUD", "us-government"),
            ("AUTH_MICROSOFT_AUDIENCES", "api://my-app"),
            ("AUTH_MICROSOFT_SCOPE", "widgets.read"),
            ("AUTH_MICROSOFT_NEW_ACCOUNTS", "active"),
        ]))
        .expect("valid");
        assert_eq!(config.methods(), [AuthMethod::Microsoft]);
        let microsoft = config.microsoft().expect("enabled");
        assert_eq!(microsoft.cloud(), MicrosoftCloud::UsGovernment);
        assert!(microsoft.audiences().contains(&"api://my-app".to_owned()));
        assert_eq!(microsoft.scope(), "widgets.read");
        assert_eq!(microsoft.new_accounts(), NewAccounts::Active);
    }

    #[test]
    fn refuses_settings_that_would_do_nothing() {
        assert_eq!(
            ignored(&[("AUTH_MFA_REQUIRED_ROLES", "administrator")]),
            ["AUTH_MFA_REQUIRED_ROLES"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_ACCESS_TOKENS", "true"),
                ("AUTH_ACCESS_TOKEN_MAX_DAYS", "3651"),
            ]),
            ["AUTH_ACCESS_TOKEN_MAX_DAYS"]
        );
        for (name, closest) in [
            ("AUTH_REGISTRATON", "AUTH_REGISTRATION"),
            ("AUTH_LOCKOUT_TRESHOLD", "AUTH_LOCKOUT_THRESHOLD"),
            ("AUTH_TRUSTED_PROXY", "AUTH_TRUSTED_PROXIES"),
        ] {
            let error = AuthConfig::parse(&env(&[(name, "3")])).expect_err("unknown");
            assert_eq!(
                error.to_string(),
                format!("rsauth.config.invalid {name} (unknown, did you mean {closest}?)")
            );
        }
        // Blank values count as unset, other prefixes are not RSAuth's, other RSAuth crates
        // read their own, and an application names its own.
        let env = env(&[
            ("AUTH_REGISTRATON", " "),
            ("OTHER_REGISTRATON", "off"),
            ("AUTH_SMTP_URL", "smtps://mail.example.com"),
            ("AUTH_WIDGETS", "on"),
        ]);
        AuthConfig::parse_with(&env, &["AUTH_WIDGETS"]).expect("valid");
        AuthConfig::parse(&env).expect_err("not registered");
    }

    #[test]
    fn refuses_lockout_and_session_settings_without_what_they_limit() {
        let microsoft = [
            ("AUTH_METHODS", "microsoft"),
            ("AUTH_MICROSOFT_TENANT_ID", TENANT),
            ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
        ];
        let limits = [
            ("AUTH_LOCKOUT_THRESHOLD", "3"),
            ("AUTH_LOCKOUT_MINUTES", "5"),
            ("AUTH_LOCKOUT_MAX_MINUTES", "60"),
            ("AUTH_SESSION_TTL_DAYS", "1"),
            ("AUTH_SESSION_MAX_DAYS", "2"),
        ];
        let mut names = ignored(&[&microsoft[..], &limits[..]].concat());
        let mut expected = limits.map(|(name, _)| name);
        names.sort();
        expected.sort_unstable();
        assert_eq!(names, expected);
        // With password sign-in beside it, all of them are used.
        let both = [
            &[("AUTH_METHODS", "microsoft,password")],
            &microsoft[1..],
            &limits[..],
        ];
        AuthConfig::parse(&env(&both.concat())).expect("valid");
    }

    #[test]
    fn accepts_the_variables_a_platform_sets_for_a_service() {
        let service = env(&[
            ("AUTH_SERVICE_HOST", "10.0.0.1"),
            ("AUTH_SERVICE_PORT", "80"),
            ("AUTH_SERVICE_PORT_HTTP", "80"),
            ("AUTH_PORT", "tcp://10.0.0.1:80"),
            ("AUTH_PORT_80_TCP", "tcp://10.0.0.1:80"),
            ("AUTH_PORT_80_TCP_ADDR", "10.0.0.1"),
            ("AUTH_WEB_SERVICE_HOST", "10.0.0.2"),
            ("AUTH_WEB_PORT_443_TCP_PROTO", "tcp"),
        ]);
        AuthConfig::parse(&service).expect("valid");
        assert_eq!(ignored(&[("AUTH_SMTP_PORT", "587")]), ["AUTH_SMTP_PORT"]);
    }

    #[test]
    fn refuses_two_factor_settings_that_no_method_uses() {
        let mfa = MfaConfig::builder(MFA_KEY)
            .required_roles(vec![crate::values::Role::Administrator])
            .build()
            .expect("valid");
        let microsoft = MicrosoftConfig::builder(TENANT, CLIENT)
            .build()
            .expect("valid");
        let error = AuthConfig::builder()
            .methods(vec![AuthMethod::Microsoft])
            .microsoft(microsoft)
            .mfa(mfa)
            .build()
            .expect_err("nobody would be asked");
        assert_eq!(
            error.to_string(),
            "rsauth.config.invalid AUTH_MFA (nothing enabled uses it)"
        );
    }

    #[test]
    fn rejects_unknown_or_empty_method_lists() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "password,saml")]),
            ["AUTH_METHODS"]
        );
        assert_eq!(fields(&[("AUTH_METHODS", " , ")]), ["AUTH_METHODS"]);
    }

    #[test]
    fn microsoft_needs_its_registration() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "microsoft")]),
            ["AUTH_MICROSOFT_TENANT_ID", "AUTH_MICROSOFT_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "microsoft,password"),
                ("AUTH_MICROSOFT_TENANT_ID", "common"),
                ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
                ("AUTH_MICROSOFT_CLOUD", "azure"),
                ("AUTH_MICROSOFT_NEW_ACCOUNTS", "maybe"),
                ("AUTH_LOCKOUT_THRESHOLD", "0"),
            ]),
            [
                "AUTH_LOCKOUT_THRESHOLD",
                "AUTH_MICROSOFT_TENANT_ID",
                "AUTH_MICROSOFT_CLOUD",
                "AUTH_MICROSOFT_NEW_ACCOUNTS",
            ]
        );
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Microsoft])
            .build()
            .expect_err("missing settings");
        assert_eq!(
            error.fields,
            ["AUTH_MICROSOFT_TENANT_ID", "AUTH_MICROSOFT_CLIENT_ID"]
        );
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(Vec::new())
            .build()
            .expect_err("no methods");
        assert_eq!(error.fields, ["AUTH_METHODS"]);
    }

    #[test]
    fn settings_of_disabled_methods_are_refused_from_the_environment_only() {
        assert_eq!(
            ignored(&[
                ("AUTH_MICROSOFT_TENANT_ID", "not a guid"),
                ("AUTH_MICROSOFT_CLOUD", "azure"),
            ]),
            ["AUTH_MICROSOFT_CLOUD", "AUTH_MICROSOFT_TENANT_ID"]
        );
        let microsoft = MicrosoftConfig::builder(TENANT, CLIENT)
            .build()
            .expect("valid");
        let config = builder().microsoft(microsoft).build().expect("valid");
        assert!(config.microsoft().is_none());
    }

    #[test]
    fn reads_every_email_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "email"),
            ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
            ("AUTH_EMAIL_SECRET", SECRET),
            ("AUTH_EMAIL_SECRET_PREVIOUS", PREVIOUS),
            ("AUTH_PRODUCT_NAME", "Example"),
            ("AUTH_EMAIL_NEW_ACCOUNTS", "pending"),
            ("AUTH_EMAIL_TTL_MINUTES", "10"),
            ("AUTH_EMAIL_PER_HOUR", "3"),
            ("AUTH_EMAIL_IP_PER_HOUR", "50"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        let email = config.email().expect("email settings");
        assert_eq!(email.link_url(), "https://app.example/auth/email");
        assert_eq!(email.product(), Some("Example"));
        assert_eq!(email.new_accounts(), Signups::Pending);
        assert_eq!(email.ttl(), SignedDuration::from_mins(10));
        assert_eq!(email.per_hour(), 3);
        assert_eq!(email.ip_per_hour(), 50);
        assert_eq!(email.max_attempts(), 5);
        let secrets: Vec<&[u8]> = email.secrets().collect();
        assert_eq!(secrets, [SECRET.as_bytes(), PREVIOUS.as_bytes()]);
        assert!(!format!("{config:?}").contains(SECRET));
        assert!(!format!("{config:?}").contains(PREVIOUS));
    }

    #[test]
    fn recovery_needs_password_sign_in() {
        let setup = format!("opaque-v1:{}", crate::values::base64::encode(&[9; 128]));
        let base = [
            ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
            ("AUTH_EMAIL_SECRET", SECRET),
            (
                "AUTH_PASSWORD_RECOVERY_URL",
                "https://app.example/auth/reset",
            ),
            ("AUTH_OPAQUE_SETUP", setup.as_str()),
        ];
        let read = |extra: &[(&str, &str)]| {
            let pairs: Vec<(&str, &str)> = base.iter().chain(extra).copied().collect();
            AuthConfig::parse(&env(&pairs))
        };
        let config = read(&[("AUTH_METHODS", "password,email")]).expect("valid");
        assert!(config.recovery());
        assert_eq!(
            config.email().and_then(EmailConfig::recovery_url),
            Some("https://app.example/auth/reset")
        );
        let error = read(&[("AUTH_METHODS", "email")]).expect_err("no password sign-in");
        assert_eq!(error.fields, ["AUTH_PASSWORD_RECOVERY_URL"]);
        // Without email sign-in the variable is refused.
        let error = read(&[("AUTH_METHODS", "password")]).expect_err("no email sign-in");
        assert!(
            error
                .ignored
                .iter()
                .any(|item| item.name == "AUTH_PASSWORD_RECOVERY_URL")
        );
    }

    const SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
    const PREVIOUS: &str = "u8Rk2Lx7Pq1Wv5Nt9Yb3Hc6Gm0Df4Js2A";

    #[test]
    fn email_needs_a_valid_link_url_and_a_strong_secret() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "email")]),
            ["AUTH_EMAIL_LINK_URL", "AUTH_EMAIL_SECRET"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "email"),
                ("AUTH_EMAIL_LINK_URL", "http://app.example/auth"),
                ("AUTH_EMAIL_SECRET", SECRET),
                ("AUTH_EMAIL_NEW_ACCOUNTS", "maybe"),
                ("AUTH_EMAIL_TTL_MINUTES", "61"),
            ]),
            [
                "AUTH_EMAIL_LINK_URL",
                "AUTH_EMAIL_NEW_ACCOUNTS",
                "AUTH_EMAIL_TTL_MINUTES"
            ]
        );
        for weak in [
            "too-short-0123456789",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "abcabcabcabcabcabcabcabcabcabcabcabc",
            "changeme-Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0",
            "my-email-SECRET-Zq4Hk1Vb9zR7mT2xW8pL3",
            "Zq4Hk1Vb9zR7mT2x W8pL3nC6yF0dJ5sGa",
        ] {
            assert_eq!(
                fields(&[
                    ("AUTH_METHODS", "email"),
                    ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                    ("AUTH_EMAIL_SECRET", weak),
                ]),
                ["AUTH_EMAIL_SECRET"],
                "{weak}"
            );
        }
        // The previous secret is held to the same rules and must differ from the current one.
        for previous in ["short", SECRET] {
            assert_eq!(
                fields(&[
                    ("AUTH_METHODS", "email"),
                    ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                    ("AUTH_EMAIL_SECRET", SECRET),
                    ("AUTH_EMAIL_SECRET_PREVIOUS", previous),
                ]),
                ["AUTH_EMAIL_SECRET_PREVIOUS"],
                "{previous}"
            );
        }
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Email])
            .build()
            .expect_err("no email settings");
        assert_eq!(error.fields, ["AUTH_EMAIL_LINK_URL"]);
        assert_eq!(
            ignored(&[("AUTH_EMAIL_LINK_URL", "not a url")]),
            ["AUTH_EMAIL_LINK_URL"]
        );
    }

    #[test]
    fn reads_every_oidc_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "password,oidc"),
            ("AUTH_OIDC_ISSUER", "https://auth.example.com"),
            ("AUTH_OIDC_CLIENT_ID", "my-app"),
            ("AUTH_OIDC_NAME", "Example SSO"),
            ("AUTH_OIDC_ALGORITHMS", "es256, rs256, ml-dsa-65"),
            ("AUTH_OIDC_CLOCK_SKEW_SECS", "30"),
            ("AUTH_OIDC_KEYS_URL", "https://keys.example.com/jwks"),
            ("AUTH_OIDC_NEW_ACCOUNTS", "active"),
            ("AUTH_OIDC_ISSUER_ALIASES", "auth.example.com"),
            ("AUTH_OIDC_HOSTED_DOMAINS", "Example.com, example.org"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        let oidc = config.oidc().expect("enabled");
        assert_eq!(oidc.issuer(), "https://auth.example.com");
        assert_eq!(oidc.client_id(), "my-app");
        assert_eq!(oidc.name(), "Example SSO");
        assert_eq!(oidc.algorithms(), ["ES256", "RS256", "ML-DSA-65"]);
        assert_eq!(oidc.clock_skew(), SignedDuration::from_secs(30));
        assert_eq!(oidc.keys_url(), Some("https://keys.example.com/jwks"));
        assert_eq!(oidc.new_accounts(), NewAccounts::Active);
        assert_eq!(oidc.aliases(), ["auth.example.com"]);
        assert_eq!(oidc.domains(), ["example.com", "example.org"]);
    }

    #[test]
    fn reads_every_google_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "google"),
            ("AUTH_GOOGLE_CLIENT_ID", "web.apps.googleusercontent.com"),
            ("AUTH_GOOGLE_CLIENTS", "android.apps.googleusercontent.com"),
            ("AUTH_GOOGLE_HOSTED_DOMAINS", "Example.com"),
            ("AUTH_GOOGLE_NEW_ACCOUNTS", "active"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        assert!(config.oidc().is_none());
        let google = config.google().expect("enabled");
        assert_eq!(google.provider(), Provider::Google);
        assert_eq!(google.issuer(), GOOGLE_ISSUER);
        assert_eq!(
            google.clients(),
            [
                "web.apps.googleusercontent.com",
                "android.apps.googleusercontent.com"
            ]
        );
        assert_eq!(google.domains(), ["example.com"]);
        assert_eq!(google.new_accounts(), NewAccounts::Active);
    }

    #[test]
    fn google_is_off_unless_listed_and_needs_a_client() {
        assert_eq!(
            ignored(&[("AUTH_GOOGLE_CLIENT_ID", "web.apps.googleusercontent.com")]),
            ["AUTH_GOOGLE_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[("AUTH_METHODS", "google")]),
            ["AUTH_GOOGLE_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "google"),
                ("AUTH_GOOGLE_CLIENT_ID", "web"),
                ("AUTH_GOOGLE_CLIENTS", "a b"),
                ("AUTH_GOOGLE_NEW_ACCOUNTS", "maybe"),
            ]),
            ["AUTH_GOOGLE_CLIENTS", "AUTH_GOOGLE_NEW_ACCOUNTS"]
        );
        // The settings must be Google's: a plain OpenID Connect config does not serve `google`.
        let plain = OidcConfig::builder("https://auth.example.com", "my-app")
            .build()
            .expect("valid");
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Google])
            .google(plain)
            .build()
            .expect_err("not google");
        assert_eq!(error.fields, ["AUTH_GOOGLE_CLIENT_ID"]);
    }

    #[test]
    fn reads_every_apple_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "apple,google"),
            ("AUTH_APPLE_CLIENT_ID", "com.example.web"),
            ("AUTH_APPLE_CLIENTS", "com.example.app"),
            ("AUTH_APPLE_NEW_ACCOUNTS", "active"),
            ("AUTH_GOOGLE_CLIENT_ID", "web.apps.googleusercontent.com"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        let apple = config.apple().expect("enabled");
        assert_eq!(apple.provider(), Provider::Apple);
        assert_eq!(apple.issuer(), APPLE_ISSUER);
        assert_eq!(apple.clients(), ["com.example.web", "com.example.app"]);
        assert_eq!(apple.new_accounts(), NewAccounts::Active);
        assert!(config.google().is_some());
    }

    #[test]
    fn apple_is_off_unless_listed_and_needs_a_client() {
        assert_eq!(
            ignored(&[("AUTH_APPLE_CLIENT_ID", "com.example.web")]),
            ["AUTH_APPLE_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[("AUTH_METHODS", "apple")]),
            ["AUTH_APPLE_CLIENT_ID"]
        );
        let google = OidcConfig::google("web").build().expect("valid");
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Apple])
            .apple(google)
            .build()
            .expect_err("not apple");
        assert_eq!(error.fields, ["AUTH_APPLE_CLIENT_ID"]);
    }

    #[test]
    fn reads_every_okta_and_auth0_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "okta,auth0"),
            (
                "AUTH_OKTA_ISSUER",
                "https://example.okta.com/oauth2/default",
            ),
            ("AUTH_OKTA_CLIENT_ID", "okta-web"),
            ("AUTH_OKTA_CLIENTS", "okta-app"),
            ("AUTH_OKTA_NEW_ACCOUNTS", "active"),
            ("AUTH_AUTH0_DOMAIN", "example.eu.auth0.com"),
            ("AUTH_AUTH0_CLIENT_ID", "auth0-web"),
            ("AUTH_AUTH0_CLIENTS", "auth0-app"),
            ("AUTH_AUTH0_NEW_ACCOUNTS", "active"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        let okta = config.okta().expect("enabled");
        assert_eq!(okta.provider(), Provider::Okta);
        assert_eq!(okta.issuer(), "https://example.okta.com/oauth2/default");
        assert_eq!(okta.clients(), ["okta-web", "okta-app"]);
        assert_eq!(okta.new_accounts(), NewAccounts::Active);
        let auth0 = config.auth0().expect("enabled");
        assert_eq!(auth0.provider(), Provider::Auth0);
        assert_eq!(auth0.issuer(), "https://example.eu.auth0.com/");
        assert_eq!(auth0.clients(), ["auth0-web", "auth0-app"]);
        assert_eq!(auth0.new_accounts(), NewAccounts::Active);
    }

    #[test]
    fn okta_and_auth0_are_off_unless_listed_and_need_their_settings() {
        assert_eq!(
            ignored(&[
                ("AUTH_OKTA_ISSUER", "https://example.okta.com"),
                ("AUTH_AUTH0_DOMAIN", "example.auth0.com"),
            ]),
            ["AUTH_AUTH0_DOMAIN", "AUTH_OKTA_ISSUER"]
        );
        assert_eq!(
            fields(&[("AUTH_METHODS", "auth0,okta")]),
            [
                "AUTH_OKTA_ISSUER",
                "AUTH_OKTA_CLIENT_ID",
                "AUTH_AUTH0_DOMAIN",
                "AUTH_AUTH0_CLIENT_ID"
            ]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "okta,auth0"),
                ("AUTH_OKTA_ISSUER", "example.okta.com"),
                ("AUTH_OKTA_CLIENT_ID", "web"),
                ("AUTH_OKTA_NEW_ACCOUNTS", "maybe"),
                ("AUTH_AUTH0_DOMAIN", "https://example.auth0.com/"),
                ("AUTH_AUTH0_CLIENT_ID", "web"),
                ("AUTH_AUTH0_CLIENTS", "a b"),
            ]),
            [
                "AUTH_OKTA_ISSUER",
                "AUTH_OKTA_NEW_ACCOUNTS",
                "AUTH_AUTH0_DOMAIN",
                "AUTH_AUTH0_CLIENTS"
            ]
        );
        // Each method takes only its own provider's settings.
        let okta = OidcConfig::okta("https://example.okta.com", "web")
            .build()
            .expect("valid");
        let auth0 = OidcConfig::auth0("example.auth0.com", "web")
            .build()
            .expect("valid");
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Okta, AuthMethod::Auth0])
            .okta(auth0)
            .auth0(okta)
            .build()
            .expect_err("swapped");
        assert_eq!(
            error.fields,
            [
                "AUTH_OKTA_ISSUER",
                "AUTH_OKTA_CLIENT_ID",
                "AUTH_AUTH0_DOMAIN",
                "AUTH_AUTH0_CLIENT_ID"
            ]
        );
    }

    #[test]
    fn oidc_needs_a_valid_issuer_and_client() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "oidc")]),
            ["AUTH_OIDC_ISSUER", "AUTH_OIDC_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "oidc"),
                ("AUTH_OIDC_ISSUER", "http://auth.example.com"),
                ("AUTH_OIDC_CLIENT_ID", "my-app"),
                ("AUTH_OIDC_ALGORITHMS", "HS256,none"),
                ("AUTH_OIDC_CLOCK_SKEW_SECS", "9999"),
            ]),
            [
                "AUTH_OIDC_ISSUER",
                "AUTH_OIDC_ALGORITHMS",
                "AUTH_OIDC_CLOCK_SKEW_SECS"
            ]
        );
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Oidc])
            .build()
            .expect_err("missing settings");
        assert_eq!(error.fields, ["AUTH_OIDC_ISSUER", "AUTH_OIDC_CLIENT_ID"]);
        // Settings of a disabled method are refused.
        assert_eq!(
            ignored(&[("AUTH_OIDC_ISSUER", "nonsense")]),
            ["AUTH_OIDC_ISSUER"]
        );
        let microsoft = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Microsoft])
            .microsoft(
                MicrosoftConfig::builder(TENANT, CLIENT)
                    .build()
                    .expect("valid"),
            )
            .build()
            .expect("valid");
        assert!(!microsoft.sessions());
    }

    #[test]
    fn reads_every_forward_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "forward"),
            ("AUTH_FORWARD_PROVIDER", "authelia"),
            ("AUTH_FORWARD_PROXIES", "172.18.0.2, fd00::/64"),
            ("AUTH_FORWARD_USER_HEADER", "X-Auth-User"),
            ("AUTH_FORWARD_NAME_HEADER", "X-Auth-Name"),
            ("AUTH_FORWARD_NEW_ACCOUNTS", "active"),
        ]))
        .expect("valid");
        let forward = config.forward().expect("forward");
        assert_eq!(forward.provider(), "authelia");
        assert_eq!(forward.proxies().len(), 2);
        assert_eq!(forward.user_header(), "x-auth-user");
        assert_eq!(forward.name_header(), "x-auth-name");
        assert_eq!(forward.new_accounts(), NewAccounts::Active);
        assert!(config.sessions());
        assert!(config.trusted_proxies().is_empty(), "a list of its own");
    }

    #[test]
    fn forward_needs_a_provider_and_proxies() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "forward")]),
            ["AUTH_FORWARD_PROVIDER", "AUTH_FORWARD_PROXIES"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "forward"),
                ("AUTH_FORWARD_PROVIDER", "authelia"),
                ("AUTH_FORWARD_PROXIES", "0.0.0.0/0"),
                ("AUTH_FORWARD_USER_HEADER", "cookie"),
                ("AUTH_FORWARD_NEW_ACCOUNTS", "maybe"),
            ]),
            [
                "AUTH_FORWARD_PROXIES",
                "AUTH_FORWARD_USER_HEADER",
                "AUTH_FORWARD_NEW_ACCOUNTS"
            ]
        );
        let error = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Forward])
            .build()
            .expect_err("missing settings");
        assert_eq!(
            error.fields,
            ["AUTH_FORWARD_PROVIDER", "AUTH_FORWARD_PROXIES"]
        );
        // Off by default, and then its settings are refused.
        assert_eq!(
            ignored(&[("AUTH_FORWARD_PROXIES", "nonsense")]),
            ["AUTH_FORWARD_PROXIES"]
        );
    }

    #[test]
    fn accepts_borrowed_maps() {
        let setup = setup();
        let env: HashMap<&str, &str> = HashMap::from([
            ("AUTH_PUBLIC_URL", SERVER),
            ("AUTH_REGISTRATION", "open"),
            ("AUTH_OPAQUE_SETUP", setup.as_str()),
        ]);
        assert_eq!(
            AuthConfig::parse(&env).expect("valid").registration(),
            Signups::Open
        );
    }

    #[test]
    fn builder_validates_settings_without_variables() {
        let error = builder()
            .failure_window(SignedDuration::ZERO)
            .touch_interval(SignedDuration::from_secs(-1))
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, ["failure_window", "touch_interval"]);
        let config = builder()
            .registration(Signups::Open)
            .session_ttl(SignedDuration::from_hours(1))
            .session_max(SignedDuration::from_hours(2))
            .build()
            .expect("valid");
        assert_eq!(config.session_ttl(), SignedDuration::from_hours(1));
    }

    #[test]
    fn debug_hides_the_setup_token() {
        let config = builder()
            .setup_token("a-long-enough-setup-token")
            .build()
            .expect("valid");
        let debug = format!("{config:?}");
        assert!(!debug.contains("a-long-enough-setup-token"));
        assert!(debug.contains("***"));
    }
    #[test]
    fn passkey_sign_in_needs_security_keys() {
        let keys = [
            ("AUTH_MFA", "true"),
            ("AUTH_MFA_KEY", MFA_KEY),
            ("AUTH_MFA_WEBAUTHN", "true"),
            ("AUTH_WEBAUTHN_RP_ID", "example.com"),
            ("AUTH_WEBAUTHN_ORIGINS", "https://example.com"),
        ];
        assert_eq!(
            fields(&[("AUTH_METHODS", "passkey")]),
            ["AUTH_MFA_WEBAUTHN"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "passkey"),
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", MFA_KEY),
            ]),
            ["AUTH_MFA_WEBAUTHN"]
        );
        let mut pairs = keys.to_vec();
        pairs.push(("AUTH_METHODS", "email,passkey"));
        pairs.push(("AUTH_EMAIL_LINK_URL", "https://example.com/verify"));
        pairs.push(("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"));
        let config = AuthConfig::parse(&env(&pairs)).expect("valid");
        assert!(config.sessions());
        assert_eq!(
            config.passkey().map(WebAuthnConfig::rp_id),
            Some("example.com")
        );
        let off = AuthConfig::parse(&env(&keys)).expect("valid");
        assert!(off.passkey().is_none());
        assert!(off.mfa().is_some_and(|mfa| !mfa.admin_reset()));
        let mut reset = keys.to_vec();
        reset.push(("AUTH_MFA_ADMIN_RESET", "true"));
        let config = AuthConfig::parse(&env(&reset)).expect("valid");
        assert!(config.mfa().is_some_and(MfaConfig::admin_reset));
        assert_eq!(
            fields(&[
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", MFA_KEY),
                ("AUTH_MFA_ADMIN_RESET", "maybe"),
            ]),
            ["AUTH_MFA_ADMIN_RESET"]
        );
    }

    #[test]
    fn reads_the_hybrid_only_switch_while_a_provider_is_fetched() {
        const NAME: &str = "AUTH_TLS_HYBRID_ONLY";
        let oidc = [
            ("AUTH_METHODS", "oidc"),
            ("AUTH_OIDC_ISSUER", "https://id.example"),
            ("AUTH_OIDC_CLIENT_ID", "app"),
        ];
        let parse = |value| {
            let mut pairs = oidc.to_vec();
            pairs.push((NAME, value));
            AuthConfig::parse(&env(&pairs))
        };
        assert!(parse("true").expect("valid").tls_hybrid_only());
        assert!(!parse("false").expect("valid").tls_hybrid_only());
        assert!(!parse("").expect("valid").tls_hybrid_only());
        assert_eq!(parse("yes").expect_err("invalid").fields, [NAME]);
        // Without such a method nothing fetches, so the setting would have no effect.
        assert_eq!(ignored(&[(NAME, "true")]), [NAME]);
    }
}
