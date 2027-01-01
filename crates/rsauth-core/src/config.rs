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
mod variables;
mod webauthn;

use std::fmt;

use jiff::SignedDuration;

use crate::entities::{AcceptedWays, Provider};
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
pub(crate) use crate::config::variables::Reader;
use crate::config::variables::{
    ACCESS_TOKEN_MAX_DAYS, FAILURE_WINDOW, IP_FAILURE_LIMIT, LOCKOUT_MAX_MINUTES, LOCKOUT_MINUTES,
    LOCKOUT_THRESHOLD, METHODS, PASSWORD_MIN_LENGTH, PUBLIC_URL, RATE_LIMIT_PER_MINUTE,
    RECENT_SIGNIN_MINUTES, SESSION_MAX_DAYS, SESSION_TTL_DAYS, SETUP_TOKEN, TOUCH_INTERVAL,
    TRUSTED_PROXIES,
};
pub use crate::config::webauthn::{WebAuthnBuilder, WebAuthnConfig};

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
    /// `AUTH_OPAQUE_KEY` was given but does not decode (reported by `build`).
    invalid_setup: bool,
    /// The setup before a rotation (`AUTH_OPAQUE_KEY_PREVIOUS`, ADR-017).
    opaque_previous: Option<OpaqueSetup>,
    /// `AUTH_OPAQUE_KEY_PREVIOUS` was given but does not decode (reported by `build`).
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
    read_credentials: bool,
    access_token_max: SignedDuration,
    factors_end_tokens: bool,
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
            read_credentials: false,
            access_token_max: SignedDuration::from_hours(24 * i64::from(DEFAULT_ACCESS_TOKEN_DAYS)),
            factors_end_tokens: true,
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

    /// What signs in on this server by its settings alone: the enabled methods, and the tenant
    /// each provider is configured with, which its identities are linked by. `Setups::accepted`
    /// adds the OPAQUE setups, whose keys only the port reads.
    pub(crate) fn accepted(&self) -> AcceptedWays {
        let mut tenants: Vec<(Provider, String)> = self
            .id_tokens()
            .map(|(_, config)| (config.provider(), config.issuer().to_owned()))
            .collect();
        if let Some(config) = self.microsoft() {
            tenants.push((Provider::Microsoft, config.tenant_id().to_owned()));
        }
        if let Some(config) = self.forward() {
            tenants.push((Provider::Forward, config.provider().to_owned()));
        }
        AcceptedWays {
            methods: self.methods.clone(),
            tenants,
            passwords: Vec::new(),
        }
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

    /// The OPAQUE server setup (`AUTH_OPAQUE_KEY`) while password sign-in is enabled: a root
    /// secret that only the OPAQUE port reads.
    pub(crate) fn opaque_setup(&self) -> Option<&OpaqueSetup> {
        self.opaque_setup
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Password))
    }

    /// The previous OPAQUE server setup (`AUTH_OPAQUE_KEY_PREVIOUS`) during a rotation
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

    /// The enabled methods that exchange an ID token for a session, with their settings.
    pub(crate) fn id_tokens(&self) -> impl Iterator<Item = (AuthMethod, &OidcConfig)> {
        [
            (AuthMethod::Oidc, self.oidc()),
            (AuthMethod::Google, self.google()),
            (AuthMethod::Apple, self.apple()),
            (AuthMethod::Okta, self.okta()),
            (AuthMethod::Auth0, self.auth0()),
        ]
        .into_iter()
        .filter_map(|(method, config)| Some((method, config?)))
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

    /// Whether interactive sign-in can issue delegated read credentials.
    pub fn read_credentials(&self) -> bool {
        self.read_credentials
    }

    /// The longest lifetime a new personal access token may ask for
    /// (`AUTH_ACCESS_TOKEN_MAX_DAYS`, 1 to 3650 days, default 365).
    pub fn access_token_max(&self) -> SignedDuration {
        self.access_token_max
    }

    /// Whether every added or removed second factor ends the account's personal access tokens
    /// (`AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE`, default `true`). While it is off, the person
    /// decides with each change ([`AccessTokenChoice`](crate::AccessTokenChoice)).
    pub fn factors_end_tokens(&self) -> bool {
        self.factors_end_tokens
    }

    /// Whether a change of a second factor has to say what happens to the account's personal
    /// access tokens: they are on, and [`AuthConfig::factors_end_tokens`] is off.
    pub fn access_token_choice(&self) -> bool {
        self.access_tokens && !self.factors_end_tokens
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
            .field("read_credentials", &self.read_credentials)
            .field("access_token_max", &self.access_token_max)
            .field("factors_end_tokens", &self.factors_end_tokens)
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

    /// The OPAQUE server setup (`AUTH_OPAQUE_KEY`): base64url, with or without padding, as
    /// `rsauth::opaque::generate_setup` writes it. A root secret: the same on every instance,
    /// kept out of the database, and backed up.
    pub fn opaque_setup(mut self, setup: impl AsRef<str>) -> Self {
        let setup = OpaqueSetup::parse(setup.as_ref());
        self.config.invalid_setup = setup.is_none();
        self.config.opaque_setup = setup;
        self
    }

    /// The OPAQUE server setup before a rotation (`AUTH_OPAQUE_KEY_PREVIOUS`, ADR-017), in the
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

    /// Enables read-only credentials independently of personal access tokens. Default false.
    pub fn read_credentials(mut self, enabled: bool) -> Self {
        self.config.read_credentials = enabled;
        self
    }

    /// The longest lifetime a new personal access token may ask for (1 to 3650 days).
    pub fn access_token_max(mut self, max: SignedDuration) -> Self {
        self.config.access_token_max = max;
        self
    }

    /// Whether every added or removed second factor ends the account's personal access tokens.
    /// `false` asks for the choice with each change.
    pub fn factors_end_tokens(mut self, enabled: bool) -> Self {
        self.config.factors_end_tokens = enabled;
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
                opaque::KEY,
                !config.enabled(AuthMethod::Password)
                    || (config.opaque_setup.is_some() && !config.invalid_setup),
            ),
            (
                opaque::KEY_PREVIOUS,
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
            // A range of every address trusts the header of every client.
            (
                TRUSTED_PROXIES,
                config
                    .trusted_proxies
                    .iter()
                    .all(|range| range.prefix() > 0),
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

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;
    use crate::config::variables::{ORDER, variables};

    /// A name that is missing in the list is reported as unknown while its method is off.
    #[test]
    fn every_variable_of_the_configuration_is_a_known_name() {
        let sources = [
            include_str!("config/variables.rs"),
            include_str!("config/apple.rs"),
            include_str!("config/auth0.rs"),
            include_str!("config/email.rs"),
            include_str!("config/encryption.rs"),
            include_str!("config/forward.rs"),
            include_str!("config/google.rs"),
            include_str!("config/mfa.rs"),
            include_str!("config/microsoft.rs"),
            include_str!("config/oidc.rs"),
            include_str!("config/okta.rs"),
            include_str!("config/opaque.rs"),
            include_str!("config/signup.rs"),
            include_str!("config/webauthn.rs"),
        ];
        let constants = sources
            .iter()
            .flat_map(|source| source.lines())
            .filter(|line| line.contains("const ") && line.contains(": &str = \"AUTH_"));
        for line in constants {
            let name = line.split('"').nth(1).expect("a name");
            assert!(ORDER.contains(&name), "{name}");
        }
    }

    #[test]
    fn the_documented_bounds_of_the_clock_skew_hold() {
        for value in ["0", "600"] {
            let config = AuthConfig::parse(&env(&[
                ("AUTH_PUBLIC_URL", SERVER),
                ("AUTH_METHODS", "oidc"),
                ("AUTH_OIDC_ISSUER", "https://issuer.example"),
                ("AUTH_OIDC_CLIENT_ID", "my-app"),
                ("AUTH_OIDC_CLOCK_SKEW_SECS", value),
            ]));
            assert!(config.is_ok(), "{value}: {config:?}");
        }
    }

    /// A valid `AUTH_OPAQUE_KEY` (required while password sign-in is on), which `env` adds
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
            env.insert("AUTH_OPAQUE_KEY".to_owned(), setup());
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
        assert!(!config.read_credentials());
        assert!(config.factors_end_tokens());
        assert!(!config.access_token_choice());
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
    fn opts_in_to_read_credentials_without_personal_tokens() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_READ_CREDENTIALS", "true"),
            ("AUTH_ACCESS_TOKEN_MAX_DAYS", "7"),
        ]))
        .expect("valid");
        assert!(config.read_credentials());
        assert!(!config.access_tokens());
        assert_eq!(
            config.access_token_max(),
            SignedDuration::from_hours(7 * 24)
        );
    }

    #[test]
    fn reads_every_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_REGISTRATION", "PENDING"),
            ("AUTH_ACCESS_TOKENS", "true"),
            ("AUTH_ACCESS_TOKEN_MAX_DAYS", "90"),
            ("AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE", "false"),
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
        assert!(!config.factors_end_tokens());
        assert!(config.access_token_choice());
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
        let config = AuthConfig::parse(&env(&[("AUTH_OPAQUE_KEY", &setup)])).expect("valid");
        assert_eq!(
            config.opaque_setup().map(|setup| setup.bytes().len()),
            Some(128)
        );
        assert!(
            !format!("{config:?}").contains(&setup),
            "the setup is redacted"
        );
        assert_eq!(fields(&[("AUTH_OPAQUE_KEY", "")]), ["AUTH_OPAQUE_KEY"]);
        assert_eq!(fields(&[("AUTH_OPAQUE_KEY", "short")]), ["AUTH_OPAQUE_KEY"]);
        // A setup that names no suite is refused.
        let bare = crate::values::base64::encode(&[9; 128]);
        assert_eq!(fields(&[("AUTH_OPAQUE_KEY", &bare)]), ["AUTH_OPAQUE_KEY"]);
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
                ("AUTH_OPAQUE_KEY", "not read"),
                ("AUTH_OPAQUE_ENROLL_HOURS", "0"),
            ]),
            ["AUTH_OPAQUE_ENROLL_HOURS", "AUTH_OPAQUE_KEY"]
        );
        let built = AuthConfig::builder().public_url(SERVER).build();
        assert_eq!(built.expect_err("no setup").fields, ["AUTH_OPAQUE_KEY"]);
    }

    #[test]
    fn reads_a_previous_opaque_setup_and_refuses_a_misconfigured_one() {
        let previous = format!("opaque-v1:{}", crate::values::base64::encode(&[8; 128]));
        let config =
            AuthConfig::parse(&env(&[("AUTH_OPAQUE_KEY_PREVIOUS", &previous)])).expect("valid");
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
                fields(&[("AUTH_OPAQUE_KEY_PREVIOUS", value)]),
                ["AUTH_OPAQUE_KEY_PREVIOUS"],
                "{value}"
            );
        }
        assert_eq!(
            builder()
                .opaque_previous(setup())
                .build()
                .expect_err("the same setup")
                .fields,
            ["AUTH_OPAQUE_KEY_PREVIOUS"]
        );
        // Without password sign-in it would answer nothing: refused, unlike the current setup.
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "email"),
                ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                ("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"), // gitleaks:allow (made up for this test)
                ("AUTH_OPAQUE_KEY_PREVIOUS", &previous),
            ]),
            ["AUTH_OPAQUE_KEY_PREVIOUS"]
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
    fn refuses_a_proxy_range_of_everybody() {
        for range in ["0.0.0.0/0", "10.0.0.0/8,::/0"] {
            assert_eq!(
                fields(&[("AUTH_TRUSTED_PROXIES", range)]),
                ["AUTH_TRUSTED_PROXIES"]
            );
        }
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
    fn accepts_the_tenant_each_enabled_provider_is_configured_with() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "microsoft,google,forward"),
            ("AUTH_MICROSOFT_TENANT_ID", TENANT),
            ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
            ("AUTH_GOOGLE_CLIENT_ID", "web.apps.googleusercontent.com"),
            ("AUTH_FORWARD_PROVIDER", "proxy"),
            ("AUTH_FORWARD_PROXIES", "10.0.0.1"),
        ]))
        .expect("valid");
        let accepted = config.accepted();
        assert_eq!(accepted.methods, config.methods());
        let tenants = [
            (Provider::Google, GOOGLE_ISSUER),
            (Provider::Microsoft, TENANT),
            (Provider::Forward, "proxy"),
        ];
        assert_eq!(
            accepted.tenants,
            tenants.map(|(provider, tenant)| (provider, tenant.to_owned()))
        );
        assert_eq!(builder().build().expect("valid").accepted().tenants, []);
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
            ignored(&[("AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE", "false")]),
            ["AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE"]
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
            ("AUTH_OPAQUE_KEY", setup.as_str()),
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
            ("AUTH_OPAQUE_KEY", setup.as_str()),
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
