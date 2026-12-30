//! In-memory fakes of every port (enabled by the `testing` feature) for unit tests in this
//! workspace and in applications. Never use them in production: the OPAQUE fake keeps passwords
//! in the clear and the tokens are predictable.
//!
//! ```
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use rsauth_core::testing::Fakes;
//! use rsauth_core::{AuthConfig, AuthService};
//!
//! let fakes = Fakes::new();
//! let config = AuthConfig::builder()
//!     .setup_token("a-long-enough-setup-token")
//!     .opaque_setup(Fakes::SETUP)
//!     .build()?;
//! let auth = AuthService::new(fakes.ports(), config).await?;
//! # let _ = auth;
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "email")]
mod captcha;
mod clock;
mod keys;
mod mailer;
mod opaque;
pub mod sharing_batches;
mod store;
mod tokens;
mod verifier;

use std::sync::Arc;

#[cfg(feature = "email")]
pub use crate::testing::captcha::solve_captcha;
pub use crate::testing::clock::FakeClock;
pub use crate::testing::keys::{FAKE_PRESENT, FakeKeys};
pub use crate::testing::mailer::FakeMailer;
pub use crate::testing::opaque::{FakeOpaque, SERVER};
pub use crate::testing::store::MemoryStore;
pub use crate::testing::tokens::{FakeTokens, bind, bind_challenge};
pub use crate::testing::verifier::{
    FAKE_AUTH0_DOMAIN, FAKE_ISSUER, FAKE_OKTA_ISSUER, FAKE_TENANT, FakeVerifier,
};

use crate::config::EncryptionConfig;
use crate::ports::{Ports, VaultPorts};
use crate::vault_keys::VaultKeys;

/// One of each fake, sharing state the way the real adapters share a database.
#[derive(Clone, Debug, Default)]
pub struct Fakes {
    pub clock: Arc<FakeClock>,
    pub store: Arc<MemoryStore>,
    pub tokens: Arc<FakeTokens>,
    pub verifier: Arc<FakeVerifier>,
    /// Checks OpenID Connect ID tokens (used only while the configuration enables `oidc`).
    pub oidc: Arc<FakeVerifier>,
    /// Checks Google ID tokens (used only while the configuration enables `google`).
    pub google: Arc<FakeVerifier>,
    /// Checks Apple identity tokens (used only while the configuration enables `apple`).
    pub apple: Arc<FakeVerifier>,
    /// Checks Okta ID tokens (used only while the configuration enables `okta`).
    pub okta: Arc<FakeVerifier>,
    /// Checks Auth0 ID tokens (used only while the configuration enables `auth0`).
    pub auth0: Arc<FakeVerifier>,
    /// Keeps the mail of email sign-in (used only while the configuration enables `email`).
    pub mailer: Arc<FakeMailer>,
    /// Checks security key responses (used only while security keys are a second factor).
    pub keys: Arc<FakeKeys>,
    /// Plays the OPAQUE server (used only while password sign-in is enabled).
    pub opaque: Arc<FakeOpaque>,
}

impl Fakes {
    /// A valid `AUTH_OPAQUE_KEY` for tests with [`FakeOpaque`] (its suite, then 128 bytes as
    /// base64url), which password sign-in requires. Never use it in production.
    pub const SETUP: &'static str = "fake-v1:BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";

    /// Another setup for [`FakeOpaque`]: 128 copies of `byte` (the fake's server key is the
    /// first 32 bytes, so setups of different bytes have different keys).
    pub fn setup(byte: u8) -> String {
        format!(
            "{}:{}",
            FakeOpaque::SUITE,
            crate::values::base64::encode(&[byte; 128])
        )
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// The server key of [`Fakes::vault_keys`], as `AUTH_ENCRYPTION_KEY`.
    pub const ENCRYPTION_KEY: &'static str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

    /// What seals the server's copies of data keys, on [`FakeTokens`]. Not encryption.
    pub fn vault_keys() -> VaultKeys {
        let config = EncryptionConfig::new(Self::ENCRYPTION_KEY).expect("a valid key");
        Self::vault_keys_under(&config)
    }

    /// [`Fakes::vault_keys`] under another server key.
    pub fn vault_keys_under(config: &EncryptionConfig) -> VaultKeys {
        let tokens = Arc::new(FakeTokens::default());
        VaultKeys::new(tokens.clone(), tokens, config)
    }

    /// The ports of the vault and of sharing: `store` keeps them, and `tokens` hashes the proofs
    /// and seals the keys.
    pub fn vault_ports(&self) -> VaultPorts {
        VaultPorts {
            vaults: self.store.clone(),
            sharing: self.store.clone(),
            digest: self.tokens.clone(),
            keys: Self::vault_keys(),
        }
    }

    /// The fakes as service ports. `store` serves as every repository, `verifier` checks
    /// Microsoft tokens, `oidc` OpenID Connect ID tokens, `google` Google ID tokens,
    /// `apple` Apple identity tokens, `okta` Okta ID tokens, and `auth0` Auth0 ID tokens (`store`
    /// records the exchanged ones), and `mailer` keeps the mail of email sign-in, whose codes
    /// `tokens` hashes (each used only while the configuration enables its method). `store` also
    /// keeps vaults, whose proofs `tokens` hashes and whose keys `tokens` seals, and second
    /// factors, whose cipher and MACs `tokens` fakes (used only while `AUTH_MFA` is on), and
    /// security keys, whose responses `keys` checks (used only while `AUTH_MFA_WEBAUTHN` is on),
    /// and OPAQUE records, whose protocol `opaque` fakes (used only while password sign-in is
    /// enabled), and personal access tokens (used only while `AUTH_ACCESS_TOKENS` is on).
    pub fn ports(&self) -> Ports {
        Ports::new(
            self.store.clone(),
            self.store.clone(),
            self.tokens.clone(),
            self.clock.clone(),
            self.vault_ports(),
        )
        .identities(self.store.clone())
        .microsoft(self.verifier.clone())
        .oidc(self.oidc.clone())
        .google(self.google.clone())
        .apple(self.apple.clone())
        .okta(self.okta.clone())
        .auth0(self.auth0.clone())
        .emails(self.store.clone())
        .mailer(self.mailer.clone())
        .keyed(self.tokens.clone())
        .replays(self.store.clone())
        .mfa(self.store.clone())
        .mfa_crypto(self.tokens.clone())
        .passkeys(self.store.clone())
        .webauthn(self.keys.clone())
        .opaque_records(self.store.clone())
        .opaque(self.opaque.clone())
        .signups(self.store.clone())
        .access_tokens(self.store.clone())
    }
}
