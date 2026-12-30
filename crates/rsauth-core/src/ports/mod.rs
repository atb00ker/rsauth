//! Ports implemented by adapter crates: `Clock`, `TokenIssuer`,
//! `UserRepository`, and `SessionRepository`, bundled as `Ports` for the services, plus the
//! optional `IdentityVerifier` and `IdentityRepository` of Microsoft and OpenID Connect sign-in.
//!
//! Every async method returns `AuthResult<_>`; traits are `Send + Sync` and used as
//! `Arc<dyn Trait>`. Infrastructure failures surface as `AuthError::internal("rsauth.<area>...")`.

mod access_tokens;
mod clock;
mod devices;
mod emails;
mod identities;
mod keyed;
mod mailer;
mod mfa;
mod opaque;
mod passkeys;
mod replays;
mod sessions;
mod sharing;
mod signups;
mod tokens;
mod users;
mod vaults;

use crate::name_only_debug::name_only_debug;
use crate::vault_keys::VaultKeys;
use std::sync::Arc;

pub use crate::ports::access_tokens::AccessTokenRepository;
pub use crate::ports::clock::{Clock, SystemClock};
pub use crate::ports::devices::{DeviceClient, DevicePoll, DeviceRepository, DeviceTiming};
pub use crate::ports::emails::EmailRepository;
pub use crate::ports::identities::{IdentityRepository, IdentityVerifier};
pub use crate::ports::keyed::KeyedHasher;
pub use crate::ports::mailer::{Mail, Mailer};
pub use crate::ports::mfa::{MfaCrypto, MfaRepository};
pub use crate::ports::opaque::{OpaqueRepository, OpaqueServer};
pub use crate::ports::passkeys::{PasskeyRepository, PasskeyVerifier};
pub use crate::ports::replays::ReplayRepository;
pub use crate::ports::sessions::SessionRepository;
pub use crate::ports::sharing::SharingRepository;
pub use crate::ports::signups::SignupRepository;
pub use crate::ports::tokens::TokenIssuer;
pub use crate::ports::users::UserRepository;
pub use crate::ports::vaults::{
    Digest, HeldSession, KeyBoxes, Replaced, StoredTransfer, TRANSFER_ATTEMPTS, TRANSFER_POLL,
    TransferVault, VaultRepository, VaultTransferOffer, VaultTransferOfferInput, VaultTransferOp,
    VaultTransferReply, VaultTransferSession,
};
pub(crate) use crate::ports::vaults::{VAULT_TRANSFER, transfer_id};

/// The adapters the services run on. The `rsauth` facade fills it with the crypto and Postgres
/// adapters; tests fill it with the in-memory fakes from the `testing` module.
///
/// Built with [`Ports::new`] (fields stay readable). Ports of sign-in methods added later are
/// optional and set with their own methods ([`Ports::identities`], [`Ports::microsoft`],
/// [`Ports::oidc`], [`Ports::replays`], [`Ports::emails`], [`Ports::mailer`], [`Ports::keyed`], [`Ports::vaults`], [`Ports::digest`],
/// [`Ports::sharing`], [`Ports::vault_keys`], [`Ports::mfa`],
/// [`Ports::mfa_crypto`], [`Ports::passkeys`], [`Ports::webauthn`], [`Ports::opaque_records`],
/// [`Ports::opaque`], [`Ports::signups`], [`Ports::access_tokens`]),
/// so code
/// that builds it keeps compiling. A service is only built for an enabled method, and only that
/// service receives the method's ports.
#[derive(Clone)]
#[non_exhaustive]
pub struct Ports {
    pub users: Arc<dyn UserRepository>,
    pub sessions: Arc<dyn SessionRepository>,
    pub tokens: Arc<dyn TokenIssuer>,
    pub clock: Arc<dyn Clock>,
    /// Links between provider identities and accounts; needed for Microsoft sign-in.
    pub identities: Option<Arc<dyn IdentityRepository>>,
    /// The Microsoft token verifier; needed for Microsoft sign-in (the `rsauth` facade builds
    /// the default one from the configuration when it is not set).
    pub microsoft: Option<Arc<dyn IdentityVerifier>>,
    /// The OpenID Connect ID token verifier; needed for OpenID Connect sign-in (the `rsauth`
    /// facade builds the default one from the configuration when it is not set).
    pub oidc: Option<Arc<dyn IdentityVerifier>>,
    /// The Google ID token verifier; needed for Google sign-in (the `rsauth` facade builds the
    /// default one from the configuration when it is not set).
    pub google: Option<Arc<dyn IdentityVerifier>>,
    /// The Apple identity token verifier; needed for Sign in with Apple (the `rsauth` facade
    /// builds the default one from the configuration when it is not set).
    pub apple: Option<Arc<dyn IdentityVerifier>>,
    /// The Okta ID token verifier; needed for Okta sign-in (the `rsauth` facade
    /// builds the default one from the configuration when it is not set).
    pub okta: Option<Arc<dyn IdentityVerifier>>,
    /// The Auth0 ID token verifier; needed for Auth0 sign-in (the `rsauth` facade
    /// builds the default one from the configuration when it is not set).
    pub auth0: Option<Arc<dyn IdentityVerifier>>,
    /// Challenges and verified addresses; needed for email sign-in.
    pub emails: Option<Arc<dyn EmailRepository>>,
    /// The application's mail delivery; needed for email sign-in.
    pub mailer: Option<Arc<dyn Mailer>>,
    /// Sends the notices that tell a person about a change of their account. A notice must not
    /// make a request wait or depend on it, so this mailer queues and returns: the `rsauth`
    /// facade sends on a task of its own. Without it, notices go through [`Ports::mailer`]
    /// inside the request.
    pub notices: Option<Arc<dyn Mailer>>,
    /// The keyed hash of codes and link tokens; needed for email sign-in.
    pub keyed: Option<Arc<dyn KeyedHasher>>,
    /// The record of exchanged ID tokens, shared by every instance; needed for OpenID Connect
    /// sign-in.
    pub replays: Option<Arc<dyn ReplayRepository>>,
    /// Vaults and their slots; always needed, as are the next three.
    pub vaults: Option<Arc<dyn VaultRepository>>,
    /// The hash of proofs of key possession.
    pub digest: Option<Arc<dyn Digest>>,
    /// Sharing keys and groups.
    pub sharing: Option<Arc<dyn SharingRepository>>,
    /// The server's copies of data keys, under `AUTH_ENCRYPTION_KEY`.
    pub vault_keys: Option<VaultKeys>,
    /// Authenticators, recovery codes, and challenges; needed while two-factor authentication is
    /// on (`AUTH_MFA`).
    pub mfa: Option<Arc<dyn MfaRepository>>,
    /// The cipher and MACs of two-factor authentication; needed while it is on.
    pub mfa_crypto: Option<Arc<dyn MfaCrypto>>,
    /// Security keys and their ceremonies; needed while they are a second factor
    /// (`AUTH_MFA_WEBAUTHN`).
    pub passkeys: Option<Arc<dyn PasskeyRepository>>,
    /// The WebAuthn checks; needed while security keys are a second factor (the `rsauth`
    /// facade fills it from its `webauthn` feature when it is not set).
    pub webauthn: Option<Arc<dyn PasskeyVerifier>>,
    /// OPAQUE records and the server's states between round trips; needed while password
    /// sign-in is enabled.
    pub opaque_records: Option<Arc<dyn OpaqueRepository>>,
    /// The server side of OPAQUE; needed while password sign-in is enabled (the `rsauth`
    /// facade fills it from its `opaque` feature when it is not set).
    pub opaque: Option<Arc<dyn OpaqueServer>>,
    /// The requests of pending accounts for approval; needed while self-signup is on
    /// (`AUTH_SIGNUP_LINK_URL`, ADR-014), together with [`Ports::mailer`].
    pub signups: Option<Arc<dyn SignupRepository>>,
    /// Pending authorizations for an opt-in public device client.
    pub devices: Option<Arc<dyn DeviceRepository>>,
    /// Personal access tokens; needed while they are on (`AUTH_ACCESS_TOKENS`, ADR-022).
    pub access_tokens: Option<Arc<dyn AccessTokenRepository>>,
}

name_only_debug!(Ports);

impl Ports {
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        tokens: Arc<dyn TokenIssuer>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            users,
            sessions,
            tokens,
            clock,
            identities: None,
            microsoft: None,
            oidc: None,
            google: None,
            apple: None,
            okta: None,
            auth0: None,
            emails: None,
            mailer: None,
            notices: None,
            keyed: None,
            replays: None,
            vaults: None,
            digest: None,
            sharing: None,
            vault_keys: None,
            mfa: None,
            mfa_crypto: None,
            passkeys: None,
            webauthn: None,
            opaque_records: None,
            opaque: None,
            signups: None,
            access_tokens: None,
            devices: None,
        }
    }

    /// Short-lived browser approvals for a device client.
    #[must_use]
    pub fn devices(mut self, devices: Arc<dyn DeviceRepository>) -> Self {
        self.devices = Some(devices);
        self
    }

    /// Personal access tokens, while they are on.
    #[must_use]
    pub fn access_tokens(mut self, tokens: Arc<dyn AccessTokenRepository>) -> Self {
        self.access_tokens = Some(tokens);
        self
    }

    /// The storage of sharing keys and groups (ADR-024).
    #[must_use]
    pub fn sharing(mut self, sharing: Arc<dyn SharingRepository>) -> Self {
        self.sharing = Some(sharing);
        self
    }

    /// What seals the server's copies of data keys (ADR-029).
    #[must_use]
    pub fn vault_keys(mut self, keys: VaultKeys) -> Self {
        self.vault_keys = Some(keys);
        self
    }

    /// The requests of pending accounts for approval, for self-signup.
    #[must_use]
    pub fn signups(mut self, signups: Arc<dyn SignupRepository>) -> Self {
        self.signups = Some(signups);
        self
    }

    /// The identity link storage of Microsoft sign-in.
    #[must_use]
    pub fn identities(mut self, identities: Arc<dyn IdentityRepository>) -> Self {
        self.identities = Some(identities);
        self
    }

    /// The Microsoft access token verifier.
    #[must_use]
    pub fn microsoft(mut self, verifier: Arc<dyn IdentityVerifier>) -> Self {
        self.microsoft = Some(verifier);
        self
    }

    /// The OpenID Connect ID token verifier.
    #[must_use]
    pub fn oidc(mut self, verifier: Arc<dyn IdentityVerifier>) -> Self {
        self.oidc = Some(verifier);
        self
    }

    /// The Google ID token verifier.
    #[must_use]
    pub fn google(mut self, verifier: Arc<dyn IdentityVerifier>) -> Self {
        self.google = Some(verifier);
        self
    }

    /// The Apple identity token verifier.
    #[must_use]
    pub fn apple(mut self, verifier: Arc<dyn IdentityVerifier>) -> Self {
        self.apple = Some(verifier);
        self
    }

    /// The Okta ID token verifier.
    #[must_use]
    pub fn okta(mut self, verifier: Arc<dyn IdentityVerifier>) -> Self {
        self.okta = Some(verifier);
        self
    }

    /// The Auth0 ID token verifier.
    #[must_use]
    pub fn auth0(mut self, verifier: Arc<dyn IdentityVerifier>) -> Self {
        self.auth0 = Some(verifier);
        self
    }

    /// The storage of email sign-in.
    #[must_use]
    pub fn emails(mut self, emails: Arc<dyn EmailRepository>) -> Self {
        self.emails = Some(emails);
        self
    }

    /// The application's mail delivery, for email sign-in.
    #[must_use]
    pub fn mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }

    /// The mailer of notices, which queues and returns ([`Ports::notices`]).
    #[must_use]
    pub fn notices(mut self, notices: Arc<dyn Mailer>) -> Self {
        self.notices = Some(notices);
        self
    }

    /// The keyed hash of codes and link tokens, for email sign-in.
    #[must_use]
    pub fn keyed(mut self, keyed: Arc<dyn KeyedHasher>) -> Self {
        self.keyed = Some(keyed);
        self
    }

    /// The storage of end-to-end encryption vaults.
    #[must_use]
    pub fn vaults(mut self, vaults: Arc<dyn VaultRepository>) -> Self {
        self.vaults = Some(vaults);
        self
    }

    /// The hash of proofs of key possession, for the vault.
    #[must_use]
    pub fn digest(mut self, digest: Arc<dyn Digest>) -> Self {
        self.digest = Some(digest);
        self
    }

    /// The storage of two-factor authentication.
    #[must_use]
    pub fn mfa(mut self, mfa: Arc<dyn MfaRepository>) -> Self {
        self.mfa = Some(mfa);
        self
    }

    /// The cipher and MACs of two-factor authentication.
    #[must_use]
    pub fn mfa_crypto(mut self, crypto: Arc<dyn MfaCrypto>) -> Self {
        self.mfa_crypto = Some(crypto);
        self
    }

    /// The storage of security keys.
    #[must_use]
    pub fn passkeys(mut self, passkeys: Arc<dyn PasskeyRepository>) -> Self {
        self.passkeys = Some(passkeys);
        self
    }

    /// The WebAuthn checks of security keys.
    #[must_use]
    pub fn webauthn(mut self, verifier: Arc<dyn PasskeyVerifier>) -> Self {
        self.webauthn = Some(verifier);
        self
    }

    /// The storage of OPAQUE records and states (ADR-011).
    #[must_use]
    pub fn opaque_records(mut self, records: Arc<dyn OpaqueRepository>) -> Self {
        self.opaque_records = Some(records);
        self
    }

    /// The server side of OPAQUE (ADR-011).
    #[must_use]
    pub fn opaque(mut self, server: Arc<dyn OpaqueServer>) -> Self {
        self.opaque = Some(server);
        self
    }

    /// The record of exchanged ID tokens, for OpenID Connect sign-in.
    #[must_use]
    pub fn replays(mut self, replays: Arc<dyn ReplayRepository>) -> Self {
        self.replays = Some(replays);
        self
    }
}
