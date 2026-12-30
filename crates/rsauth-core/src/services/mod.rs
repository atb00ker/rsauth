//! Use cases over the ports. One service per sign-in method, each built only while its method is
//! enabled: `OpaqueService` (password sign-in with OPAQUE: registration, sign-in, password
//! changes, enrollments), `MicrosoftService` (Microsoft Entra ID access tokens), `OidcService` (an
//! ID token exchanged for a session: one instance each for OpenID Connect, Google, Apple, Okta, and
//! Auth0), and `EmailService` (a code or link mailed to an address). `SessionService` serves the
//! sessions that every method but Microsoft issues. `AuthService` holds the enabled ones
//! and serves what they share (token dispatch, setup status, the caller's account, approval);
//! `AdminService` administers accounts with the last-administrator guard; `LoginGuard` is the
//! account lockout and per-IP failure limit of password sign-in; and `RateLimiter` limits the
//! public routes. `VaultService` keeps the encryption keys of every account,
//! `SharingService` the keys and groups that let encrypted accounts share, and `MfaService` the
//! second factors while `AUTH_MFA` is on. `PasskeyService` signs in with a discoverable passkey
//! while `passkey` is enabled, and `ForwardService` with the identity a trusted reverse proxy
//! asserts while `forward` is, and `AccessTokenService` keeps personal access tokens for service
//! clients while `AUTH_ACCESS_TOKENS` is on.

mod access_tokens;
mod admin;
mod auth;
mod bodies;
mod device_exchange;
mod devices;
#[cfg(feature = "email")]
mod email;
#[cfg(test)]
mod fixture;
#[cfg(feature = "forward")]
mod forward;
mod guard;
mod inputs;
mod limiter;
mod mfa;
#[cfg(feature = "microsoft")]
mod microsoft;
mod networks;
mod notices;
#[cfg(feature = "id-token")]
mod oidc;
#[cfg(feature = "password")]
mod opaque;
mod opaque_setups;
#[cfg(feature = "passkey")]
mod passkey;
#[cfg(any(feature = "forward", feature = "id-token", feature = "microsoft"))]
mod provision;
mod sessions;
#[cfg(any(
    feature = "email",
    feature = "forward",
    feature = "id-token",
    feature = "microsoft",
    feature = "password"
))]
mod setup;
mod shared;
mod sharing;
mod signup;
mod stepup;
#[cfg(any(
    feature = "email",
    feature = "forward",
    feature = "id-token",
    feature = "microsoft"
))]
mod username;
mod vault;

pub use crate::services::access_tokens::{AccessTokenService, CreatedAccessToken, NewAccessToken};
pub use crate::services::admin::AdminService;
pub use crate::services::auth::AuthService;
pub use crate::services::bodies::{HeldBody, MAX_HELD_BYTES};
pub use crate::services::device_exchange::{DeviceExchange, DeviceGrant, DeviceOffer};
pub use crate::services::devices::{DEVICE_CODE_SECS, DEVICE_POLL_SECS, DeviceCode, DeviceService};
#[cfg(all(feature = "email", feature = "password"))]
pub use crate::services::email::RecoveryService;
#[cfg(feature = "email")]
pub use crate::services::email::{
    CaptchaChallenge, CaptchaParameters, Delivery, EmailService, KnownDevice,
};
#[cfg(feature = "forward")]
pub use crate::services::forward::ForwardService;
pub use crate::services::guard::{LoginGuard, Slot};
pub use crate::services::inputs::{
    AccessLeft, Enrollment, Invitee, MfaProof, MfaStep, MfaSummary, OidcProvider, OpaqueChange,
    OpaqueSignIn, OpaqueStep, PasskeyStart, RecordCounts, SetupStatus, SignIn, SignedIn, TotpSetup,
    UserChanges,
};
pub use crate::services::limiter::RateLimiter;
pub use crate::services::mfa::MfaService;
#[cfg(feature = "microsoft")]
pub use crate::services::microsoft::MicrosoftService;
#[cfg(feature = "id-token")]
pub use crate::services::oidc::OidcService;
#[cfg(feature = "password")]
pub use crate::services::opaque::OpaqueService;
#[cfg(feature = "passkey")]
pub use crate::services::passkey::PasskeyService;
pub use crate::services::sessions::SessionService;
pub use crate::services::sharing::{
    ChangesInput, GrantInput, GroupChangeInput, GroupRow, GroupWrites, HeaderInput, JobSharing,
    MemberAction, MemberRow, PastInput, SharingService, StoredGroup, StoredGroups, StoredVault,
    TrustInput,
};
pub use crate::services::signup::{Decided, Notice, Review, SignupInput, SignupService};
pub use crate::services::vault::{
    JobVault, KdfInput, NewVault, RekeyedSlot, Rotation, SlotInput, VaultChange, VaultService,
};
