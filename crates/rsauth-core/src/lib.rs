//! RSAuth domain layer: value objects, entities, ports, services, and `AuthError`.
//!
//! Services hold their ports as `Arc<dyn Trait>` (bundled in [`Ports`]). Adapter crates implement
//! the ports (`rsauth-crypto` for session tokens and keyed hashes, `rsauth-postgres` for
//! storage, `rsauth-microsoft` for Microsoft access tokens, `rsauth-oidc` for OpenID Connect ID
//! tokens), and the `rsauth` facade wires them together. Mail goes out through the application's
//! [`Mailer`]. Each sign-in method has its own service ([`OpaqueService`] for passwords,
//! [`MicrosoftService`], [`OidcService`] for OpenID Connect, Google, Apple, Okta, and Auth0,
//! [`EmailService`], [`PasskeyService`], [`ForwardService`]), built only while the configuration
//! enables it; [`SessionService`] serves the sessions of every method that issues them.
//!
//! This crate must not depend on HTTP, database, OpenAPI, TypeScript, or hashing crates, or on any
//! other rsauth crate (`pnpm boundaries`). See `docs/design/rsauth.md` for the domain model.
//!
//! [`bearer`] and [`client_ip`] read a request on plain strings and addresses, and
//! [`AuthError::status`], [`AuthError::public_message`], and [`RESPONSE_HEADERS`] answer one, so applications on any
//! HTTP framework (or none) handle requests the way the axum adapter does.
//!
//! The `testing` feature adds in-memory fakes of every port ([`testing`]) for unit tests here, in
//! the adapter crates, and in applications.

mod background;
pub mod config;
pub mod entities;
pub mod error;
mod name_only_debug;
mod names;
pub mod ports;
pub mod request;
mod sealer;
pub mod services;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod totp;
pub mod values;
mod vault_keys;

pub use crate::background::Background;
pub use crate::config::{
    APPLE_ISSUER, AuthConfig, AuthConfigBuilder, ConfigError, EmailBuilder, EmailConfig,
    EncryptionConfig, ForwardBuilder, ForwardConfig, GOOGLE_ISSUER, GOOGLE_KEYS_URL, Ignored,
    MfaBuilder, MfaConfig, MicrosoftBuilder, MicrosoftCloud, MicrosoftConfig, NewAccounts,
    OIDC_ALGORITHMS, OidcBuilder, OidcConfig, SignupBuilder, SignupConfig, Signups,
    WebAuthnBuilder, WebAuthnConfig,
};
pub use crate::entities::{
    ACCESS_TOKEN_PREFIX, Access, AccessToken, AccessTokenChoice, GROUPS_PAGE, MANAGERS_PAGE,
    MAX_ACCESS_TOKENS, MAX_CHANGES, MAX_PRIVATE_GROUPS, MAX_SESSIONS, MAX_TOKEN_NAME_CHARS,
    PageEntry, RETIRED_KEYS_PAGE, SHARING_ANSWER_BYTES, SHARING_GROUPS_BYTES, STARTED_OVER_PAGE,
};
pub use crate::entities::{
    ALGORITHMS, Added, Assertion, Attestation, Ceremony, CeremonyPurpose, CreationOptions, EDDSA,
    ES256, Enrolling, Expectation, KeyDescriptor, MAX_PASSKEYS, ML_DSA_44, ML_DSA_65, ML_DSA_87,
    MustRemain, NewCredential, PUBLIC_KEY, Passkey, PasskeyChallenge, RS256, Rejection, Removal,
    RequestOptions, Verified, check_credential, check_prf,
};
pub use crate::entities::{
    AcceptedWays, Admission, Attempt, Caller, Challenge, ChallengeKey, Ended, Factors, Guess,
    Identity, IdentityKey, KeySlot, Lockout, MAX_DEVICES, MAX_NOTE_CHARS, MAX_SLOTS, MfaChallenge,
    MfaPurpose, NewRecord, NewUser, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState,
    Principal, Provider, Purpose, Refusal, RegisterPolicy, Reservation, RetiredKey, ServerCopy,
    Session, SignInWays, SignupRequest, StartedOver, Subject, Successor, TotpFactor, User,
    UserPatch, Vault, VaultStatus, Verdict, admit,
};
pub use crate::entities::{
    Changed, GroupAccess, GroupItem, GroupPage, GroupPerson, GroupRest, Leaving, MAX_MEMBERS,
    Membership, OwnSlot, PastKey, PersonKey, PublicKey, SHARING_SCHEME, SharingKey, SignedHeader,
    Since, check_setup_open,
};
pub use crate::entities::{GroupChanges, OwnSlotInput, PublicKeyInput, SharingInput};
pub use crate::entities::{code_tag, read_tagged_code};
pub use crate::error::{AuthError, AuthResult, BoxError};
pub use crate::names::Names;
pub use crate::ports::{
    AccessTokenRepository, Clock, DeviceClient, DevicePoll, DeviceRepository, DeviceTiming, Digest,
    EmailRepository, HeldSession, IdentityRepository, IdentityVerifier, KeyBoxes, KeyedHasher,
    Mail, Mailer, MfaCrypto, MfaRepository, OpaqueRepository, OpaqueServer, PasskeyRepository,
    PasskeyVerifier, Ports, Replaced, ReplayRepository, RetiredSummary, SessionRepository,
    SharingRepository, SignupRepository, Spawner, StoredTransfer, SystemClock, TRANSFER_ATTEMPTS,
    TRANSFER_POLL, TokenIssuer, TransferVault, UserRepository, VaultPorts, VaultRepository,
    VaultTransferOffer, VaultTransferOfferInput, VaultTransferOp, VaultTransferReply,
    VaultTransferSession, Work,
};
pub use crate::request::{RESPONSE_HEADERS, bearer, client_ip};
pub use crate::sealer::{Place, SealedField, Sealer};
#[cfg(feature = "forward")]
pub use crate::services::ForwardService;
#[cfg(feature = "microsoft")]
pub use crate::services::MicrosoftService;
#[cfg(feature = "id-token")]
pub use crate::services::OidcService;
#[cfg(feature = "password")]
pub use crate::services::OpaqueService;
#[cfg(feature = "passkey")]
pub use crate::services::PasskeyService;
#[cfg(all(feature = "email", feature = "password"))]
pub use crate::services::RecoveryService;
pub use crate::services::{
    AccessLeft, AccessTokenService, AdminService, AuthService, ChangesInput, CreatedAccessToken,
    DEVICE_CODE_SECS, DEVICE_POLL_SECS, Decided, DeviceCode, DeviceExchange, DeviceGrant,
    DeviceOffer, DeviceService, Enrollment, GrantInput, GroupChangeInput, GroupRow, GroupWrites,
    HeaderInput, HeldBody, Invitee, JobSharing, JobVault, KdfInput, LoginGuard, MAX_HELD_BYTES,
    MemberAction, MemberRow, MfaProof, MfaService, MfaStep, MfaSummary, NewAccessToken, NewVault,
    Notice, OidcProvider, OpaqueChange, OpaqueSignIn, OpaqueStep, PasskeyStart, PastInput,
    RateLimiter, RecordCounts, RekeyedSlot, Review, Rotation, SessionService, SetupStatus,
    SharingService, SignIn, SignedIn, SignupInput, SignupService, Slot, SlotInput, StoredGroup,
    StoredGroups, StoredVault, TotpSetup, TrustInput, UserChanges, VaultChange, VaultService,
};
#[cfg(feature = "email")]
pub use crate::services::{
    CaptchaChallenge, CaptchaParameters, Delivery, EmailService, KnownDevice,
};
pub use crate::values::{
    AccessTokenId, Assurance, AuthMethod, ChallengeId, ClientInfo, CredentialId, DeviceId,
    DisplayName, Email, EncryptionKey, FactorKind, Fingerprint, GroupId, IpRange, KdfParams, Kid,
    Label, MAX_TRUST_BYTES, Page, PasskeyId, Password, PrfSalt, Proof, RetiredWrap, Role, RpId,
    Salt, Scope, Seal, SealedGrant, SealedIdentity, SealedOwnSlot, SealedParentSlot, SealedTrust,
    SessionId, SessionToken, Signature, SigningKey, SlotId, SlotKind, TokenHash, UserId, Username,
    VaultScheme, Verifier, Wrap,
};
pub use crate::vault_keys::{AccountKey, VaultKeys};
