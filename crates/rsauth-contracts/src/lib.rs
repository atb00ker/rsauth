//! RSAuth HTTP contracts: request and response DTOs.
//!
//! - JSON fields are camelCase on the wire, and every type derives `utoipa::ToSchema` (schemas
//!   are named `rsauth.*`, so they cannot collide with an application's own schemas when it
//!   merges the auth routes into its OpenAPI document).
//! - Success bodies use the RustInit template's envelopes ([`DetailsResponse`] and
//!   [`ListResponse`]) and failures its [`ErrorResponse`], so applications parse one shape.
//! - Under the `ts` feature the types derive `ts_rs::TS`. `make contracts` exports them to
//!   `packages/contracts/ts/generated/`, which the Zod schemas in `packages/contracts/ts/index.ts`
//!   must satisfy.
//! - An answer with an enum value that this release does not know fails to deserialize, also in the
//!   lists that `@rsauth/contracts` filters: build a Rust client from the server's release.
//!
//! This crate must not depend on database or HTTP framework crates (`pnpm boundaries`).

mod admin;
mod auth;
mod device;
mod email;
mod envelopes;
mod error;
mod lists;
mod mfa;
pub mod opaque;
mod sharing;
mod signup;
mod tokens;
mod user;
mod vault;
mod vault_transfer;
mod webauthn;

pub use crate::admin::{
    EnrollmentResponse, InviteUserRequest, ListUsersQuery, OpaqueRecordsResponse,
    PasswordSetResponse, UpdateUserRequest,
};
pub use crate::auth::{
    ForwardSetupRequest, MicrosoftSetupRequest, OidcProviderResponse, OidcSessionRequest,
    OidcSetupRequest, SessionResponse, SetupStatusResponse, SignInMethod, SignInResponse, Signups,
    UpdateProfileRequest,
};
pub use crate::device::{
    DeviceCancelRequest, DeviceCodeRequest, DeviceCodeResponse, DeviceDecisionRequest,
    DeviceErrorResponse, DeviceTokenRequest, DeviceTokenResponse,
};
pub use crate::email::{
    EmailCaptchaParameters, EmailCaptchaResponse, EmailChangeRequest, EmailChangeResponse,
    EmailConfirmRequest, EmailDeviceResponse, EmailSetupRequest, EmailStartRequest,
    EmailStartResponse, EmailVerifyRequest, PasswordResetRequest,
};
pub use crate::envelopes::{DetailsResponse, ItemsResponse, ListResponse};
pub use crate::error::ErrorResponse;
pub use crate::mfa::{
    FactorRemovalRequest, MfaChallengeResponse, MfaCodeRequest, MfaFactor, MfaStatus,
    MfaSummaryResponse, MfaVerifyRequest, RecoveryCodesResponse, TotpBeginRequest,
    TotpConfirmRequest, TotpSetupResponse,
};
pub use crate::opaque::{
    OpaqueConfirmRequest, OpaqueEnrollFinishRequest, OpaqueEnrollStartRequest,
    OpaqueEnrollStartResponse, OpaqueLoginFinishRequest, OpaqueLoginStartRequest,
    OpaqueLoginStartResponse, OpaquePasswordFinishRequest, OpaquePasswordStartRequest,
    OpaquePasswordStartResponse, OpaqueRegisterFinishRequest, OpaqueRegisterStartRequest,
    OpaqueRegisterStartResponse, OpaqueRekeyFinishRequest, OpaqueRekeyStartRequest,
};
pub use crate::sharing::{
    SaveSharingRequest, SharingChanged, SharingChangesRequest, SharingGrant, SharingGroup,
    SharingGroupChange, SharingGroupQuery, SharingGroupRest, SharingGroupsQuery, SharingHeader,
    SharingMember, SharingOwnSlot, SharingPage, SharingPastKey, SharingPeopleRequest,
    SharingPerson, SharingPublicKey, SharingReplacedKey, SharingResponse, SharingTrust,
};
pub use crate::signup::{
    SignupDecisionResponse, SignupReviewResponse, SignupSubmitRequest, SignupTokenRequest,
    SignupVerdict,
};
pub use crate::tokens::{
    AccessTokenChoice, AccessTokenResponse, AccessTokenScope, CreateAccessTokenRequest,
    CreatedAccessTokenResponse,
};
pub use crate::user::{UserResponse, UserRole};
pub use crate::vault::{
    ChangeVaultRequest, CreateVaultRequest, OpenVaultRequest, OpenVaultResponse,
    RestoreServerKeyRequest, RotateVaultRequest, StartOverRequest, VaultKdf, VaultNextResponse,
    VaultOwnSlot, VaultResponse, VaultRetiredKeyResponse, VaultRetiredQuery, VaultServerResponse,
    VaultSlotKind, VaultSlotRequest, VaultSlotResponse,
};
pub use crate::vault_transfer::{
    ApproveVaultTransferRequest, VaultTransferOffer, VaultTransferRequest, VaultTransferResponse,
};
pub use crate::webauthn::{
    PUBLIC_KEY, PasskeyBeginResponse, PasskeyFinishRequest, PasskeyRenameRequest, PasskeyResponse,
    WebAuthnAssertionResponse, WebAuthnAttestationResponse, WebAuthnAuthentication,
    WebAuthnAuthenticatorSelection, WebAuthnBeginRequest, WebAuthnCreationExtensions,
    WebAuthnCreationOptions, WebAuthnCredentialDescriptor, WebAuthnCredentialParameters,
    WebAuthnCredentialProperties, WebAuthnExtensionResults, WebAuthnPrfOutputs,
    WebAuthnRegisterBeginRequest, WebAuthnRegisterRequest, WebAuthnRegistration,
    WebAuthnRelyingParty, WebAuthnRequestOptions, WebAuthnStepUpRequest, WebAuthnUser,
    WebAuthnVerifyRequest,
};
