// Zod schemas for the RsAuth HTTP contracts. The Rust structs in `crates/rsauth-contracts/` are
// the source of truth: `make contracts` regenerates the types in `ts/generated/`, and each schema
// below must satisfy its generated type, so drift fails `pnpm type-check`.
//
// The package ships TypeScript sources: applications compile them with their own bundler (see
// `docs/integration.md`). Internal imports use the `#generated/*` subpath import from
// package.json, so they resolve the same way inside this repository and in applications that
// install the package from git. They are type-only, so bundlers never resolve them at run time.
//
// Request schemas repeat the server's input rules and messages for form validation; the server
// stays the authority and answers `400 VALIDATION_ERROR` with the failing `field`. Response
// schemas match the server of the same release: there is no compatibility across releases before
// 1.0, so a missing required field fails parsing. Unknown fields are dropped. Unknown values are
// skipped where a list may grow (sign-in methods, factor kinds, token scopes); a single value
// that a client has to act on, such as a role, fails parsing.

import { z } from "zod";
import type { AccessTokenChoice } from "#generated/AccessTokenChoice";
import type { AccessTokenResponse } from "#generated/AccessTokenResponse";
import type { AccessTokenScope } from "#generated/AccessTokenScope";
import type { ApproveVaultTransferRequest } from "#generated/ApproveVaultTransferRequest";
import type { ChangeVaultRequest } from "#generated/ChangeVaultRequest";
import type { CreateAccessTokenRequest } from "#generated/CreateAccessTokenRequest";
import type { CreatedAccessTokenResponse } from "#generated/CreatedAccessTokenResponse";
import type { CreateVaultRequest } from "#generated/CreateVaultRequest";
import type { DeviceCancelRequest } from "#generated/DeviceCancelRequest";
import type { DeviceCodeRequest } from "#generated/DeviceCodeRequest";
import type { DeviceCodeResponse } from "#generated/DeviceCodeResponse";
import type { DeviceDecisionRequest } from "#generated/DeviceDecisionRequest";
import type { DeviceErrorResponse } from "#generated/DeviceErrorResponse";
import type { DeviceTokenRequest } from "#generated/DeviceTokenRequest";
import type { DeviceTokenResponse } from "#generated/DeviceTokenResponse";
import type { EmailCaptchaParameters } from "#generated/EmailCaptchaParameters";
import type { EmailCaptchaResponse } from "#generated/EmailCaptchaResponse";
import type { EmailChangeRequest } from "#generated/EmailChangeRequest";
import type { EmailChangeResponse } from "#generated/EmailChangeResponse";
import type { EmailConfirmRequest } from "#generated/EmailConfirmRequest";
import type { EmailDeviceResponse } from "#generated/EmailDeviceResponse";
import type { EmailSetupRequest } from "#generated/EmailSetupRequest";
import type { EmailStartRequest } from "#generated/EmailStartRequest";
import type { EmailStartResponse } from "#generated/EmailStartResponse";
import type { EmailVerifyRequest } from "#generated/EmailVerifyRequest";
import type { EnrollmentResponse } from "#generated/EnrollmentResponse";
import type { ErrorResponse } from "#generated/ErrorResponse";
import type { FactorRemovalRequest } from "#generated/FactorRemovalRequest";
import type { ForwardSetupRequest } from "#generated/ForwardSetupRequest";
import type { InviteUserRequest } from "#generated/InviteUserRequest";
import type { ItemsResponse } from "#generated/ItemsResponse";
import type { ListUsersQuery } from "#generated/ListUsersQuery";
import type { MfaChallengeResponse } from "#generated/MfaChallengeResponse";
import type { MfaCodeRequest } from "#generated/MfaCodeRequest";
import type { MfaFactor } from "#generated/MfaFactor";
import type { MfaStatus } from "#generated/MfaStatus";
import type { MfaSummaryResponse } from "#generated/MfaSummaryResponse";
import type { MfaVerifyRequest } from "#generated/MfaVerifyRequest";
import type { MicrosoftSetupRequest } from "#generated/MicrosoftSetupRequest";
import type { OidcProviderResponse } from "#generated/OidcProviderResponse";
import type { OidcSessionRequest } from "#generated/OidcSessionRequest";
import type { OidcSetupRequest } from "#generated/OidcSetupRequest";
import type { OpaqueConfirmRequest } from "#generated/OpaqueConfirmRequest";
import type { OpaqueEnrollFinishRequest } from "#generated/OpaqueEnrollFinishRequest";
import type { OpaqueEnrollStartRequest } from "#generated/OpaqueEnrollStartRequest";
import type { OpaqueEnrollStartResponse } from "#generated/OpaqueEnrollStartResponse";
import type { OpaqueLoginFinishRequest } from "#generated/OpaqueLoginFinishRequest";
import type { OpaqueLoginStartRequest } from "#generated/OpaqueLoginStartRequest";
import type { OpaqueLoginStartResponse } from "#generated/OpaqueLoginStartResponse";
import type { OpaquePasswordFinishRequest } from "#generated/OpaquePasswordFinishRequest";
import type { OpaquePasswordStartRequest } from "#generated/OpaquePasswordStartRequest";
import type { OpaquePasswordStartResponse } from "#generated/OpaquePasswordStartResponse";
import type { OpaqueRecordsResponse } from "#generated/OpaqueRecordsResponse";
import type { OpaqueRegisterFinishRequest } from "#generated/OpaqueRegisterFinishRequest";
import type { OpaqueRegisterStartRequest } from "#generated/OpaqueRegisterStartRequest";
import type { OpaqueRegisterStartResponse } from "#generated/OpaqueRegisterStartResponse";
import type { OpaqueRekeyFinishRequest } from "#generated/OpaqueRekeyFinishRequest";
import type { OpaqueRekeyStartRequest } from "#generated/OpaqueRekeyStartRequest";
import type { OpenVaultRequest } from "#generated/OpenVaultRequest";
import type { OpenVaultResponse } from "#generated/OpenVaultResponse";
import type { PasskeyBeginResponse } from "#generated/PasskeyBeginResponse";
import type { PasskeyFinishRequest } from "#generated/PasskeyFinishRequest";
import type { PasskeyRenameRequest } from "#generated/PasskeyRenameRequest";
import type { PasskeyResponse } from "#generated/PasskeyResponse";
import type { PasswordResetRequest } from "#generated/PasswordResetRequest";
import type { PasswordSetResponse } from "#generated/PasswordSetResponse";
import type { RecoveryCodesResponse } from "#generated/RecoveryCodesResponse";
import type { RestoreServerKeyRequest } from "#generated/RestoreServerKeyRequest";
import type { RotateVaultRequest } from "#generated/RotateVaultRequest";
import type { SaveSharingRequest } from "#generated/SaveSharingRequest";
import type { SessionResponse } from "#generated/SessionResponse";
import type { SetupStatusResponse } from "#generated/SetupStatusResponse";
import type { SharingChanged } from "#generated/SharingChanged";
import type { SharingChangesRequest } from "#generated/SharingChangesRequest";
import type { SharingGrant } from "#generated/SharingGrant";
import type { SharingGroup } from "#generated/SharingGroup";
import type { SharingGroupChange } from "#generated/SharingGroupChange";
import type { SharingGroupQuery } from "#generated/SharingGroupQuery";
import type { SharingGroupRest } from "#generated/SharingGroupRest";
import type { SharingGroupsQuery } from "#generated/SharingGroupsQuery";
import type { SharingHeader } from "#generated/SharingHeader";
import type { SharingMember } from "#generated/SharingMember";
import type { SharingOwnSlot } from "#generated/SharingOwnSlot";
import type { SharingPage } from "#generated/SharingPage";
import type { SharingPastKey } from "#generated/SharingPastKey";
import type { SharingPeopleRequest } from "#generated/SharingPeopleRequest";
import type { SharingPerson } from "#generated/SharingPerson";
import type { SharingPublicKey } from "#generated/SharingPublicKey";
import type { SharingReplacedKey } from "#generated/SharingReplacedKey";
import type { SharingResponse } from "#generated/SharingResponse";
import type { SharingTrust } from "#generated/SharingTrust";
import type { SignInMethod } from "#generated/SignInMethod";
import type { SignInResponse } from "#generated/SignInResponse";
import type { SignupDecisionResponse } from "#generated/SignupDecisionResponse";
import type { SignupReviewResponse } from "#generated/SignupReviewResponse";
import type { SignupSubmitRequest } from "#generated/SignupSubmitRequest";
import type { Signups } from "#generated/Signups";
import type { SignupTokenRequest } from "#generated/SignupTokenRequest";
import type { SignupVerdict } from "#generated/SignupVerdict";
import type { StartOverRequest } from "#generated/StartOverRequest";
import type { TotpBeginRequest } from "#generated/TotpBeginRequest";
import type { TotpConfirmRequest } from "#generated/TotpConfirmRequest";
import type { TotpSetupResponse } from "#generated/TotpSetupResponse";
import type { UpdateProfileRequest } from "#generated/UpdateProfileRequest";
import type { UpdateUserRequest } from "#generated/UpdateUserRequest";
import type { UserResponse } from "#generated/UserResponse";
import type { UserRole } from "#generated/UserRole";
import type { VaultKdf } from "#generated/VaultKdf";
import type { VaultNextResponse } from "#generated/VaultNextResponse";
import type { VaultOwnSlot } from "#generated/VaultOwnSlot";
import type { VaultResponse } from "#generated/VaultResponse";
import type { VaultRetiredKeyResponse } from "#generated/VaultRetiredKeyResponse";
import type { VaultRetiredQuery } from "#generated/VaultRetiredQuery";
import type { VaultServerResponse } from "#generated/VaultServerResponse";
import type { VaultSlotKind } from "#generated/VaultSlotKind";
import type { VaultSlotRequest } from "#generated/VaultSlotRequest";
import type { VaultSlotResponse } from "#generated/VaultSlotResponse";
import type { VaultTransferOffer } from "#generated/VaultTransferOffer";
import type { VaultTransferRequest } from "#generated/VaultTransferRequest";
import type { VaultTransferResponse } from "#generated/VaultTransferResponse";
import type { WebAuthnAuthentication } from "#generated/WebAuthnAuthentication";
import type { WebAuthnBeginRequest } from "#generated/WebAuthnBeginRequest";
import type { WebAuthnCreationOptions } from "#generated/WebAuthnCreationOptions";
import type { WebAuthnRegisterBeginRequest } from "#generated/WebAuthnRegisterBeginRequest";
import type { WebAuthnRegisterRequest } from "#generated/WebAuthnRegisterRequest";
import type { WebAuthnRegistration } from "#generated/WebAuthnRegistration";
import type { WebAuthnRequestOptions } from "#generated/WebAuthnRequestOptions";
import type { WebAuthnStepUpRequest } from "#generated/WebAuthnStepUpRequest";
import type { WebAuthnVerifyRequest } from "#generated/WebAuthnVerifyRequest";

export type { AccessTokenChoice } from "#generated/AccessTokenChoice";
export type { AccessTokenResponse } from "#generated/AccessTokenResponse";
export type { AccessTokenScope } from "#generated/AccessTokenScope";
export type { ApproveVaultTransferRequest } from "#generated/ApproveVaultTransferRequest";
export type { ChangeVaultRequest } from "#generated/ChangeVaultRequest";
export type { CreateAccessTokenRequest } from "#generated/CreateAccessTokenRequest";
export type { CreatedAccessTokenResponse } from "#generated/CreatedAccessTokenResponse";
export type { CreateVaultRequest } from "#generated/CreateVaultRequest";
export type { DetailsResponse } from "#generated/DetailsResponse";
export type { DeviceCancelRequest } from "#generated/DeviceCancelRequest";
export type { DeviceCodeRequest } from "#generated/DeviceCodeRequest";
export type { DeviceCodeResponse } from "#generated/DeviceCodeResponse";
export type { DeviceDecisionRequest } from "#generated/DeviceDecisionRequest";
export type { DeviceErrorResponse } from "#generated/DeviceErrorResponse";
export type { DeviceTokenRequest } from "#generated/DeviceTokenRequest";
export type { DeviceTokenResponse } from "#generated/DeviceTokenResponse";
export type { EmailCaptchaParameters } from "#generated/EmailCaptchaParameters";
export type { EmailCaptchaResponse } from "#generated/EmailCaptchaResponse";
export type { EmailChangeRequest } from "#generated/EmailChangeRequest";
export type { EmailChangeResponse } from "#generated/EmailChangeResponse";
export type { EmailConfirmRequest } from "#generated/EmailConfirmRequest";
export type { EmailDeviceResponse } from "#generated/EmailDeviceResponse";
export type { EmailSetupRequest } from "#generated/EmailSetupRequest";
export type { EmailStartRequest } from "#generated/EmailStartRequest";
export type { EmailStartResponse } from "#generated/EmailStartResponse";
export type { EmailVerifyRequest } from "#generated/EmailVerifyRequest";
export type { EnrollmentResponse } from "#generated/EnrollmentResponse";
export type { ErrorResponse } from "#generated/ErrorResponse";
export type { FactorRemovalRequest } from "#generated/FactorRemovalRequest";
export type { ForwardSetupRequest } from "#generated/ForwardSetupRequest";
export type { InviteUserRequest } from "#generated/InviteUserRequest";
export type { ItemsResponse } from "#generated/ItemsResponse";
export type { ListResponse } from "#generated/ListResponse";
export type { ListUsersQuery } from "#generated/ListUsersQuery";
export type { MfaChallengeResponse } from "#generated/MfaChallengeResponse";
export type { MfaCodeRequest } from "#generated/MfaCodeRequest";
export type { MfaFactor } from "#generated/MfaFactor";
export type { MfaStatus } from "#generated/MfaStatus";
export type { MfaSummaryResponse } from "#generated/MfaSummaryResponse";
export type { MfaVerifyRequest } from "#generated/MfaVerifyRequest";
export type { MicrosoftSetupRequest } from "#generated/MicrosoftSetupRequest";
export type { OidcProviderResponse } from "#generated/OidcProviderResponse";
export type { OidcSessionRequest } from "#generated/OidcSessionRequest";
export type { OidcSetupRequest } from "#generated/OidcSetupRequest";
export type { OpaqueConfirmRequest } from "#generated/OpaqueConfirmRequest";
export type { OpaqueEnrollFinishRequest } from "#generated/OpaqueEnrollFinishRequest";
export type { OpaqueEnrollStartRequest } from "#generated/OpaqueEnrollStartRequest";
export type { OpaqueEnrollStartResponse } from "#generated/OpaqueEnrollStartResponse";
export type { OpaqueLoginFinishRequest } from "#generated/OpaqueLoginFinishRequest";
export type { OpaqueLoginStartRequest } from "#generated/OpaqueLoginStartRequest";
export type { OpaqueLoginStartResponse } from "#generated/OpaqueLoginStartResponse";
export type { OpaquePasswordFinishRequest } from "#generated/OpaquePasswordFinishRequest";
export type { OpaquePasswordStartRequest } from "#generated/OpaquePasswordStartRequest";
export type { OpaquePasswordStartResponse } from "#generated/OpaquePasswordStartResponse";
export type { OpaqueRecordsResponse } from "#generated/OpaqueRecordsResponse";
export type { OpaqueRegisterFinishRequest } from "#generated/OpaqueRegisterFinishRequest";
export type { OpaqueRegisterStartRequest } from "#generated/OpaqueRegisterStartRequest";
export type { OpaqueRegisterStartResponse } from "#generated/OpaqueRegisterStartResponse";
export type { OpaqueRekeyFinishRequest } from "#generated/OpaqueRekeyFinishRequest";
export type { OpaqueRekeyStartRequest } from "#generated/OpaqueRekeyStartRequest";
export type { OpenVaultRequest } from "#generated/OpenVaultRequest";
export type { OpenVaultResponse } from "#generated/OpenVaultResponse";
export type { PasskeyBeginResponse } from "#generated/PasskeyBeginResponse";
export type { PasskeyFinishRequest } from "#generated/PasskeyFinishRequest";
export type { PasskeyRenameRequest } from "#generated/PasskeyRenameRequest";
export type { PasskeyResponse } from "#generated/PasskeyResponse";
export type { PasswordResetRequest } from "#generated/PasswordResetRequest";
export type { PasswordSetResponse } from "#generated/PasswordSetResponse";
export type { RecoveryCodesResponse } from "#generated/RecoveryCodesResponse";
export type { RestoreServerKeyRequest } from "#generated/RestoreServerKeyRequest";
export type { RotateVaultRequest } from "#generated/RotateVaultRequest";
export type { SaveSharingRequest } from "#generated/SaveSharingRequest";
export type { SessionResponse } from "#generated/SessionResponse";
export type { SetupStatusResponse } from "#generated/SetupStatusResponse";
export type { SharingChanged } from "#generated/SharingChanged";
export type { SharingChangesRequest } from "#generated/SharingChangesRequest";
export type { SharingGrant } from "#generated/SharingGrant";
export type { SharingGroup } from "#generated/SharingGroup";
export type { SharingGroupChange } from "#generated/SharingGroupChange";
export type { SharingGroupQuery } from "#generated/SharingGroupQuery";
export type { SharingGroupRest } from "#generated/SharingGroupRest";
export type { SharingGroupsQuery } from "#generated/SharingGroupsQuery";
export type { SharingHeader } from "#generated/SharingHeader";
export type { SharingMember } from "#generated/SharingMember";
export type { SharingOwnSlot } from "#generated/SharingOwnSlot";
export type { SharingPage } from "#generated/SharingPage";
export type { SharingPastKey } from "#generated/SharingPastKey";
export type { SharingPeopleRequest } from "#generated/SharingPeopleRequest";
export type { SharingPerson } from "#generated/SharingPerson";
export type { SharingPublicKey } from "#generated/SharingPublicKey";
export type { SharingReplacedKey } from "#generated/SharingReplacedKey";
export type { SharingResponse } from "#generated/SharingResponse";
export type { SharingTrust } from "#generated/SharingTrust";
export type { SignInMethod } from "#generated/SignInMethod";
export type { SignInResponse } from "#generated/SignInResponse";
export type { SignupDecisionResponse } from "#generated/SignupDecisionResponse";
export type { SignupReviewResponse } from "#generated/SignupReviewResponse";
export type { SignupSubmitRequest } from "#generated/SignupSubmitRequest";
export type { Signups } from "#generated/Signups";
export type { SignupTokenRequest } from "#generated/SignupTokenRequest";
export type { SignupVerdict } from "#generated/SignupVerdict";
export type { StartOverRequest } from "#generated/StartOverRequest";
export type { TotpBeginRequest } from "#generated/TotpBeginRequest";
export type { TotpConfirmRequest } from "#generated/TotpConfirmRequest";
export type { TotpSetupResponse } from "#generated/TotpSetupResponse";
export type { UpdateProfileRequest } from "#generated/UpdateProfileRequest";
export type { UpdateUserRequest } from "#generated/UpdateUserRequest";
export type { UserResponse } from "#generated/UserResponse";
export type { UserRole } from "#generated/UserRole";
export type { VaultKdf } from "#generated/VaultKdf";
export type { VaultNextResponse } from "#generated/VaultNextResponse";
export type { VaultOwnSlot } from "#generated/VaultOwnSlot";
export type { VaultResponse } from "#generated/VaultResponse";
export type { VaultRetiredKeyResponse } from "#generated/VaultRetiredKeyResponse";
export type { VaultRetiredQuery } from "#generated/VaultRetiredQuery";
export type { VaultServerResponse } from "#generated/VaultServerResponse";
export type { VaultSlotKind } from "#generated/VaultSlotKind";
export type { VaultSlotRequest } from "#generated/VaultSlotRequest";
export type { VaultSlotResponse } from "#generated/VaultSlotResponse";
export type { VaultTransferOffer } from "#generated/VaultTransferOffer";
export type { VaultTransferRequest } from "#generated/VaultTransferRequest";
export type { VaultTransferResponse } from "#generated/VaultTransferResponse";
export type { WebAuthnAssertionResponse } from "#generated/WebAuthnAssertionResponse";
export type { WebAuthnAttestationResponse } from "#generated/WebAuthnAttestationResponse";
export type { WebAuthnAuthentication } from "#generated/WebAuthnAuthentication";
export type { WebAuthnAuthenticatorSelection } from "#generated/WebAuthnAuthenticatorSelection";
export type { WebAuthnBeginRequest } from "#generated/WebAuthnBeginRequest";
export type { WebAuthnCreationExtensions } from "#generated/WebAuthnCreationExtensions";
export type { WebAuthnCreationOptions } from "#generated/WebAuthnCreationOptions";
export type { WebAuthnCredentialDescriptor } from "#generated/WebAuthnCredentialDescriptor";
export type { WebAuthnCredentialParameters } from "#generated/WebAuthnCredentialParameters";
export type { WebAuthnCredentialProperties } from "#generated/WebAuthnCredentialProperties";
export type { WebAuthnExtensionResults } from "#generated/WebAuthnExtensionResults";
export type { WebAuthnPrfOutputs } from "#generated/WebAuthnPrfOutputs";
export type { WebAuthnRegisterBeginRequest } from "#generated/WebAuthnRegisterBeginRequest";
export type { WebAuthnRegisterRequest } from "#generated/WebAuthnRegisterRequest";
export type { WebAuthnRegistration } from "#generated/WebAuthnRegistration";
export type { WebAuthnRelyingParty } from "#generated/WebAuthnRelyingParty";
export type { WebAuthnRequestOptions } from "#generated/WebAuthnRequestOptions";
export type { WebAuthnStepUpRequest } from "#generated/WebAuthnStepUpRequest";
export type { WebAuthnUser } from "#generated/WebAuthnUser";
export type { WebAuthnVerifyRequest } from "#generated/WebAuthnVerifyRequest";

/** Request header whose value error bodies echo as `requestId`. */
export const REQUEST_ID_HEADER = "X-Request-Id";

/**
 * Routes relative to where the application mounts the auth router (for example `/api`). Only the
 * routes of the server's enabled sign-in methods exist (see `SetupStatusResponse.methods`), the
 * `mfa*`, `totp*`, and `recoveryCodes` routes only while the server turns on two-factor
 * authentication, the `webauthn*` routes only while it also turns on security keys
 * (`MfaSummaryResponse.factors` may then list `webauthn`). Passwords use OPAQUE only: the
 * `opaque*`, `inviteUser`, `enrollUser`, and `opaqueRecords` routes exist while the server enables
 * `password`.
 * `passkeyBegin` and `passkeyFinish` exist while it enables `passkey` (sign-in passkeys register
 * through `webauthnRegisterBegin` with `passkey: true`), and `resetUserMfa` while
 * `AUTH_MFA_ADMIN_RESET` is on. `forwardSession` (a `POST` without a body, sent through the
 * reverse proxy that signs the person in) and `forwardSetup` exist while it enables `forward`.
 */
export const authRoutes = {
  setup: "/auth/setup",
  logout: "/auth/logout",
  me: "/auth/me",
  passwordForgot: "/auth/password/forgot",
  passwordReset: "/auth/password/reset",
  signup: "/auth/signup",
  signupReview: "/auth/signup/review",
  signupDecide: "/auth/signup/decide",
  sessions: "/auth/sessions",
  session: (id: string) => `/auth/sessions/${encodeURIComponent(id)}`,
  revokeOtherSessions: "/auth/sessions/revoke-others",
  accessTokens: "/auth/tokens",
  readCredentials: "/auth/read-credentials",
  revokeReadCredential: "/auth/read-credentials/current",
  accessToken: (id: string) => `/auth/tokens/${encodeURIComponent(id)}`,
  users: "/admin/users",
  user: (id: string) => `/admin/users/${encodeURIComponent(id)}`,
  unlockUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/unlock`,
  approveUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/approve`,
  rejectUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/reject`,
  inviteUser: "/admin/users/invite",
  enrollUser: (id: string) => `/admin/users/${encodeURIComponent(id)}/enroll`,
  resetUserMfa: (id: string) => `/admin/users/${encodeURIComponent(id)}/mfa`,
  opaqueRecords: "/admin/opaque/records",
  microsoftSetup: "/auth/microsoft/setup",
  oidcSession: "/auth/oidc/session",
  oidcSetup: "/auth/oidc/setup",
  googleSession: "/auth/google/session",
  googleSetup: "/auth/google/setup",
  appleSession: "/auth/apple/session",
  appleSetup: "/auth/apple/setup",
  oktaSession: "/auth/okta/session",
  oktaSetup: "/auth/okta/setup",
  auth0Session: "/auth/auth0/session",
  auth0Setup: "/auth/auth0/setup",
  deviceCode: "/auth/device/code",
  deviceToken: "/auth/device/token",
  deviceCancel: "/auth/device/cancel",
  deviceDecision: "/auth/device/decision",
  emailCaptcha: "/auth/email/captcha",
  emailDevice: "/auth/email/device",
  emailStart: "/auth/email/start",
  emailVerify: "/auth/email/verify",
  emailChange: "/auth/email/change",
  emailConfirm: "/auth/email/confirm",
  email: "/auth/email",
  emailSetup: "/auth/email/setup",
  forwardSession: "/auth/forward/session",
  forwardSetup: "/auth/forward/setup",
  vault: "/auth/vault",
  rotateVault: "/auth/vault/rotate",
  vaultNext: "/auth/vault/next",
  vaultRetired: "/auth/vault/retired",
  vaultServer: "/auth/vault/server",
  openVault: "/auth/vault/open",
  vaultTransfer: "/auth/vault/transfer",
  vaultTransferOffer: "/auth/vault/transfer/offer",
  approveVaultTransfer: "/auth/vault/transfer/approve",
  collectVaultTransfer: "/auth/vault/transfer/collect",
  startOver: "/auth/vault/start-over",
  vaultSlotUsed: (id: string) => `/auth/vault/slots/${encodeURIComponent(id)}/used`,
  sharing: "/auth/sharing",
  sharingChanges: "/auth/sharing/changes",
  sharingPeople: "/auth/sharing/people",
  sharingGroups: "/auth/sharing/groups",
  sharingGroup: (id: string) => `/auth/sharing/groups/${encodeURIComponent(id)}`,
  acceptSharingGroup: (id: string) => `/auth/sharing/groups/${encodeURIComponent(id)}/accept`,
  rejoinSharingGroup: (id: string) => `/auth/sharing/groups/${encodeURIComponent(id)}/rejoin`,
  leaveSharingGroup: (id: string) => `/auth/sharing/groups/${encodeURIComponent(id)}/leave`,
  /** `DELETE` declines every open invitation. */
  sharingInvitations: "/auth/sharing/invitations",
  mfaVerify: "/auth/mfa/verify",
  mfaStepUp: "/auth/mfa/step-up",
  totpBegin: "/auth/mfa/totp/begin",
  totpConfirm: "/auth/mfa/totp/confirm",
  totp: "/auth/mfa/totp",
  recoveryCodes: "/auth/mfa/recovery-codes",
  webauthnBegin: "/auth/mfa/webauthn/begin",
  webauthnFinish: "/auth/mfa/webauthn/finish",
  webauthnStepUpBegin: "/auth/mfa/step-up/webauthn/begin",
  webauthnStepUpFinish: "/auth/mfa/step-up/webauthn/finish",
  webauthnRegisterBegin: "/auth/mfa/webauthn/register/begin",
  webauthnRegisterFinish: "/auth/mfa/webauthn/register/finish",
  passkeys: "/auth/mfa/webauthn",
  passkey: (id: string) => `/auth/mfa/webauthn/${encodeURIComponent(id)}`,
  passkeyBegin: "/auth/passkey/begin",
  passkeyFinish: "/auth/passkey/finish",
  opaqueLoginStart: "/auth/opaque/login/start",
  opaqueLoginFinish: "/auth/opaque/login/finish",
  opaqueConfirm: "/auth/opaque/confirm",
  opaqueRegisterStart: "/auth/opaque/register/start",
  opaqueRegisterFinish: "/auth/opaque/register/finish",
  opaquePasswordStart: "/auth/opaque/password/start",
  opaquePasswordFinish: "/auth/opaque/password/finish",
  opaqueEnrollStart: "/auth/opaque/enroll/start",
  opaqueEnrollFinish: "/auth/opaque/enroll/finish",
  opaqueRekeyStart: "/auth/opaque/rekey/start",
  opaqueRekeyFinish: "/auth/opaque/rekey/finish",
} as const;

/** Error codes the auth routes answer with. New codes may appear; handle unknown ones generically. */
export const AUTH_ERROR_CODES = [
  "INVALID_CREDENTIALS",
  "UNAUTHORIZED",
  "FORBIDDEN",
  "VALIDATION_ERROR",
  "ENTITY_NOT_FOUND",
  "USERNAME_TAKEN",
  "SETUP_REQUIRED",
  "REGISTRATION_CLOSED",
  "LAST_ADMINISTRATOR",
  "USER_IN_USE",
  "RATE_LIMITED",
  "ACCOUNT_LOCKED",
  "ACCOUNT_PENDING",
  "METHOD_DISABLED",
  "INVALID_CODE",
  "INVALID_CAPTCHA",
  "EMAIL_TAKEN",
  "REAUTH_REQUIRED",
  "VAULT_EXISTS",
  "VAULT_MISSING",
  "VAULT_CONFLICT",
  "VAULT_TRANSFER_PENDING",
  "PROOF_INVALID",
  "LAST_SLOT",
  "SHARING_CONFLICT",
  "LEFT_GROUP",
  "VAULT_IN_USE",
  "VAULT_CLOSED",
  "SERVER_KEY_LOST",
  "LAST_MANAGER",
  "MFA_ENROLLMENT_REQUIRED",
  "MFA_LOCKED",
  "STEP_UP_REQUIRED",
  "LAST_FACTOR",
  "LAST_SIGN_IN",
  "ACCESS_TOKEN_CHOICE_REQUIRED",
  "FACTOR_EXISTS",
  "PASSKEY_REJECTED",
  "INTERNAL_ERROR",
  "PAYLOAD_TOO_LARGE",
  "UNSUPPORTED_MEDIA_TYPE",
  "REQUEST_TIMEOUT",
] as const;

/** A code from {@link AUTH_ERROR_CODES}. `ErrorResponse.code` stays a `string`, since codes may grow. */
export type AuthErrorCode = (typeof AUTH_ERROR_CODES)[number];

/** Every role, from highest to lowest. */
export const USER_ROLES = [
  "administrator",
  "manager",
  "user",
] as const satisfies readonly UserRole[];

/** Every sign-in method a server may enable. */
export const SIGN_IN_METHODS = [
  "password",
  "microsoft",
  "oidc",
  "google",
  "apple",
  "okta",
  "auth0",
  "email",
  "passkey",
  "forward",
] as const satisfies readonly SignInMethod[];

/** Every scope of a personal access token. */
export const ACCESS_TOKEN_SCOPES = ["read", "write"] as const satisfies readonly AccessTokenScope[];

/** Who may create an account themselves (`AUTH_REGISTRATION`). */
export const SIGNUPS = ["off", "pending", "open"] as const satisfies readonly Signups[];

/** Every kind of second factor this release knows. */
export const MFA_FACTORS = [
  "totp",
  "webauthn",
  "recovery_code",
] as const satisfies readonly MfaFactor[];

/** Position in {@link USER_ROLES} (0 is the highest), or -1 for a value that is not a known role. */
function rank(role: unknown): number {
  return USER_ROLES.indexOf(role as UserRole);
}

/**
 * Whether `role` is `minimum` or higher (`administrator > manager > user`), like the server's
 * `Principal::has_role`. For showing or hiding UI only: the server checks every request.
 *
 * Fails closed: a role it does not know (a value that skipped the response schemas) reads as
 * `user`, the lowest, and a `minimum` it does not know is never met.
 */
export function hasRole(role: UserRole, minimum: UserRole): boolean {
  const needed = rank(minimum);
  if (needed === -1) return false;
  const held = rank(role);
  return (held === -1 ? USER_ROLES.length - 1 : held) <= needed;
}

/**
 * Seconds to wait before retrying, from `details.retryAfterSecs` of a `429` body
 * (`RATE_LIMITED`, `ACCOUNT_LOCKED`, or `MFA_LOCKED`) or a `409 VAULT_TRANSFER_PENDING`. Browsers cannot read `Retry-After` across
 * origins unless the server exposes it, so the body repeats it.
 */
export function retryAfterSecs(error: ErrorResponse): number | undefined {
  const { retryAfterSecs: value } = error.details ?? {};
  return typeof value === "number" && value >= 0 ? value : undefined;
}

const utf8 = new TextEncoder();
// The characters `DisplayName` refuses in `rsauth-core`: the selectors U+E0100 to U+E01EF only
// where they do not follow a Han character.
const hidden =
  /[\p{Cc}\u00AD\u061C\u115F\u1160\u180E\u200B\u200E\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFEFF\uFFA0\uFFF9-\uFFFB\u{E0000}-\u{E00FF}\u{E01F0}-\u{E0FFF}]|\u034F|\u17B4|\u17B5|(?<![\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\u{20000}-\u{2FA1F}\u{30000}-\u{323AF}])[\u{E0100}-\u{E01EF}]/u;
// A name of only these shows nothing: white space, joiners, variation selectors, format marks.
const blank =
  /^(?:\s|\u200C|\u200D|[\u180B-\u180D]|\u180F|[\uFE00-\uFE0F]|[\u{1D173}-\u{1D17A}]|[\u{E0100}-\u{E01EF}])*$/u;

/** Length in UTF-8 bytes, as the server measures passwords. */
function bytes(value: string): number {
  return utf8.encode(value).length;
}

/** Length in Unicode code points, as the server counts characters. */
function chars(value: string): number {
  return Array.from(value).length;
}

const timestamp = z.iso.datetime({ offset: true });

/** 3 to 32 letters, digits, or underscores; surrounding whitespace is ignored. */
const username = z
  .string()
  .trim()
  .refine(
    (value) => chars(value) >= 3 && chars(value) <= 32,
    "Username must be 3 to 32 characters long."
  )
  .regex(/^[A-Za-z0-9_]*$/, "Username may contain only letters, digits, and underscores.");

/** 1 to 80 characters after trimming, without control or invisible characters. */
const displayName = z
  .string()
  .trim()
  .min(1, "Display name is required.")
  .refine((value) => !blank.test(value), "Display name is required.")
  .refine((value) => chars(value) <= 80, "Display name must be at most 80 characters long.")
  .refine(
    (value) => !hidden.test(value),
    "Display name must not contain control or invisible characters."
  );

/** A client accepts no lower minimum for a new password, whatever a server says. */
const LOWEST_PASSWORD_MIN_LENGTH = 8;

/**
 * A new password: at least `minLength` characters (`passwordMinLength` of `GET /auth/setup`,
 * never below 8) and at most 256 UTF-8 bytes. The server never sees the password under OPAQUE, so
 * check it with this schema before a registration, enrollment, or password change starts. Not
 * before a `rekey`, which registers the password the account already has.
 */
export function newPasswordSchema(minLength: number) {
  const min = Math.max(minLength, LOWEST_PASSWORD_MIN_LENGTH);
  return z
    .string()
    .refine((value) => chars(value) >= min, `Password must be at least ${min} characters long.`)
    .refine((value) => bytes(value) <= 256, "Password must be at most 256 bytes long.");
}

export const errorResponseSchema = z.object({
  error: z.string(),
  code: z.string().optional(),
  field: z.string().optional(),
  details: z.record(z.string(), z.json()).optional(),
  requestId: z.string().optional(),
}) satisfies z.ZodType<ErrorResponse>;

/** `{ items, total }` list envelope around `item`. */
export function listResponseSchema<T extends z.ZodType>(item: T) {
  return z.object({
    items: z.array(item),
    total: z.number().int().nonnegative(),
  });
}

/** `{ data }` details envelope around `data`. */
export function detailsResponseSchema<T extends z.ZodType>(data: T) {
  return z.object({ data });
}

/** A known role, for requests and forms. */
export const userRoleSchema = z.enum(USER_ROLES) satisfies z.ZodType<UserRole>;

/** A list that may grow: a value this release does not know is left out. */
function knownValues<const T extends string>(values: readonly T[]) {
  const known = (value: string): value is T => (values as readonly string[]).includes(value);
  return z.array(z.string()).transform((list) => list.filter(known));
}

/** A known kind of second factor. */
export const mfaFactorSchema = z.enum(MFA_FACTORS) satisfies z.ZodType<MfaFactor>;

export const mfaSummaryResponseSchema = z.object({
  factors: knownValues(MFA_FACTORS),
  recoveryCodes: z.number().int().nonnegative(),
  required: z.boolean(),
}) satisfies z.ZodType<MfaSummaryResponse>;

export const userResponseSchema = z.object({
  id: z.uuid(),
  username: z.string(),
  displayName: z.string(),
  role: userRoleSchema,
  disabled: z.boolean(),
  /** Waits for approval. */
  pending: z.boolean(),
  lockedUntil: timestamp.optional(),
  /** The verified email address, which email sign-in accepts. */
  email: z.string().optional(),
  createdAt: timestamp,
  updatedAt: timestamp,
  /** The caller's two-factor state, in `GET /auth/me` while two-factor authentication is on. */
  mfa: mfaSummaryResponseSchema.optional(),
}) satisfies z.ZodType<UserResponse>;

/** A known sign-in method. */
export const signInMethodSchema = z.enum(SIGN_IN_METHODS) satisfies z.ZodType<SignInMethod>;

/** Who may create an account themselves. */
export const signupsSchema = z.enum(SIGNUPS) satisfies z.ZodType<Signups>;

export const oidcProviderResponseSchema = z.object({
  name: z.string(),
  issuer: z.string(),
  clientId: z.string(),
}) satisfies z.ZodType<OidcProviderResponse>;

export const setupStatusResponseSchema = z.object({
  needsSetup: z.boolean(),
  /** Who may sign up with a password: nobody, anyone pending approval, or anyone. */
  registration: signupsSchema,
  methods: knownValues(SIGN_IN_METHODS),
  /** The fewest characters of a new password: pass it to `newPasswordSchema`. */
  passwordMinLength: z.number().int().positive(),
  /** The OpenID Connect provider, while the server enables `oidc`. */
  oidc: oidcProviderResponseSchema.optional(),
  /** The Google client, while the server enables `google`. */
  google: oidcProviderResponseSchema.optional(),
  /** The Apple client (Services ID), while the server enables `apple`. */
  apple: oidcProviderResponseSchema.optional(),
  /** The Okta client, while the server enables `okta`. */
  okta: oidcProviderResponseSchema.optional(),
  /** The Auth0 client, while the server enables `auth0`. */
  auth0: oidcProviderResponseSchema.optional(),
  /** Password recovery by email is on (`/auth/password/forgot` and `/reset`). */
  passwordRecovery: z.boolean(),
  /** Asking for a sign-in or recovery mail needs a solved captcha (`/auth/email/captcha`). */
  emailCaptcha: z.boolean(),
  /** Administrators can issue local password enrollments on this deployment. */
  administratorPasswordEnrollment: z.boolean(),
  /** Administrator MFA reset is explicitly enabled on this deployment. */
  administratorMfaReset: z.boolean(),
  /** New accounts start with end-to-end encryption: show the recovery key before the first vault. */
  endToEndByDefault: z.boolean(),
  /** Adding or removing a second factor asks the person about `accessTokens`; else leave it out. */
  accessTokenChoice: z.boolean(),
}) satisfies z.ZodType<SetupStatusResponse>;

export const microsoftSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<MicrosoftSetupRequest>;

/** `POST /auth/oidc/session`: the ID token and the value its nonce was made from. */
export const oidcSessionRequestSchema = z.object({
  idToken: z
    .string()
    .min(1)
    .max(16 * 1024),
  nonce: z.string().min(1).max(512),
}) satisfies z.ZodType<OidcSessionRequest>;

export const oidcSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<OidcSetupRequest>;

export const forwardSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<ForwardSetupRequest>;

/** An email address as the server accepts it: ASCII, at most 254 characters. */
const emailAddress = z
  .string()
  .trim()
  .max(254)
  .regex(/^[\x21-\x7e]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/, "Enter a valid email address.");

/** `GET /auth/email/captcha`: a challenge as the ALTCHA widget reads it (not in `data`). */
export const emailCaptchaResponseSchema = z.object({
  parameters: z.object({
    algorithm: z.string(),
    cost: z.number().int().positive(),
    expiresAt: z.number().int(),
    keyLength: z.number().int().positive(),
    keyPrefix: z.string(),
    nonce: z.string(),
    salt: z.string(),
  }) satisfies z.ZodType<EmailCaptchaParameters>,
  signature: z.string(),
}) satisfies z.ZodType<EmailCaptchaResponse>;

/**
 * `POST /auth/email/start` and `POST /auth/password/forgot`: the address to mail a code to, the
 * payload of the ALTCHA widget while `emailCaptcha` is on, and the token of
 * `POST /auth/email/device` when this device has one.
 */
export const emailStartRequestSchema = z.object({
  email: emailAddress,
  captcha: z.string().min(1).max(2048).optional(),
  device: z.string().min(1).max(128).optional(),
}) satisfies z.ZodType<EmailStartRequest>;

/**
 * The `202` answer of a start, of the same form for every address. Keep `request` until the
 * person typed the code, and send it with the code.
 */
export const emailStartResponseSchema = z.object({
  expiresInSecs: z.number().int().nonnegative(),
  request: z.string().min(1),
}) satisfies z.ZodType<EmailStartResponse>;

/** `POST /auth/email/change`: the caller's new address to mail a code to. */
export const emailChangeRequestSchema = z.object({
  email: emailAddress,
}) satisfies z.ZodType<EmailChangeRequest>;

export const emailChangeResponseSchema = z.object({
  expiresInSecs: z.number().int().nonnegative(),
}) satisfies z.ZodType<EmailChangeResponse>;

/** `POST /auth/email/device`: keep `device` on the device, and send it with later starts. */
export const emailDeviceResponseSchema = z.object({
  device: z.string().min(1),
  expiresAt: timestamp,
}) satisfies z.ZodType<EmailDeviceResponse>;

/**
 * `POST /auth/email/verify`: the address, the mailed code (`codeForServer`), and the `request` of
 * the start, or the token of the link (never both). The link's page reads `token` from the fragment (`location.hash`), clears it, and
 * POSTs it when the person presses a button, never on load.
 */
export const emailVerifyRequestSchema = z.union([
  z.object({
    email: emailAddress,
    code: z.string().min(1).max(32),
    request: z.string().min(1).max(128),
    token: z.undefined().optional(),
  }),
  z.object({
    email: z.undefined().optional(),
    code: z.undefined().optional(),
    request: z.undefined().optional(),
    token: z.string().min(1).max(128),
  }),
]) satisfies z.ZodType<EmailVerifyRequest>;

/**
 * `POST /auth/password/reset`: the address, the code from the recovery mail (`codeForServer`), and
 * the `request` of the start, or the token from its link. The answer is an enrollment: register the new password with `/auth/opaque/enroll/*`.
 */
export const passwordResetRequestSchema = z.union([
  z.object({
    email: emailAddress,
    code: z.string().min(1).max(32),
    request: z.string().min(1).max(128),
    token: z.undefined().optional(),
  }),
  z.object({
    email: z.undefined().optional(),
    code: z.undefined().optional(),
    request: z.undefined().optional(),
    token: z.string().min(1).max(128),
  }),
]) satisfies z.ZodType<PasswordResetRequest>;

/** `POST /auth/signup`: what a pending account tells the administrators. */
export const signupSubmitRequestSchema = z.object({
  email: emailAddress.optional(),
  note: z.string().trim().max(1000).optional(),
}) satisfies z.ZodType<SignupSubmitRequest>;

/** `POST /auth/signup/review` and `/decide`: the token from an approval link. */
export const signupTokenRequestSchema = z.object({
  token: z.string().min(1).max(256),
}) satisfies z.ZodType<SignupTokenRequest>;

/** What an approval link decides. */
export const signupVerdictSchema = z.enum(["approve", "reject"]) satisfies z.ZodType<SignupVerdict>;

/** `POST /auth/email/confirm`: the code mailed to the caller's new address (`codeForServer`). */
export const emailConfirmRequestSchema = z.object({
  code: z.string().min(1).max(32),
}) satisfies z.ZodType<EmailConfirmRequest>;

export const emailSetupRequestSchema = z.object({
  setupToken: z.string().min(1),
}) satisfies z.ZodType<EmailSetupRequest>;

/**
 * A new session. `rekey` comes only from `POST /auth/opaque/login/finish` while the account's
 * password record was made under the server's previous OPAQUE setup: register the same password
 * again with `authRoutes.opaqueRekeyStart` and `opaqueRekeyFinish`, then wrap a vault password
 * slot again with the new export key. `device` comes from the same route when the start sent no
 * device token of the account: keep it for this account (also after signing out) and send it with
 * the next login and password change starts, which then count on their own.
 */
export const signInResponseSchema = z.object({
  token: z.string(),
  expiresAt: timestamp,
  user: userResponseSchema,
  rekey: z.string().optional(),
  device: z.string().optional(),
}) satisfies z.ZodType<SignInResponse>;

/** Device authorization uses OAuth form fields and unwrapped JSON responses (RFC 8628). */
export const deviceCodeRequestSchema = z.object({
  client_id: z.string().min(1).max(128),
}) satisfies z.ZodType<DeviceCodeRequest>;

export const deviceCodeResponseSchema = z.object({
  device_code: z.string().min(1),
  user_code: z.string().min(1),
  verification_uri: z.url(),
  expires_in: z.int().positive(),
  interval: z.int().positive(),
}) satisfies z.ZodType<DeviceCodeResponse>;

export const deviceDecisionRequestSchema = z.object({
  userCode: z.string().min(1).max(48),
  approve: z.boolean(),
}) satisfies z.ZodType<DeviceDecisionRequest>;

export const deviceCancelRequestSchema = deviceCodeRequestSchema.extend({
  device_code: z.string().min(1),
}) satisfies z.ZodType<DeviceCancelRequest>;

export const deviceTokenRequestSchema = deviceCancelRequestSchema.extend({
  grant_type: z.literal("urn:ietf:params:oauth:grant-type:device_code"),
}) satisfies z.ZodType<DeviceTokenRequest>;

export const deviceTokenResponseSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.literal("Bearer"),
  expires_in: z.int().positive(),
  expiresAt: timestamp,
  user: userResponseSchema,
}) satisfies z.ZodType<DeviceTokenResponse>;

export const deviceErrorResponseSchema = z.object({
  error: z.string(),
}) satisfies z.ZodType<DeviceErrorResponse>;

/** Which second step a sign-in needs. */
export const mfaStatusSchema = z.enum([
  "mfa_required",
  "mfa_enrollment_required",
]) satisfies z.ZodType<MfaStatus>;

/**
 * The `202` answer of `POST /auth/opaque/login/finish` and `POST /auth/email/verify` while the
 * account needs a second step: no session yet. `mfa_required` continues with `POST /auth/mfa/verify`;
 * `mfa_enrollment_required` with `POST /auth/mfa/totp/begin` and `POST /auth/mfa/totp/confirm`.
 */
export const mfaChallengeResponseSchema = z.object({
  status: mfaStatusSchema,
  challenge: z.string(),
  factors: knownValues(MFA_FACTORS),
  expiresAt: timestamp,
  rekey: z.string().optional(),
  device: z.string().optional(),
}) satisfies z.ZodType<MfaChallengeResponse>;

/**
 * Whether the `data` of a `POST /auth/opaque/login/finish` or `POST /auth/email/verify` answer is a
 * second step (`202`, no session yet) rather than a session (`200`). The HTTP status tells the same;
 * this narrows the type where only the body is at hand.
 */
export function isMfaChallenge(
  data: SignInResponse | MfaChallengeResponse
): data is MfaChallengeResponse {
  return "challenge" in data && "status" in data && !("token" in data);
}

/**
 * What a client makes of `value` for the server it talks to (ADR-027): base64url SHA-256 of that
 * server's origin, a line feed, and `value`. A server accepts only what was made with its own
 * address (`AUTH_PUBLIC_URL`), so another server cannot pass a sign-in on to it. `server` is the
 * address the client sends its requests to, from its own configuration, never from an answer of
 * the server. Throws a `TypeError` for an address without an `http` or `https` origin.
 *
 * - `oidc`, `google`, `apple`, `okta`, `auth0`: give the provider
 *   `await bindToServer(server, random)` as `nonce`, and send `random` as `nonce` to RSAuth.
 * - Passkeys and security keys: replace `options.challenge` with
 *   `await bindToServer(server, options.challenge)` before the browser call.
 * - OPAQUE: send `serverProof: await bindToServer(server, sessionKey)` with each finish.
 */
export async function bindToServer(server: string, value: string): Promise<string> {
  const text = new TextEncoder().encode(`${originOf(server)}\n${value}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", text));
  return btoa(String.fromCharCode(...digest))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

/** The origin of the server's address, read as `rsauth::bind_to_server` reads it. */
function originOf(server: string): string {
  const url = new URL(server);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new TypeError("The server address must start with https:// or http://.");
  }
  return url.origin;
}

/** The symbols of a mailed code: Crockford base32, without I, L, O, and U. */
const codeSymbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * The code to send for what a person typed from a mail (`ABCD-EFGH-JKMN`), or `null` when the
 * mail was not made for `server`, or the code is mistyped (ADR-027). Call it wherever a person
 * types a mailed code (sign-in, address change, password recovery) and send only what it
 * returns. A server that only passes on another server's sign-in cannot make the mail carry its
 * own tag, so this is what keeps a typed code from being relayed. `server` is the address the
 * client sends its requests to, as for `bindToServer`.
 */
export async function codeForServer(server: string, typed: string): Promise<string | null> {
  const origin = originOf(server);
  const symbols = typed
    .toUpperCase()
    .replaceAll(/[ -]/g, "")
    .replaceAll("O", "0")
    .replaceAll(/[IL]/g, "1");
  if (symbols.length !== 12 || [...symbols].some((symbol) => !codeSymbols.includes(symbol))) {
    return null;
  }
  const code = symbols.slice(0, 8);
  const text = new TextEncoder().encode(`${origin}\n${code}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", text));
  const tag = [...digest.slice(0, 4)].map((byte) => codeSymbols[byte & 31]).join("");
  return tag === symbols.slice(8) ? code : null;
}

/** The challenge of a second step, as the server accepts it. */
const challenge = z.string().min(1).max(128);

/** A six-digit authenticator code or a recovery code, as typed. */
const factorCode = z.string().trim().min(1, "Enter a code.").max(32);

/** base64url without padding. */
const base64url = z.string().regex(/^[A-Za-z0-9_-]*$/, "Must be base64url without padding.");

/** A non-empty base64url value, such as a credential id or a signature. */
const binary = base64url.min(1);

/**
 * An OPAQUE message (base64url without padding), as `@serenity-kit/opaque` writes it. The server
 * checks the bytes; this only checks the encoding.
 */
const opaqueMessage = binary.max(4096);

/** What `bindToServer` makes of the session key of `client.finishLogin`. */
const serverProof = binary.max(128);

/** The token of an OPAQUE start, sent back with its finish. */
const opaqueToken = z.string().min(1).max(128);

/** `POST /auth/opaque/login/start`: `startLoginRequest` of `client.startLogin`. */
export const opaqueLoginStartRequestSchema = z.object({
  username: z.string().min(1),
  credentialRequest: opaqueMessage,
  device: opaqueToken.optional(),
}) satisfies z.ZodType<OpaqueLoginStartRequest>;

/** The answer to a sign-in start: pass `credentialResponse` to `client.finishLogin`. */
export const opaqueLoginStartResponseSchema = z.object({
  login: z.string(),
  credentialResponse: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaqueLoginStartResponse>;

/** `POST /auth/opaque/login/finish`: `finishLoginRequest` of `client.finishLogin`. */
export const opaqueLoginFinishRequestSchema = z.object({
  login: opaqueToken,
  credentialFinalization: opaqueMessage,
  serverProof,
}) satisfies z.ZodType<OpaqueLoginFinishRequest>;

/**
 * `POST /auth/opaque/confirm`: the token of a login start for the caller's own username and
 * `finishLoginRequest`, before the first second factor and every sign-in passkey.
 */
export const opaqueConfirmRequestSchema = z.object({
  login: opaqueToken,
  credentialFinalization: opaqueMessage,
  serverProof,
}) satisfies z.ZodType<OpaqueConfirmRequest>;

/** `POST /auth/opaque/register/start`: `registrationRequest` of `client.startRegistration`. */
export const opaqueRegisterStartRequestSchema = z.object({
  username,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueRegisterStartRequest>;

/**
 * The answer to a registration start: pass `registrationResponse` to
 * `client.finishRegistration`.
 */
export const opaqueRegisterStartResponseSchema = z.object({
  registration: z.string(),
  registrationResponse: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaqueRegisterStartResponse>;

/**
 * `POST /auth/opaque/register/finish`: `registrationRecord` of `client.finishRegistration`. The
 * server never sees the password, so check it with `newPasswordSchema` before starting.
 */
export const opaqueRegisterFinishRequestSchema = z.object({
  registration: opaqueToken,
  displayName,
  setupToken: z.string().min(1).optional(),
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaqueRegisterFinishRequest>;

/** `POST /auth/opaque/password/start`: a login with the current password and a registration of the new one. */
export const opaquePasswordStartRequestSchema = z.object({
  credentialRequest: opaqueMessage,
  registrationRequest: opaqueMessage,
  device: opaqueToken.optional(),
}) satisfies z.ZodType<OpaquePasswordStartRequest>;

/** The answer to a password change start. */
export const opaquePasswordStartResponseSchema = z.object({
  change: z.string(),
  credentialResponse: z.string(),
  registrationResponse: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaquePasswordStartResponse>;

/** `POST /auth/opaque/password/finish` */
export const opaquePasswordFinishRequestSchema = z.object({
  change: opaqueToken,
  credentialFinalization: opaqueMessage,
  serverProof,
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaquePasswordFinishRequest>;

/**
 * `POST /auth/opaque/enroll/start`: the enrollment an administrator handed out (for example from
 * the fragment of the link) and `registrationRequest` of `client.startRegistration`.
 */
export const opaqueEnrollStartRequestSchema = z.object({
  enrollment: opaqueToken,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueEnrollStartRequest>;

/**
 * The answer to an enrollment start: pass `registrationResponse` to `client.finishRegistration`;
 * `username` is the account's, to show and to sign in with afterwards.
 */
export const opaqueEnrollStartResponseSchema = z.object({
  registration: z.string(),
  registrationResponse: z.string(),
  username: z.string(),
  expiresAt: timestamp,
}) satisfies z.ZodType<OpaqueEnrollStartResponse>;

/**
 * `POST /auth/opaque/enroll/finish`: `registrationRecord` of `client.finishRegistration`. No
 * session follows: sign in with the new password. Check the password with `newPasswordSchema`
 * before starting, since the server never sees it.
 */
export const opaqueEnrollFinishRequestSchema = z.object({
  registration: opaqueToken,
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaqueEnrollFinishRequest>;

/**
 * `POST /auth/opaque/rekey/start` (signed in with the session of the sign-in that answered
 * `rekey`): `registrationRequest` of `client.startRegistration` with the same password. The
 * answer parses with `opaqueRegisterStartBodySchema`.
 */
export const opaqueRekeyStartRequestSchema = z.object({
  rekey: opaqueToken,
  registrationRequest: opaqueMessage,
}) satisfies z.ZodType<OpaqueRekeyStartRequest>;

/**
 * `POST /auth/opaque/rekey/finish`: `registrationRecord` of `client.finishRegistration`. Its
 * `exportKey` replaces the one of the sign-in: wrap a vault password slot again with it.
 */
export const opaqueRekeyFinishRequestSchema = z.object({
  registration: opaqueToken,
  registrationRecord: opaqueMessage,
}) satisfies z.ZodType<OpaqueRekeyFinishRequest>;

/** The only WebAuthn credential type. */
const publicKey = z.literal("public-key");

/**
 * WebAuthn's requirement levels (`ResidentKeyRequirement`, `UserVerificationRequirement`), so
 * the options type-check against `PublicKeyCredential.parseCreationOptionsFromJSON`.
 */
const requirement = z.enum(["discouraged", "preferred", "required"]);

/** `AttestationConveyancePreference`; RsAuth always asks for `none`. */
const attestationPreference = z.enum(["none", "indirect", "direct", "enterprise"]);

/**
 * `AuthenticatorAttachment` of a browser's credential. An unknown value is dropped instead of
 * refusing the credential, since the server does not read it.
 */
const authenticatorAttachment = z.enum(["platform", "cross-platform"]).optional().catch(undefined);

/**
 * Extension outputs the server reads; a browser's other outputs are dropped. PRF `results` are a
 * vault slot's secret (ADR-012) and fail, as on the server: send `splitCredential(credential).body`
 * from `@rsauth/vault`, never a credential that still carries them. `prf.enabled` alone is fine.
 */
const webauthnExtensionResults = z.object({
  credProps: z.object({ rk: z.boolean().optional() }).optional(),
  prf: z
    .object({
      enabled: z.boolean().optional(),
      results: z.never({ error: "Must not carry PRF results: they are a vault secret." }).nullish(),
    })
    .optional(),
});

/** Whether a credential's `id` repeats its `rawId`, as browsers write them. */
function sameId(credential: { id: string; rawId: string }): boolean {
  return credential.id === credential.rawId;
}

/**
 * A security key's assertion, as `credential.toJSON()` returns it after
 * `navigator.credentials.get` (WebAuthn Level 3 `AuthenticationResponseJSON`).
 */
export const webauthnAuthenticationSchema = z
  .object({
    id: binary,
    rawId: binary,
    type: publicKey,
    response: z.object({
      clientDataJSON: binary,
      authenticatorData: binary,
      signature: binary,
      userHandle: base64url.nullish().transform((value) => value ?? undefined),
    }),
    authenticatorAttachment,
    clientExtensionResults: webauthnExtensionResults.optional(),
  })
  .refine(sameId, {
    message: "Must equal rawId.",
    path: ["id"],
  }) satisfies z.ZodType<WebAuthnAuthentication>;

/**
 * A new credential, as `credential.toJSON()` returns it after `navigator.credentials.create`
 * (WebAuthn Level 3 `RegistrationResponseJSON`).
 */
export const webauthnRegistrationSchema = z
  .object({
    id: binary,
    rawId: binary,
    type: publicKey,
    response: z.object({
      clientDataJSON: binary,
      attestationObject: binary,
      transports: z.array(z.string()).optional(),
      authenticatorData: base64url.optional(),
      publicKey: base64url.optional(),
      publicKeyAlgorithm: z.number().int().optional(),
    }),
    authenticatorAttachment,
    clientExtensionResults: webauthnExtensionResults.optional(),
  })
  .refine(sameId, {
    message: "Must equal rawId.",
    path: ["id"],
  }) satisfies z.ZodType<WebAuthnRegistration>;

/** `POST /auth/mfa/verify` */
export const mfaVerifyRequestSchema = z.object({
  challenge,
  code: factorCode,
}) satisfies z.ZodType<MfaVerifyRequest>;

/** Whether the account's personal access tokens end with a changed second factor or keep working. */
export const accessTokenChoiceSchema = z.enum([
  "end",
  "keep",
]) satisfies z.ZodType<AccessTokenChoice>;

/** A code or a security key's assertion. */
const freshFactor = {
  code: factorCode.optional(),
  credential: webauthnAuthenticationSchema.optional(),
};

/** Exactly one of the two in `freshFactor`. */
const oneFactor = (body: { code?: unknown; credential?: unknown }) =>
  (body.code === undefined) !== (body.credential === undefined);

const factorMissing = { message: "Enter a code or use a security key.", path: ["code"] };

/**
 * `POST /auth/mfa/step-up`, and `POST` and `DELETE /auth/mfa/recovery-codes`: exactly one of a
 * code and a security key's assertion.
 */
export const mfaCodeRequestSchema = z
  .object(freshFactor)
  .refine(oneFactor, factorMissing) satisfies z.ZodType<MfaCodeRequest>;

/**
 * `DELETE /auth/mfa/totp` and `DELETE /auth/mfa/webauthn/{id}`: a fresh factor, and
 * `accessTokens` while the setup status says `accessTokenChoice`.
 */
export const factorRemovalRequestSchema = z
  .object({ ...freshFactor, accessTokens: accessTokenChoiceSchema.optional() })
  .refine(oneFactor, factorMissing) satisfies z.ZodType<FactorRemovalRequest>;

/** `POST /auth/mfa/totp/begin`: signed in, or with the challenge of an enrollment step. */
export const totpBeginRequestSchema = z.object({
  challenge: challenge.optional(),
}) satisfies z.ZodType<TotpBeginRequest>;

/** `POST /auth/mfa/totp/confirm`: signed in, or with the challenge of an enrollment step. */
export const totpConfirmRequestSchema = z.object({
  code: factorCode,
  challenge: challenge.optional(),
  /** Required while the setup status says `accessTokenChoice`, refused otherwise. */
  accessTokens: accessTokenChoiceSchema.optional(),
}) satisfies z.ZodType<TotpConfirmRequest>;

/** `POST /auth/mfa/webauthn/begin`: the challenge of a sign-in that answered `mfa_required`. */
export const webauthnBeginRequestSchema = z.object({
  challenge,
}) satisfies z.ZodType<WebAuthnBeginRequest>;

/** `POST /auth/mfa/webauthn/finish` */
export const webauthnVerifyRequestSchema = z.object({
  challenge,
  credential: webauthnAuthenticationSchema,
}) satisfies z.ZodType<WebAuthnVerifyRequest>;

/** `POST /auth/mfa/step-up/webauthn/finish` */
export const webauthnStepUpRequestSchema = z.object({
  credential: webauthnAuthenticationSchema,
}) satisfies z.ZodType<WebAuthnStepUpRequest>;

/** `POST /auth/mfa/webauthn/register/begin`: signed in, or with an enrollment challenge. */
export const webauthnRegisterBeginRequestSchema = z.object({
  challenge: challenge.optional(),
  /** `true` registers a sign-in passkey (signed in only, while `passkey` is enabled). */
  passkey: z.boolean().optional(),
}) satisfies z.ZodType<WebAuthnRegisterBeginRequest>;

/** A security key's label, as the server accepts it. */
const passkeyLabel = z
  .string()
  .trim()
  .min(1, "Enter a name.")
  .max(64, "Use at most 64 characters.");

/** `POST /auth/mfa/webauthn/register/finish`: signed in, or with an enrollment challenge. */
export const webauthnRegisterRequestSchema = z.object({
  credential: webauthnRegistrationSchema,
  label: passkeyLabel.optional(),
  challenge: challenge.optional(),
  passkey: z.boolean().optional(),
  /** Required while the setup status says `accessTokenChoice`, refused otherwise. */
  accessTokens: accessTokenChoiceSchema.optional(),
}) satisfies z.ZodType<WebAuthnRegisterRequest>;

/** `PATCH /auth/mfa/webauthn/{id}` */
export const passkeyRenameRequestSchema = z.object({
  label: passkeyLabel,
}) satisfies z.ZodType<PasskeyRenameRequest>;

/** A credential to allow or exclude. */
const webauthnDescriptor = z.object({
  type: publicKey,
  id: z.string(),
  transports: z.array(z.string()).optional(),
});

/**
 * Options for `navigator.credentials.create` (WebAuthn Level 3
 * `PublicKeyCredentialCreationOptionsJSON`): pass them to
 * `PublicKeyCredential.parseCreationOptionsFromJSON`.
 */
export const webauthnCreationOptionsSchema = z.object({
  rp: z.object({ id: z.string(), name: z.string() }),
  user: z.object({ id: z.string(), name: z.string(), displayName: z.string() }),
  challenge: z.string(),
  pubKeyCredParams: z.array(z.object({ type: publicKey, alg: z.number().int() })),
  timeout: z.number().int().nonnegative(),
  excludeCredentials: z.array(webauthnDescriptor),
  authenticatorSelection: z.object({
    residentKey: requirement,
    requireResidentKey: z.boolean(),
    userVerification: requirement,
  }),
  attestation: attestationPreference,
  extensions: z.object({ credProps: z.boolean() }),
}) satisfies z.ZodType<WebAuthnCreationOptions>;

/**
 * Options for `navigator.credentials.get` (WebAuthn Level 3
 * `PublicKeyCredentialRequestOptionsJSON`): pass them to
 * `PublicKeyCredential.parseRequestOptionsFromJSON`.
 */
export const webauthnRequestOptionsSchema = z.object({
  challenge: z.string(),
  timeout: z.number().int().nonnegative(),
  rpId: z.string(),
  allowCredentials: z.array(webauthnDescriptor),
  userVerification: requirement,
}) satisfies z.ZodType<WebAuthnRequestOptions>;

/** One of the caller's security keys. */
export const passkeyResponseSchema = z.object({
  id: z.uuid(),
  credentialId: z.string(),
  label: z.string(),
  transports: z.array(z.string()),
  backupEligible: z.boolean(),
  backupState: z.boolean(),
  discoverable: z.boolean().optional(),
  signIn: z.boolean(),
  createdAt: timestamp,
  lastUsedAt: timestamp.optional(),
}) satisfies z.ZodType<PasskeyResponse>;

/**
 * `POST /auth/passkey/begin`: the ceremony's token and the options for
 * `navigator.credentials.get` (no `allowCredentials`; `mediation: "conditional"` works).
 */
export const passkeyBeginResponseSchema = z.object({
  token: z.string(),
  options: webauthnRequestOptionsSchema,
  expiresAt: timestamp,
}) satisfies z.ZodType<PasskeyBeginResponse>;

/** `POST /auth/passkey/finish`: the token and the passkey's assertion, without PRF results. */
export const passkeyFinishRequestSchema = z.object({
  token: z.string().min(1),
  credential: webauthnAuthenticationSchema,
}) satisfies z.ZodType<PasskeyFinishRequest>;

/** A new authenticator secret, shown once. */
export const totpSetupResponseSchema = z.object({
  secret: z.string(),
  uri: z.string(),
}) satisfies z.ZodType<TotpSetupResponse>;

/** New recovery codes, shown once. */
export const recoveryCodesResponseSchema = z.object({
  codes: z.array(z.string()),
}) satisfies z.ZodType<RecoveryCodesResponse>;

export const updateProfileRequestSchema = z.object({
  displayName,
}) satisfies z.ZodType<UpdateProfileRequest>;

export const sessionResponseSchema = z.object({
  id: z.uuid(),
  current: z.boolean(),
  methods: z.array(z.string()),
  assurance: z.string(),
  createdAt: timestamp,
  lastUsedAt: timestamp,
  expiresAt: timestamp,
  userAgent: z.string(),
  ip: z.string().optional(),
}) satisfies z.ZodType<SessionResponse>;

export const accessTokenScopeSchema = z.enum(
  ACCESS_TOKEN_SCOPES
) satisfies z.ZodType<AccessTokenScope>;

/** `POST /auth/tokens`: a personal access token for a service client (ADR-022). */
export const createAccessTokenRequestSchema = z.object({
  name: z.string().trim().min(1).max(64),
  scopes: z.array(accessTokenScopeSchema).min(1),
  expiresInDays: z.number().int().min(1),
}) satisfies z.ZodType<CreateAccessTokenRequest>;

/** `POST /auth/read-credentials`. */
export const createReadCredentialRequestSchema = createAccessTokenRequestSchema.extend({
  scopes: z.tuple([z.literal("read")]),
});

/** One token of `GET /auth/tokens`; the token itself is never listed. */
export const accessTokenResponseSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  scopes: knownValues(ACCESS_TOKEN_SCOPES),
  createdAt: timestamp,
  expiresAt: timestamp,
  lastUsedAt: timestamp.optional(),
}) satisfies z.ZodType<AccessTokenResponse>;

/**
 * The answer to `POST /auth/tokens`: `token` is shown only now. Store it in the service client;
 * it starts with `rsauth_pat_` and goes in `Authorization: Bearer`.
 */
export const createdAccessTokenResponseSchema = z.object({
  token: z.string().startsWith("rsauth_pat_"),
  accessToken: accessTokenResponseSchema,
}) satisfies z.ZodType<CreatedAccessTokenResponse>;

/** The one-time answer to `POST /auth/read-credentials`. */
export const createdReadCredentialResponseSchema = z.object({
  token: z.string().startsWith("rsauth_read_"),
  accessToken: accessTokenResponseSchema.extend({ scopes: z.tuple([z.literal("read")]) }),
}) satisfies z.ZodType<CreatedAccessTokenResponse>;

export const listUsersQuerySchema = z.object({
  offset: z.number().int().nonnegative().optional(),
  limit: z.number().int().min(1).max(100).optional(),
}) satisfies z.ZodType<ListUsersQuery>;

/** `POST /admin/users/invite`: an account without a password, which the person enrolls. */
export const inviteUserRequestSchema = z.object({
  username,
  displayName,
  role: userRoleSchema,
}) satisfies z.ZodType<InviteUserRequest>;

/**
 * The answer to `POST /admin/users/invite` and `POST /admin/users/{id}/enroll`. Give
 * `enrollment` to the person only, for example as the fragment of a link to the application's
 * enrollment page; it is single use and expires at `expiresAt`.
 */
export const enrollmentResponseSchema = z.object({
  user: userResponseSchema,
  enrollment: z.string(),
  expiresAt: timestamp,
  passkeysEnded: z.number().int().nonnegative(),
  signInEmail: z.string().optional(),
  contentNeedsKey: z.boolean(),
}) satisfies z.ZodType<EnrollmentResponse>;

/**
 * The answer to a password change and to an enrollment's finish: what it ended. `contentNeedsKey`
 * says that only the person's devices open the account: tell them plainly that its content needs
 * one of their keys.
 */
export const passwordSetResponseSchema = z.object({
  passkeysEnded: z.number().int().nonnegative(),
  signInEmail: z.string().optional(),
  contentNeedsKey: z.boolean(),
}) satisfies z.ZodType<PasswordSetResponse>;

/**
 * `GET /admin/opaque/records`: the password records under the current OPAQUE setup and, during a
 * rotation, under the previous one (absent otherwise).
 */
export const opaqueRecordsResponseSchema = z.object({
  current: z.number().int().nonnegative(),
  previous: z.number().int().nonnegative().optional(),
}) satisfies z.ZodType<OpaqueRecordsResponse>;

export const updateUserRequestSchema = z.object({
  displayName: displayName.optional(),
  role: userRoleSchema.optional(),
  disabled: z.boolean().optional(),
  removeEmail: z.boolean().optional(),
}) satisfies z.ZodType<UpdateUserRequest>;

/** Every kind of vault slot. A `server` slot lets the server open the account (ADR-029). */
export const VAULT_SLOT_KINDS = [
  "passphrase",
  "recovery_key",
  "security_key",
  "password",
  "server",
] as const satisfies readonly VaultSlotKind[];

export const vaultSlotKindSchema = z.enum(VAULT_SLOT_KINDS) satisfies z.ZodType<VaultSlotKind>;

export const vaultKdfSchema = z.object({
  alg: z.literal("argon2id"),
  m: z.number().int().min(19456).max(131072),
  t: z.number().int().min(1).max(16),
  p: z.number().int().min(1).max(4),
  salt: base64url,
}) satisfies z.ZodType<VaultKdf>;

/**
 * A WebAuthn relying party id as the server accepts it: a lowercase domain name with at least one
 * dot, or `localhost`; never an IP address.
 */
const relyingPartyId = z
  .string()
  .max(253)
  .regex(
    /^(localhost|(?!.*\.[0-9]+$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$/,
    "Must be a lowercase domain name with at least one dot, or localhost."
  );

/**
 * The id of a vault slot or a sharing group. A client chooses it and the server takes every UUID, so
 * this takes them all: `z.uuid()` refuses some, and one of those would cost the whole answer.
 */
const chosenId = z.guid();

/** The scheme the server accepts for a vault header and its slots (ADR-018). */
const vaultScheme = z.literal("rsauth/v1");

/** A slot as the client sends it. Unknown fields fail, as on the server. */
export const vaultSlotRequestSchema = z
  .strictObject({
    id: chosenId,
    kind: vaultSlotKindSchema,
    scheme: vaultScheme,
    label: z
      .string()
      .max(64)
      .refine((value) => value.trim() === value, "Must not start or end with whitespace.")
      .optional(),
    /** Absent (or empty) for a server slot, required for the others. */
    wrap: z
      .string()
      .regex(/^([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?$/)
      .optional(),
    kdf: vaultKdfSchema.optional(),
    prfSalt: base64url.optional(),
    credentialId: base64url.optional(),
    /** Security key slots only, and required there: the relying party id of the credential (ADR-012). */
    rpId: relyingPartyId.optional(),
    /** Password slots only: the HKDF salt of the key from the OPAQUE export key (ADR-016). */
    salt: base64url.optional(),
  })
  .superRefine((slot, context) => {
    const server = slot.kind === "server";
    if (server && (slot.wrap || slot.label)) {
      context.addIssue({
        code: "custom",
        path: ["wrap"],
        message: "A server slot has no wrap and no label.",
      });
    }
    if (!server && !slot.wrap) {
      context.addIssue({
        code: "custom",
        path: ["wrap"],
        message: "Required.",
      });
    }
    if (slot.salt !== undefined && slot.kind !== "password") {
      context.addIssue({
        code: "custom",
        path: ["salt"],
        message: "Only password slots have a salt.",
      });
    }
    if (slot.salt === undefined && slot.kind === "password") {
      context.addIssue({
        code: "custom",
        path: ["salt"],
        message: "Password slots need a salt.",
      });
    }
    if (slot.rpId === undefined && slot.kind === "security_key") {
      context.addIssue({
        code: "custom",
        path: ["rpId"],
        message: "Security key slots need a relying party id.",
      });
    }
    if (slot.rpId !== undefined && slot.kind !== "security_key") {
      context.addIssue({
        code: "custom",
        path: ["rpId"],
        message: "Only security key slots have a relying party id.",
      });
    }
  }) satisfies z.ZodType<VaultSlotRequest>;

export const vaultSlotResponseSchema = z.object({
  id: chosenId,
  kind: vaultSlotKindSchema,
  scheme: z.string(),
  label: z.string(),
  wrap: z.string().optional(),
  kdf: z
    .object({ alg: z.string(), m: z.number(), t: z.number(), p: z.number(), salt: z.string() })
    .optional(),
  prfSalt: z.string().optional(),
  credentialId: z.string().optional(),
  rpId: z.string().optional(),
  salt: z.string().optional(),
  stale: z.boolean(),
  lastUsedAt: timestamp.optional(),
  createdAt: timestamp,
  updatedAt: timestamp,
}) satisfies z.ZodType<VaultSlotResponse>;

export const vaultResponseSchema = z.object({
  scheme: z.string(),
  kid: z.string(),
  epoch: z.number().int(),
  verifier: z.string(),
  seal: z.string(),
  slots: z.array(vaultSlotResponseSchema),
  createdAt: timestamp,
  updatedAt: timestamp,
}) satisfies z.ZodType<VaultResponse>;

/** An account's public sharing key (ADR-024). */
export const sharingPublicKeySchema = z.strictObject({
  scheme: z.string().min(1),
  encryption: binary,
  signing: binary,
  vouch: base64url.optional(),
}) satisfies z.ZodType<SharingPublicKey>;

/** `PUT /auth/sharing`, and the first sharing key in `POST /auth/vault` (revision 0) */
export const saveSharingRequestSchema = z.strictObject({
  revision: z.number().int().min(0),
  proof: base64url,
  kid: binary,
  publicKey: sharingPublicKeySchema,
  sealed: binary,
  trust: binary,
}) satisfies z.ZodType<SaveSharingRequest>;

/** Whether `slots` has a server slot exactly when `serverKey` is set. */
function serverKeyMatches(
  body: { slots?: { kind: VaultSlotKind }[]; add?: { kind: VaultSlotKind }[]; serverKey?: string },
  context: z.core.$RefinementCtx
) {
  const slots = body.slots ?? body.add ?? [];
  const server = slots.some((slot) => slot.kind === "server");
  if (server !== (body.serverKey !== undefined)) {
    context.addIssue({
      code: "custom",
      path: ["serverKey"],
      message: server ? "A server slot needs the server's copy." : "Only with a server slot.",
    });
  }
}

/**
 * `POST /auth/vault`: made at the first sign-in without asking anything. The default is a vault
 * with only the server slot.
 */
export const createVaultRequestSchema = z
  .strictObject({
    scheme: vaultScheme,
    kid: base64url,
    verifier: base64url,
    seal: base64url,
    slots: z.array(vaultSlotRequestSchema).min(1).max(24),
    epoch: z.number().int().min(1),
    sharing: saveSharingRequestSchema,
    serverKey: base64url.optional(),
  })
  .superRefine(serverKeyMatches) satisfies z.ZodType<CreateVaultRequest>;

/** `PATCH /auth/vault`: `serverKey` comes with a server slot in `add`. */
export const changeVaultRequestSchema = z
  .strictObject({
    epoch: z.number().int().min(1),
    proof: base64url,
    seal: base64url,
    add: z.array(vaultSlotRequestSchema).optional(),
    replace: z.array(vaultSlotRequestSchema).optional(),
    remove: z.array(chosenId).optional(),
    serverKey: base64url.optional(),
  })
  .superRefine(serverKeyMatches) satisfies z.ZodType<ChangeVaultRequest>;

export const vaultOwnSlotSchema = z.strictObject({
  id: chosenId,
  kid: base64url,
  sealed: base64url,
  parent: chosenId.optional(),
}) satisfies z.ZodType<VaultOwnSlot>;

/**
 * `POST /auth/vault/rotate`. Without the server slot that the vault had, it closes the account to
 * the server: the sharing key must be new too.
 */
export const rotateVaultRequestSchema = z
  .strictObject({
    epoch: z.number().int().min(1),
    proof: base64url,
    scheme: vaultScheme,
    kid: base64url,
    verifier: base64url,
    seal: base64url,
    slots: z.array(vaultSlotRequestSchema).min(1).max(24),
    retiredSeal: base64url,
    retiredWrap: base64url,
    own: z.array(vaultOwnSlotSchema).max(20_000).optional(),
    sharing: saveSharingRequestSchema,
    serverKey: base64url.optional(),
  })
  .superRefine(serverKeyMatches) satisfies z.ZodType<RotateVaultRequest>;

/** `GET /auth/vault/server` */
export const vaultServerResponseSchema = z.object({
  publicKey: z.string(),
}) satisfies z.ZodType<VaultServerResponse>;

/** `PUT /auth/vault/server`: the server's copy again, for a `stale` server slot */
export const restoreServerKeyRequestSchema = z.strictObject({
  proof: base64url,
  serverKey: base64url,
}) satisfies z.ZodType<RestoreServerKeyRequest>;

/** `POST /auth/vault/open`: an X-Wing public key the device made for this request */
export const openVaultRequestSchema = z.strictObject({
  deviceKey: base64url,
}) satisfies z.ZodType<OpenVaultRequest>;

export const openVaultResponseSchema = z.object({
  kid: z.string(),
  sealed: z.string(),
}) satisfies z.ZodType<OpenVaultResponse>;

const vaultTransferId = z.uuidv4().refine((id) => id === id.toLowerCase(), "Use a lowercase UUID.");

export const vaultTransferRequestSchema = z.strictObject({
  requestId: vaultTransferId,
}) satisfies z.ZodType<VaultTransferRequest>;

/** Public portion of the native offer. The QR confirmation stays on the devices. */
export const vaultTransferOfferSchema = vaultTransferRequestSchema.extend({
  recipientPublic: sharingPublicKeySchema,
  account: z.uuid(),
  origin: z.string().min(1),
  kid: base64url,
  epoch: z.number().int().min(1),
  expiresAt: z.number().int(),
}) satisfies z.ZodType<VaultTransferOffer>;

export const approveVaultTransferRequestSchema = vaultTransferRequestSchema.extend({
  proof: base64url,
  sealed: base64url.length(1644),
}) satisfies z.ZodType<ApproveVaultTransferRequest>;

export const vaultTransferResponseSchema = z.object({
  sealed: z.string().nullable(),
}) satisfies z.ZodType<VaultTransferResponse>;

/** `POST /auth/vault/start-over`: the key id the person saw before they confirmed */
export const startOverRequestSchema = z.strictObject({
  kid: base64url,
}) satisfies z.ZodType<StartOverRequest>;

/** Without `nextKid`, the person started over: nothing under that key opens again. */
export const vaultRetiredKeyResponseSchema = z.object({
  kid: z.string(),
  epoch: z.number().int(),
  nextKid: z.string().optional(),
  seal: z.string().optional(),
  wrap: z.string().optional(),
  retiredAt: timestamp,
}) satisfies z.ZodType<VaultRetiredKeyResponse>;

export const sharingResponseSchema = z.object({
  revision: z.number().int(),
  kid: z.string(),
  publicKey: sharingPublicKeySchema,
  sealed: z.string(),
  trust: z.string(),
}) satisfies z.ZodType<SharingResponse>;

/** A group header as a manager signed it: `header` is the exact JSON text. */
export const sharingHeaderSchema = z.strictObject({
  header: z.string().min(1).max(65536),
  signature: binary,
}) satisfies z.ZodType<SharingHeader>;

export const sharingGrantSchema = z.strictObject({
  account: z.string().min(1),
  sealed: binary,
}) satisfies z.ZodType<SharingGrant>;

export const sharingPeopleRequestSchema = z.strictObject({
  accounts: z.array(z.uuid()).min(1).max(100),
}) satisfies z.ZodType<SharingPeopleRequest>;

export const sharingPersonSchema = z.object({
  account: z.uuid(),
  publicKey: sharingPublicKeySchema,
}) satisfies z.ZodType<SharingPerson>;

/** The query of `GET /auth/sharing/groups`. */
export const sharingGroupsQuerySchema = z.object({
  since: z.number().int().min(0).optional(),
  after: z.number().int().min(0).optional(),
  afterGroup: chosenId.optional(),
  seen: z.number().int().min(0).optional(),
}) satisfies z.ZodType<SharingGroupsQuery>;

/** The query of `GET /auth/sharing/groups/{id}`. */
export const sharingGroupQuerySchema = z.object({
  from: z.number().int().min(0).optional(),
  past: z.number().int().min(0).optional(),
}) satisfies z.ZodType<SharingGroupQuery>;

export const sharingGroupRestSchema = z.object({
  from: z.number().int().min(0),
  past: z.number().int().min(0),
}) satisfies z.ZodType<SharingGroupRest>;

export const sharingPastKeySchema = z.object({
  kid: z.string(),
  nextKid: z.string(),
  wrap: z.string(),
}) satisfies z.ZodType<SharingPastKey>;

export const sharingOwnSlotSchema = z.strictObject({
  kid: base64url,
  sealed: base64url,
  parent: chosenId.optional(),
}) satisfies z.ZodType<SharingOwnSlot>;

export const sharingReplacedKeySchema = z.strictObject({
  kid: base64url,
  wrap: base64url,
}) satisfies z.ZodType<SharingReplacedKey>;

export const sharingTrustSchema = z.strictObject({
  revision: z.number().int().min(0),
  sealed: base64url,
}) satisfies z.ZodType<SharingTrust>;

export const sharingGroupChangeSchema = z.strictObject({
  id: chosenId,
  new: z.boolean(),
  own: sharingOwnSlotSchema.optional(),
  headers: z.array(sharingHeaderSchema).max(2).optional(),
  grants: z.array(sharingGrantSchema).max(100).optional(),
  slot: base64url.optional(),
  past: sharingReplacedKeySchema.optional(),
}) satisfies z.ZodType<SharingGroupChange>;

export const sharingChangesRequestSchema = z
  .strictObject({
    proof: base64url,
    groups: z.array(sharingGroupChangeSchema).max(2000).optional(),
    delete: z.array(chosenId).max(2000).optional(),
    trust: sharingTrustSchema.optional(),
  })
  .refine(({ groups, delete: removed }) => {
    const count = (groups?.length ?? 0) + (removed?.length ?? 0);
    return count >= 1 && count <= 2000;
  }, "Change or delete 1 to 2000 groups.") satisfies z.ZodType<SharingChangesRequest>;

export const sharingChangedSchema = z.object({
  history: z.uuid(),
  position: z.number().int().min(1),
  revision: z.number().int().min(1).optional(),
}) satisfies z.ZodType<SharingChanged>;

export const sharingMemberSchema = z.object({
  account: z.uuid(),
  accepted: z.boolean(),
  open: z.boolean(),
  fingerprint: base64url,
  signing: base64url,
  vouch: base64url.optional(),
}) satisfies z.ZodType<SharingMember>;

export const sharingGroupSchema = z.object({
  id: chosenId,
  own: sharingOwnSlotSchema.optional(),
  headers: z.array(sharingHeaderSchema),
  grant: base64url.optional(),
  slot: base64url.optional(),
  past: z.array(sharingPastKeySchema),
  members: z.array(sharingMemberSchema),
  accepted: z.boolean(),
  rest: sharingGroupRestSchema.optional(),
}) satisfies z.ZodType<SharingGroup>;

export const sharingPageSchema = z.object({
  history: z.uuid(),
  kid: base64url,
  position: z.number().int().min(0),
  revision: z.number().int().min(1),
  more: z.boolean(),
  afterGroup: chosenId.optional(),
  groups: z.array(sharingGroupSchema),
  gone: z.array(chosenId),
}) satisfies z.ZodType<SharingPage>;

/** `GET /auth/setup` */
export const setupStatusBodySchema = detailsResponseSchema(setupStatusResponseSchema);
/**
 * `POST /auth/opaque/login/finish`, `POST /auth/opaque/register/finish`,
 * `POST /auth/oidc/session`, `POST /auth/email/verify`,
 * `POST /auth/mfa/verify`, `POST /auth/mfa/webauthn/finish`, and `POST /auth/mfa/totp/confirm` and
 * `POST /auth/mfa/webauthn/register/finish` with a challenge
 */
export const signInBodySchema = detailsResponseSchema(signInResponseSchema);
/**
 * `GET` and `PATCH /auth/me`, `GET` and `PATCH /admin/users[/{id}]`,
 * `POST /admin/users/{id}/approve`, `POST /auth/microsoft/setup`, `POST /auth/oidc/setup`,
 * `POST /auth/email/setup`, and `POST /auth/email/confirm`
 */
export const userBodySchema = detailsResponseSchema(userResponseSchema);

export const signupReviewResponseSchema = z.object({
  user: userResponseSchema,
  verdict: signupVerdictSchema,
  method: signInMethodSchema,
  email: z.string().optional(),
  emailVerified: z.boolean(),
  note: z.string().optional(),
  requestedAt: timestamp,
  expiresAt: timestamp,
}) satisfies z.ZodType<SignupReviewResponse>;

export const signupDecisionResponseSchema = z.object({
  user: userResponseSchema,
  verdict: signupVerdictSchema,
}) satisfies z.ZodType<SignupDecisionResponse>;

/** `POST /auth/signup/review` */
export const signupReviewBodySchema = detailsResponseSchema(signupReviewResponseSchema);
/** `POST /auth/signup/decide` */
export const signupDecisionBodySchema = detailsResponseSchema(signupDecisionResponseSchema);
/**
 * `POST /auth/email/start`, `POST /auth/email/change`, and `POST /auth/password/forgot` (`202`)
 */
export const emailStartBodySchema = detailsResponseSchema(emailStartResponseSchema);
export const emailChangeBodySchema = detailsResponseSchema(emailChangeResponseSchema);
export const emailDeviceBodySchema = detailsResponseSchema(emailDeviceResponseSchema);
/** `GET /auth/sessions` */
export const sessionListBodySchema = listResponseSchema(sessionResponseSchema);
/** `GET /auth/tokens` */
export const accessTokenListBodySchema = listResponseSchema(accessTokenResponseSchema);
/** `POST /auth/tokens` (`201`) */
export const createdAccessTokenBodySchema = detailsResponseSchema(createdAccessTokenResponseSchema);
/** `POST /auth/read-credentials` (`201`) */
export const createdReadCredentialBodySchema = detailsResponseSchema(
  createdReadCredentialResponseSchema
);
/** `GET /admin/users` */
export const userListBodySchema = listResponseSchema(userResponseSchema);
/** `GET`, `POST`, and `PATCH /auth/vault`, and `POST /auth/vault/rotate` */
export const vaultBodySchema = detailsResponseSchema(vaultResponseSchema);
/** The keys in one answer of `GET /auth/vault/retired`: after a full one, ask for the next. */
export const vaultRetiredPageSize = 100;

/** The query of `GET /auth/vault/retired`: `after` is the last epoch of a full answer. */
export const vaultRetiredQuerySchema = z.object({
  after: z.number().int().min(0).optional(),
}) satisfies z.ZodType<VaultRetiredQuery>;

/** `GET /auth/vault/retired` */
export const vaultRetiredListBodySchema = z.object({
  items: z.array(vaultRetiredKeyResponseSchema),
}) satisfies z.ZodType<ItemsResponse<VaultRetiredKeyResponse>>;
/** `GET /auth/vault/server` */
export const vaultServerBodySchema = detailsResponseSchema(vaultServerResponseSchema);
/** `POST /auth/vault/open` */
export const openVaultBodySchema = detailsResponseSchema(openVaultResponseSchema);
/** `POST /auth/vault/transfer/offer` */
export const vaultTransferOfferBodySchema = detailsResponseSchema(vaultTransferOfferSchema);
/** `POST /auth/vault/transfer/collect` */
export const vaultTransferBodySchema = detailsResponseSchema(vaultTransferResponseSchema);
/** `GET` and `PUT /auth/sharing` */
export const sharingBodySchema = detailsResponseSchema(sharingResponseSchema);
/** `POST /auth/sharing/changes` */
export const sharingChangedBodySchema = detailsResponseSchema(sharingChangedSchema);
/** `POST /auth/sharing/people` */
export const sharingPersonListBodySchema = listResponseSchema(sharingPersonSchema);
/** `GET /auth/sharing/groups` */
export const sharingPageBodySchema = detailsResponseSchema(sharingPageSchema);
/** `GET /auth/sharing/groups/{id}` */
export const sharingGroupBodySchema = detailsResponseSchema(sharingGroupSchema);
/** `GET /auth/vault/next` */
export const vaultNextBodySchema = detailsResponseSchema(
  z.object({ epoch: z.number().int().min(1) }) satisfies z.ZodType<VaultNextResponse>
);
/**
 * `POST /auth/opaque/login/finish` and `POST /auth/email/verify` (`202`, while a second step is
 * needed)
 */
export const mfaChallengeBodySchema = detailsResponseSchema(mfaChallengeResponseSchema);
/** `POST /auth/mfa/totp/begin` */
export const totpSetupBodySchema = detailsResponseSchema(totpSetupResponseSchema);
/** `POST /auth/mfa/recovery-codes` */
export const recoveryCodesBodySchema = detailsResponseSchema(recoveryCodesResponseSchema);
/** `POST /auth/mfa/webauthn/register/begin` */
export const webauthnCreationBodySchema = detailsResponseSchema(webauthnCreationOptionsSchema);
/** `POST /auth/mfa/webauthn/begin` and `POST /auth/mfa/step-up/webauthn/begin` */
export const webauthnRequestBodySchema = detailsResponseSchema(webauthnRequestOptionsSchema);
/** `POST /auth/mfa/webauthn/register/finish` while signed in (`201`) */
export const passkeyBodySchema = detailsResponseSchema(passkeyResponseSchema);
/** `GET /auth/mfa/webauthn` */
export const passkeyListBodySchema = listResponseSchema(passkeyResponseSchema);
/** `POST /auth/passkey/begin` */
export const passkeyBeginBodySchema = detailsResponseSchema(passkeyBeginResponseSchema);
/** `POST /auth/opaque/login/start` */
export const opaqueLoginStartBodySchema = detailsResponseSchema(opaqueLoginStartResponseSchema);
/** `POST /auth/opaque/register/start` and `POST /auth/opaque/rekey/start` */
export const opaqueRegisterStartBodySchema = detailsResponseSchema(
  opaqueRegisterStartResponseSchema
);
/** `POST /auth/opaque/password/start` */
export const opaquePasswordStartBodySchema = detailsResponseSchema(
  opaquePasswordStartResponseSchema
);
/** `POST /auth/opaque/enroll/start` */
export const opaqueEnrollStartBodySchema = detailsResponseSchema(opaqueEnrollStartResponseSchema);
/** `GET /admin/opaque/records` */
export const opaqueRecordsBodySchema = detailsResponseSchema(opaqueRecordsResponseSchema);
/**
 * `POST /admin/users/invite` (`201`), `POST /admin/users/{id}/enroll`, and
 * `POST /auth/password/reset`
 */
export const enrollmentBodySchema = detailsResponseSchema(enrollmentResponseSchema);
export const passwordSetBodySchema = detailsResponseSchema(passwordSetResponseSchema);

/** Sends JSON to the selected trusted RSAuth API and returns the decoded successful response.
 * The application supplies transport and maps non-success responses using the RSAuth error schema.
 */
export type RecoveryPost = (route: string, body: unknown) => Promise<unknown>;

/** The registration operations of a compatible OPAQUE client (for example Serenity OPAQUE 1.x). */
export interface PasswordEnrollmentClient {
  startRegistration(input: { password: string }): {
    clientRegistrationState: string;
    registrationRequest: string;
  };
  finishRegistration(input: {
    clientRegistrationState: string;
    registrationResponse: string;
    password: string;
  }): { registrationRecord: string };
}

/**
 * The result has the same form for every valid address, regardless of eligibility. Keep its
 * `request` for the code.
 */
export async function startPasswordRecovery(post: RecoveryPost, start: EmailStartRequest) {
  const request = emailStartRequestSchema.parse(start);
  return emailStartBodySchema.parse(await post(authRoutes.passwordForgot, request)).data;
}

/** Redeems a previously bound recovery code or a fragment token from a trusted landing page. */
export async function redeemPasswordRecovery(post: RecoveryPost, proof: PasswordResetRequest) {
  const request = passwordResetRequestSchema.parse(proof);
  return enrollmentBodySchema.parse(await post(authRoutes.passwordReset, request)).data;
}

/**
 * Registers a password locally using either a recovery or an administrator enrollment.
 * `minLength` is `passwordMinLength` of `GET /auth/setup`.
 */
export async function enrollPassword(
  post: RecoveryPost,
  client: PasswordEnrollmentClient,
  enrollment: string,
  password: string,
  minLength: number
) {
  newPasswordSchema(minLength).parse(password);
  const { clientRegistrationState, registrationRequest } = client.startRegistration({ password });
  const start = opaqueEnrollStartRequestSchema.parse({ enrollment, registrationRequest });
  const step = opaqueEnrollStartBodySchema.parse(
    await post(authRoutes.opaqueEnrollStart, start)
  ).data;
  const { registrationRecord } = client.finishRegistration({
    clientRegistrationState,
    registrationResponse: step.registrationResponse,
    password,
  });
  const finish = opaqueEnrollFinishRequestSchema.parse({
    registration: step.registration,
    registrationRecord,
  });
  return passwordSetBodySchema.parse(await post(authRoutes.opaqueEnrollFinish, finish)).data;
}
