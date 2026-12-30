//! Signed-in relay endpoints for a vault with end-to-end encryption transfer.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    ApproveVaultTransferRequest, DetailsResponse, ErrorResponse, SharingPublicKey,
    VaultTransferOffer, VaultTransferRequest, VaultTransferResponse,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, JsonBody};
use crate::state::AuthState;
use rsauth_core::{PublicKeyInput, VaultTransferOfferInput};

/// Starts a transfer from the initiating device's signed-in session.
#[utoipa::path(
    post,
    path = "/auth/vault/transfer",
    operation_id = "rsauth_vault_transfer_begin",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = VaultTransferOffer,
    responses(
        (status = 204, description = "Public offer accepted"),
        (status = 400, description = "Invalid offer", body = ErrorResponse),
        (status = 401, description = "Sign-in or session assurance required", body = ErrorResponse),
        (status = 403, description = "Transfer is off (`METHOD_DISABLED`) or the account is pending (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 404, description = "Vault unavailable", body = ErrorResponse),
        (status = 409, description = "Vault or transfer changed (`VAULT_CONFLICT`), or another session has a transfer open (`VAULT_TRANSFER_PENDING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn begin(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<VaultTransferOffer>,
) -> Result<StatusCode, HttpError> {
    let offer = rsauth_core::VaultTransferOffer::parse(VaultTransferOfferInput {
        request_id: body.request_id,
        public_key: PublicKeyInput {
            scheme: body.recipient_public.scheme,
            encryption: body.recipient_public.encryption,
            signing: body.recipient_public.signing,
            vouch: None,
        },
        account: body.account,
        origin: body.origin,
        kid: body.kid,
        epoch: body.epoch,
        expires_at: body.expires_at,
    })?;
    state.vault().begin_transfer(&user, &offer).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reads a public offer from a different session of the same account.
#[utoipa::path(
    post,
    path = "/auth/vault/transfer/offer",
    operation_id = "rsauth_vault_transfer_offer",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = VaultTransferRequest,
    responses(
        (status = 200, description = "Public transfer offer", body = DetailsResponse<VaultTransferOffer>),
        (status = 400, description = "Invalid request ID", body = ErrorResponse),
        (status = 401, description = "Sign-in or session assurance required", body = ErrorResponse),
        (status = 403, description = "Transfer is off (`METHOD_DISABLED`) or the account is pending (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 404, description = "Offer unavailable", body = ErrorResponse),
        (status = 409, description = "Vault or transfer changed", body = ErrorResponse),
    )
)]
pub(crate) async fn offer(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<VaultTransferRequest>,
) -> Result<Json<DetailsResponse<VaultTransferOffer>>, HttpError> {
    let offer = state
        .vault()
        .transfer_offer(&user, &body.request_id)
        .await?;
    Ok(Json(DetailsResponse {
        data: VaultTransferOffer {
            request_id: offer.request_id.to_string(),
            recipient_public: SharingPublicKey {
                scheme: offer.recipient_public.scheme,
                encryption: offer.recipient_public.encryption.as_str().to_owned(),
                signing: offer.recipient_public.signing.as_str().to_owned(),
                vouch: None,
            },
            account: offer.account.to_string(),
            origin: offer.origin,
            kid: offer.status.kid.as_str().to_owned(),
            epoch: offer.status.epoch,
            expires_at: offer.expires_at.as_second(),
        },
    }))
}

/// Approves a transfer with a vault proof and a sealed reply.
#[utoipa::path(
    post,
    path = "/auth/vault/transfer/approve",
    operation_id = "rsauth_vault_transfer_approve",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = ApproveVaultTransferRequest,
    responses(
        (status = 204, description = "Sealed reply accepted"),
        (status = 400, description = "Invalid approval", body = ErrorResponse),
        (status = 401, description = "Sign-in or recent confirmation required", body = ErrorResponse),
        (status = 403, description = "A wrong vault proof (`PROOF_INVALID`), transfer is off (`METHOD_DISABLED`), or the account is pending (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 404, description = "Offer unavailable", body = ErrorResponse),
        (status = 409, description = "Vault or transfer changed", body = ErrorResponse),
    )
)]
pub(crate) async fn approve(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<ApproveVaultTransferRequest>,
) -> Result<StatusCode, HttpError> {
    state
        .vault()
        .approve_transfer(&user, &body.request_id, &body.proof, &body.sealed)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Collects the sealed reply once from the initiating session.
#[utoipa::path(
    post,
    path = "/auth/vault/transfer/collect",
    operation_id = "rsauth_vault_transfer_collect",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = VaultTransferRequest,
    responses(
        (status = 200, description = "Sealed reply, or null while awaiting approval", body = DetailsResponse<VaultTransferResponse>),
        (status = 400, description = "Invalid request ID", body = ErrorResponse),
        (status = 401, description = "Sign-in or session assurance required", body = ErrorResponse),
        (status = 403, description = "Transfer is off (`METHOD_DISABLED`) or the account is pending (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 404, description = "Reply unavailable", body = ErrorResponse),
        (status = 409, description = "Vault or transfer changed", body = ErrorResponse),
        (status = 429, description = "Polling too quickly", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn collect(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<VaultTransferRequest>,
) -> Result<Json<DetailsResponse<VaultTransferResponse>>, HttpError> {
    let sealed = state
        .vault()
        .collect_transfer(&user, &body.request_id)
        .await?;
    Ok(Json(DetailsResponse {
        data: VaultTransferResponse { sealed },
    }))
}
