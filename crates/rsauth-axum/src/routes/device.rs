//! OAuth device authorization grant (RFC 8628). Browser consent is a guarded JSON POST.
//! The device uses form bodies, with no credentials in the URL or a redirect.

use axum::extract::State;
use axum::extract::rejection::FormRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use rsauth_contracts::{
    DeviceCancelRequest, DeviceCodeRequest, DeviceCodeResponse, DeviceDecisionRequest,
    DeviceErrorResponse, DeviceTokenRequest, DeviceTokenResponse, ErrorResponse,
};
use rsauth_core::DevicePoll;

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::to_user;
use crate::state::AuthState;

type Input<T> = Result<Form<T>, FormRejection>;

fn error(error: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(DeviceErrorResponse {
            error: error.to_owned(),
        }),
    )
        .into_response()
}

fn answer<T: serde::Serialize>(data: T) -> Response {
    ([("pragma", "no-cache")], Json(data)).into_response()
}

/// Start a five-minute authorization. The device displays the user code and verification URI.
#[utoipa::path(
    post, path = "/auth/device/code", operation_id = "rsauth_device_code", tag = "rsauth.auth",
    request_body(content = DeviceCodeRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Device and user codes", body = DeviceCodeResponse),
        (status = 400, description = "Invalid request or client", body = DeviceErrorResponse),
    )
)]
pub(crate) async fn issue(
    State(state): State<AuthState>,
    body: Input<DeviceCodeRequest>,
) -> Result<Response, HttpError> {
    let Ok(Form(body)) = body else {
        return Ok(error("invalid_request"));
    };
    let devices = state.devices()?;
    if devices.client_id() != body.client_id {
        return Ok(error("invalid_client"));
    }
    let grant = devices.issue(&body.client_id).await?;
    Ok(answer(DeviceCodeResponse {
        device_code: grant.device_code.expose().to_owned(),
        user_code: grant.user_code.expose().to_owned(),
        verification_uri: grant.verification_uri,
        expires_in: grant.expires_in,
        interval: grant.interval,
    }))
}

/// The browser submits the person's decision for the code they entered.
#[utoipa::path(
    post, path = "/auth/device/decision", operation_id = "rsauth_device_decision", tag = "rsauth.auth",
    security(("bearerAuth" = [])), request_body = DeviceDecisionRequest,
    responses(
        (status = 204, description = "Decision recorded"),
        (status = 400, description = "No such open request", body = ErrorResponse),
        (status = 401, description = "No valid token (`UNAUTHORIZED`), the sign-in is too old (`REAUTH_REQUIRED`), or a second factor is required (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "The account waits for approval (`ACCOUNT_PENDING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn decision(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<DeviceDecisionRequest>,
) -> Result<StatusCode, HttpError> {
    state.limiter().check(client.ip())?;
    state
        .devices()?
        .decide(&user, &body.user_code, body.approve, &client)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Exchange an approval once for a new, separately revocable RSAuth bearer session.
#[utoipa::path(
    post, path = "/auth/device/token", operation_id = "rsauth_device_token", tag = "rsauth.auth",
    request_body(content = DeviceTokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "RSAuth session", body = DeviceTokenResponse),
        (status = 400, description = "Wait, slow down, or stop", body = DeviceErrorResponse),
    )
)]
pub(crate) async fn poll(
    State(state): State<AuthState>,
    Client(client): Client,
    body: Input<DeviceTokenRequest>,
) -> Result<Response, HttpError> {
    let Ok(Form(body)) = body else {
        return Ok(error("invalid_request"));
    };
    if body.grant_type != "urn:ietf:params:oauth:grant-type:device_code" {
        return Ok(error("unsupported_grant_type"));
    }
    let devices = state.devices()?;
    if devices.client_id() != body.client_id {
        return Ok(error("invalid_client"));
    }
    Ok(
        match devices
            .poll(&body.client_id, &body.device_code, &client)
            .await?
        {
            DevicePoll::Pending => error("authorization_pending"),
            DevicePoll::SlowDown => error("slow_down"),
            DevicePoll::Denied => error("access_denied"),
            DevicePoll::Expired => error("expired_token"),
            DevicePoll::Approved(signed) => answer(DeviceTokenResponse {
                access_token: signed.token.expose().to_owned(),
                token_type: "Bearer".to_owned(),
                expires_in: signed
                    .session
                    .expires_at
                    .duration_since(signed.session.last_used_at)
                    .as_secs(),
                expires_at: signed.session.expires_at,
                user: to_user(&signed.user),
            }),
            _ => error("invalid_grant"),
        },
    )
}

/// Cancel a request without revealing its status.
#[utoipa::path(
    post, path = "/auth/device/cancel", operation_id = "rsauth_device_cancel", tag = "rsauth.auth",
    request_body(content = DeviceCancelRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 204, description = "Request canceled or no longer present"),
        (status = 400, description = "Invalid request or client", body = DeviceErrorResponse),
    )
)]
pub(crate) async fn cancel(
    State(state): State<AuthState>,
    body: Input<DeviceCancelRequest>,
) -> Result<Response, HttpError> {
    let Ok(Form(body)) = body else {
        return Ok(error("invalid_request"));
    };
    let devices = state.devices()?;
    if devices.client_id() != body.client_id {
        return Ok(error("invalid_client"));
    }
    devices.cancel(&body.client_id, &body.device_code).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
