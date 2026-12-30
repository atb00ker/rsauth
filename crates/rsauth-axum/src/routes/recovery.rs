//! `/auth/password/forgot` and `/auth/password/reset`: password recovery by email. Mounted only
//! while recovery is on (`password` and `email` enabled, `AUTH_PASSWORD_RECOVERY_URL` set).
//!
//! `forgot` answers `202` before anything that depends on the address runs, as
//! `/auth/email/start` does. The link in the mail opens a page of the application, which asks
//! for the new password, POSTs the token to `reset` for an enrollment, and registers the
//! password with OPAQUE (`/auth/opaque/enroll/start` and `/finish`); RSAuth serves no HTML and
//! never sees the password.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    DetailsResponse, EmailStartRequest, EmailStartResponse, EnrollmentResponse, ErrorResponse,
    PasswordResetRequest,
};
use rsauth_core::AuthError;

use crate::error::HttpError;
use crate::extract::{Client, JsonBody};
use crate::routes::email::spawn;
use crate::routes::outcome::to_enrollment;
use crate::state::AuthState;

/// Mails a password recovery code and link to the address, when it is the verified address of
/// an enabled account with a password. The answer is the same for every address, and whether
/// or not a mail was sent.
#[utoipa::path(
    post,
    path = "/auth/password/forgot",
    operation_id = "rsauth_password_forgot",
    tag = "rsauth.auth",
    request_body = EmailStartRequest,
    responses(
        (status = 202, description = "If the address belongs to an account with a password, a code and link are on their way", body = DetailsResponse<EmailStartResponse>),
        (status = 400, description = "Not a valid email address, or a malformed body (`VALIDATION_ERROR`), or the captcha answer is missing, wrong, expired, or used (`INVALID_CAPTCHA`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn forgot(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailStartRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<EmailStartResponse>>), HttpError> {
    let client = client.with_device(body.device);
    let delivery = state
        .recovery()?
        .forgot(&body.email, body.captcha.as_deref(), &client)
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(DetailsResponse {
            data: spawn(&state, delivery),
        }),
    ))
}

/// Redeems a recovery mail, `{ email, code, request }` with the code from the mail and the handle
/// of the start, or `{ token }` from the link, for an OPAQUE enrollment: every session of the account is signed out and its lockout is cleared.
/// The old password keeps working until the enrollment replaces it. Register the new password with `enrollment` at
/// `POST /auth/opaque/enroll/start` and `/finish`. Second factors stay, so the next sign-in
/// still asks for one.
#[utoipa::path(
    post,
    path = "/auth/password/reset",
    operation_id = "rsauth_password_reset",
    tag = "rsauth.auth",
    request_body = PasswordResetRequest,
    responses(
        (status = 200, description = "The account and its enrollment; every session is signed out, and the old password works until the enrollment replaces it", body = DetailsResponse<EnrollmentResponse>),
        (status = 400, description = "Neither or both forms, an invalid address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Wrong, expired, or used code or link, or an unknown `request` (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled or recovery would clear its last MFA factor (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failed attempts from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn reset(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<PasswordResetRequest>,
) -> Result<Json<DetailsResponse<EnrollmentResponse>>, HttpError> {
    let recovery = state.recovery()?;
    let missing = |field, message| HttpError::from(AuthError::validation(field, message));
    let enrollment = match body {
        PasswordResetRequest {
            email: None,
            code: None,
            request: None,
            token: Some(token),
        } => recovery.reset_token(&token, &client).await?,
        PasswordResetRequest {
            email: Some(email),
            code: Some(code),
            request: Some(request),
            token: None,
        } => {
            recovery
                .reset_code(&email, &code, &request, &client)
                .await?
        }
        PasswordResetRequest { token: Some(_), .. } => {
            return Err(missing(
                "token",
                "Send either the email address and code, or the token.",
            ));
        }
        PasswordResetRequest { email: None, .. } => {
            return Err(missing("email", "Email address is missing."));
        }
        PasswordResetRequest { code: None, .. } => {
            return Err(missing("code", "Code is missing."));
        }
        PasswordResetRequest { .. } => {
            return Err(missing("request", "The request handle is missing."));
        }
    };
    Ok(Json(DetailsResponse {
        data: to_enrollment(&enrollment),
    }))
}
