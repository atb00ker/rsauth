//! `/auth/email/*`: the routes of email sign-in. Mounted only while `email` is enabled.
//!
//! `start` answers `202` before anything that depends on the address runs: the delivery (account
//! lookup, challenge, mail) is spawned after the checks, so the answer and its timing are the
//! same for every address. The link in the mail opens a page of the application, which POSTs the
//! token to `verify` when the person presses its button; RSAuth serves no HTML.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use rsauth_contracts::{
    DetailsResponse, EmailCaptchaParameters, EmailCaptchaResponse, EmailChangeRequest,
    EmailChangeResponse, EmailConfirmRequest, EmailDeviceResponse, EmailSetupRequest,
    EmailStartRequest, EmailStartResponse, EmailVerifyRequest, ErrorResponse, MfaChallengeResponse,
    SignInResponse, UserResponse,
};
use rsauth_core::{AuthError, CaptchaChallenge, Delivery};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::to_user;
use crate::routes::outcome::to_outcome;
use crate::state::AuthState;

/// Runs a delivery after the answer, detached from the request. Its failures are logged by
/// `Delivery::send` (`rsauth.email.delivery-failed`).
pub(crate) fn spawn(state: &AuthState, delivery: Delivery) -> EmailStartResponse {
    let answer = EmailStartResponse {
        expires_in_secs: delivery.lifetime().as_secs().unsigned_abs(),
        request: delivery.request().expose().to_owned(),
    };
    state.detach(async move {
        let _ = delivery.send().await;
    });
    answer
}

/// A new captcha challenge for `POST /auth/email/start` and `POST /auth/password/forgot`, as the
/// ALTCHA widget reads it. Works for ten minutes. Mounted only while `AUTH_EMAIL_CAPTCHA` is on.
#[utoipa::path(
    get,
    path = "/auth/email/captcha",
    operation_id = "rsauth_email_captcha",
    tag = "rsauth.auth",
    responses(
        (status = 200, description = "The challenge, for the widget's `challenge` attribute", body = EmailCaptchaResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn captcha(
    State(state): State<AuthState>,
) -> Result<Json<EmailCaptchaResponse>, HttpError> {
    let challenge = state.email()?.captcha()?;
    let challenge = challenge.ok_or(AuthError::not_found("Captcha"))?;
    let CaptchaChallenge {
        parameters,
        signature,
    } = challenge;
    Ok(Json(EmailCaptchaResponse {
        parameters: EmailCaptchaParameters {
            algorithm: parameters.algorithm,
            cost: parameters.cost,
            expires_at: parameters.expires_at,
            key_length: parameters.key_length,
            key_prefix: parameters.key_prefix,
            nonce: parameters.nonce,
            salt: parameters.salt,
        },
        signature,
    }))
}

/// Mails a sign-in code and link to the address. The answer is the same whether or not the
/// address has an account, and whether or not a mail was sent.
#[utoipa::path(
    post,
    path = "/auth/email/start",
    operation_id = "rsauth_email_start",
    tag = "rsauth.auth",
    request_body = EmailStartRequest,
    responses(
        (status = 202, description = "If the address may sign in, a code and link are on their way", body = DetailsResponse<EmailStartResponse>),
        (status = 400, description = "Not a valid email address, or a malformed body (`VALIDATION_ERROR`), or the captcha answer is missing, wrong, expired, or used (`INVALID_CAPTCHA`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn start(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailStartRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<EmailStartResponse>>), HttpError> {
    let client = client.with_device(body.device);
    let delivery = state
        .email()?
        .start(&body.email, body.captcha.as_deref(), &client)
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(DetailsResponse {
            data: spawn(&state, delivery),
        }),
    ))
}

/// Redeems a mailed challenge for a session: `{ email, code, request }` with the code from the
/// mail and the handle of the start, or `{ token }` from the link. The first sign-in of an address without an account creates one when the
/// server allows it.
#[utoipa::path(
    post,
    path = "/auth/email/verify",
    operation_id = "rsauth_email_verify",
    tag = "rsauth.auth",
    request_body = EmailVerifyRequest,
    responses(
        (status = 200, description = "Signed in; `user.pending` tells whether the account waits for approval", body = DetailsResponse<SignInResponse>),
        (status = 202, description = "Correct code or link; a second step follows (`mfa_required` or `mfa_enrollment_required`)", body = DetailsResponse<MfaChallengeResponse>),
        (status = 400, description = "Neither or both forms, an invalid address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Wrong, expired, or used code or link, or an unknown `request` (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`), or the address has no account and sign-ups are off (`REGISTRATION_CLOSED`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failed attempts from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn verify(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailVerifyRequest>,
) -> Result<Response, HttpError> {
    let email = state.email()?;
    let outcome = match body {
        EmailVerifyRequest {
            email: None,
            code: None,
            request: None,
            token: Some(token),
        } => email.redeem_token(&token, &client).await?,
        EmailVerifyRequest {
            email: Some(address),
            code: Some(code),
            request: Some(request),
            token: None,
        } => {
            email
                .redeem_code(&address, &code, &request, &client)
                .await?
        }
        EmailVerifyRequest { token: Some(_), .. } => {
            return Err(AuthError::validation(
                "token",
                "Send either the email address and code, or the token.",
            )
            .into());
        }
        EmailVerifyRequest { email: None, .. } => {
            return Err(AuthError::validation("email", "Email address is missing.").into());
        }
        EmailVerifyRequest { code: None, .. } => {
            return Err(AuthError::validation("code", "Code is missing.").into());
        }
        EmailVerifyRequest { .. } => {
            return Err(AuthError::validation("request", "The request handle is missing.").into());
        }
    };
    Ok(to_outcome(outcome)?)
}

/// Makes the caller's device a known one for their verified address: a token to keep on the
/// device and to send as `device` with later requests for mails to that address, which then count
/// against an allowance of the device's own. It gives nothing else.
#[utoipa::path(
    post,
    path = "/auth/email/device",
    operation_id = "rsauth_email_device",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The token, which works for 90 days", body = DetailsResponse<EmailDeviceResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "The account has no verified address (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn device(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<EmailDeviceResponse>>, HttpError> {
    let known = state.email()?.remember_device(&user).await?;
    Ok(Json(DetailsResponse {
        data: EmailDeviceResponse {
            device: known.token.expose().to_owned(),
            expires_at: known.expires_at,
        },
    }))
}

/// Mails a code to a new address of the caller, to confirm it with `POST /auth/email/confirm`.
/// Needs the password confirmed in this session (`POST /auth/opaque/confirm`), or for an account
/// without one a recent sign-in, both within `AUTH_RECENT_SIGNIN_MINUTES`, and is
/// limited per client IP, per mailbox, and per account.
#[utoipa::path(
    post,
    path = "/auth/email/change",
    operation_id = "rsauth_email_change",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = EmailChangeRequest,
    responses(
        (status = 202, description = "A code is on its way to the address", body = DetailsResponse<EmailChangeResponse>),
        (status = 400, description = "Not a valid email address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), no password confirmed (or, without one, sign-in) within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED`): confirm or sign in again, or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "The account waits for approval (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn change(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailChangeRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<EmailChangeResponse>>), HttpError> {
    let delivery = state.email()?.change(&user, &body.email, &client).await?;
    let EmailStartResponse {
        expires_in_secs, ..
    } = spawn(&state, delivery);
    Ok((
        StatusCode::ACCEPTED,
        Json(DetailsResponse {
            data: EmailChangeResponse { expires_in_secs },
        }),
    ))
}

/// Confirms the caller's new address with the mailed code: it becomes the account's verified
/// email, which email sign-in accepts.
#[utoipa::path(
    post,
    path = "/auth/email/confirm",
    operation_id = "rsauth_email_confirm",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = EmailConfirmRequest,
    responses(
        (status = 200, description = "The address is verified", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing session (`UNAUTHORIZED`), or a wrong, expired, or used code (`INVALID_CODE`)", body = ErrorResponse),
        (status = 409, description = "Another account verified this address (`EMAIL_TAKEN`)", body = ErrorResponse),
        (status = 429, description = "Too many failed attempts from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn confirm(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailConfirmRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state.email()?.confirm(&user, &body.code, &client).await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}

/// Removes the caller's own email address: it no longer signs in or recovers the account, the
/// other sessions end, and it gets a notice. Needs what a change of the address needs.
#[utoipa::path(
    delete,
    path = "/auth/email",
    operation_id = "rsauth_email_remove",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The account without the address", body = DetailsResponse<UserResponse>),
        (status = 401, description = "Missing session (`UNAUTHORIZED`), no password confirmed (or, without one, sign-in) within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED`), or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "The account waits for approval (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 422, description = "No enabled method would sign in to the account any more; the message says what the person can do first (`LAST_SIGN_IN`)", body = ErrorResponse),
    )
)]
pub(crate) async fn remove(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state.email()?.remove(&user).await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}

/// First-run setup with email sign-in: with the setup token, while no active administrator
/// exists, the caller's account becomes an approved administrator.
#[utoipa::path(
    post,
    path = "/auth/email/setup",
    operation_id = "rsauth_email_setup",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = EmailSetupRequest,
    responses(
        (status = 200, description = "The caller is the first administrator", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked session token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong setup token (`SETUP_REQUIRED`), setup already complete or not an email sign-in (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<EmailSetupRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state.email()?.setup(&user, Some(&body.setup_token)).await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}
