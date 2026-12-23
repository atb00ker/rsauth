//! `/auth/auth0/*`: the routes of Auth0 sign-in. Mounted only while `auth0` is enabled.
//!
//! The client signs the person in with Auth0 itself (the authorization code flow with PKCE, for
//! example with Auth0's own SDK) and exchanges the ID token it got for an RSAuth session here;
//! afterwards it sends the session token as `Authorization: Bearer`, like a password session.

use axum::Json;
use axum::extract::State;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, OidcSessionRequest, OidcSetupRequest, SignInResponse,
    UserResponse,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::{to_sign_in, to_user};
use crate::state::AuthState;

/// Exchanges an Auth0 ID token for a session. The first sign-in of someone without an account
/// creates one, which waits for approval unless the server creates active accounts.
#[utoipa::path(
    post,
    path = "/auth/auth0/session",
    operation_id = "rsauth_auth0_session",
    tag = "rsauth.auth",
    request_body = OidcSessionRequest,
    responses(
        (status = 200, description = "Signed in; `user.pending` tells whether the account waits for approval", body = DetailsResponse<SignInResponse>),
        (status = 400, description = "Missing or oversized ID token or nonce, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Invalid ID token, or a nonce that does not match (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn session(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<OidcSessionRequest>,
) -> Result<Json<DetailsResponse<SignInResponse>>, HttpError> {
    let signed = state
        .auth0()?
        .sign_in(&body.id_token, &body.nonce, &client)
        .await?;
    Ok(Json(DetailsResponse {
        data: to_sign_in(&signed),
    }))
}

/// First-run setup with Auth0 sign-in: with the setup token, while no active administrator
/// exists, the caller's account becomes an approved administrator.
#[utoipa::path(
    post,
    path = "/auth/auth0/setup",
    operation_id = "rsauth_auth0_setup",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OidcSetupRequest,
    responses(
        (status = 200, description = "The caller is the first administrator", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked session token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong setup token (`SETUP_REQUIRED`), setup already complete or not an Auth0 sign-in (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<OidcSetupRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state.auth0()?.setup(&user, Some(&body.setup_token)).await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}
