//! `/auth/forward/*`: the routes of forward-auth sign-in (ADR-021). Mounted only while `forward`
//! is enabled.
//!
//! A reverse proxy in front of the application signs the person in and names them in a header.
//! The web client posts here through that proxy; RSAuth reads the identity headers only on this
//! route and only from a peer in `AUTH_FORWARD_PROXIES`, and answers with a session token that
//! the client then sends as `Authorization: Bearer`, like a password session.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderValue;
use axum::http::request::Parts;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, ForwardSetupRequest, SignInResponse, UserResponse,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::{to_sign_in, to_user};
use crate::state::AuthState;

/// Exchanges the user the trusted reverse proxy asserts for a session. The request must reach
/// the server straight from a proxy in `AUTH_FORWARD_PROXIES`, which replaces every incoming
/// identity header. The first sign-in of someone without an account creates one, which waits for
/// approval unless the server creates active accounts.
#[utoipa::path(
    post,
    path = "/auth/forward/session",
    operation_id = "rsauth_forward_session",
    tag = "rsauth.auth",
    responses(
        (status = 200, description = "Signed in; `user.pending` tells whether the account waits for approval", body = DetailsResponse<SignInResponse>),
        (status = 401, description = "Not from a trusted proxy, or a missing or ambiguous identity header (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn session(
    State(state): State<AuthState>,
    Client(client): Client,
    parts: Parts,
) -> Result<Json<DetailsResponse<SignInResponse>>, HttpError> {
    let forward = state.forward()?;
    let config = forward.config();
    let values = |name: &str| -> Vec<&[u8]> {
        parts
            .headers
            .get_all(name)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect()
    };
    let users = values(config.user_header());
    let names = values(config.name_header());
    // The connection's own peer: never an address read from `X-Forwarded-For`.
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());
    let signed = forward.sign_in(peer, &users, &names, &client).await?;
    Ok(Json(DetailsResponse {
        data: to_sign_in(&signed),
    }))
}

/// First-run setup with forward auth: with the setup token, while no active administrator
/// exists, the caller's account becomes an approved administrator.
#[utoipa::path(
    post,
    path = "/auth/forward/setup",
    operation_id = "rsauth_forward_setup",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = ForwardSetupRequest,
    responses(
        (status = 200, description = "The caller is the first administrator", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked session token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong setup token (`SETUP_REQUIRED`), setup already complete or not a forward-auth sign-in (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<ForwardSetupRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state
        .forward()?
        .setup(&user, Some(&body.setup_token))
        .await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}
