//! `/auth/tokens` routes: the caller's personal access tokens for service clients (ADR-022).
//! Mounted while `AUTH_ACCESS_TOKENS` is on, behind the session guard, so only a signed-in
//! session manages them.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    AccessTokenResponse, AccessTokenScope, CreateAccessTokenRequest, CreatedAccessTokenResponse,
    DetailsResponse, ErrorResponse, ListResponse,
};
use rsauth_core::{AccessToken, AccessTokenId, AuthResult, NewAccessToken, Scope};

use crate::error::HttpError;
use crate::extract::{AuthUser, IdPath, JsonBody};
use crate::state::AuthState;

/// The caller's personal access tokens that have not expired, newest first.
#[utoipa::path(
    get,
    path = "/auth/tokens",
    operation_id = "rsauth_list_access_tokens",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Active tokens, without the tokens themselves", body = ListResponse<AccessTokenResponse>),
        (status = 401, description = "Missing, expired, or revoked session (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<ListResponse<AccessTokenResponse>>, HttpError> {
    let tokens = state.access_tokens()?.list(&user).await?;
    let items: Vec<AccessTokenResponse> = tokens.iter().map(to_response).collect();
    Ok(Json(ListResponse {
        total: items.len() as u64,
        items,
    }))
}

/// Creates a personal access token. The answer holds the token once; store it in the client.
/// Needs a recent sign-in.
#[utoipa::path(
    post,
    path = "/auth/tokens",
    operation_id = "rsauth_create_access_token",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = CreateAccessTokenRequest,
    responses(
        (status = 201, description = "Token created; `token` is shown only now", body = DetailsResponse<CreatedAccessTokenResponse>),
        (status = 400, description = "A bad name, no scope, an expiry out of range, too many tokens, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing session (`UNAUTHORIZED`), or the sign-in is too old (`REAUTH_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "A step-up is needed (`STEP_UP_REQUIRED`), or the account waits for approval (`ACCOUNT_PENDING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn create(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<CreateAccessTokenRequest>,
) -> Result<
    (
        StatusCode,
        Json<DetailsResponse<CreatedAccessTokenResponse>>,
    ),
    HttpError,
> {
    let scopes = body
        .scopes
        .iter()
        .map(|scope| to_scope(*scope))
        .collect::<AuthResult<Vec<_>>>()?;
    let created = state
        .access_tokens()?
        .create(
            &user,
            NewAccessToken::new(body.name, scopes, body.expires_in_days),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(DetailsResponse {
            data: CreatedAccessTokenResponse {
                token: created.token.expose().to_owned(),
                access_token: to_response(&created.access_token),
            },
        }),
    ))
}

/// Revokes one of the caller's personal access tokens.
#[utoipa::path(
    delete,
    path = "/auth/tokens/{id}",
    operation_id = "rsauth_revoke_access_token",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "Access token id")),
    responses(
        (status = 204, description = "Token revoked"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked session (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such token of the caller (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state
        .access_tokens()?
        .revoke(&user, AccessTokenId::from(id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn to_scope(scope: AccessTokenScope) -> AuthResult<Scope> {
    scope.as_str().parse()
}

/// The wire scopes; a scope the contracts do not know yet is left out.
fn to_response(token: &AccessToken) -> AccessTokenResponse {
    AccessTokenResponse {
        id: token.id.as_uuid(),
        name: token.name.clone(),
        scopes: token
            .scopes
            .iter()
            .filter_map(|scope| AccessTokenScope::parse(scope.as_str()))
            .collect(),
        created_at: token.created_at,
        expires_at: token.expires_at,
        last_used_at: token.last_used_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scope_has_a_wire_value() {
        for scope in Scope::ALL {
            let wire = AccessTokenScope::parse(scope.as_str()).expect("known");
            assert_eq!(to_scope(wire).expect("core scope"), scope);
        }
        assert!(matches!(
            to_scope(AccessTokenScope::Write),
            Ok(Scope::Write)
        ));
    }
}
