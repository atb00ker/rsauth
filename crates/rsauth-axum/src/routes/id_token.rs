//! `/auth/{oidc,google,apple,okta,auth0}/*`: the routes of the sign-in methods that exchange an ID
//! token for a session. A method's routes are mounted only while it is enabled.
//!
//! The client signs the person in at the provider itself (the authorization code flow with PKCE, or
//! the provider's own SDK) and exchanges the ID token it got for an RSAuth session here; afterwards
//! it sends the session token as `Authorization: Bearer`, like a password session.

use axum::extract::State;
use axum::{Extension, Json};
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, OidcSessionRequest, OidcSetupRequest, SignInResponse,
    UserResponse,
};
use rsauth_core::{AuthMethod, AuthService};
use utoipa::openapi::RefOr;
use utoipa::openapi::path::Paths;
use utoipa_axum::router::{OpenApiRouter, UtoipaMethodRouter};
use utoipa_axum::routes;

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::{to_sign_in, to_user};
use crate::state::AuthState;

/// The words of one method in the API description of its routes.
struct Provider {
    method: AuthMethod,
    /// `{provider}`: its name after an article.
    name: &'static str,
    /// `{token}`: what it calls the ID token.
    token: &'static str,
    /// `{sign_in}`: what it calls signing in.
    sign_in: &'static str,
}

const PROVIDERS: &[Provider] = &[
    #[cfg(feature = "oidc")]
    Provider {
        method: AuthMethod::Oidc,
        name: "an OpenID Connect",
        token: "ID token",
        sign_in: "OpenID Connect sign-in",
    },
    #[cfg(feature = "google")]
    Provider {
        method: AuthMethod::Google,
        name: "a Google",
        token: "ID token",
        sign_in: "Google sign-in",
    },
    #[cfg(feature = "apple")]
    Provider {
        method: AuthMethod::Apple,
        name: "an Apple",
        token: "identity token",
        sign_in: "Sign in with Apple",
    },
    #[cfg(feature = "okta")]
    Provider {
        method: AuthMethod::Okta,
        name: "an Okta",
        token: "ID token",
        sign_in: "Okta sign-in",
    },
    #[cfg(feature = "auth0")]
    Provider {
        method: AuthMethod::Auth0,
        name: "an Auth0",
        token: "ID token",
        sign_in: "Auth0 sign-in",
    },
];

/// The public routes that exchange an ID token, of the enabled methods.
pub(crate) fn sessions(auth: &AuthService) -> OpenApiRouter<AuthState> {
    mount(auth, || routes!(session))
}

/// The first-run setup routes of the enabled methods.
pub(crate) fn setups(auth: &AuthService) -> OpenApiRouter<AuthState> {
    mount(auth, || routes!(setup))
}

/// `route` once for each enabled method.
fn mount(
    auth: &AuthService,
    route: fn() -> UtoipaMethodRouter<AuthState>,
) -> OpenApiRouter<AuthState> {
    PROVIDERS
        .iter()
        .filter(|provider| auth.id_token(provider.method).is_some())
        .fold(OpenApiRouter::default(), |router, provider| {
            router.routes(provider.fill(route()))
        })
}

impl Provider {
    /// `route` for this method: its handler is told the method, and its path and description get
    /// the method's words in place of the names in braces.
    fn fill(
        &self,
        (schemas, template, handler): UtoipaMethodRouter<AuthState>,
    ) -> UtoipaMethodRouter<AuthState> {
        let fill = |text: &str| {
            text.replace("{method}", self.method.as_str())
                .replace("{provider}", self.name)
                .replace("{token}", self.token)
                .replace("{sign_in}", self.sign_in)
        };
        let mut paths = Paths::new();
        for (path, mut item) in template.paths {
            if let Some(operation) = &mut item.post {
                operation.operation_id = operation.operation_id.as_deref().map(fill);
                operation.summary = operation.summary.as_deref().map(fill);
                for response in operation.responses.responses.values_mut() {
                    if let RefOr::T(response) = response {
                        response.description = fill(&response.description);
                    }
                }
            }
            paths.paths.insert(fill(&path), item);
        }
        (schemas, paths, handler.layer(Extension(self.method)))
    }
}

/// Exchanges {provider} {token} for a session. The first sign-in of someone without an account
/// creates one, which waits for approval unless the server creates active accounts.
#[utoipa::path(
    post,
    path = "/auth/{method}/session",
    operation_id = "rsauth_{method}_session",
    tag = "rsauth.auth",
    request_body = OidcSessionRequest,
    responses(
        (status = 200, description = "Signed in; `user.pending` tells whether the account waits for approval", body = DetailsResponse<SignInResponse>),
        (status = 400, description = "Missing or oversized {token} or nonce, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Invalid {token}, or a nonce that does not match (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
async fn session(
    State(state): State<AuthState>,
    Extension(method): Extension<AuthMethod>,
    Client(client): Client,
    JsonBody(body): JsonBody<OidcSessionRequest>,
) -> Result<Json<DetailsResponse<SignInResponse>>, HttpError> {
    let signed = state
        .id_token(method)?
        .sign_in(&body.id_token, &body.nonce, &client)
        .await?;
    Ok(Json(DetailsResponse {
        data: to_sign_in(&signed),
    }))
}

/// First-run setup with {sign_in}: with the setup token, while no active administrator
/// exists, the caller's account becomes an approved administrator.
#[utoipa::path(
    post,
    path = "/auth/{method}/setup",
    operation_id = "rsauth_{method}_setup",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OidcSetupRequest,
    responses(
        (status = 200, description = "The caller is the first administrator", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked session token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong setup token (`SETUP_REQUIRED`), setup already complete or not {provider} sign-in (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
async fn setup(
    State(state): State<AuthState>,
    Extension(method): Extension<AuthMethod>,
    user: AuthUser,
    JsonBody(body): JsonBody<OidcSetupRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state
        .id_token(method)?
        .setup(&user, Some(&body.setup_token))
        .await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}
