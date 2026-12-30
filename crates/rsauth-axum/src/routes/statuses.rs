//! The statuses that routes share, described where the layer that sends them is applied, so that
//! a route cannot get one without the other.

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use utoipa::ToSchema;
use utoipa::openapi::path::Operation;
use utoipa::openapi::{Content, Ref, RefOr, ResponseBuilder};
use utoipa_axum::router::OpenApiRouter;

use rsauth_contracts::ErrorResponse;

use crate::error::HttpError;
use crate::guard::Guard;
use crate::ip::client_info;
use crate::state::AuthState;

/// The most bytes of a body from somebody who has not signed in. The largest are the certificates
/// of a security key and a provider's token, which stay below 20 KB.
const PUBLIC_BODY: usize = 64 * 1024;

/// `routes` that a stranger may call: under the request rate limit per client IP, with small
/// bodies.
pub(crate) fn limited(
    routes: OpenApiRouter<AuthState>,
    state: &AuthState,
) -> OpenApiRouter<AuthState> {
    if is_empty(&routes) {
        return routes;
    }
    let mut routes = routes
        .route_layer(DefaultBodyLimit::max(PUBLIC_BODY))
        .route_layer(middleware::from_fn_with_state(state.clone(), limit));
    for operation in operations(&mut routes) {
        describe(
            operation,
            "429",
            "RATE_LIMITED",
            "Too many requests from this client",
        );
    }
    routes
}

/// `routes` behind `guard`, which admits approved accounts only.
pub(crate) fn approved(routes: OpenApiRouter<AuthState>, guard: Guard) -> OpenApiRouter<AuthState> {
    if is_empty(&routes) {
        return routes;
    }
    let mut routes = routes.route_layer(guard);
    for operation in operations(&mut routes) {
        describe(
            operation,
            "403",
            "ACCOUNT_PENDING",
            "The account waits for approval",
        );
    }
    routes
}

/// Describes what reading a body answers: `408`, and for a JSON body `413` and `415`.
pub(crate) fn describe_bodies(routes: &mut OpenApiRouter<AuthState>) {
    for operation in operations(routes) {
        let Some(RefOr::T(body)) = &operation.request_body else {
            continue;
        };
        let json = body.content.contains_key("application/json");
        describe(
            operation,
            "408",
            "REQUEST_TIMEOUT",
            "The body did not arrive in time",
        );
        if !json {
            continue;
        }
        describe(
            operation,
            "413",
            "PAYLOAD_TOO_LARGE",
            "The body is too large",
        );
        describe(
            operation,
            "415",
            "UNSUPPORTED_MEDIA_TYPE",
            "The body is not JSON",
        );
    }
}

/// A route layer needs a route to apply to.
fn is_empty(routes: &OpenApiRouter<AuthState>) -> bool {
    routes.get_openapi().paths.paths.is_empty()
}

fn operations(routes: &mut OpenApiRouter<AuthState>) -> impl Iterator<Item = &mut Operation> {
    routes
        .get_openapi_mut()
        .paths
        .paths
        .values_mut()
        .flat_map(|item| {
            [
                &mut item.get,
                &mut item.post,
                &mut item.put,
                &mut item.patch,
                &mut item.delete,
            ]
        })
        .flatten()
}

/// Adds `meaning` with `code` to what `operation` says about `status`, unless it names the code.
fn describe(operation: &mut Operation, status: &str, code: &str, meaning: &str) {
    let code = format!("`{code}`");
    match operation.responses.responses.get_mut(status) {
        Some(RefOr::T(response)) if !response.description.contains(&code) => {
            response.description = format!("{}. Or: {meaning} ({code})", response.description);
        }
        Some(_) => {}
        None => {
            let body = Content::new(Some(Ref::from_schema_name(ErrorResponse::name())));
            let response = ResponseBuilder::new()
                .description(format!("{meaning} ({code})"))
                .content("application/json", body)
                .build();
            operation
                .responses
                .responses
                .insert(status.to_owned(), response.into());
        }
    }
}

/// Request rate limit of the public routes, per client IP.
async fn limit(State(state): State<AuthState>, request: Request, next: Next) -> Response {
    let client = client_info(request.extensions(), request.headers(), state.proxies());
    match state.limiter().check(client.ip()) {
        Ok(()) => next.run(request).await,
        Err(error) => HttpError::from(error).into_response(),
    }
}
