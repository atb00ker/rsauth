//! The headers every answer of the auth routes carries (`rsauth_core::RESPONSE_HEADERS`).

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use rsauth_core::RESPONSE_HEADERS;

/// Middleware that adds [`RESPONSE_HEADERS`] to every response behind it, errors included,
/// keeping a value a handler set itself. The auth router applies it already.
pub async fn response_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in RESPONSE_HEADERS {
        headers
            .entry(HeaderName::from_static(name))
            .or_insert(HeaderValue::from_static(value));
    }
    response
}
