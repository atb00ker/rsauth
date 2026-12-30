//! The guard layer: reads `Authorization: Bearer`, calls `AuthService::identify` (which sends the
//! token to the one enabled sign-in method that issues its kind), and inserts `AuthUser` into the
//! request extensions, or answers `401` with the error body.

use std::convert::Infallible;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::RequestExt;
use axum::body::{Body, HttpBody};
use axum::extract::Request;
use axum::http::header::AUTHORIZATION;
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, LengthLimitError};
use rsauth_core::{AuthError, AuthResult, AuthService, HeldBody, Role, Scope, bearer};
use tower::{Layer, Service};

use crate::arrival::in_time;
use crate::error::HttpError;
use crate::extract::{AuthUser, Guarded, unread};
use crate::ip::client_info;
use crate::request_id::{request_id, within};

/// A `tower` layer that admits requests with a valid bearer token.
///
/// ```ignore
/// let widgets = OpenApiRouter::new()
///     .routes(routes!(list_widgets, create_widget))
///     .layer(auth.guard());                                 // any signed-in user
/// let reports = OpenApiRouter::new()
///     .routes(routes!(reports))
///     .layer(auth.guard().require(Role::Manager));          // managers and administrators
/// let feed = OpenApiRouter::new()
///     .routes(routes!(feed))
///     .layer(auth.guard().optional());                      // anyone; `OptionalAuthUser` tells
/// let mcp = OpenApiRouter::new()
///     .routes(routes!(list_widgets_for_clients))
///     .layer(auth.guard().scope(Scope::Read));              // access tokens with `read` only
/// ```
///
/// - Without a valid token the guard answers `401` (`UNAUTHORIZED`), and with a role below
///   [`Guard::require`] it answers `403` (`FORBIDDEN`), both with the shared error body.
/// - A pending account (from registration or a first sign-in with any method, and not
///   approved yet) gets `403` (`ACCOUNT_PENDING`), unless the guard [`Guard::admit_pending`]: mount the
///   application's own registration or "waiting for approval" routes behind such a guard.
/// - The session and user are loaded on every request, so a disabled user or a revoked session
///   loses access at once. A request an outer guard already verified is not verified again.
/// - Sessions and personal access tokens (ADR-022) never share a route: a guard without
///   [`Guard::scope`] refuses access tokens, and one with it admits only access tokens that
///   hold the scope (`401` for a session or any other credential, `403` for a token without
///   the scope).
/// - A request with a body is checked twice: from its headers, so a stranger's body is never
///   read, and again once the whole body has arrived, so a caller who held it back and lost
///   access meanwhile is refused. The guard buffers the body for this, up to the route's
///   `DefaultBodyLimit` (2 MB unless a layer outside the guard sets another), and answers `408`
///   when it has not arrived within 60 seconds. The bodies of one account hold at most
///   `MAX_HELD_BYTES` together, the next one gets `429` (`RATE_LIMITED`). [`Guard::stream`] leaves
///   the body to the handler.
/// - Handlers read the caller with the [`AuthUser`] or `OptionalAuthUser` extractor, and their
///   [`HttpError`] responses echo the `X-Request-Id` header as `requestId`.
#[derive(Clone)]
pub struct Guard {
    auth: Arc<AuthService>,
    optional: bool,
    pending: bool,
    minimum: Role,
    scope: Option<Scope>,
    stream: bool,
}

impl Guard {
    /// Admits every signed-in user whose account is approved.
    pub fn new(auth: Arc<AuthService>) -> Self {
        Self {
            auth,
            optional: false,
            pending: false,
            minimum: Role::User,
            scope: None,
            stream: false,
        }
    }

    /// Also admits anonymous requests: a missing or invalid token, or one of a disabled account,
    /// passes without a user (other failures, such as a database error, still answer with an
    /// error), and so does a pending account unless [`Guard::admit_pending`] lets it in as a
    /// user. A signed-in user must still
    /// have the role from [`Guard::require`].
    #[must_use]
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    /// Also admits pending accounts (`AuthUser::pending` tells), for the routes where the
    /// application decides what a new person may do: a notice that the account waits for
    /// approval, a form for more details, or its own approval step (`AuthService::approve`).
    #[must_use]
    pub fn admit_pending(mut self) -> Self {
        self.pending = true;
        self
    }

    /// Admits only users with `minimum` or a higher role; others get `403`.
    #[must_use]
    pub fn require(mut self, minimum: Role) -> Self {
        self.minimum = minimum;
        self
    }

    /// Makes this a route for service clients: admits only personal access tokens that hold
    /// `scope` (`AUTH_ACCESS_TOKENS`), never a session. The application still decides which of
    /// the account's projects or records the token may reach; `AuthUser::access` names the
    /// token and its scopes.
    #[must_use]
    pub fn scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Hands the body to the handler as it arrives, for routes that stream it (large uploads).
    /// The caller is then checked from the headers only: the handler sets its own deadline and,
    /// once it has read the body, checks the token again (`AuthService::identify`, or
    /// `AccessTokenService::verify` behind [`Guard::scope`]) before it changes anything.
    #[must_use]
    pub fn stream(mut self) -> Self {
        self.stream = true;
        self
    }

    /// The caller of a request, `None` for an anonymous request the guard lets through.
    /// `verified` is the caller an outer guard found already.
    async fn check(
        &self,
        verified: Option<AuthUser>,
        headers: &HeaderMap,
        extensions: &Extensions,
    ) -> AuthResult<Option<AuthUser>> {
        let user = match verified {
            Some(user) => Some(user),
            None => self.verify(headers).await?,
        };
        let user = match user {
            Some(user) if user.pending && !self.pending => {
                if self.optional {
                    return Ok(None);
                }
                return Err(AuthError::AccountPending);
            }
            other => other,
        };
        if let Some(user) = &user {
            match self.scope {
                Some(scope) => user.require_scope(scope)?,
                None if user.access.is_some() => return Err(AuthError::Unauthorized),
                None => {}
            }
            if !user.has_role(self.minimum) {
                let proxies = self.auth.config().trusted_proxies();
                let client = client_info(extensions, headers, proxies);
                user.check_role(self.minimum, client.ip())?;
            }
        }
        Ok(user)
    }

    /// [`Guard::check`] on the headers, then, for a caller with a body still to come, the body
    /// and the check once more: access may have ended while the body was on its way.
    /// The body counts against what the account may hold until the request is done.
    async fn admit(
        &self,
        request: &mut Request,
    ) -> Result<(Option<AuthUser>, Option<HeldBody>), HttpError> {
        let outer = request.extensions().get::<AuthUser>().cloned();
        if outer.is_some() && request.extensions().get::<Guarded>().is_none() {
            // The application's own middleware inserted this caller: no guard, this one or one
            // further in, has a token to check again.
            request.extensions_mut().insert(Received);
        }
        let user = self
            .check(outer, request.headers(), request.extensions())
            .await?;
        let caller = match user {
            Some(caller)
                if !self.stream
                    && request.extensions().get::<Received>().is_none()
                    && !request.body().is_end_stream() =>
            {
                caller
            }
            user => return Ok((user, None)),
        };
        let mut held = self.auth.hold_body(caller.user_id);
        in_time(receive(request, &mut held)).await??;
        request.extensions_mut().insert(Received);
        let user = self
            .check(None, request.headers(), request.extensions())
            .await?;
        Ok((user, Some(held)))
    }

    async fn verify(&self, headers: &HeaderMap) -> AuthResult<Option<AuthUser>> {
        let Some(token) = token(headers) else {
            return if self.optional {
                Ok(None)
            } else {
                Err(AuthError::Unauthorized)
            };
        };
        let verified = match self.scope {
            Some(scope) => match self.auth.access_tokens() {
                Some(tokens) => tokens.verify(token, scope).await,
                None => Err(AuthError::Unauthorized),
            },
            None => self.auth.identify(token).await,
        };
        match verified {
            Ok(principal) => Ok(Some(AuthUser::new(principal))),
            // An invalid token, or the token of a disabled account (Microsoft sign-in).
            Err(AuthError::Unauthorized | AuthError::Forbidden { .. }) if self.optional => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl fmt::Debug for Guard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Guard")
            .field("optional", &self.optional)
            .field("pending", &self.pending)
            .field("minimum", &self.minimum)
            .field("scope", &self.scope)
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

impl<S> Layer<S> for Guard {
    type Service = GuardService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GuardService {
            inner,
            guard: self.clone(),
        }
    }
}

/// The service [`Guard`] wraps around a route.
#[derive(Clone, Debug)]
pub struct GuardService<S> {
    inner: S,
    guard: Guard,
}

impl<S> Service<Request> for GuardService<S>
where
    S: Service<Request, Error = Infallible> + Clone + Send + 'static,
    S::Response: IntoResponse,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        // `inner` was polled ready; a fresh clone takes its place for the next call.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let guard = self.guard.clone();
        Box::pin(async move {
            let id = request_id(request.headers());
            match guard.admit(&mut request).await {
                Ok((user, _held)) => {
                    request.extensions_mut().insert(Guarded);
                    match user {
                        Some(user) => {
                            request.extensions_mut().insert(user);
                        }
                        // A pending caller an outer guard admitted is anonymous here.
                        None => {
                            request.extensions_mut().remove::<AuthUser>();
                        }
                    }
                    // `HttpError` responses of the handlers behind the guard echo the id too.
                    within(id, inner.call(request))
                        .await
                        .map(IntoResponse::into_response)
                }
                Err(error) => Ok(error.with_request_id(id).into_response()),
            }
        })
    }
}

/// Marks a request that needs no second check: a guard has read its body and checked its caller
/// again after that, or the application inserted the caller itself.
#[derive(Clone, Copy)]
struct Received;

/// Reads the whole body of `request` within the route's body limit and what the account may hold,
/// and puts it back for the handler. The parts join one buffer as they come, so that many small
/// ones take no more memory than a few large ones.
async fn receive(request: &mut Request, held: &mut HeldBody) -> Result<(), HttpError> {
    let mut limited = Request::new(std::mem::take(request.body_mut()));
    // Carries the route's `DefaultBodyLimit`.
    *limited.extensions_mut() = request.extensions().clone();
    let mut body = limited.with_limited_body().into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| unreadable(&error))?;
        if let Some(part) = frame.data_ref() {
            held.take(part.len())?;
            bytes.extend_from_slice(part);
        }
    }
    *request.body_mut() = Body::from(bytes);
    Ok(())
}

/// `413` for a body over the route's limit, else `400`.
fn unreadable(error: &axum::Error) -> HttpError {
    let mut status = StatusCode::BAD_REQUEST;
    let mut cause: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(error) = cause {
        if error.is::<LengthLimitError>() {
            status = StatusCode::PAYLOAD_TOO_LARGE;
        }
        cause = error.source();
    }
    unread(status, "The request body could not be read.".to_owned())
}

/// The token of the `Authorization` header ([`bearer`]), or `None` when the header is missing,
/// not text, uses another scheme, or holds no plausible token.
fn token(headers: &HeaderMap) -> Option<&str> {
    headers.get(AUTHORIZATION)?.to_str().ok().and_then(bearer)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(value).expect("valid header"),
        );
        headers
    }

    // The token rules themselves are tested with `rsauth_core::bearer`.
    #[test]
    fn reads_the_token_of_the_authorization_header() {
        assert_eq!(token(&headers("Bearer abc")), Some("abc"));
        assert_eq!(token(&headers("Basic YWxpY2U6c2VjcmV0")), None);
        assert_eq!(token(&HeaderMap::new()), None);
    }

    #[test]
    fn ignores_a_header_that_is_not_text() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").expect("opaque header"),
        );
        assert_eq!(token(&headers), None);
    }
}
