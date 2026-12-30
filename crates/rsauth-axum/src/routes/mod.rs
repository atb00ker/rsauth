//! The `/auth/*` and `/admin/users` routes as a `utoipa_axum` `OpenApiRouter`.
//!
//! [`router`] applies [`AuthState`] itself and returns `OpenApiRouter<S>` for any application
//! state `S`, so applications merge it into their own router (and OpenAPI document) without
//! adding the auth services to their state:
//!
//! ```ignore
//! let (router, openapi) = OpenApiRouter::<AppState>::new()
//!     .nest("/api", auth.router().merge(widget_routes.layer(auth.guard())))
//!     .split_for_parts();
//! let app = router.with_state(app_state);
//! ```

mod admin;
#[cfg(feature = "apple")]
mod apple;
mod auth;
#[cfg(feature = "auth0")]
mod auth0;
mod convert;
mod device;
#[cfg(feature = "email")]
mod email;
#[cfg(feature = "forward")]
mod forward;
#[cfg(feature = "google")]
mod google;
mod mfa;
#[cfg(feature = "microsoft")]
mod microsoft;
#[cfg(feature = "oidc")]
mod oidc;
#[cfg(feature = "okta")]
mod okta;
#[cfg(feature = "password")]
mod opaque;
#[cfg(any(feature = "email", feature = "password"))]
mod outcome;
#[cfg(feature = "passkey")]
mod passkey;
#[cfg(all(feature = "email", feature = "password"))]
mod recovery;
mod sessions;
mod sharing;
mod signup;
mod tokens;
mod vault;
mod vault_transfer;
mod webauthn;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rsauth_core::{AuthService, Background, MAX_PRIVATE_GROUPS, MAX_TRUST_BYTES, Role};
use tracing::Instrument;
use tracing::instrument::WithSubscriber;
use utoipa::openapi::OpenApi;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::tag::TagBuilder;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::error::HttpError;
use crate::headers::response_headers;
use crate::ip::client_info;
use crate::request_id::request_scope;
use crate::state::AuthState;

/// The most bytes of a body that carries a batch of group changes or sealed trust.
const LARGE_BODY: usize = 12 * 1024 * 1024;
/// The bytes of one private group's slot as JSON, with room for the rest of a rotation: the server
/// takes a sealed key of 256 bytes, beside the ids of the group, its key and its parent.
const OWN_SLOT_BODY: usize = 512;
/// The most bytes of a rotation: the slots of all private groups and the largest trust, which is
/// base64url in the body.
const ROTATION_BODY: usize = MAX_PRIVATE_GROUPS * OWN_SLOT_BODY + MAX_TRUST_BYTES.div_ceil(3) * 4;

/// Name of the OpenAPI security scheme (`Authorization: Bearer <token>`) the signed-in routes
/// require. Applications can list it on their own guarded routes:
/// `#[utoipa::path(..., security(("bearerAuth" = [])))]`.
pub const SECURITY_SCHEME: &str = "bearerAuth";

/// The auth routes of the enabled sign-in methods, with their own state applied. A method that
/// is not enabled has no routes at all: its paths answer as the application's router answers
/// any unknown path, and no handler of it runs.
///
/// - Every method, public and rate limited per client IP: `GET /auth/setup`.
/// - Every method, signed-in users: `PATCH /auth/me`; pending accounts too: `GET /auth/me`.
/// - Every method, administrators: `GET /admin/users`, `GET`, `PATCH`, and `DELETE
///   /admin/users/{id}`, `POST /admin/users/{id}/approve`, `POST /admin/users/{id}/reject`.
/// - Password sign-in, always over OPAQUE: `POST /auth/opaque/login/start`,
///   `POST /auth/opaque/login/finish`, `POST /auth/opaque/register/start`,
///   `POST /auth/opaque/register/finish`, `POST /auth/opaque/enroll/start`, and
///   `POST /auth/opaque/enroll/finish` (public, rate limited), `POST /auth/opaque/confirm`,
///   `POST /auth/opaque/password/start`,
///   `POST /auth/opaque/password/finish`, `POST /auth/opaque/rekey/start`, and
///   `POST /auth/opaque/rekey/finish` (signed in), and for administrators
///   `POST /admin/users/invite`, `POST /admin/users/{id}/enroll`,
///   `POST /admin/users/{id}/unlock`, and `GET /admin/opaque/records`.
/// - Every method but Microsoft (they issue sessions): `POST /auth/logout` (pending accounts too), `GET
///   /auth/sessions`, `DELETE /auth/sessions/{id}`, and `POST /auth/sessions/revoke-others`.
/// - Microsoft sign-in: `POST /auth/microsoft/setup` (signed in, pending accounts too, rate
///   limited).
/// - OpenID Connect sign-in: `POST /auth/oidc/session` (public, rate limited) and
///   `POST /auth/oidc/setup` (signed in, pending accounts too, rate limited).
/// - Google sign-in: `POST /auth/google/session` (public, rate limited) and
///   `POST /auth/google/setup` (signed in, pending accounts too, rate limited).
/// - Sign in with Apple: `POST /auth/apple/session` (public, rate limited) and
///   `POST /auth/apple/setup` (signed in, pending accounts too, rate limited).
/// - Okta sign-in: `POST /auth/okta/session` (public, rate limited) and
///   `POST /auth/okta/setup` (signed in, pending accounts too, rate limited).
/// - Auth0 sign-in: `POST /auth/auth0/session` (public, rate limited) and
///   `POST /auth/auth0/setup` (signed in, pending accounts too, rate limited).
/// - Email sign-in: `POST /auth/email/start` and `POST /auth/email/verify` (public, rate
///   limited), `POST /auth/email/change`, `POST /auth/email/confirm`, and `DELETE /auth/email`
///   (signed in), and `POST /auth/email/setup` (signed in, pending accounts too, rate limited).
/// - Device sign-in, while the application opts in: `POST /auth/device/code`,
///   `POST /auth/device/token`, and `POST /auth/device/cancel` (public, rate limited), and
///   `POST /auth/device/decision` (signed in).
/// - Password recovery, while `password` and `email` are enabled and
///   `AUTH_PASSWORD_RECOVERY_URL` is set: `POST /auth/password/forgot` and
///   `POST /auth/password/reset` (public, rate limited).
/// - Self-signup, while `AUTH_SIGNUP_LINK_URL` is set: `POST /auth/signup` (signed in, pending
///   accounts too), and `POST /auth/signup/review` and `POST /auth/signup/decide` (public with an
///   approval link's token, rate limited; a signed-in administrator too).
/// - The vault (signed in): `GET`, `POST`, and `PATCH /auth/vault`, `GET /auth/vault/next` and
///   `/auth/vault/retired`, `POST /auth/vault/rotate`, `GET` and `PUT /auth/vault/server`,
///   `POST /auth/vault/open`, `POST /auth/vault/start-over`, and
///   `POST /auth/vault/slots/{id}/used`. The signed-in transfer relay uses
///   `POST /auth/vault/transfer` and its `/offer`, `/approve`, and `/collect` subroutes.
/// - Sharing between encrypted accounts (signed in): `GET` and `PUT /auth/sharing`,
///   `POST /auth/sharing/people`, `GET /auth/sharing/groups` and `/auth/sharing/groups/{id}`,
///   `POST /auth/sharing/changes`, and
///   `POST /auth/sharing/groups/{id}/accept`, `/leave`, and `/rejoin`.
/// - Personal access tokens, while `AUTH_ACCESS_TOKENS` is on (signed in with a session):
///   `GET` and `POST /auth/tokens` and `DELETE /auth/tokens/{id}`. The application's service
///   routes admit the tokens with `auth.guard().scope(...)`.
/// - Two-factor authentication, while `AUTH_MFA` is on: `POST /auth/mfa/verify` (public, rate
///   limited), `POST /auth/mfa/totp/begin` and `POST /auth/mfa/totp/confirm` (signed in, or
///   public with an enrollment challenge; rate limited), and `POST /auth/mfa/step-up`,
///   `DELETE /auth/mfa/totp`, and `POST` and `DELETE /auth/mfa/recovery-codes` (signed in).
/// - Security keys, while `AUTH_MFA_WEBAUTHN` is on too: `POST /auth/mfa/webauthn/begin` and
///   `POST /auth/mfa/webauthn/finish` (public, rate limited),
///   `POST /auth/mfa/webauthn/register/begin` and `POST /auth/mfa/webauthn/register/finish`
///   (signed in, or public with an enrollment challenge; rate limited), and
///   `POST /auth/mfa/step-up/webauthn/begin`, `POST /auth/mfa/step-up/webauthn/finish`,
///   `GET /auth/mfa/webauthn`, and `PATCH` and `DELETE /auth/mfa/webauthn/{id}` (signed in).
/// - Passkey sign-in, while `passkey` is enabled: `POST /auth/passkey/begin` and
///   `POST /auth/passkey/finish` (public, rate limited).
/// - Forward-auth sign-in, while `forward` is enabled: `POST /auth/forward/session` (public,
///   rate limited; it believes the identity headers only from a peer in `AUTH_FORWARD_PROXIES`)
///   and `POST /auth/forward/setup` (signed in, pending accounts too, rate limited).
/// - The administrator reset of second factors, while `AUTH_MFA_ADMIN_RESET` is on:
///   `DELETE /admin/users/{id}/mfa`.
///
/// Error bodies echo the `X-Request-Id` request header as `requestId`.
pub fn router<S>(state: AuthState) -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    let sessions = state.auth().session_service().is_some();
    let limited = || middleware::from_fn_with_state(state.clone(), limit);

    let (public, signed_in) = device_routes(&state);
    let mut public = public.routes(routes!(auth::setup));
    let mut pending = OpenApiRouter::default().routes(routes!(auth::me));
    let mut signed_in = signed_in.routes(routes!(auth::update_me));
    let mut admin = OpenApiRouter::default()
        .routes(routes!(admin::list))
        .routes(routes!(admin::get, admin::update, admin::delete))
        .routes(routes!(admin::approve))
        .routes(routes!(admin::reject));
    if state.auth().administrator_mfa_reset() {
        admin = admin.routes(routes!(admin::reset_mfa));
    }
    let router = setups(&state);
    #[cfg(feature = "password")]
    if state.auth().opaque().is_some() {
        let (opaque_public, opaque_signed_in) = opaque_routes();
        public = public.merge(opaque_public);
        signed_in = signed_in.merge(opaque_signed_in);
        admin = admin
            .routes(routes!(admin::invite))
            .routes(routes!(admin::enroll))
            .routes(routes!(admin::unlock))
            .routes(routes!(admin::records));
    }
    if sessions {
        pending = pending.routes(routes!(sessions::logout));
        signed_in = signed_in
            .routes(routes!(sessions::sessions))
            .routes(routes!(sessions::revoke))
            .routes(routes!(sessions::revoke_others));
    }
    let (signup_pending, decisions) = signup_routes(&state);
    pending = pending.merge(signup_pending);
    let (extra_public, extra_signed_in, enrollment) = optional_routes(&state);
    public = public.merge(extra_public);
    signed_in = signed_in.merge(extra_signed_in);
    let router = router.merge(enrollment).merge(decisions);
    let mut router = router
        .merge(public.route_layer(limited()))
        .merge(pending.route_layer(state.guard().admit_pending()))
        .merge(signed_in.route_layer(state.guard()))
        .merge(
            large_routes()
                .route_layer(state.guard())
                // The guard buffers the body, so the limit must wrap it.
                .route_layer(DefaultBodyLimit::max(LARGE_BODY)),
        )
        .merge(
            OpenApiRouter::default()
                .routes(routes!(vault::rotate))
                .route_layer(state.guard())
                .route_layer(DefaultBodyLimit::max(ROTATION_BODY)),
        )
        .merge(admin.route_layer(state.guard().require(Role::Administrator)))
        .layer(middleware::from_fn(request_scope))
        .layer(middleware::from_fn(response_headers))
        .layer(middleware::from_fn_with_state(
            state.background().clone(),
            finish,
        ));
    document(router.get_openapi_mut());
    router.with_state(state)
}

/// Device authorization is opt-in. Only the browser decision admits a signed-in user.
fn device_routes(state: &AuthState) -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    if state.devices().is_err() {
        return (OpenApiRouter::default(), OpenApiRouter::default());
    }
    let public = OpenApiRouter::default()
        .routes(routes!(device::issue))
        .routes(routes!(device::poll))
        .routes(routes!(device::cancel));
    let signed_in = OpenApiRouter::default().routes(routes!(device::decision));
    (public, signed_in)
}

/// Runs the request on a task of its own. A client that hangs up drops only the wait for it, so
/// nobody can store a change and cut off what follows: the sessions it ends and the notice.
async fn finish(State(background): State<Background>, request: Request, next: Next) -> Response {
    let running = async move { next.run(request).await }
        .in_current_span()
        .with_current_subscriber();
    match tokio::spawn(background.track(running)).await {
        Ok(response) => response,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// The routes of self-signup while it is on: the request (pending accounts too) and the decision
/// page's (public with a token, a signed-in caller optional, rate limited).
fn signup_routes(state: &AuthState) -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    if state.auth().signup().is_none() {
        return (OpenApiRouter::default(), OpenApiRouter::default());
    }
    let pending = OpenApiRouter::default().routes(routes!(signup::submit));
    let decisions = OpenApiRouter::default()
        .routes(routes!(signup::review))
        .routes(routes!(signup::decide))
        .route_layer(state.guard().optional())
        .route_layer(middleware::from_fn_with_state(state.clone(), limit));
    (pending, decisions)
}

/// The routes of OpenID Connect sign-in, the vault, email sign-in, password recovery, and
/// two-factor authentication, each only while it is on: the public ones (rate limited by the caller), the
/// signed-in ones, and the enrollment routes of two-factor authentication with their own layers
/// (signed in or with a challenge, rate limited).
fn optional_routes(
    state: &AuthState,
) -> (
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
) {
    let auth = state.auth();
    let mut public = session_routes(auth);
    let mut signed_in = OpenApiRouter::default();
    let mut enrollment = OpenApiRouter::default();
    signed_in = signed_in.merge(vault_routes());
    if auth.access_tokens().is_some() {
        signed_in = signed_in
            .routes(routes!(tokens::list, tokens::create))
            .routes(routes!(tokens::revoke));
    }
    #[cfg(feature = "email")]
    if auth.email().is_some() {
        let (start, account) = email_routes();
        public = public.merge(start);
        signed_in = signed_in.merge(account);
    }
    #[cfg(all(feature = "email", feature = "password"))]
    if auth.recovery().is_some() {
        public = public
            .routes(routes!(recovery::forgot))
            .routes(routes!(recovery::reset));
    }
    if let Some(mfa) = auth.mfa() {
        public = public.routes(routes!(mfa::verify));
        signed_in = signed_in
            .routes(routes!(mfa::step_up))
            .routes(routes!(mfa::remove))
            .routes(routes!(mfa::generate, mfa::clear));
        enrollment = enrollment
            .routes(routes!(mfa::begin))
            .routes(routes!(mfa::confirm));
        if mfa.webauthn() {
            let (keys_public, keys_signed_in, keys_enrollment) = webauthn_routes();
            public = public.merge(keys_public);
            signed_in = signed_in.merge(keys_signed_in);
            enrollment = enrollment.merge(keys_enrollment);
        }
        enrollment = enrollment
            .route_layer(state.guard().optional())
            .route_layer(middleware::from_fn_with_state(state.clone(), limit));
    }
    (public, signed_in, enrollment)
}

/// The public routes that sign in to a session with a provider's token, a passkey, or the
/// reverse proxy's assertion, each only while its method is enabled.
#[cfg_attr(
    not(any(
        feature = "apple",
        feature = "okta",
        feature = "auth0",
        feature = "forward",
        feature = "google",
        feature = "oidc",
        feature = "passkey"
    )),
    expect(
        unused_variables,
        unused_mut,
        reason = "a build without these methods has no session route"
    )
)]
fn session_routes(auth: &AuthService) -> OpenApiRouter<AuthState> {
    let mut public = OpenApiRouter::default();
    #[cfg(feature = "oidc")]
    if auth.oidc().is_some() {
        public = public.routes(routes!(oidc::session));
    }
    #[cfg(feature = "google")]
    if auth.google().is_some() {
        public = public.routes(routes!(google::session));
    }
    #[cfg(feature = "apple")]
    if auth.apple().is_some() {
        public = public.routes(routes!(apple::session));
    }
    #[cfg(feature = "okta")]
    if auth.okta().is_some() {
        public = public.routes(routes!(okta::session));
    }
    #[cfg(feature = "auth0")]
    if auth.auth0().is_some() {
        public = public.routes(routes!(auth0::session));
    }
    #[cfg(feature = "passkey")]
    if auth.passkey().is_some() {
        public = public
            .routes(routes!(passkey::begin))
            .routes(routes!(passkey::finish));
    }
    #[cfg(feature = "forward")]
    if auth.forward().is_some() {
        public = public.routes(routes!(forward::session));
    }
    public
}

#[cfg(feature = "password")]
/// The routes of password sign-in over OPAQUE: the public sign-in, registration, and enrollment,
/// and the signed-in password change.
fn opaque_routes() -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    let public = OpenApiRouter::default()
        .routes(routes!(opaque::login_start))
        .routes(routes!(opaque::login_finish))
        .routes(routes!(opaque::register_start))
        .routes(routes!(opaque::register_finish))
        .routes(routes!(opaque::enroll_start))
        .routes(routes!(opaque::enroll_finish));
    let signed_in = OpenApiRouter::default()
        .routes(routes!(opaque::confirm))
        .routes(routes!(opaque::password_start))
        .routes(routes!(opaque::password_finish))
        .routes(routes!(opaque::rekey_start))
        .routes(routes!(opaque::rekey_finish));
    (public, signed_in)
}

/// The routes of security keys: the public second step of sign-in, the signed-in ones, and
/// registration (signed in or with an enrollment challenge).
fn webauthn_routes() -> (
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
) {
    let public = OpenApiRouter::default()
        .routes(routes!(webauthn::begin))
        .routes(routes!(webauthn::finish));
    let signed_in = OpenApiRouter::default()
        .routes(routes!(webauthn::step_up_begin))
        .routes(routes!(webauthn::step_up_finish))
        .routes(routes!(webauthn::list))
        .routes(routes!(webauthn::rename, webauthn::remove));
    let enrollment = OpenApiRouter::default()
        .routes(routes!(webauthn::register_begin))
        .routes(routes!(webauthn::register_finish));
    (public, signed_in, enrollment)
}

#[cfg(feature = "email")]
/// The routes of email sign-in besides setup: the public ones and the signed-in ones.
fn email_routes() -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    let public = OpenApiRouter::default()
        .routes(routes!(email::start))
        .routes(routes!(email::verify));
    let signed_in = OpenApiRouter::default()
        .routes(routes!(email::change))
        .routes(routes!(email::confirm))
        .routes(routes!(email::remove));
    (public, signed_in)
}

/// The routes of the end-to-end encryption vault and of sharing, all signed in.
fn vault_routes() -> OpenApiRouter<AuthState> {
    OpenApiRouter::default()
        .routes(routes!(vault::get, vault::create, vault::change))
        .routes(routes!(vault::next))
        .routes(routes!(vault::retired))
        .routes(routes!(vault::server_key, vault::restore))
        .routes(routes!(vault::open))
        .routes(routes!(vault::start_over))
        .routes(routes!(vault::used))
        .routes(routes!(vault_transfer::begin))
        .routes(routes!(vault_transfer::offer))
        .routes(routes!(vault_transfer::approve))
        .routes(routes!(vault_transfer::collect))
        .routes(routes!(sharing::people))
        .routes(routes!(sharing::groups))
        .routes(routes!(sharing::group))
        .routes(routes!(sharing::accept))
        .routes(routes!(sharing::leave))
        .routes(routes!(sharing::rejoin))
}

fn large_routes() -> OpenApiRouter<AuthState> {
    OpenApiRouter::default()
        .routes(routes!(sharing::get, sharing::save))
        .routes(routes!(sharing::changes))
}

/// The first-run setup routes of the enabled methods without a password (Microsoft, OpenID
/// Connect, Google, Apple, Okta, Auth0, email, forward): signed in (pending accounts too) and rate
/// limited. The rate limit runs before the guard, so a flood never reaches token checks.
fn setups(state: &AuthState) -> OpenApiRouter<AuthState> {
    let routes = OpenApiRouter::default();
    #[cfg(feature = "microsoft")]
    let routes = match state.auth().microsoft() {
        Some(_) => routes.routes(routes!(microsoft::setup)),
        None => routes,
    };
    #[cfg(feature = "oidc")]
    let routes = match state.auth().oidc() {
        Some(_) => routes.routes(routes!(oidc::setup)),
        None => routes,
    };
    #[cfg(feature = "google")]
    let routes = match state.auth().google() {
        Some(_) => routes.routes(routes!(google::setup)),
        None => routes,
    };
    #[cfg(feature = "apple")]
    let routes = match state.auth().apple() {
        Some(_) => routes.routes(routes!(apple::setup)),
        None => routes,
    };
    #[cfg(feature = "okta")]
    let routes = match state.auth().okta() {
        Some(_) => routes.routes(routes!(okta::setup)),
        None => routes,
    };
    #[cfg(feature = "auth0")]
    let routes = match state.auth().auth0() {
        Some(_) => routes.routes(routes!(auth0::setup)),
        None => routes,
    };
    #[cfg(feature = "email")]
    let routes = match state.auth().email() {
        Some(_) => routes.routes(routes!(email::setup)),
        None => routes,
    };
    #[cfg(feature = "forward")]
    let routes = match state.auth().forward() {
        Some(_) => routes.routes(routes!(forward::setup)),
        None => routes,
    };
    // A route layer needs a route to apply to.
    if routes.get_openapi().paths.paths.is_empty() {
        return routes;
    }
    routes
        .route_layer(state.guard().admit_pending())
        .route_layer(middleware::from_fn_with_state(state.clone(), limit))
}

/// Request rate limit of the public routes, per client IP.
async fn limit(State(state): State<AuthState>, request: Request, next: Next) -> Response {
    let client = client_info(request.extensions(), request.headers(), state.proxies());
    match state.limiter().check(client.ip()) {
        Ok(()) => next.run(request).await,
        Err(error) => HttpError::from(error).into_response(),
    }
}

/// OpenAPI tag of the setup, sign-in, and own-account routes. Namespaced like the schemas, so it
/// cannot merge with a tag of the application's document.
pub const AUTH_TAG: &str = "rsauth.auth";

/// OpenAPI tag of the account administration routes.
pub const ADMIN_TAG: &str = "rsauth.admin";

/// Adds the bearer security scheme and the tag descriptions.
fn document(openapi: &mut OpenApi) {
    openapi
        .components
        .get_or_insert_with(Default::default)
        .add_security_scheme(
            SECURITY_SCHEME,
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Session token from `POST /auth/opaque/login/finish`, \
                         `POST /auth/opaque/register/finish`, \
                         `POST /auth/oidc/session`, `POST /auth/google/session`, \
                         `POST /auth/apple/session`, `POST /auth/okta/session`, \
                         `POST /auth/auth0/session`, or \
                         `POST /auth/email/verify`, or a \
                         Microsoft Entra ID access token, depending on the enabled sign-in \
                         methods.",
                    ))
                    .build(),
            ),
        );
    openapi.tags = Some(vec![
        TagBuilder::new()
            .name(AUTH_TAG)
            .description(Some(
                "RSAuth: setup, registration, sign-in, and the caller's account and sessions.",
            ))
            .build(),
        TagBuilder::new()
            .name(ADMIN_TAG)
            .description(Some(
                "RSAuth: account administration (administrators only).",
            ))
            .build(),
    ]);
}
