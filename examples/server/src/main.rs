//! Minimal axum application that uses RSAuth through the `rsauth` facade, the way an
//! application integrates it:
//!
//! 1. Reads `DATABASE_URL` and the `AUTH_*` variables (`AuthConfig::parse`).
//! 2. Runs `rsauth::migrate` (an application would run its own migrations right after), then
//!    opens the pool that serves requests, with an acquire and a statement timeout.
//! 3. Builds `RsAuth` on the pool, which checks the `auth` schema; display names are sealed
//!    under keys derived from `AUTH_ENCRYPTION_KEY` (required with Postgres storage; 32 random
//!    bytes as base64url, for example `openssl rand -base64 32 | tr '+/' '-_'`).
//! 4. Mounts the auth routes of the enabled sign-in methods (`AUTH_METHODS`), a guarded
//!    `GET /api/widgets`, and `GET /api/welcome`, which also answers pending accounts (registration and a
//!    first sign-in of several methods create those), under `/api`, merged into one OpenAPI
//!    document served at `/api/openapi.json`. With `AUTH_METHODS=oidc` and the `AUTH_OIDC_*`
//!    variables, the web app exchanges the ID token it got from the provider at
//!    `POST /api/auth/oidc/session` and then uses the session token like any other.
//!    With `AUTH_METHODS=email` and `AUTH_EMAIL_LINK_URL`, people sign in with a code or link
//!    mailed to them; this example's mailer (`LogMailer`, development only) logs the mail instead
//!    of sending it. It writes codes and links to the log only with `EXAMPLE_DEV_MAIL_LOG=true`,
//!    an explicit development flag; otherwise only the masked recipient and the subject.
//! 5. Serves with `ConnectInfo`, so per-IP limits see the client address, and gives every request a
//!    deadline, also the public ones, whose bodies no guard reads.
//!
//! `EXAMPLE_ADDR` sets the listen address (default `127.0.0.1:3100`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

mod collections;
mod mailer;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rsauth::{AuthConfig, AuthUser, RsAuth};

use crate::mailer::{LogMailer, REVEAL_VARIABLE};
use serde::Serialize;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::net::TcpListener;
use utoipa::{OpenApi, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

/// Listen address when `EXAMPLE_ADDR` is not set.
const DEFAULT_ADDR: &str = "127.0.0.1:3100";
/// How long one request may take, from its headers to its answer.
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// How long a request waits for a database connection before it fails.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long one statement may run, lock waits included, far below [`REQUEST_DEADLINE`], so a
/// slow query frees its connection instead of holding it after the client has its answer.
const STATEMENT_TIMEOUT: &str = "5s";
/// How often expired sessions and records are deleted.
const PURGE_EVERY: Duration = Duration::from_secs(60 * 60);
/// How long a stopping server waits for the mails on their way.
const DRAIN_LIMIT: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().init();

    let env: HashMap<String, String> = std::env::vars().collect();
    let config = AuthConfig::parse(&env)?;
    let database_url = env
        .get("DATABASE_URL")
        .ok_or("example.config.invalid DATABASE_URL")?;
    let addr: SocketAddr = env
        .get("EXAMPLE_ADDR")
        .map_or(DEFAULT_ADDR, String::as_str)
        .parse()?;

    let mailer = LogMailer::parse(env.get(REVEAL_VARIABLE).map(String::as_str));

    let options: PgConnectOptions = database_url.parse()?;
    // Migrations may take longer than a request's statements, so they run on a connection of
    // their own.
    let setup = PgPool::connect_with(options.clone()).await?;
    rsauth::migrate(&setup).await?;
    collections::install(&setup).await?;
    setup.close().await;
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect_with(options.options([("statement_timeout", STATEMENT_TIMEOUT)]))
        .await?;
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        // Development only: replace with a mailer that sends (SMTP, a mail provider's API).
        .mailer(Arc::new(mailer))
        .build()
        .await?;

    let purging = tokio::spawn(purge(auth.clone()));
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, version = rsauth::VERSION, "example.server.listening");
    axum::serve(
        listener,
        app(&auth, Some(pool.clone())).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    purging.abort();
    // Notices and decision mails that are still on their way.
    auth.drain(DRAIN_LIMIT).await;
    pool.close().await;
    Ok(())
}

/// The application's own state, which the auth routes know nothing about.
#[derive(Clone)]
struct AppState {
    widgets: Arc<[&'static str]>,
}

#[derive(OpenApi)]
#[openapi(info(title = "example-server", description = "RsAuth example application."))]
struct ApiDoc;

/// The widgets the caller may see.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WidgetsResponse {
    owner: String,
    items: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WelcomeResponse {
    username: String,
    /// The account waits for approval: the application shows a notice instead of its screens.
    pending: bool,
}

/// The application's routes and the auth routes under `/api`, plus `/health`.
fn app(auth: &RsAuth, collections: Option<PgPool>) -> Router {
    let widgets = OpenApiRouter::new()
        .routes(routes!(list_widgets))
        .layer(auth.guard());
    let welcome = OpenApiRouter::new()
        .routes(routes!(welcome))
        .layer(auth.guard().admit_pending());
    let routes = auth.router().merge(widgets).merge(welcome);
    let with_collections = collections.is_some();
    let routes = match collections {
        Some(pool) => routes.merge(collections::routes(auth, pool)),
        None => routes,
    };
    let (api, mut openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .nest("/api", routes)
        .split_for_parts();
    let api = if with_collections {
        openapi.paths.paths.remove("/api/auth/sharing/changes");
        collections::application_routes(api)
    } else {
        api
    };
    let openapi = Arc::new(openapi);
    api.route(
        "/api/openapi.json",
        get(move || {
            let openapi = openapi.clone();
            async move { Json(openapi) }
        }),
    )
    .route("/health", get(health))
    .layer(middleware::from_fn(deadline))
    .with_state(AppState {
        widgets: Arc::new(["sprocket", "gear", "flange"]),
    })
}

/// Answers `408` for a request that takes longer than [`REQUEST_DEADLINE`], such as one whose
/// client holds its body back. That request ends here, on the auth routes too. An auth request
/// whose body has arrived still finishes the change it began.
async fn deadline(request: Request, next: Next) -> Response {
    tokio::time::timeout(REQUEST_DEADLINE, next.run(request))
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

/// Lists widgets for any signed-in user (the guard in front answers `401` otherwise).
#[utoipa::path(
    get,
    path = "/widgets",
    security(("bearerAuth" = [])),
    responses((status = 200, description = "Widgets of the caller", body = WidgetsResponse))
)]
async fn list_widgets(State(state): State<AppState>, user: AuthUser) -> Json<WidgetsResponse> {
    Json(WidgetsResponse {
        owner: user.username.to_string(),
        items: state
            .widgets
            .iter()
            .map(|widget| (*widget).to_owned())
            .collect(),
    })
}

/// Who the caller is and whether their account still waits for approval. Pending accounts get
/// in here (besides `GET /api/auth/me`, sign-out, the signup request and the setup routes), so the web app can tell them.
#[utoipa::path(
    get,
    path = "/welcome",
    security(("bearerAuth" = [])),
    responses((status = 200, description = "The caller and their state", body = WelcomeResponse))
)]
async fn welcome(user: AuthUser) -> Json<WelcomeResponse> {
    Json(WelcomeResponse {
        username: user.username.to_string(),
        pending: user.pending,
    })
}

async fn health() -> &'static str {
    "ok"
}

/// Deletes expired sessions and records, now and then.
async fn purge(auth: RsAuth) {
    let mut ticks = tokio::time::interval(PURGE_EVERY);
    loop {
        ticks.tick().await;
        if let Err(error) = auth.service().purge().await {
            tracing::warn!(error = %error, "example.server.purge-failed");
        }
    }
}

/// Resolves on a signal to stop. If no handler can be installed, the server keeps running.
async fn shutdown() {
    // Ctrl+C at a terminal, SIGTERM from Docker or systemd.
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %error, "example.server.signal-failed");
            std::future::pending::<()>().await;
        }
    };
    let terminate = async {
        #[cfg(unix)]
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
                return;
            }
            Err(error) => tracing::error!(error = %error, "example.server.signal-failed"),
        }
        std::future::pending::<()>().await;
    };
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use rsauth::testing::{
        FAKE_ISSUER, FAKE_TENANT, FakeOpaque, FakeVerifier, Fakes, SERVER, bind,
    };
    use rsauth::{AuthMethod, MicrosoftConfig, OidcConfig, base64url};
    use serde_json::{Value, json};

    const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
    use tower::ServiceExt;

    const SETUP: &str = "a-long-enough-setup-token";

    async fn example() -> Router {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("valid config");
        let auth = RsAuth::builder()
            .ports(Fakes::new().ports())
            .config(config)
            .build()
            .await
            .expect("built");
        app(&auth, None)
    }

    /// A JSON `POST` to `path`.
    fn post(path: &str, body: &Value) -> Request<Body> {
        Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid request")
    }

    async fn send(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = router.clone().oneshot(request).await.expect("infallible");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn health_answers_ok() {
        let request = Request::get("/health")
            .body(Body::empty())
            .expect("valid request");
        let response = example().await.oneshot(request).await.expect("responds");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn widgets_need_a_signed_in_user() {
        let router = example().await;
        let anonymous = Request::get("/api/widgets")
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = send(&router, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "UNAUTHORIZED");

        // OPAQUE registration with the fakes' messages; a real client runs the protocol.
        let start = post(
            "/api/auth/opaque/register/start",
            &json!({
                "username": "root",
                "registrationRequest": base64url::encode(&FakeOpaque::request()),
            }),
        );
        let (status, body) = send(&router, start).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let register = post(
            "/api/auth/opaque/register/finish",
            &json!({
                "registration": body["data"]["registration"],
                "displayName": "Root",
                "setupToken": SETUP,
                "registrationRecord": base64url::encode(&FakeOpaque::upload("correct horse battery")),
            }),
        );
        let (status, body) = send(&router, register).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let token = body["data"]["token"].as_str().expect("token");

        let signed_in = Request::get("/api/widgets")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = send(&router, signed_in).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({ "owner": "root", "items": ["sprocket", "gear", "flange"] })
        );
    }

    #[tokio::test]
    async fn pending_microsoft_accounts_only_reach_the_welcome_route() {
        let fakes = Fakes::new();
        fakes.verifier.accept(
            "jwt.jane",
            FakeVerifier::identity("oid-jane", Some("jane@example.com"), None),
        );
        let microsoft =
            MicrosoftConfig::builder(FAKE_TENANT, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
                .build()
                .expect("valid");
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Microsoft])
            .microsoft(microsoft)
            .setup_token(SETUP)
            .build()
            .expect("valid config");
        let auth = RsAuth::builder()
            .ports(fakes.ports())
            .config(config)
            .build()
            .await
            .expect("built");
        let router = app(&auth, None);
        let call = |path: &str| {
            Request::get(path)
                .header("authorization", "Bearer jwt.jane")
                .body(Body::empty())
                .expect("valid request")
        };
        let (status, body) = send(&router, call("/api/welcome")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "username": "jane", "pending": true }));
        let (status, body) = send(&router, call("/api/widgets")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "ACCOUNT_PENDING");
        let (status, _) = send(&router, call("/api/auth/opaque/login/start")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "password sign-in is off");
    }

    #[tokio::test]
    async fn oidc_sign_in_exchanges_an_id_token_for_a_session() {
        let fakes = Fakes::new();
        fakes.oidc.accept(
            "id.jane",
            FakeVerifier::openid("sub-jane", Some("jane"), None, &bind(SERVER, "nonce-1")),
        );
        let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
            .name("Example SSO")
            .build()
            .expect("valid");
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Oidc])
            .oidc(oidc)
            .setup_token(SETUP)
            .build()
            .expect("valid config");
        let auth = RsAuth::builder()
            .ports(fakes.ports())
            .config(config)
            .build()
            .await
            .expect("built");
        let router = app(&auth, None);
        let exchange = Request::post("/api/auth/oidc/session")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "idToken": "id.jane", "nonce": "nonce-1" }).to_string(),
            ))
            .expect("valid request");
        let (status, body) = send(&router, exchange).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["data"]["token"].as_str().expect("session token");
        let welcome = Request::get("/api/welcome")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = send(&router, welcome).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "username": "jane", "pending": true }));
    }

    #[tokio::test]
    async fn email_sign_in_redeems_the_mailed_code() {
        use rsauth::testing::solve_captcha;
        use rsauth::{EmailConfig, Signups};

        let fakes = Fakes::new();
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Email])
            .email(
                EmailConfig::builder("http://localhost:4000/auth/email", TEST_SECRET)
                    .new_accounts(Signups::Open)
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config");
        // The fakes' mailer keeps the mail for the test; the server itself uses `LogMailer`.
        let auth = RsAuth::builder()
            .ports(fakes.ports())
            .config(config)
            .build()
            .await
            .expect("built");
        let router = app(&auth, None);
        // The page's widget gets a challenge and answers it with the request.
        let captcha = Request::get("/api/auth/email/captcha")
            .body(Body::empty())
            .expect("valid request");
        let (status, challenge) = send(&router, captcha).await;
        assert_eq!(status, StatusCode::OK, "{challenge}");
        let challenge = serde_json::from_value(challenge).expect("a challenge");
        let captcha = solve_captcha(fakes.tokens.as_ref(), &challenge);
        let start = Request::post("/api/auth/email/start")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "email": "jane@example.com", "captcha": captcha }).to_string(),
            ))
            .expect("valid request");
        let (status, started) = send(&router, start).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let mut mail = None;
        for _ in 0..1000 {
            mail = fakes.mailer.last("jane@example.com");
            if mail.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let mail = mail.expect("mailed after the answer");
        let verify = Request::post("/api/auth/email/verify")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "email": "jane@example.com",
                    "code": &mail.code()[..9],
                    "request": started["data"]["request"],
                })
                .to_string(),
            ))
            .expect("valid request");
        let (status, body) = send(&router, verify).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["data"]["token"].as_str().expect("session token");
        let widgets = Request::get("/api/widgets")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = send(&router, widgets).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["owner"], "jane");
    }

    #[tokio::test]
    async fn serves_one_openapi_document_for_both_route_sets() {
        let request = Request::get("/api/openapi.json")
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = send(&example().await, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["info"]["title"], "example-server");
        for path in [
            "/api/auth/opaque/login/start",
            "/api/admin/users",
            "/api/widgets",
        ] {
            assert!(body["paths"][path].is_object(), "{path} missing");
        }
        assert!(body["components"]["securitySchemes"]["bearerAuth"].is_object());
    }
}
