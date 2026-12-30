//! With every sign-in method on: the routes that admit a caller without a token are the ones
//! written down here, every other one refuses such a request, and every administrator route
//! refuses an ordinary account.

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::Arc;

use rsauth::{
    AuthConfig, AuthMethod, EmailConfig, ForwardConfig, MfaConfig, MicrosoftConfig, OidcConfig,
    RsAuth, SignupConfig, Signups, WebAuthnConfig,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use utoipa::openapi::path::Operation;
use utoipa::openapi::{OpenApi, RefOr};
use utoipa_axum::router::OpenApiRouter;

use crate::postgres::{
    ENCRYPTION_KEY, PASSWORD, SERVER, SETUP, create, encryption, register, send, token,
};
use rsauth::opaque::generate_setup;
use rsauth_core::testing::FakeMailer;

/// The routes meant for a caller who is not signed in.
const PUBLIC: &[&str] = &[
    "GET /api/auth/email/captcha",
    "GET /api/auth/setup",
    "POST /api/auth/apple/session",
    "POST /api/auth/auth0/session",
    "POST /api/auth/device/cancel",
    "POST /api/auth/device/code",
    "POST /api/auth/device/token",
    "POST /api/auth/email/start",
    "POST /api/auth/email/verify",
    "POST /api/auth/forward/session",
    "POST /api/auth/google/session",
    "POST /api/auth/mfa/totp/begin",
    "POST /api/auth/mfa/totp/confirm",
    "POST /api/auth/mfa/verify",
    "POST /api/auth/mfa/webauthn/begin",
    "POST /api/auth/mfa/webauthn/finish",
    "POST /api/auth/mfa/webauthn/register/begin",
    "POST /api/auth/mfa/webauthn/register/finish",
    "POST /api/auth/oidc/session",
    "POST /api/auth/okta/session",
    "POST /api/auth/opaque/enroll/finish",
    "POST /api/auth/opaque/enroll/start",
    "POST /api/auth/opaque/login/finish",
    "POST /api/auth/opaque/login/start",
    "POST /api/auth/opaque/register/finish",
    "POST /api/auth/opaque/register/start",
    "POST /api/auth/passkey/begin",
    "POST /api/auth/passkey/finish",
    "POST /api/auth/password/forgot",
    "POST /api/auth/password/reset",
    "POST /api/auth/signup/decide",
    "POST /api/auth/signup/review",
];

/// Every sign-in method, with what each needs; the providers are never called.
fn every_method(opaque_setup: &str, limit: u32) -> AuthConfig {
    let provider = |builder: rsauth::OidcBuilder| builder.build().expect("provider");
    let keys = WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
        .build()
        .expect("webauthn");
    let email = EmailConfig::builder(
        "https://app.example/mail",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .recovery("https://app.example/reset")
    .build()
    .expect("email");
    let forward = ForwardConfig::builder("portal", vec!["10.0.0.1".parse().expect("range")]);
    let tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(opaque_setup)
        .rate_limit_per_minute(limit)
        .registration(Signups::Pending)
        .encryption(encryption())
        .access_tokens(true)
        .methods(vec![
            AuthMethod::Password,
            AuthMethod::Email,
            AuthMethod::Passkey,
            AuthMethod::Microsoft,
            AuthMethod::Oidc,
            AuthMethod::Google,
            AuthMethod::Apple,
            AuthMethod::Okta,
            AuthMethod::Auth0,
            AuthMethod::Forward,
        ])
        .email(email)
        .microsoft(
            MicrosoftConfig::builder(tenant, tenant)
                .build()
                .expect("microsoft"),
        )
        .oidc(provider(OidcConfig::builder(
            "https://sso.example",
            "my-app",
        )))
        .google(provider(OidcConfig::google("my-app")))
        .apple(provider(OidcConfig::apple("my-app")))
        .okta(provider(OidcConfig::okta("https://okta.example", "my-app")))
        .auth0(provider(OidcConfig::auth0(
            "tenant.auth0.example",
            "my-app",
        )))
        .forward(forward.build().expect("forward"))
        .signup(
            SignupConfig::builder("https://app.example/signup")
                .build()
                .expect("signup"),
        )
        .mfa(
            MfaConfig::builder(ENCRYPTION_KEY)
                .admin_reset(true)
                .webauthn(keys)
                .build()
                .expect("mfa"),
        )
        .build()
        .expect("valid config")
}

/// Whether `operation` admits a caller without a token: it lists no security requirement, or
/// an empty one among them.
fn public(operation: &Operation) -> bool {
    operation.security.as_ref().is_none_or(|requirements| {
        requirements.is_empty()
            || requirements.iter().any(|requirement| {
                serde_json::to_value(requirement)
                    .expect("requirement")
                    .as_object()
                    .is_none_or(serde_json::Map::is_empty)
            })
    })
}

/// The router of every route and its description.
async fn built(pool: PgPool, config: AuthConfig) -> (Router, OpenApi) {
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config)
        .mailer(Arc::new(FakeMailer::new()))
        .device_client("example", "/app/device")
        .build()
        .await
        .expect("built");
    OpenApiRouter::<()>::new()
        .nest("/api", auth.router())
        .split_for_parts()
}

/// Every operation of the description, with its method and path.
fn operations(document: &OpenApi) -> Vec<(&'static str, &str, &Operation)> {
    document
        .paths
        .paths
        .iter()
        .flat_map(|(path, item)| {
            [
                ("GET", &item.get),
                ("POST", &item.post),
                ("PUT", &item.put),
                ("PATCH", &item.patch),
                ("DELETE", &item.delete),
            ]
            .into_iter()
            .filter_map(move |(method, operation)| {
                Some((method, path.as_str(), operation.as_ref()?))
            })
        })
        .collect()
}

/// `path` with an id in place of every parameter.
fn uri(path: &str) -> String {
    path.split('/')
        .map(|part| {
            if part.starts_with('{') {
                "0190f0a0-0000-7000-8000-000000000000"
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `operation` describes `status` with `code`.
fn names(operation: &Operation, status: &str, code: &str) -> bool {
    matches!(
        operation.responses.responses.get(status),
        Some(RefOr::T(response)) if response.description.contains(&format!("`{code}`"))
    )
}

/// The status and error code `router` answers to an empty request from the client `peer`.
async fn probe(
    router: &Router,
    (method, uri): (&str, &str),
    peer: u16,
    token: Option<&str>,
) -> (StatusCode, String) {
    let [high, low] = peer.to_be_bytes();
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(SocketAddr::from(([10, 1, high, low], 40_000))))
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request.body(Body::from("{}")).expect("valid request");
    let response = router.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, body["code"].as_str().unwrap_or_default().to_owned())
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn every_route_refuses_callers_without_the_right_to_it(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let (router, document) = built(pool, every_method(&generate_setup(), 60)).await;
    let (status, registered) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let root = registered["data"]["token"].as_str().expect("token");
    create(&router, root, "jane").await;
    let jane = token(&router, "jane", PASSWORD).await;

    let (mut open, mut guarded, mut admin) = (Vec::new(), 0, 0);
    for (method, path, operation) in operations(&document) {
        let uri = uri(path);
        let body = (method != "GET" && method != "DELETE").then(|| json!({}));
        if public(operation) {
            open.push(format!("{method} {path}"));
        } else {
            guarded += 1;
            let (status, answer) = send(&router, method, &uri, None, body.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {path}: {answer}"
            );
        }
        if path.starts_with("/api/admin/") {
            admin += 1;
            let (status, answer) = send(&router, method, &uri, Some(&jane), body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {answer}");
        }
    }
    open.sort();
    let mut listed = PUBLIC.to_vec();
    listed.sort_unstable();
    assert_eq!(open, listed, "routes that admit a caller without a token");
    assert!(guarded > 60, "{guarded} guarded routes");
    assert!(admin > 5, "{admin} administrator routes");
}

/// Which routes are limited, and which refuse a pending account, is found by requests.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn describes_the_statuses_that_routes_share(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let setup = generate_setup();
    let (router, _) = built(pool.clone(), every_method(&setup, 10_000)).await;
    let (status, registered) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let root = registered["data"]["token"].as_str().expect("token");
    create(&router, root, "jane").await;
    let (status, pending) = register(&router, "pat", None).await;
    assert_eq!(status, StatusCode::CREATED, "{pending}");
    let pending = pending["data"]["token"].as_str().expect("token");
    // One request a minute, so that the second one of a client tells whether a route is limited.
    let (strict, document) = built(pool, every_method(&setup, 1)).await;

    let (mut limited, mut refusing, mut ended) = (0, 0, Vec::new());
    for (peer, (method, path, operation)) in (0..).step_by(3).zip(operations(&document)) {
        let uri = uri(path);
        let route = format!("{method} {path}");
        let described = |status: &str, code: &str| {
            assert!(names(operation, status, code), "{route}: {status} {code}");
        };
        let jane = token(&router, "jane", PASSWORD).await;
        probe(&strict, (method, &uri), peer, Some(&jane)).await;
        let (status, _) = probe(&strict, (method, &uri), peer, Some(&jane)).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            limited += 1;
            described("429", "RATE_LIMITED");
        }
        // Signing out ends the token it is sent with, so it goes last.
        if path.ends_with("/logout") {
            ended.push((peer, method, uri, operation));
            continue;
        }
        let (_, code) = probe(&strict, (method, &uri), peer + 1, Some(pending)).await;
        if code == "ACCOUNT_PENDING" {
            refusing += 1;
            described("403", "ACCOUNT_PENDING");
        } else {
            assert!(!names(operation, "403", "ACCOUNT_PENDING"), "{route}");
        }
        if operation.request_body.is_some() && !path.starts_with("/api/auth/device/") {
            described("413", "PAYLOAD_TOO_LARGE");
            described("415", "UNSUPPORTED_MEDIA_TYPE");
        }
        if operation.request_body.is_some() && operation.security.is_some() {
            described("408", "REQUEST_TIMEOUT");
        }
    }
    for (peer, method, uri, operation) in ended {
        let (status, _) = probe(&strict, (method, &uri), peer + 2, Some(pending)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{uri}");
        assert!(!names(operation, "403", "ACCOUNT_PENDING"), "{uri}");
    }
    assert!(limited > 30, "{limited} limited routes");
    assert!(refusing > 40, "{refusing} routes refuse a pending account");
}
