//! With every sign-in method on: the routes that admit a caller without a token are the ones
//! written down here, every other one refuses such a request, and every administrator route
//! refuses an ordinary account.

use axum::http::StatusCode;
use std::sync::Arc;

use rsauth::{
    AuthConfig, AuthMethod, EmailConfig, ForwardConfig, MfaConfig, MicrosoftConfig, OidcConfig,
    RsAuth, SignupConfig, WebAuthnConfig,
};
use serde_json::json;
use sqlx::PgPool;
use utoipa::openapi::path::Operation;
use utoipa_axum::router::OpenApiRouter;

use crate::postgres::{
    ENCRYPTION_KEY, PASSWORD, SERVER, SETUP, create, encryption, register, send, token,
};
use rsauth::opaque::generate_setup;
use rsauth_core::testing::FakeMailer;

/// The routes meant for a caller who is not signed in.
const PUBLIC: &[&str] = &[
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
fn every_method() -> AuthConfig {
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
        .opaque_setup(generate_setup())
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

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn every_route_refuses_callers_without_the_right_to_it(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(every_method())
        .mailer(Arc::new(FakeMailer::new()))
        .device_client("example", "/app/device")
        .build()
        .await
        .expect("built");
    let (router, document) = OpenApiRouter::<()>::new()
        .nest("/api", auth.router())
        .split_for_parts();
    let (status, registered) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let root = registered["data"]["token"].as_str().expect("token");
    create(&router, root, "jane").await;
    let jane = token(&router, "jane", PASSWORD).await;

    let id = "0190f0a0-0000-7000-8000-000000000000";
    let (mut open, mut guarded, mut admin) = (Vec::new(), 0, 0);
    for (path, item) in &document.paths.paths {
        let uri = path
            .split('/')
            .map(|part| if part.starts_with('{') { id } else { part })
            .collect::<Vec<_>>()
            .join("/");
        let operations = [
            ("GET", &item.get),
            ("POST", &item.post),
            ("PUT", &item.put),
            ("PATCH", &item.patch),
            ("DELETE", &item.delete),
        ];
        for (method, operation) in operations {
            let Some(operation) = operation else {
                continue;
            };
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
    }
    open.sort();
    let mut listed = PUBLIC.to_vec();
    listed.sort_unstable();
    assert_eq!(open, listed, "routes that admit a caller without a token");
    assert!(guarded > 60, "{guarded} guarded routes");
    assert!(admin > 5, "{admin} administrator routes");
}
