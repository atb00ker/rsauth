//! Every route of the API description that needs a sign-in refuses a request without a token,
//! and every administrator route refuses an ordinary account.

use axum::http::StatusCode;
use rsauth::{AuthConfig, MfaConfig, RsAuth};
use serde_json::json;
use sqlx::PgPool;
use utoipa::openapi::path::Operation;
use utoipa_axum::router::OpenApiRouter;

use crate::postgres::{
    ENCRYPTION_KEY, PASSWORD, SERVER, SETUP, create, encryption, register, send, token,
};
use rsauth::opaque::generate_setup;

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
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .encryption(encryption())
        .access_tokens(true)
        .mfa(MfaConfig::builder(ENCRYPTION_KEY).build().expect("mfa"))
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config)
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
    let (mut guarded, mut admin) = (0, 0);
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
            if !public(operation) {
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
    assert!(guarded > 20, "{guarded} guarded routes");
    assert!(admin > 5, "{admin} administrator routes");
}
