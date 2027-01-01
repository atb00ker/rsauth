use axum::Router;
use axum::http::StatusCode;
use rsauth::{AuthConfig, AuthConfigBuilder, AuthUser, MfaConfig, Role, RsAuth, Scope};
use serde_json::{Value, json};
use sqlx::PgPool;
use utoipa_axum::router::OpenApiRouter;

use crate::postgres::{
    AppState, PASSWORD, SERVER, SETUP, create, encryption, register, send, token,
};

const ISSUE: &str = "/api/auth/read-credentials";
const REVOKE: &str = "/api/auth/read-credentials/current";
const READ: &str = "/api/records";
const WRITE: &str = "/api/record/write";
const ADMIN_READ: &str = "/api/admin/records";

fn config() -> AuthConfigBuilder {
    AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(rsauth::opaque::generate_setup())
        .encryption(encryption())
        .read_credentials(true)
}

fn app(auth: &RsAuth) -> Router {
    let reads = OpenApiRouter::<AppState>::new()
        .route(
            READ,
            axum::routing::post(|user: AuthUser| async move { user.role.to_string() }),
        )
        .route_layer(auth.guard().scope(Scope::Read));
    let writes = OpenApiRouter::<AppState>::new()
        .route(
            WRITE,
            axum::routing::post(|| async { StatusCode::NO_CONTENT }),
        )
        .route_layer(auth.guard().scope(Scope::Write));
    let admin_reads = OpenApiRouter::<AppState>::new()
        .route(
            ADMIN_READ,
            axum::routing::post(|| async { StatusCode::NO_CONTENT }),
        )
        .route_layer(auth.guard().scope(Scope::Read).require(Role::Manager));
    let (router, _) = OpenApiRouter::<AppState>::new()
        .nest("/api", auth.router())
        .merge(reads)
        .merge(writes)
        .merge(admin_reads)
        .split_for_parts();
    router.with_state(AppState { label: "records" })
}

fn input(scopes: &[&str], name: &str) -> Value {
    json!({ "name": name, "scopes": scopes, "expiresInDays": 7 })
}

async fn issue(router: &Router, session: &str, name: &str) -> (String, String) {
    let (status, answer) = send(
        router,
        "POST",
        ISSUE,
        Some(session),
        Some(input(&["read"], name)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    assert_eq!(answer["data"]["accessToken"]["scopes"], json!(["read"]));
    (
        answer["data"]["token"]
            .as_str()
            .expect("credential")
            .to_owned(),
        answer["data"]["accessToken"]["id"]
            .as_str()
            .expect("id")
            .to_owned(),
    )
}

async fn setup(pool: &PgPool, config: AuthConfigBuilder) -> (RsAuth, Router, String) {
    rsauth::migrate(pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config.build().expect("config"))
        .build()
        .await
        .expect("auth");
    let router = app(&auth);
    let (status, registered) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let session = registered["data"]["token"]
        .as_str()
        .expect("session")
        .to_owned();
    (auth, router, session)
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn read_credentials_are_read_only_and_revoke_only_themselves(pool: PgPool) {
    let (auth, router, old_session) = setup(&pool, config()).await;
    assert!(auth.access_tokens().is_none());
    assert!(auth.read_credentials().is_some());
    sqlx::query("UPDATE auth.sessions SET created_at = now() - interval '1 hour', stepped_up_at = NULL, proven_at = NULL")
        .execute(&pool)
        .await
        .expect("aged fixture session");
    let (status, error) = send(
        &router,
        "POST",
        ISSUE,
        Some(&old_session),
        Some(input(&["read"], "Stale sign-in")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(error["code"], "REAUTH_REQUIRED");

    let session = token(&router, "root", PASSWORD).await;
    for scopes in [&[][..], &["write"][..], &["read", "write"][..]] {
        let (status, _) = send(
            &router,
            "POST",
            ISSUE,
            Some(&session),
            Some(input(scopes, "Invalid")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = send(
        &router,
        "POST",
        "/api/auth/tokens",
        Some(&session),
        Some(input(&["read"], "PAT")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (read, _) = issue(&router, &session, "MCP").await;
    let (other, other_id) = issue(&router, &session, "Second device").await;
    let (status, _) = send(&router, "DELETE", REVOKE, Some(&session), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&router, "POST", "/api/auth/logout", Some(&session), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    for (method, path, expected) in [
        ("POST", READ, StatusCode::OK),
        ("POST", WRITE, StatusCode::FORBIDDEN),
        ("GET", "/api/auth/me", StatusCode::UNAUTHORIZED),
        ("POST", "/api/auth/logout", StatusCode::UNAUTHORIZED),
    ] {
        let (status, _) = send(&router, method, path, Some(&read), None).await;
        assert_eq!(status, expected, "{method} {path}");
    }
    let (status, _) = send(
        &router,
        "POST",
        ISSUE,
        Some(&read),
        Some(input(&["read"], "Attempt to issue")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &router,
        "DELETE",
        &format!("/api/auth/read-credentials/{other_id}"),
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(&router, "DELETE", REVOKE, Some(&read), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        send(&router, "POST", READ, Some(&read), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&router, "POST", READ, Some(&other), None).await.0,
        StatusCode::OK
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn read_credentials_follow_current_role_and_access_cutoffs(pool: PgPool) {
    let (_, router, root) = setup(&pool, config()).await;
    let id = create(&router, &root, "reader").await;
    let (status, _) = send(
        &router,
        "PATCH",
        &format!("/api/admin/users/{id}"),
        Some(&root),
        Some(json!({ "role": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session = token(&router, "reader", PASSWORD).await;
    let (read, _) = issue(&router, &session, "Live role").await;
    let (expires, _) = issue(&router, &session, "Expire here").await;
    assert_eq!(
        send(&router, "POST", ADMIN_READ, Some(&read), None).await.0,
        StatusCode::NO_CONTENT
    );

    sqlx::query("UPDATE auth.users SET role = 'user' WHERE username = 'reader'")
        .execute(&pool)
        .await
        .expect("changed fixture role");
    let (status, role) = send(&router, "POST", READ, Some(&read), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(role, "user");
    assert_eq!(
        send(&router, "POST", ADMIN_READ, Some(&read), None).await.0,
        StatusCode::FORBIDDEN
    );

    sqlx::query("UPDATE auth.access_tokens SET expires_at = now() - interval '1 minute' WHERE name = 'Expire here'")
        .execute(&pool).await.expect("expired fixture credential");
    assert_eq!(
        send(&router, "POST", READ, Some(&expires), None).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (status, _) = send(
        &router,
        "POST",
        &format!("/api/admin/users/{id}/enroll"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        send(&router, "POST", READ, Some(&read), None).await.0,
        StatusCode::UNAUTHORIZED
    );

    let (restored, _) = issue(&router, &root, "Restore").await;
    let mut tx = pool.begin().await.expect("restore transaction");
    let counts = rsauth::end_restored_access(&mut tx)
        .await
        .expect("ended access");
    assert!(counts.access_tokens >= 1);
    tx.commit().await.expect("committed");
    assert_eq!(
        send(&router, "POST", READ, Some(&restored), None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_personal_token_cannot_use_read_credential_logout(pool: PgPool) {
    let (_, router, session) = setup(&pool, config().access_tokens(true)).await;
    let (status, response) = send(
        &router,
        "POST",
        "/api/auth/tokens",
        Some(&session),
        Some(input(&["read"], "Personal")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let personal = response["data"]["token"].as_str().expect("token");
    assert_eq!(
        send(&router, "DELETE", REVOKE, Some(personal), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&router, "POST", READ, Some(personal), None).await.0,
        StatusCode::OK
    );
    let (read, _) = issue(&router, &session, "Delegated").await;
    assert_eq!(
        send(&router, "DELETE", REVOKE, Some(&read), None).await.0,
        StatusCode::NO_CONTENT
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn read_credential_issuance_requires_configured_mfa(pool: PgPool) {
    let config = config().mfa(
        MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
            .required_roles(vec![Role::Administrator])
            .build()
            .expect("MFA"),
    );
    let (_, router, session) = setup(&pool, config).await;
    let (status, response) = send(
        &router,
        "POST",
        ISSUE,
        Some(&session),
        Some(input(&["read"], "MCP")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{response}");
    assert_eq!(response["code"], "MFA_ENROLLMENT_REQUIRED");
}
