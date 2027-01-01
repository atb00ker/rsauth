//! End to end through the facade on a real Postgres: migrate, the startup schema check, and the
//! auth routes plus a guarded application route over HTTP (`tower` oneshot), with the real
//! OPAQUE protocol (the facade's Rust client plays the browser) and random tokens.
//!
//! `#[sqlx::test]` gives each test a throwaway database on the server that `DATABASE_URL` points
//! at. The tests are ignored by default;
//! `cargo test --workspace --all-features -- --ignored` runs them.

mod device_browser;
#[cfg(feature = "password")]
mod read_credentials;
#[cfg(all(
    feature = "apple",
    feature = "auth0",
    feature = "email",
    feature = "forward",
    feature = "google",
    feature = "microsoft",
    feature = "oidc",
    feature = "okta",
    feature = "passkey",
    feature = "password"
))]
mod route_access;
#[cfg(all(feature = "password", feature = "vault-os"))]
mod sharing_answers;
#[cfg(all(feature = "password", feature = "vault-os"))]
mod sharing_renewal;
#[cfg(feature = "vault-os")]
mod sharing_transaction;
#[cfg(feature = "vault-os")]
mod vault_job_transaction;
#[cfg(all(feature = "password", feature = "vault-os"))]
mod vault_transfer;

use rsauth_core::testing::SERVER;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rsauth::base64url::{decode, encode};
use rsauth::opaque::{ClientError, Login, Registration, generate_setup};
use rsauth::{
    AuthConfig, AuthUser, BuildError, EncryptionConfig, Role, RsAuth, Scope, UserChanges,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use utoipa_axum::router::OpenApiRouter;

const SETUP: &str = "a-long-enough-setup-token";
const PASSWORD: &str = "correct horse battery staple";
const ENCRYPTION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_ENCRYPTION_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn encryption() -> EncryptionConfig {
    EncryptionConfig::new(ENCRYPTION_KEY).expect("valid key")
}

fn config() -> AuthConfig {
    AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .encryption(encryption())
        .lockout_threshold(2)
        .build()
        .expect("valid config")
}

#[derive(Clone)]
struct AppState {
    label: &'static str,
}

/// The documented integration: auth routes and a guarded application route under `/api`.
fn app(auth: &RsAuth) -> Router {
    let widgets = OpenApiRouter::<AppState>::new()
        .route(
            "/widgets",
            axum::routing::get(|State(app): State<AppState>, user: AuthUser| async move {
                format!("{} of {} ({})", app.label, user.username, user.role)
            }),
        )
        .layer(auth.guard());
    let admin_only = OpenApiRouter::<AppState>::new()
        .route("/reports", axum::routing::get(|| async { "reports" }))
        .layer(auth.guard().require(Role::Administrator));
    let (router, _) = OpenApiRouter::<AppState>::new()
        .nest("/api", auth.router().merge(widgets).merge(admin_only))
        .split_for_parts();
    router.with_state(AppState { label: "widgets" })
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 4], 40_000))))
        .header("user-agent", "example-agent/1.0");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .expect("valid request");
    let response = router.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// The bytes of the base64url field `key` of an answer's `data`.
fn data(body: &Value, key: &str) -> Vec<u8> {
    decode(body["data"][key].as_str().expect(key)).expect(key)
}

/// Registers `username` with [`PASSWORD`] over OPAQUE (two round trips); the finish's answer.
async fn register(router: &Router, username: &str, setup: Option<&str>) -> (StatusCode, Value) {
    let (registration, request) = Registration::start(PASSWORD, 15).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/register/start",
        None,
        Some(json!({ "username": username, "registrationRequest": encode(&request) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let registered = registration
        .finish(PASSWORD, &data(&body, "registrationResponse"))
        .expect("finishes");
    send(
        router,
        "POST",
        "/api/auth/opaque/register/finish",
        None,
        Some(json!({
            "registration": body["data"]["registration"],
            "displayName": username,
            "setupToken": setup,
            "registrationRecord": encode(&registered.upload),
        })),
    )
    .await
}

/// Signs in over OPAQUE: the start's answer when it fails, `None` when the client finds the
/// password wrong (it then sends nothing, as a browser would), or the finish's answer.
async fn login(router: &Router, username: &str, password: &str) -> Option<(StatusCode, Value)> {
    let (client, request) = Login::start(password).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/login/start",
        None,
        Some(json!({ "username": username, "credentialRequest": encode(&request) })),
    )
    .await;
    if status != StatusCode::OK {
        return Some((status, body));
    }
    match client.finish(password, &data(&body, "credentialResponse")) {
        Ok(logged) => Some(
            send(
                router,
                "POST",
                "/api/auth/opaque/login/finish",
                None,
                Some(json!({
                    "login": body["data"]["login"],
                    "credentialFinalization": encode(&logged.finalization),
                    "serverProof": server_proof(&logged),
                })),
            )
            .await,
        ),
        Err(ClientError::Rejected) => None,
        Err(error) => panic!("client failed: {error}"),
    }
}

/// What the client of the server at [`SERVER`] sends with a finalization.
fn server_proof(logged: &rsauth::opaque::LoggedIn) -> String {
    let key = encode(&logged.session_key);
    rsauth::bind_to_server(SERVER, &key).expect("bound")
}

/// Confirms `password` in the session of `token`, with the real client.
async fn confirm(router: &Router, token: &str, username: &str, password: &str) {
    let (client, request) = Login::start(password).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/login/start",
        None,
        Some(json!({ "username": username, "credentialRequest": encode(&request) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let logged = client
        .finish(password, &data(&body, "credentialResponse"))
        .expect("the password");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/confirm",
        Some(token),
        Some(json!({
            "login": body["data"]["login"],
            "credentialFinalization": encode(&logged.finalization),
            "serverProof": server_proof(&logged),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

/// The session token of a sign-in with `password` that must succeed without a second step.
async fn token(router: &Router, username: &str, password: &str) -> String {
    let (status, body) = login(router, username, password)
        .await
        .expect("the right password");
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"]["token"].as_str().expect("token").to_owned()
}

/// Sets `password` with an administrator's enrollment (two round trips); the finish's answer.
async fn enroll(router: &Router, enrollment: &Value, password: &str) -> (StatusCode, Value) {
    let (client, request) = Registration::start(password, 15).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/enroll/start",
        None,
        Some(json!({ "enrollment": enrollment, "registrationRequest": encode(&request) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let registered = client
        .finish(password, &data(&body, "registrationResponse"))
        .expect("finishes");
    send(
        router,
        "POST",
        "/api/auth/opaque/enroll/finish",
        None,
        Some(json!({
            "registration": body["data"]["registration"],
            "registrationRecord": encode(&registered.upload),
        })),
    )
    .await
}

/// An account the administrator `admin` invites and that enrolls [`PASSWORD`]; its id.
async fn create(router: &Router, admin: &str, username: &str) -> String {
    let (status, body) = send(
        router,
        "POST",
        "/api/admin/users/invite",
        Some(admin),
        Some(json!({ "username": username, "displayName": username, "role": "user" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, finished) = enroll(router, &body["data"]["enrollment"], PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{finished}");
    body["data"]["user"]["id"].as_str().expect("id").to_owned()
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn serves_the_auth_routes_on_postgres(pool: PgPool) {
    let before = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect_err("not migrated yet");
    assert!(
        matches!(before, BuildError::SchemaOutdated { ref pending } if !pending.is_empty()),
        "{before:?}"
    );
    assert_eq!(
        before.to_string(),
        "Auth schema is out of date: run migrations"
    );

    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);

    let (status, body) = send(&router, "GET", "/api/auth/setup", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["needsSetup"], true);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["user"]["role"], "administrator");
    let root = body["data"]["token"].as_str().expect("token").to_owned();
    assert_eq!(root.len(), 43);

    // The token is stored as a hash only, and the session records the client.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM auth.sessions")
        .fetch_all(&pool)
        .await
        .expect("sessions");
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0], root.as_bytes());
    let (status, body) = send(&router, "GET", "/api/auth/sessions", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["ip"], "198.51.100.4");
    assert_eq!(body["items"][0]["userAgent"], "example-agent/1.0");
    assert_eq!(body["items"][0]["current"], true);

    let (status, body) = send(&router, "GET", "/api/widgets", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!("widgets of root (administrator)"));
    let (status, _) = send(&router, "GET", "/api/reports", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK);

    // An administrator invites a user, who enrolls a password, signs in, and is kept out of
    // admin-only routes.
    let alice_id = create(&router, &root, "alice").await;
    let alice = token(&router, "Alice", PASSWORD).await;
    let (status, body) = send(&router, "GET", "/api/widgets", Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!("widgets of alice (user)"));
    let (status, body) = send(&router, "GET", "/api/reports", Some(&alice), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "FORBIDDEN");
    let (status, _) = send(&router, "GET", "/api/admin/users", Some(&alice), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Two wrong passwords lock the account, persisted in auth.users: the client finds them
    // wrong, and each start counted as a failure.
    for _ in 0..2 {
        assert!(login(&router, "alice", "a wrong password").await.is_none());
    }
    let (status, body) = login(&router, "alice", PASSWORD).await.expect("refused");
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["code"], "ACCOUNT_LOCKED");
    let (status, body) = send(
        &router,
        "GET",
        &format!("/api/admin/users/{alice_id}"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["lockedUntil"].is_string(), "{body}");
    let (status, _) = send(
        &router,
        "POST",
        &format!("/api/admin/users/{alice_id}/unlock"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    token(&router, "alice", PASSWORD).await;

    // Logging out revokes the session at once; deleting the account removes its rows.
    let (status, _) = send(&router, "POST", "/api/auth/logout", Some(&alice), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(&router, "GET", "/api/widgets", Some(&alice), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &router,
        "DELETE",
        &format!("/api/admin/users/{alice_id}"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM auth.users) + (SELECT count(*) FROM auth.sessions)",
    )
    .fetch_one(&pool)
    .await
    .expect("counted");
    // root and root's one session.
    assert_eq!(left, 2);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn refuses_a_newer_schema(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::query(
        "INSERT INTO auth._sqlx_migrations \
         (version, description, success, checksum, execution_time) \
         VALUES (99990101000000, 'from a newer release', true, '\\x00', 0)",
    )
    .execute(&pool)
    .await
    .expect("recorded a newer migration");
    rsauth::migrate(&pool)
        .await
        .expect_err("an older version refuses to migrate a newer schema");

    let error = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect_err("newer schema");
    assert!(
        matches!(error, BuildError::SchemaNewer { ref unknown } if unknown == &[99_990_101_000_000]),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "Auth schema is newer than this version of rsauth"
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn refuses_a_changed_migration(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::query("UPDATE auth._sqlx_migrations SET checksum = '\\x01'")
        .execute(&pool)
        .await
        .expect("changed checksums");
    let error = RsAuth::builder()
        .pool(pool)
        .config(config())
        .build()
        .await
        .expect_err("changed schema");
    assert!(
        matches!(error, BuildError::SchemaChanged { .. }),
        "{error:?}"
    );
}

/// The upgrade notes' reset of a schema made by an earlier commit: the server refuses the changed
/// baseline, then dropping the `auth` schema and migrating again gives a schema that seals
/// display names and signs people in.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn recreates_a_schema_from_an_earlier_commit(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::query("UPDATE auth._sqlx_migrations SET checksum = '\\x01'")
        .execute(&pool)
        .await
        .expect("changed checksums");
    rsauth::migrate(&pool)
        .await
        .expect_err("a changed baseline does not migrate");

    sqlx::query("DROP SCHEMA auth CASCADE")
        .execute(&pool)
        .await
        .expect("dropped the schema");
    rsauth::migrate(&pool).await.expect("migrated again");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(stored_name(&pool, "root").await[0], 1, "sealed");
    let (status, body) = login(&router, "root", PASSWORD).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["user"]["displayName"], "root");
}

/// A restored session, personal access token and unused account link all stop working.
#[cfg(feature = "password")]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn ends_all_three_restored_credentials(pool: PgPool) {
    use rsauth::{AuthError, Invitee, NewAccessToken};

    rsauth::migrate(&pool).await.expect("migrated");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .encryption(encryption())
        .access_tokens(true)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .build()
        .await
        .expect("built");
    let (status, body) = register(&app(&auth), "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED);
    let session = body["data"]["token"].as_str().expect("session");
    let caller = auth
        .service()
        .verify(session)
        .await
        .expect("active session");
    let tokens = auth.access_tokens().expect("enabled tokens");
    let token = tokens
        .create(
            &caller,
            NewAccessToken::new("Restore check", vec![Scope::Read], 1),
        )
        .await
        .expect("created access token");
    tokens
        .verify(token.token.expose(), Scope::Read)
        .await
        .expect("usable token");
    let invitee = Invitee::new("invitee", "Invitee", Role::User).expect("valid invitee");
    let invite = auth
        .admin()
        .invite(&caller, invitee)
        .await
        .expect("invited");
    let (_, request) = Registration::start(PASSWORD, 15).expect("registration request");
    let opaque = auth.opaque().expect("passwords");
    opaque
        .enroll_start(invite.token.expose(), &request)
        .await
        .expect("active link");

    let mut transaction = pool.begin().await.expect("transaction");
    let ended = rsauth::end_restored_access(&mut transaction)
        .await
        .expect("restore cleanup");
    assert_eq!(
        (ended.sessions, ended.access_tokens, ended.account_links),
        (1, 1, 1)
    );
    transaction.commit().await.expect("committed");

    assert!(matches!(
        auth.service().verify(session).await,
        Err(AuthError::Unauthorized)
    ));
    assert!(matches!(
        tokens.verify(token.token.expose(), Scope::Read).await,
        Err(AuthError::Unauthorized)
    ));
    assert!(matches!(
        opaque.enroll_start(invite.token.expose(), &request).await,
        Err(AuthError::Validation { .. })
    ));
}

/// Personal access tokens on Postgres (ADR-022): created from a session, admitted only by a
/// scoped route, refused after revocation and while the account is disabled.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn serves_access_tokens_on_postgres(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .encryption(encryption())
        .access_tokens(true)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .build()
        .await
        .expect("built");
    let service = OpenApiRouter::<AppState>::new()
        .route(
            "/service",
            axum::routing::get(|user: AuthUser| async move { user.username.to_string() }),
        )
        .layer(auth.guard().scope(Scope::Write));
    let (router, _) = OpenApiRouter::<AppState>::new()
        .nest("/api", auth.router().merge(service))
        .split_for_parts();
    let router = router.with_state(AppState { label: "widgets" });
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let session = body["data"]["token"].as_str().expect("token").to_owned();

    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/tokens",
        Some(&session),
        Some(json!({ "name": "MCP", "scopes": ["read", "write"], "expiresInDays": 7 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["data"]["token"].as_str().expect("token").to_owned();
    let id = body["data"]["accessToken"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT token_hash FROM auth.access_tokens WHERE name = 'MCP'")
            .fetch_one(&pool)
            .await
            .expect("stored");
    assert_eq!(stored.len(), 32, "only the hash is stored");

    let (status, body) = send(&router, "GET", "/api/service", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, "root");
    let (status, _) = send(&router, "GET", "/api/service", Some(&session), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a session is not a token");
    let (status, _) = send(&router, "GET", "/api/auth/me", Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a token is not a session");

    let (status, body) = send(&router, "GET", "/api/auth/tokens", Some(&session), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["scopes"], json!(["read", "write"]));
    assert!(
        body["items"][0]["lastUsedAt"].is_string(),
        "use is recorded"
    );

    let (status, _) = send(
        &router,
        "DELETE",
        &format!("/api/auth/tokens/{id}"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(&router, "GET", "/api/service", Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked");

    // An administrator's change of the account ends its tokens with its sessions.
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/tokens",
        Some(&session),
        Some(json!({ "name": "Script", "scopes": ["write"], "expiresInDays": 7 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["data"]["token"].as_str().expect("token").to_owned();
    let root = auth.service().verify(&session).await.expect("session");
    auth.admin()
        .update(
            &root,
            root.user_id,
            UserChanges::new().role(Role::Administrator),
        )
        .await
        .expect("updated");
    let (status, _) = send(&router, "GET", "/api/service", Some(&token), None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked with the sessions"
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.access_tokens")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(left, 0);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn deleting_a_referenced_account_answers_409(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::raw_sql("CREATE TABLE notes (author_id uuid NOT NULL REFERENCES auth.users (id))")
        .execute(&pool)
        .await
        .expect("created the application table");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (_, body) = register(&router, "root", Some(SETUP)).await;
    let root = body["data"]["token"].as_str().expect("token").to_owned();
    let id = create(&router, &root, "author").await;
    sqlx::query("INSERT INTO notes (author_id) VALUES ($1::uuid)")
        .bind(&id)
        .execute(&pool)
        .await
        .expect("inserted");

    let uri = format!("/api/admin/users/{id}");
    let (status, body) = send(&router, "DELETE", &uri, Some(&root), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "USER_IN_USE");
    let (status, _) = send(&router, "GET", &uri, Some(&root), None).await;
    assert_eq!(status, StatusCode::OK, "the account is still there");
}

/// Security keys over HTTP on Postgres: registration, the key as the second step of sign-in,
/// and removal with a fresh assertion, through the facade's Postgres key storage. The verifier
/// is `FakeKeys` (`RsAuthBuilder::webauthn_verifier`), so no authenticator is needed.
#[cfg(feature = "testing")]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn serves_security_keys_on_postgres(pool: PgPool) {
    use std::sync::Arc;

    use rsauth::testing::FakeKeys;
    use rsauth::{MfaConfig, WebAuthnConfig};

    /// base64url without padding, as browsers write binary fields.
    fn encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let triple = chunk.iter().enumerate().fold(0u32, |acc, (index, byte)| {
                acc | (u32::from(*byte) << (16 - 8 * index))
            });
            for index in 0..=chunk.len() {
                let sextet = (triple >> (18 - 6 * index)) & 0x3f;
                out.push(char::from(
                    ALPHABET[usize::try_from(sextet).expect("small")],
                ));
            }
        }
        out
    }

    fn decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
        for symbol in text.bytes() {
            let value = ALPHABET
                .iter()
                .position(|candidate| *candidate == symbol)
                .expect("base64url");
            bits = (bits << 6) | u32::try_from(value).expect("small");
            count += 6;
            if count >= 8 {
                count -= 8;
                bytes.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
            }
        }
        bytes
    }

    // What the client hands the browser: the challenge, made its server's (ADR-027).
    let challenge = |options: &Value| {
        let challenge = options["data"]["challenge"].as_str().expect("set");
        decode(&rsauth::bind_to_server(SERVER, challenge).expect("bound"))
    };
    let assertion = |options: &Value, count: u32| {
        let made = FakeKeys::assertion(b"key-1", b"public-1", &challenge(options), count);
        json!({
            "id": encode(&made.credential_id),
            "rawId": encode(&made.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": encode(&made.client_data),
                "authenticatorData": encode(&made.authenticator_data),
                "signature": encode(&made.signature),
            },
        })
    };

    rsauth::migrate(&pool).await.expect("migrated");
    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .encryption(encryption())
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .webauthn_verifier(Arc::new(FakeKeys))
        .device_client("example", "/device")
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["data"]["token"].as_str().expect("token").to_owned();
    confirm(&router, &token, "root", PASSWORD).await;
    let (status, options) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/register/begin",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let made = FakeKeys::attestation(b"key-1", b"public-1", &challenge(&options));
    let credential = json!({
        "id": encode(&made.credential_id),
        "rawId": encode(&made.credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": encode(&made.client_data),
            "attestationObject": encode(&made.attestation_object),
            "transports": ["usb"],
        },
        "clientExtensionResults": { "credProps": { "rk": false } },
    });
    let (status, key) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/register/finish",
        Some(&token),
        Some(json!({ "credential": credential })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    assert_eq!(key["data"]["label"], "Security key");
    assert_eq!(key["data"]["discoverable"], false);

    let (status, grant) = device_form(&router, "code", "client_id=example".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    let decision = json!({"userCode":grant["user_code"],"approve":true});
    let path = "/api/auth/device/decision";

    let (status, step) = login(&router, "root", PASSWORD)
        .await
        .expect("the right password");
    assert_eq!(status, StatusCode::ACCEPTED, "{step}");
    let factors = step["data"]["factors"].as_array().expect("factors").clone();
    assert!(factors.contains(&json!("webauthn")), "{factors:?}");
    let step = step["data"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let (status, options) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/begin",
        None,
        Some(json!({ "challenge": step })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    // An authenticator without a counter answers zero, which passes while the stored one is zero.
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/finish",
        None,
        Some(json!({ "challenge": step, "credential": assertion(&options, 0) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a zero counter is allowed: {body}");
    let signed = body["data"]["token"].as_str().expect("token").to_owned();

    // Approval uses the same session that just completed the WebAuthn-only second step.
    assert_eq!(
        send(&router, "POST", path, Some(&signed), Some(decision))
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    let (status, options) = send(
        &router,
        "POST",
        "/api/auth/mfa/step-up/webauthn/begin",
        Some(&signed),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let path = format!(
        "/api/auth/mfa/webauthn/{}",
        key["data"]["id"].as_str().expect("id")
    );
    let (status, body) = send(
        &router,
        "DELETE",
        &path,
        Some(&signed),
        Some(json!({ "credential": assertion(&options, 5) })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, list) = send(
        &router,
        "GET",
        "/api/auth/mfa/webauthn",
        Some(&signed),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 0);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.webauthn_challenges")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(left, 0, "every ceremony was single use");
}

/// OPAQUE over HTTP on Postgres with the real protocol: the facade's Rust client registers,
/// signs in, fails with a wrong password, changes the password, and enrolls an invited and then
/// reset account through the routes, as a browser with `@serenity-kit/opaque` would.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn serves_opaque_on_postgres(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["user"]["role"], "administrator");

    let root = token(&router, "root", PASSWORD).await;
    let (status, body) = send(&router, "GET", "/api/widgets", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(login(&router, "root", "a wrong password").await.is_none());

    // Change the password: prove the current one and register the new one in one exchange.
    let new = "another long passphrase";
    let (current, credential_request) = Login::start(PASSWORD).expect("starts");
    let (next, registration_request) = Registration::start(new, 15).expect("starts");
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/opaque/password/start",
        Some(&root),
        Some(json!({
            "credentialRequest": encode(&credential_request),
            "registrationRequest": encode(&registration_request),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let proven = current
        .finish(PASSWORD, &data(&body, "credentialResponse"))
        .expect("the current password");
    let record = next
        .finish(new, &data(&body, "registrationResponse"))
        .expect("finishes");
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/opaque/password/finish",
        Some(&root),
        Some(json!({
            "change": body["data"]["change"],
            "credentialFinalization": encode(&proven.finalization),
            "serverProof": server_proof(&proven),
            "registrationRecord": encode(&record.upload),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(login(&router, "root", PASSWORD).await.is_none());
    let root = token(&router, "root", new).await;

    // An administrator invites an account, and the person enrolls with the real client.
    let bob_id = create(&router, &root, "bob").await;
    assert!(
        signs_in(&router, "bob", PASSWORD).await,
        "the enrolled password opens the record"
    );
    // A reset hands out a new enrollment and the old password stops working.
    let (status, body) = send(
        &router,
        "POST",
        &format!("/api/admin/users/{bob_id}/enroll"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!signs_in(&router, "bob", PASSWORD).await);
    let (status, body) = enroll(&router, &body["data"]["enrollment"], new).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(signs_in(&router, "bob", new).await);

    // No route takes the password itself.
    let (status, _) = send(
        &router,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "root", "password": new })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Whether `username` signs in with `password`.
async fn signs_in(router: &Router, username: &str, password: &str) -> bool {
    login(router, username, password)
        .await
        .is_some_and(|(status, _)| status == StatusCode::OK)
}

/// The stored display name of `username`.
async fn stored_name(pool: &PgPool, username: &str) -> Vec<u8> {
    sqlx::query_scalar("SELECT display_name FROM auth.users WHERE username = $1")
        .bind(username)
        .fetch_one(pool)
        .await
        .expect("stored")
}

/// Display names are sealed in the database under `AUTH_ENCRYPTION_KEY` and read back in the clear
/// (ADR-020).
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn seals_display_names_on_postgres(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let setup = generate_setup();
    let config = |encryption: Option<EncryptionConfig>| {
        let builder = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(setup.clone());
        match encryption {
            Some(encryption) => builder.encryption(encryption),
            None => builder,
        }
        .build()
        .expect("valid config")
    };
    let start = |encryption: Option<EncryptionConfig>| {
        RsAuth::builder()
            .pool(pool.clone())
            .config(config(encryption))
            .build()
    };
    let missing = start(None).await.expect_err("no encryption key");
    assert!(
        matches!(missing, BuildError::MissingEncryptionKey),
        "{missing:?}"
    );

    let auth = start(Some(encryption())).await.expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["user"]["displayName"], "root");
    let first = stored_name(&pool, "root").await;
    assert_eq!(first[0], 1, "sealed with version 1");
    assert!(
        !first.windows(4).any(|window| window == b"root"),
        "the name is not stored in the clear"
    );

    let (status, body) = login(&app(&auth), "root", PASSWORD)
        .await
        .expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["user"]["displayName"], "root");
}

/// Losing `AUTH_ENCRYPTION_KEY` stops no sign-in: the username stands in for the name, and an
/// unlocked device gives the server its copy of the data key again (ADR-028).
#[cfg(feature = "vault-os")]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_lost_encryption_key_stops_no_sign_in(pool: PgPool) {
    use rsauth::vault::{Header, OsRandom, Repair};

    rsauth::migrate(&pool).await.expect("migrated");
    let setup = generate_setup();
    let start = |encryption: EncryptionConfig| {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(setup.clone())
            .encryption(encryption)
            .build()
            .expect("valid config");
        RsAuth::builder().pool(pool.clone()).config(config).build()
    };
    let auth = start(encryption()).await.expect("built");
    let router = app(&auth);
    let (status, registered) = register(&router, "ann", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let account = registered["data"]["user"]["id"].as_str().expect("account");
    let person = sharing_person(&router, account, "ann", Some(auth.vault().server_key())).await;
    let renamed = json!({ "displayName": "Ann Example" });
    let (status, body) = send(
        &router,
        "PATCH",
        "/api/auth/me",
        Some(&person.token),
        Some(renamed),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let other = EncryptionConfig::new(OTHER_ENCRYPTION_KEY).expect("valid key");
    let auth = start(other).await.expect("built");
    let router = app(&auth);
    let (status, body) = login(&router, "ann", PASSWORD).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["user"]["displayName"], "ann");
    let token = body["data"]["token"].as_str().expect("token");
    let user = auth
        .service()
        .verify(token)
        .await
        .expect("verified")
        .user_id;
    assert!(!auth.vault().server_can_open(user).await.expect("read"));

    let (status, body) = send(&router, "GET", "/api/auth/vault", Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let header: Header = sharing_data(&body);
    assert!(header.slots.iter().any(|slot| slot.stale));
    let (status, body) = send(&router, "GET", "/api/auth/vault/server", Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let server = body["data"]["publicKey"].as_str().expect("key");
    let repair: Repair = person
        .keys
        .repair(&mut OsRandom, &header, server, account)
        .expect("repair");
    let (status, body) = send(
        &router,
        "PUT",
        "/api/auth/vault/server",
        Some(token),
        sharing_json(repair),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(auth.vault().server_can_open(user).await.expect("read"));
}

/// Two people whose accounts only their devices open share a record the server cannot read, with
/// the client library over HTTP (ADR-024, ADR-029): a removed member keeps what they had and
/// cannot read what is written after.
#[cfg(feature = "vault-os")]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn encrypted_accounts_share_on_postgres(pool: PgPool) {
    use rsauth::vault::{
        Access, Current, Familiarity, GroupPage, GroupState, Header, KeyRing, Keys, Operation,
        OsRandom, People, RecoveryKey, Sharing, State, Trust, VaultError, new_id,
    };

    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (_, root) = register(&router, "ann", Some(SETUP)).await;
    let ann_id = root["data"]["user"]["id"].as_str().expect("id");
    let root_token = root["data"]["token"].as_str().expect("token");
    let bob_id = create(&router, root_token, "bob").await;
    let mut ann = sharing_person(&router, ann_id, "ann", None).await;
    let mut bob = sharing_person(&router, &bob_id, "bob", None).await;
    let access = Access::EndToEnd;
    let source = &mut OsRandom;

    let key = sharing_person_key(&router, &ann.token, &bob_id).await;
    assert_eq!(key.code(&bob_id), bob.identity.public().code(&bob_id));
    assert_eq!(
        ann.trust.familiarity(&bob_id, &key).unwrap(),
        Familiarity::New
    );
    ann.trust.accept(&bob_id, &key, true).unwrap();
    let people = People::from([(bob_id.clone(), Some(key))]);
    let id = new_id(source);
    let mut ann_ring = KeyRing::new();
    ann.read_ring(&router, access, &mut ann_ring).await;
    let created = ann
        .share_changes(
            &router,
            access,
            &mut ann_ring,
            1,
            &[
                Operation::Create {
                    group: id.clone(),
                    parent: None,
                },
                Operation::Share {
                    group: id.clone(),
                    people: vec![bob_id.clone()],
                    inside: Vec::new(),
                },
            ],
            &people,
        )
        .await;
    let groups = "/api/auth/sharing/groups";
    let (status, answer) = send(&router, "GET", groups, Some(&bob.token), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let page: GroupPage = sharing_data(&answer);
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].id, id);
    assert!(!page.groups[0].accepted);
    let one = format!("{groups}/{id}");
    let (status, answer) = send(
        &router,
        "POST",
        &format!("{one}/accept"),
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");

    let ann_key = sharing_person_key(&router, &bob.token, ann_id).await;
    bob.trust.accept(ann_id, &ann_key, true).unwrap();
    let record = ann_ring
        .group(&id)
        .unwrap()
        .keys()
        .seal_record(source, "my-app/note/v1", "note", "1", b"milk")
        .unwrap();
    let (_, answer) = send(&router, "GET", &one, Some(&bob.token), None).await;
    let state: GroupState = sharing_data(&answer);
    assert!(state.members.iter().all(|member| !member.open), "{answer}");
    let mut bob_ring = KeyRing::new();
    bob.read_ring(&router, access, &mut bob_ring).await;
    let old_key = bob_ring.group(&id).unwrap().keys().clone();
    assert_eq!(
        old_key
            .open_record("my-app/note/v1", "note", "1", &record)
            .unwrap()
            .as_slice(),
        b"milk"
    );
    let save = sharing_json(bob.identity.save(source, &bob.keys, &bob.trust, 1).unwrap());
    let sharing = "/api/auth/sharing";
    let (status, answer) = send(&router, "PUT", sharing, Some(&bob.token), save.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = send(&router, "PUT", sharing, Some(&bob.token), save).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "SHARING_CONFLICT");
    let (_, answer) = send(&router, "GET", sharing, Some(&bob.token), None).await;
    let stored: Sharing = sharing_data(&answer);
    let (_, trust) = stored.open(&bob.keys, &bob_id, 2, access).unwrap();
    assert_eq!(trust, bob.trust);

    let bob_user = auth.service().verify(&bob.token).await.unwrap().user_id;
    let attempted = rsauth_core::testing::sharing_batches::shared(
        rsauth::GroupId::parse(&id, "group").unwrap(),
        false,
        bob_user,
        (2, 10),
        None,
        vec![rsauth_core::testing::sharing_batches::member(
            bob_user, true, false,
        )],
        &[],
    );
    let rsauth::HeaderInput { header, signature } = &attempted.headers[0];
    let (status, answer) = send(
        &router, "POST", SHARING_CHANGES, Some(&bob.token),
        Some(json!({
            "proof": bob.keys.proof(),
            "groups": [{ "id": id, "new": false, "headers": [{ "header": header, "signature": signature }] }],
        })),
    ).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    let freshened = ann
        .share_changes(
            &router,
            access,
            &mut ann_ring,
            created.revision.unwrap(),
            &[Operation::Remove {
                group: id.clone(),
                people: vec![bob_id.clone()],
            }],
            &people,
        )
        .await;
    assert!(freshened.position > created.position);
    let (status, _) = send(&router, "GET", &one, Some(&bob.token), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let later = ann_ring
        .group(&id)
        .unwrap()
        .keys()
        .seal_record(source, "my-app/note/v1", "note", "2", b"bread")
        .unwrap();
    let refusal = old_key.open_record("my-app/note/v1", "note", "2", &later);
    assert!(matches!(refusal, Err(VaultError::Damaged)), "{refusal:?}");

    let mut second = ann.clone();
    second.trust = Trust::new();
    let mut second_ring = KeyRing::new();
    second.read_ring(&router, access, &mut second_ring).await;
    let group = second_ring
        .group(&id)
        .expect("a new device opens the group");
    let before = group.key(&old_key.kid().to_string()).unwrap();
    assert_eq!(
        before
            .open_record("my-app/note/v1", "note", "1", &record)
            .unwrap()
            .as_slice(),
        b"milk"
    );
    assert_eq!(
        group
            .keys()
            .open_record("my-app/note/v1", "note", "2", &later)
            .unwrap()
            .as_slice(),
        b"bread"
    );

    bob.read_ring(&router, access, &mut bob_ring).await;
    assert!(bob_ring.group(&id).is_none());
    let (_, answer) = send(&router, "GET", "/api/auth/vault", Some(&bob.token), None).await;
    let header: Header = sharing_data(&answer);
    let fresh = Keys::generate(source);
    let slot = new_id(source);
    let paper = RecoveryKey::generate(source);
    let slot = fresh.recovery(source, &slot, "Paper", &paper).unwrap();
    let current = Current {
        keys: &bob.keys,
        header: &header,
        seen: None,
    };
    let state = State {
        identity: &bob.identity,
        trust: &bob.trust,
        revision: 2,
    };
    let (rotation, _) = fresh
        .rotate(source, current, vec![slot], state, &bob_ring, None)
        .unwrap();
    let (status, answer) = send(
        &router,
        "POST",
        "/api/auth/vault/rotate",
        Some(&bob.token),
        sharing_json(rotation),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, answer) = send(&router, "GET", sharing, Some(&bob.token), None).await;
    let stored: Sharing = sharing_data(&answer);
    stored
        .open(&fresh, &bob_id, 3, access)
        .expect("under the new key");
    assert!(matches!(
        stored.open(&bob.keys, &bob_id, 3, access),
        Err(VaultError::OtherKey)
    ));

    let (status, answer) = send(
        &router,
        "POST",
        &format!("{one}/leave"),
        Some(&ann.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "LAST_MANAGER");
    let (status, answer) = send(
        &router,
        "POST",
        SHARING_CHANGES,
        Some(&ann.token),
        Some(json!({ "proof": ann.keys.proof(), "delete": [id] })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(
        auth.sharing()
            .remove(&[rsauth::GroupId::parse(&id, "group").unwrap()])
            .await
            .unwrap(),
        1
    );
    let (status, answer) = send(&router, "GET", groups, Some(&ann.token), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(sharing_data::<GroupPage>(&answer).groups.is_empty());
}

#[cfg(feature = "vault-os")]
#[derive(Clone)]
struct SharingPerson {
    token: String,
    keys: rsauth::vault::Keys,
    identity: rsauth::vault::Identity,
    trust: rsauth::vault::Trust,
}

#[cfg(feature = "vault-os")]
const SHARING_CHANGES: &str = "/api/auth/sharing/changes";

#[cfg(feature = "vault-os")]
async fn sharing_person_key(
    router: &Router,
    token: &str,
    account: &str,
) -> rsauth::vault::PublicKey {
    let (status, answer) = send(
        router,
        "POST",
        "/api/auth/sharing/people",
        Some(token),
        Some(json!({ "accounts": [account] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let person = &answer["items"][0];
    assert_eq!(person["account"], account);
    serde_json::from_value(person["publicKey"].clone()).unwrap()
}

#[cfg(feature = "vault-os")]
impl SharingPerson {
    async fn read_ring(
        &mut self,
        router: &Router,
        access: rsauth::vault::Access,
        ring: &mut rsauth::vault::KeyRing,
    ) {
        use rsauth::vault::{Caller, GroupPage, GroupState};

        let mut round = ring.begin(access, &self.trust);
        loop {
            let path = format!("/api/auth/sharing/groups?{}", round.query());
            let (status, answer) = send(router, "GET", &path, Some(&self.token), None).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            if !round
                .add(&self.keys, sharing_data::<GroupPage>(&answer))
                .unwrap()
            {
                break;
            }
        }
        let caller = Caller {
            identity: &self.identity,
            keys: &self.keys,
            access,
        };
        let waiting = ring.apply(caller, &mut self.trust, round).unwrap();
        let mut answers = Vec::new();
        for (id, from) in waiting {
            let path = format!("/api/auth/sharing/groups/{id}?from={from}");
            let (status, answer) = send(router, "GET", &path, Some(&self.token), None).await;
            let state = match status {
                StatusCode::OK => Some(sharing_data::<GroupState>(&answer)),
                StatusCode::NOT_FOUND => None,
                _ => panic!("{status} {answer}"),
            };
            answers.push((id, state));
        }
        assert!(
            ring.retry(caller, &mut self.trust, answers)
                .unwrap()
                .is_empty()
        );
    }

    async fn share_changes(
        &mut self,
        router: &Router,
        access: rsauth::vault::Access,
        ring: &mut rsauth::vault::KeyRing,
        revision: i64,
        operations: &[rsauth::vault::Operation],
        people: &rsauth::vault::People,
    ) -> rsauth::vault::Changed {
        use rsauth::vault::{Caller, OsRandom, Planned};

        let caller = Caller {
            identity: &self.identity,
            keys: &self.keys,
            access,
        };
        let Planned::Ready(plan) = ring
            .plan(
                &mut OsRandom,
                caller,
                (&self.trust, revision),
                operations,
                people,
            )
            .unwrap()
        else {
            panic!("the group change must be ready");
        };
        let (status, answer) = send(
            router,
            "POST",
            SHARING_CHANGES,
            Some(&self.token),
            sharing_json(plan.request()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let changed = sharing_data(&answer);
        ring.done(&mut self.trust, *plan, &changed);
        changed
    }
}

#[cfg(feature = "vault-os")]
fn sharing_json(value: impl serde::Serialize) -> Option<Value> {
    Some(serde_json::to_value(value).expect("json"))
}

#[cfg(feature = "vault-os")]
fn sharing_data<T: serde::de::DeserializeOwned>(body: &Value) -> T {
    serde_json::from_value(body["data"].clone()).expect("the client's type")
}

#[cfg(feature = "vault-os")]
async fn sharing_person(
    router: &Router,
    account: &str,
    name: &str,
    server: Option<&str>,
) -> SharingPerson {
    use rsauth::vault::{Identity, Keys, OsRandom, RecoveryKey, Trust, new_id};

    let token = token(router, name, PASSWORD).await;
    let source = &mut OsRandom;
    let keys = Keys::generate(source);
    let id = new_id(source);
    let paper = RecoveryKey::generate(source);
    let slot = keys.recovery(source, &id, "Paper", &paper).expect("slot");
    let identity = Identity::generate(source, account).expect("identity");
    let vault = keys
        .create(source, &identity, vec![slot], server, 1)
        .expect("vault");
    let (status, answer) = send(
        router,
        "POST",
        "/api/auth/vault",
        Some(&token),
        sharing_json(vault),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    SharingPerson {
        token,
        keys,
        identity,
        trust: Trust::new(),
    }
}

/// The owner signs out before the job creates a group and changes it. The invitee and the
/// next owner device can both read the shared record.
#[cfg(feature = "vault-os")]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn server_job_shares_on_postgres(pool: PgPool) {
    use rsauth::vault::{Access, GroupState, KeyRing, OsRandom, Trust, new_id};

    rsauth::migrate(&pool).await.expect("migrated");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .encryption(encryption())
        .access_tokens(true)
        .build()
        .expect("config");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config.clone())
        .build()
        .await
        .unwrap();
    let other = RsAuth::builder()
        .pool(pool)
        .config(config)
        .build()
        .await
        .unwrap();
    let router = app(&auth);
    let (_, root) = register(&router, "ann", Some(SETUP)).await;
    let ann_id = root["data"]["user"]["id"].as_str().expect("id");
    let root = root["data"]["token"].as_str().expect("session");
    let bob_id = create(&router, root, "bob").await;
    let ann = sharing_person(&router, ann_id, "ann", Some(auth.vault().server_key())).await;
    let mut bob = sharing_person(&router, &bob_id, "bob", None).await;
    let id = new_id(&mut OsRandom);
    let keys = group_from_job((&auth, &other), &router, root, &ann, &bob, &id).await;
    let path = format!("/api/auth/sharing/groups/{id}");
    let (status, body) = send(
        &router,
        "POST",
        &format!("{path}/accept"),
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    bob.trust
        .accept(ann_id, &ann.identity.public(), true)
        .unwrap();
    let record = keys
        .seal_record(&mut OsRandom, "my-app/note/v1", "note", "1", b"milk")
        .unwrap();

    let (_, answer) = send(&router, "GET", &path, Some(&bob.token), None).await;
    let state: GroupState = sharing_data(&answer);
    assert_eq!(
        state
            .members
            .iter()
            .filter(|member| member.open)
            .map(|member| member.account.as_str())
            .collect::<Vec<_>>(),
        [ann_id],
    );
    let mut bob_ring = KeyRing::new();
    bob.read_ring(&router, Access::EndToEnd, &mut bob_ring)
        .await;
    let note = bob_ring
        .group(&id)
        .unwrap()
        .keys()
        .open_record("my-app/note/v1", "note", "1", &record)
        .unwrap();
    assert_eq!(note.as_slice(), b"milk");

    let mut new_owner = ann.clone();
    new_owner.token = token(&router, "ann", PASSWORD).await;
    new_owner.trust = Trust::new();
    let mut owner_ring = KeyRing::new();
    new_owner
        .read_ring(&router, Access::Server, &mut owner_ring)
        .await;
    let note = owner_ring
        .group(&id)
        .unwrap()
        .keys()
        .open_record("my-app/note/v1", "note", "1", &record)
        .unwrap();
    assert_eq!(note.as_slice(), b"milk");
    sharing_rejects_personal_tokens(&router, &new_owner, &bob_id, &path, &id).await;
}

#[cfg(feature = "vault-os")]
async fn group_from_job(
    (auth, other): (&RsAuth, &RsAuth),
    router: &Router,
    setup_session: &str,
    ann: &SharingPerson,
    bob: &SharingPerson,
    id: &str,
) -> rsauth::vault::Keys {
    use rsauth::vault::{
        Access, Caller, KeyRing, Operation, OsRandom, People, Planned, to_changed, to_changes,
        to_keys, to_page, to_public_key, to_sharing,
    };
    use rsauth::{AuthError, GroupId, Since};

    let owner = auth.service().verify(&ann.token).await.unwrap().user_id;
    let recipient = auth.service().verify(&bob.token).await.unwrap().user_id;
    for session in [setup_session, &ann.token] {
        let (status, _) = send(router, "POST", "/api/auth/logout", Some(session), None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let refused = auth
        .vault()
        .open_for_job(recipient, "share note", async |_| Ok::<_, AuthError>(()))
        .await;
    assert!(
        matches!(refused, Err(AuthError::VaultClosed)),
        "{refused:?}"
    );
    auth.vault()
        .open_for_job(owner, "share note", async |job| {
            let refused = other.sharing().for_job(job).get().await;
            assert!(
                matches!(refused, Err(AuthError::Unauthorized)),
                "{refused:?}"
            );
            let sharing = auth.sharing().for_job(job);
            let keys = to_keys(job.key()).unwrap();
            let stored = sharing.get().await?;
            assert_eq!(stored.user_id, owner);
            let (identity, mut trust) = to_sharing(&stored)
                .open(&keys, &owner.to_string(), 0, Access::Server)
                .unwrap();
            let recipient_keys = sharing.people(&[recipient]).await?;
            assert_eq!(recipient_keys.len(), 1);
            assert_eq!(recipient_keys[0].account, recipient);
            let recipient_key = to_public_key(&recipient_keys[0].public_key, None);
            assert_eq!(recipient_key, bob.identity.public());
            let people = People::from([(recipient.to_string(), Some(recipient_key))]);
            let caller = Caller {
                identity: &identity,
                keys: &keys,
                access: Access::Server,
            };
            let page = sharing.page(Since::default()).await?;
            assert!(page.groups.is_empty());
            let mut ring = KeyRing::new();
            let mut round = ring.begin(Access::Server, &trust);
            assert!(!round.add(&keys, to_page(&page)).unwrap());
            assert!(ring.apply(caller, &mut trust, round).unwrap().is_empty());

            let Planned::Ready(plan) = ring
                .plan(
                    &mut OsRandom,
                    caller,
                    (&trust, stored.revision),
                    &[
                        Operation::Create {
                            group: id.to_owned(),
                            parent: None,
                        },
                        Operation::Share {
                            group: id.to_owned(),
                            people: vec![recipient.to_string()],
                            inside: Vec::new(),
                        },
                    ],
                    &people,
                )
                .unwrap()
            else {
                panic!("ready first share");
            };
            let input = to_changes(plan.request().clone());
            let mut invalid = input.clone();
            invalid.proof = encode(&[0; 32]);
            assert!(matches!(
                sharing.change_groups(&invalid).await,
                Err(AuthError::ProofInvalid)
            ));
            let created = sharing.change_groups(&input).await?;
            ring.done(&mut trust, *plan, &to_changed(&created));
            let group = GroupId::parse(id, "group")?;
            let view = sharing.group(group, None, None).await?;
            assert_eq!(view.headers.len(), 1);
            assert_eq!(view.headers[0].header, input.groups[0].headers[0].header);
            let before = *ring.group(id).unwrap().keys().kid();

            let Planned::Ready(plan) = ring
                .plan(
                    &mut OsRandom,
                    caller,
                    (&trust, stored.revision),
                    &[Operation::Renew {
                        group: id.to_owned(),
                    }],
                    &people,
                )
                .unwrap()
            else {
                panic!("ready renewal");
            };
            let input = to_changes(plan.request().clone());
            let changed = sharing.change_groups(&input).await?;
            ring.done(&mut trust, *plan, &to_changed(&changed));
            let view = sharing.group(group, Some(2), None).await?;
            assert_eq!(view.headers[0].header, input.groups[0].headers[0].header);
            let renewed = ring.group(id).unwrap().keys().clone();
            assert_ne!(*renewed.kid(), before);
            Ok::<_, AuthError>(renewed)
        })
        .await
        .expect("server job shares")
}

#[cfg(feature = "vault-os")]
async fn sharing_rejects_personal_tokens(
    router: &Router,
    owner: &SharingPerson,
    recipient: &str,
    one: &str,
    id: &str,
) {
    use rsauth::vault::OsRandom;

    let sharing = "/api/auth/sharing";
    let groups = "/api/auth/sharing/groups";
    let (status, answer) = send(
        router,
        "POST",
        "/api/auth/tokens",
        Some(&owner.token),
        Some(json!({ "name": "Records", "scopes": ["read", "write"], "expiresInDays": 7 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let access = answer["data"]["token"].as_str().expect("access token");
    let trust = owner
        .identity
        .save(&mut OsRandom, &owner.keys, &owner.trust, 1)
        .unwrap();
    let people = format!("{sharing}/people");
    let accept = format!("{one}/accept");
    let rejoin = format!("{one}/rejoin");
    let leave = format!("{one}/leave");
    for (method, route, body) in [
        ("GET", sharing, None),
        ("PUT", sharing, sharing_json(trust)),
        ("POST", &people, Some(json!({ "accounts": [recipient] }))),
        ("GET", groups, None),
        ("GET", one, None),
        (
            "POST",
            SHARING_CHANGES,
            Some(json!({ "proof": owner.keys.proof(), "delete": [id] })),
        ),
        ("POST", &accept, None),
        ("POST", &rejoin, None),
        ("POST", &leave, None),
    ] {
        let (status, body) = send(router, method, route, Some(access), body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {route}: {body}");
    }
}

/// Changes the caller's password from [`PASSWORD`] to `new` over OPAQUE; the finish's answer.
async fn change(router: &Router, token: &str, new: &str) -> (StatusCode, Value) {
    let (login, current) = Login::start(PASSWORD).expect("starts");
    let (registration, request) = Registration::start(new, 15).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/password/start",
        Some(token),
        Some(json!({
            "credentialRequest": encode(&current),
            "registrationRequest": encode(&request),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let proof = login
        .finish(PASSWORD, &data(&body, "credentialResponse"))
        .expect("the current password");
    let registered = registration
        .finish(new, &data(&body, "registrationResponse"))
        .expect("finishes");
    send(
        router,
        "POST",
        "/api/auth/opaque/password/finish",
        Some(token),
        Some(json!({
            "change": body["data"]["change"],
            "credentialFinalization": encode(&proof.finalization),
            "serverProof": server_proof(&proof),
            "registrationRecord": encode(&registered.upload),
        })),
    )
    .await
}

/// A new password and the end of the old access are one transaction: when its last statement
/// fails, the old password, the other session, and the access token all stay. The same holds for
/// an administrator's change and password reset.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_new_password_that_fails_halfway_changes_nothing(pool: PgPool) {
    const NEW: &str = "a brand new passphrase";
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(
            AuthConfig::builder()
                .public_url(SERVER)
                .setup_token(SETUP)
                .opaque_setup(generate_setup())
                .encryption(encryption())
                .access_tokens(true)
                .build()
                .expect("valid config"),
        )
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let root = body["data"]["token"].as_str().expect("token").to_owned();
    let id = body["data"]["user"]["id"].as_str().expect("id").to_owned();
    let other = token(&router, "root", PASSWORD).await;
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/tokens",
        Some(&root),
        Some(json!({ "name": "script", "scopes": ["read"], "expiresInDays": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    for statement in [
        "CREATE FUNCTION public.break_write() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'broken'; END $$",
        "CREATE TRIGGER break_write BEFORE UPDATE OF access_ended_at ON auth.users \
         FOR EACH ROW EXECUTE FUNCTION public.break_write()",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect("trigger");
    }
    let (status, body) = change(&router, &root, NEW).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(login(&router, "root", NEW).await.is_none(), "not stored");
    let account = format!("/api/admin/users/{id}");
    let renamed = Some(json!({ "displayName": "renamed" }));
    let (status, body) = send(&router, "PATCH", &account, Some(&root), renamed).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (_, body) = send(&router, "GET", &account, Some(&root), None).await;
    assert_eq!(body["data"]["displayName"], "root");
    let reset = format!("{account}/enroll");
    let (status, body) = send(&router, "POST", &reset, Some(&root), None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (status, _) = send(&router, "GET", "/api/widgets", Some(&other), None).await;
    assert_eq!(status, StatusCode::OK, "the other session stays");
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.access_tokens")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(tokens, 1, "the access token stays");
    token(&router, "root", PASSWORD).await;

    sqlx::query("DROP TRIGGER break_write ON auth.users")
        .execute(&pool)
        .await
        .expect("dropped");
    let (status, body) = change(&router, &root, NEW).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    token(&router, "root", NEW).await;
    let (status, _) = send(&router, "GET", "/api/widgets", Some(&other), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Device endpoints are the only public routes using form bodies instead of JSON.
async fn device_form(router: &Router, action: &str, body: String) -> (StatusCode, Value) {
    let request = Request::post(format!("/api/auth/device/{action}"))
        .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 4], 40_000))))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("form");
    let response = router.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    if status.is_success() {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn browser_approval_creates_one_revocable_device_session(pool: PgPool) {
    use rsauth::DeviceAuthorization;
    use rsauth::contracts::{DeviceCodeResponse, DeviceTokenResponse};

    rsauth::migrate(&pool).await.expect("migrated");
    let config = config();
    let ordinary = RsAuth::builder()
        .pool(pool.clone())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let form = "client_id=example";
    assert_eq!(
        device_form(&app(&ordinary), "code", form.to_owned())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .device_client("example", "/app/device")
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED);
    let browser = body["data"]["token"].as_str().expect("session");
    let (status, body) = device_form(&router, "code", form.to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    let grant: DeviceCodeResponse = serde_json::from_value(body).expect("codes");
    let wrong = "https://other.example";
    assert!(DeviceAuthorization::new(wrong, "example", "/app/device", grant.clone()).is_err());
    let mut changed = grant.clone();
    changed.verification_uri = format!("{wrong}/app/device");
    assert!(DeviceAuthorization::new(wrong, "example", "/app/device", changed).is_err());
    let mut client =
        DeviceAuthorization::new(SERVER, "example", "/app/device", grant).expect("bound");
    let (page, code) = client.display();
    assert_eq!(page, format!("{SERVER}/app/device"));
    let decision = json!({"userCode":code,"approve":true});
    let path = "/api/auth/device/decision";
    assert_eq!(
        send(&router, "POST", path, None, Some(decision.clone()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&router, "POST", path, Some(browser), Some(decision.clone()))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&router, "POST", path, Some(browser), Some(decision))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    assert!(client.poll(SERVER, 0).is_none());
    let wait = client.wait(0).expect("interval");
    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    let request = client.poll(SERVER, wait).expect("poll");
    let body = format!(
        "{form}&grant_type={}&device_code={}",
        request.grant_type, request.device_code
    );
    let (a, b) = tokio::join!(
        device_form(&router, "token", body.clone()),
        device_form(&router, "token", body.clone())
    );
    let (ok, other) = if a.0.is_success() { (a, b) } else { (b, a) };
    assert_eq!(ok.0, StatusCode::OK);
    assert_eq!(other.0, StatusCode::BAD_REQUEST);
    let token: DeviceTokenResponse = serde_json::from_value(ok.1).expect("token response");
    assert!(!format!("{token:?}").contains(&token.access_token));
    let signed = client.finish(SERVER, wait, token).expect("authorized");
    assert!(signed.token != browser);
    let sessions = auth.sessions().expect("sessions");
    let device = sessions.verify(&signed.token).await.expect("device");
    let owner = sessions.verify(browser).await.expect("browser");
    assert_eq!(device.user_id, owner.user_id);
    assert_eq!(device.signed_in_at, owner.signed_in_at);
    assert_eq!(sessions.list(&owner).await.expect("sessions").len(), 2);
    assert_eq!(
        device_form(&router, "token", body).await.1["error"],
        "expired_token"
    );
    // A device can use its own session, but only the interactive browser can decide a new grant.
    let (_, next) = device_form(&router, "code", form.to_owned()).await;
    let decision = json!({"userCode":next["user_code"],"approve":true});
    assert_eq!(
        send(
            &router,
            "POST",
            path,
            Some(&signed.token),
            Some(decision.clone())
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&router, "POST", path, Some(browser), Some(decision))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    sessions.logout(&device).await.expect("revoke");
    assert!(sessions.verify(&signed.token).await.is_err());
    assert!(sessions.verify(browser).await.is_ok());
}

/// Whatever ends the other sessions of an account also withdraws the device sign-in that the
/// session which stays has approved.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn ending_the_other_sessions_withdraws_approved_devices(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .device_client("example", "/app/device")
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED);
    let browser = body["data"]["token"].as_str().expect("session").to_owned();
    let form = "client_id=example";
    let (_, grant) = device_form(&router, "code", form.to_owned()).await;
    let decision = json!({"userCode": grant["user_code"], "approve": true});
    let path = "/api/auth/device/decision";
    let (status, _) = send(&router, "POST", path, Some(&browser), Some(decision)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let path = "/api/auth/sessions/revoke-others";
    let (status, body) = send(&router, "POST", path, Some(&browser), None).await;
    assert!(status.is_success(), "{status} {body}");

    let grant_type = "urn:ietf:params:oauth:grant-type:device_code";
    let device_code = grant["device_code"].as_str().expect("code");
    let poll = format!("{form}&grant_type={grant_type}&device_code={device_code}");
    let (status, body) = device_form(&router, "token", poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "expired_token");
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.sessions")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(sessions, 1, "the browser's own");
}

/// Approving, refusing and the new session of a device are logged with the account and the
/// sessions, and without a code or a token.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn device_decisions_and_sessions_are_logged(pool: PgPool) {
    use rsauth::DeviceAuthorization;
    use rsauth::contracts::{DeviceCodeResponse, DeviceTokenResponse};

    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config())
        .device_client("example", "/app/device")
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED);
    let browser = body["data"]["token"].as_str().expect("session").to_owned();
    let form = "client_id=example";
    let path = "/api/auth/device/decision";
    let ((codes, device_code, token), logs) = crate::fixture::capture_logs(async {
        let (_, body) = device_form(&router, "code", form.to_owned()).await;
        let grant: DeviceCodeResponse = serde_json::from_value(body).expect("codes");
        let mut client = DeviceAuthorization::new(SERVER, "example", "/app/device", grant.clone())
            .expect("bound");
        let (_, code) = client.display();
        let decision = json!({"userCode": code, "approve": true});
        let (status, _) = send(&router, "POST", path, Some(&browser), Some(decision)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let wait = client.wait(0).expect("interval");
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        let request = client.poll(SERVER, wait).expect("poll");
        let body = format!(
            "{form}&grant_type={}&device_code={}",
            request.grant_type, request.device_code
        );
        let (status, body) = device_form(&router, "token", body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token: DeviceTokenResponse = serde_json::from_value(body).expect("token");

        let (_, next) = device_form(&router, "code", form.to_owned()).await;
        let refused: DeviceCodeResponse = serde_json::from_value(next).expect("codes");
        let decision = json!({"userCode": refused.user_code, "approve": false});
        let (status, _) = send(&router, "POST", path, Some(&browser), Some(decision)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        (
            [grant.user_code, refused.user_code],
            grant.device_code,
            token.access_token,
        )
    })
    .await;
    for key in [
        "rsauth.device.approved",
        "rsauth.device.refused",
        "approved_by=",
    ] {
        assert!(logs.contains(key), "{key} in {logs}");
    }
    let session = logs
        .lines()
        .find(|line| line.contains("rsauth.session.created") && line.contains("approved_by="))
        .expect("the device's session");
    assert!(session.contains("user_id=") && session.contains("session_id="));
    for secret in codes.iter().chain([&device_code, &token, &browser]) {
        assert!(!logs.contains(secret.as_str()), "a secret in the log");
    }
}
