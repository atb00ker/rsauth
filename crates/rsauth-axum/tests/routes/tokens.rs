//! Personal access tokens (ADR-022): the `/auth/tokens` routes, mounted only while
//! `AUTH_ACCESS_TOKENS` is on and managed only from a session, and the scoped guard of an
//! application's service routes, which admits only tokens and never a session.

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get as get_route;
use rsauth_axum::AuthUser;
use rsauth_core::testing::SERVER;
use rsauth_core::{AuthConfig, Scope};
use serde_json::json;

use crate::support::{App, delete, get, post, send};

async fn tokens_app() -> (App, String) {
    let app = App::with(AuthConfig::builder().public_url(SERVER).access_tokens(true)).await;
    let session = app.root().await;
    (app, session)
}

/// The auth router plus an application's routes: `/widgets` for sessions, `/mcp/read` and
/// `/mcp/write` for access tokens with that scope.
fn service(app: &App) -> Router {
    let caller = |user: AuthUser| async move { user.username.as_str().to_owned() };
    let read = Router::new()
        .route("/mcp/read", get_route(caller))
        .layer(app.state.guard().scope(Scope::Read));
    let write = Router::new()
        .route("/mcp/write", get_route(caller))
        .layer(app.state.guard().scope(Scope::Write));
    let widgets = Router::new()
        .route("/widgets", get_route(caller))
        .layer(app.state.guard());
    app.router.clone().merge(read).merge(write).merge(widgets)
}

async fn create(app: &App, session: &str, scopes: &[&str]) -> (String, String) {
    let reply = app
        .send(post("/auth/tokens").token(session).json(json!({
            "name": "MCP client",
            "scopes": scopes,
            "expiresInDays": 30,
        })))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let data = &reply.body["data"];
    (
        data["token"].as_str().expect("token").to_owned(),
        data["accessToken"]["id"].as_str().expect("id").to_owned(),
    )
}

#[tokio::test]
async fn off_by_default() {
    let app = App::start().await;
    let session = app.root().await;
    let reply = app.send(get("/auth/tokens").token(&session)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let router = service(&app);
    let reply = send(&router, get("/mcp/read").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn creates_lists_and_revokes() {
    let (app, session) = tokens_app().await;
    let (token, id) = create(&app, &session, &["read"]).await;
    assert!(token.starts_with("rsauth_pat_"));

    let reply = app.send(get("/auth/tokens").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["total"], 1);
    let item = &reply.body["items"][0];
    assert_eq!(item["id"], id.as_str());
    assert_eq!(item["scopes"], json!(["read"]));
    assert!(item.get("token").is_none(), "shown only once");

    let reply = app
        .send(delete(&format!("/auth/tokens/{id}")).token(&session))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let reply = send(&service(&app), get("/mcp/read").token(&token)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn sessions_never_satisfy_a_scoped_route() {
    let (app, session) = tokens_app().await;
    let (token, id) = create(&app, &session, &["read"]).await;
    let router = service(&app);

    let reply = send(&router, get("/mcp/read").token(&token)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let reply = send(&router, get("/mcp/write").token(&token)).await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");

    // A session, even the administrator's, is not a token.
    let reply = send(&router, get("/mcp/read").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let reply = send(&router, get("/widgets").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);

    // A token is not a session: no session routes, no auth routes, no token management.
    let reply = send(&router, get("/widgets").token(&token)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let reply = app.send(get("/auth/me").token(&token)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let reply = app.send(get("/auth/tokens").token(&token)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let reply = app
        .send(delete(&format!("/auth/tokens/{id}")).token(&token))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let (app, session) = tokens_app().await;
    for body in [
        json!({ "name": "x", "scopes": [], "expiresInDays": 30 }),
        json!({ "name": "x", "scopes": ["read"], "expiresInDays": 0 }),
        json!({ "name": "x", "scopes": ["read"], "expiresInDays": 366 }),
        json!({ "name": "", "scopes": ["read"], "expiresInDays": 30 }),
    ] {
        let reply = app
            .send(post("/auth/tokens").token(&session).json(body.clone()))
            .await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    }
    let reply = app
        .send(post("/auth/tokens").token(&session).json(json!({
            "name": "x", "scopes": ["admin"], "expiresInDays": 30,
        })))
        .await;
    assert!(reply.status.is_client_error(), "{}", reply.body);
    let reply = app
        .send(post("/auth/tokens").json(json!({
            "name": "x", "scopes": ["read"], "expiresInDays": 30,
        })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}
