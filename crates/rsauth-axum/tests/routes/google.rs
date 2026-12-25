//! Google sign-in over HTTP: the ID token is exchanged for a session, the setup route makes the
//! first administrator, and with `google` off none of its routes exist and its verifier is never
//! asked.

use axum::http::StatusCode;
use rsauth_core::testing::FakeVerifier;
use rsauth_core::testing::SERVER;
use rsauth_core::testing::bind;
use rsauth_core::{AuthConfig, AuthMethod, GOOGLE_ISSUER, NewAccounts, OidcConfig};
use serde_json::json;

use crate::support::{App, SETUP, get, post};

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "web.apps.googleusercontent.com";

async fn app(methods: &[AuthMethod]) -> App {
    let google = OidcConfig::google(CLIENT)
        .new_accounts(NewAccounts::Pending)
        .build()
        .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(methods.to_vec())
            .google(google),
    )
    .await;
    app.fakes.google.accept(
        "id.jane",
        FakeVerifier::google("1045", Some("jane@example.com"), &bind(SERVER, NONCE)),
    );
    app
}

#[tokio::test]
async fn exchanges_a_google_id_token_for_a_session() {
    let app = app(&[AuthMethod::Google]).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["google"]));
    assert_eq!(
        reply.body["data"]["google"],
        json!({ "name": "Google", "issuer": GOOGLE_ISSUER, "clientId": CLIENT })
    );
    assert!(reply.body["data"].get("oidc").is_none());
    let reply = app
        .send(post("/auth/google/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "jane");
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    let session = reply.token();
    let reply = app
        .send(
            post("/auth/google/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["google"]));
    // The same token is exchanged once.
    let reply = app
        .send(post("/auth/google/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn without_google_its_routes_do_not_exist() {
    let app = app(&[AuthMethod::Password]).await;
    for call in [
        post("/auth/google/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })),
        post("/auth/google/setup").json(json!({ "setupToken": SETUP })),
    ] {
        let reply = app.send(call).await;
        assert!(
            matches!(
                reply.status,
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{}",
            reply.status
        );
    }
    assert_eq!(app.fakes.google.calls(), 0);
    let reply = app.send(get("/auth/setup")).await;
    assert!(reply.body["data"].get("google").is_none());
}
