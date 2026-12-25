//! Sign in with Apple over HTTP: the identity token is exchanged for a session, the setup route
//! makes the first administrator, and with `apple` off none of its routes exist and its verifier
//! is never asked.

use axum::http::StatusCode;
use rsauth_core::testing::FakeVerifier;
use rsauth_core::testing::SERVER;
use rsauth_core::testing::bind;
use rsauth_core::{APPLE_ISSUER, AuthConfig, AuthMethod, NewAccounts, OidcConfig};
use serde_json::json;

use crate::support::{App, SETUP, get, post};

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "com.example.web";

async fn app(methods: &[AuthMethod]) -> App {
    let apple = OidcConfig::apple(CLIENT)
        .new_accounts(NewAccounts::Pending)
        .build()
        .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(methods.to_vec())
            .apple(apple),
    )
    .await;
    app.fakes.apple.accept(
        "id.jane",
        FakeVerifier::apple("1045", Some("jane@example.com"), &bind(SERVER, NONCE)),
    );
    app
}

#[tokio::test]
async fn exchanges_a_apple_id_token_for_a_session() {
    let app = app(&[AuthMethod::Apple]).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["apple"]));
    assert_eq!(
        reply.body["data"]["apple"],
        json!({ "name": "Apple", "issuer": APPLE_ISSUER, "clientId": CLIENT })
    );
    assert!(reply.body["data"].get("oidc").is_none());
    let reply = app
        .send(post("/auth/apple/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "jane");
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    let session = reply.token();
    let reply = app
        .send(
            post("/auth/apple/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["apple"]));
    // The same token is exchanged once.
    let reply = app
        .send(post("/auth/apple/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn without_apple_its_routes_do_not_exist() {
    let app = app(&[AuthMethod::Password]).await;
    for call in [
        post("/auth/apple/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })),
        post("/auth/apple/setup").json(json!({ "setupToken": SETUP })),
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
    assert_eq!(app.fakes.apple.calls(), 0);
    let reply = app.send(get("/auth/setup")).await;
    assert!(reply.body["data"].get("apple").is_none());
}
