//! Auth0 sign-in over HTTP: the ID token is exchanged for a session, the setup route
//! makes the first administrator, and with `auth0` off none of its routes exist and its verifier
//! is never asked.

use axum::http::StatusCode;
use rsauth_core::testing::SERVER;
use rsauth_core::testing::bind;
use rsauth_core::testing::{FAKE_AUTH0_DOMAIN, FakeVerifier};
use rsauth_core::{AuthConfig, AuthMethod, NewAccounts, OidcConfig};
use serde_json::json;

use crate::support::{App, SETUP, get, post};

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "web";

async fn app(methods: &[AuthMethod]) -> App {
    let auth0 = OidcConfig::auth0(FAKE_AUTH0_DOMAIN, CLIENT)
        .new_accounts(NewAccounts::Pending)
        .build()
        .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(methods.to_vec())
            .auth0(auth0),
    )
    .await;
    app.fakes.auth0.accept(
        "id.jane",
        FakeVerifier::auth0(
            "auth0|5f7c8ec7",
            Some("jane@example.com"),
            &bind(SERVER, NONCE),
        ),
    );
    app
}

#[tokio::test]
async fn exchanges_an_auth0_id_token_for_a_session() {
    let app = app(&[AuthMethod::Auth0]).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["auth0"]));
    assert_eq!(
        reply.body["data"]["auth0"],
        json!({ "name": "Auth0", "issuer": format!("https://{FAKE_AUTH0_DOMAIN}/"), "clientId": CLIENT })
    );
    assert!(reply.body["data"].get("oidc").is_none());
    let reply = app
        .send(post("/auth/auth0/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "jane");
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    let session = reply.token();
    let reply = app
        .send(
            post("/auth/auth0/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["auth0"]));
    // The same token is exchanged once.
    let reply = app
        .send(post("/auth/auth0/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn without_auth0_its_routes_do_not_exist() {
    let app = app(&[AuthMethod::Password]).await;
    for call in [
        post("/auth/auth0/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })),
        post("/auth/auth0/setup").json(json!({ "setupToken": SETUP })),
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
    assert_eq!(app.fakes.auth0.calls(), 0);
    let reply = app.send(get("/auth/setup")).await;
    assert!(reply.body["data"].get("auth0").is_none());
}
