//! Forward-auth sign-in over HTTP: the identity header is believed only on the session route and
//! only from the connection's peer in `AUTH_FORWARD_PROXIES`; the session works like a password
//! session; the setup route makes the first administrator; and with `forward` off none of its
//! routes exist.

use axum::http::StatusCode;
use rsauth_core::testing::SERVER;
use rsauth_core::{AuthConfig, AuthMethod, ForwardConfig, IpRange, NewAccounts};
use serde_json::json;

use crate::support::{App, CLIENT, SETUP, get, post};

const PROXY: &str = "172.18.0.2";
/// A reverse proxy trusted for `X-Forwarded-For` (`AUTH_TRUSTED_PROXIES`) only.
const OTHER_PROXY: &str = "10.0.0.9";

async fn app(methods: &[AuthMethod]) -> App {
    let proxies: Vec<IpRange> = vec![PROXY.parse().expect("valid range")];
    let forward = ForwardConfig::builder("authelia", proxies)
        .new_accounts(NewAccounts::Pending)
        .build()
        .expect("valid");
    App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(methods.to_vec())
            .forward(forward)
            .trusted_proxies(vec![
                OTHER_PROXY.parse().expect("valid range"),
                PROXY.parse().expect("valid range"),
            ]),
    )
    .await
}

#[tokio::test]
async fn exchanges_the_proxy_identity_for_a_session() {
    let app = app(&[AuthMethod::Forward]).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["forward"]));
    let reply = app
        .send(
            post("/auth/forward/session")
                .peer(Some(PROXY))
                .header("remote-user", "jane")
                .header("remote-name", "Jane Doe"),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "jane");
    assert_eq!(reply.body["data"]["user"]["displayName"], "Jane Doe");
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    let session = reply.token();
    let reply = app
        .send(
            post("/auth/forward/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["forward"]));
    let reply = app.send(post("/auth/logout").token(&session)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reply = app.send(get("/auth/me").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn refuses_untrusted_peers_and_missing_or_ambiguous_identities() {
    let app = app(&[AuthMethod::Password, AuthMethod::Forward]).await;
    let session = || post("/auth/forward/session");
    let cases = [
        // Straight from a client, even one naming the proxy in `X-Forwarded-For`.
        session().peer(Some(CLIENT)).header("remote-user", "jane"),
        session()
            .peer(Some(CLIENT))
            .header("x-forwarded-for", PROXY)
            .header("remote-user", "jane"),
        // Through a proxy trusted only for `X-Forwarded-For`, naming the forward-auth proxy.
        session()
            .peer(Some(OTHER_PROXY))
            .header("x-forwarded-for", PROXY)
            .header("remote-user", "jane"),
        // Without connect info the peer is unknown.
        session().peer(None).header("remote-user", "jane"),
        // From the proxy, without one clear user.
        session().peer(Some(PROXY)),
        session()
            .peer(Some(PROXY))
            .header("remote-user", "jane")
            .header("remote-user", "root"),
        session()
            .peer(Some(PROXY))
            .header("remote-user", "jane, root"),
        session()
            .peer(Some(PROXY))
            .header("remote-user", "jane")
            .header("remote-name", "Jane")
            .header("remote-name", "Root"),
    ];
    for call in cases {
        let reply = app.send(call).await;
        reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    }
    assert!(app.fakes.store.all_users().is_empty());
    // The identity header means nothing on any other route.
    let reply = app
        .send(
            get("/auth/me")
                .peer(Some(PROXY))
                .header("remote-user", "jane"),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn setup_needs_a_forward_session() {
    let app = app(&[AuthMethod::Password, AuthMethod::Forward]).await;
    let root = app.root().await;
    let reply = app
        .send(
            post("/auth/forward/setup")
                .token(&root)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
}

#[tokio::test]
async fn without_forward_its_routes_do_not_exist() {
    let app = app(&[AuthMethod::Password]).await;
    for call in [
        post("/auth/forward/session")
            .peer(Some(PROXY))
            .header("remote-user", "jane"),
        post("/auth/forward/setup").json(json!({ "setupToken": SETUP })),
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
    assert!(app.fakes.store.all_users().is_empty());
}
