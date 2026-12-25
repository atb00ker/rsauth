//! Held requests over a real connection: the headers, with `Content-Length`, arrive while the
//! caller has access, and the body after it ended. The server asks for the body
//! (`100 Continue`) only once the guard has admitted the headers, so each test ends the access
//! between the two without waiting on a clock.

use rsauth_core::testing::SERVER;
use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::StatusCode;
use axum::{Router, routing};
use rsauth_axum::AuthUser;
use rsauth_core::testing::FakeOpaque;
use rsauth_core::{AuthConfig, AuthMethod, EmailConfig, Signups};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use crate::support::{App, PASSWORD, delete, encode, get, patch, post};
use crate::webauthn::{SoftKey, on};

const NEW: &str = "a brand new passphrase";

/// A request whose headers the server has and whose body it waits for.
struct Held {
    stream: TcpStream,
    body: String,
}

impl Held {
    /// Sends the headers of `method path` with `body` still to come, and waits until the server
    /// asks for it.
    async fn start(app: &App, method: &str, path: &str, token: &str, body: &Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let address = listener.local_addr().expect("bound");
        let service = app
            .router
            .clone()
            .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await });
        let body = body.to_string();
        let mut stream = TcpStream::connect(address).await.expect("connects");
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Expect: 100-continue\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.expect("sent");
        let mut interim = [0; "HTTP/1.1 100 Continue\r\n\r\n".len()];
        stream.read_exact(&mut interim).await.expect("answered");
        assert!(
            interim.starts_with(b"HTTP/1.1 100"),
            "{}",
            String::from_utf8_lossy(&interim)
        );
        Self { stream, body }
    }

    /// Sends the body; the status and the text of the answer.
    async fn finish(mut self) -> (u16, String) {
        self.stream
            .write_all(self.body.as_bytes())
            .await
            .expect("sent");
        answer(self.stream).await
    }

    /// Sends the body and asserts the answer of an ended session.
    async fn refused(self) {
        let (status, answer) = self.finish().await;
        assert_eq!(status, 401, "{answer}");
        assert!(answer.contains(r#""code":"UNAUTHORIZED""#), "{answer}");
    }
}

async fn answer(mut stream: TcpStream) -> (u16, String) {
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("answered");
    let status = answer
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("a status line");
    (status, answer)
}

async fn logout(app: &App, token: &str) {
    let reply = app.send(post("/auth/logout").token(token)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
}

/// `root` and a second administrator: the app, the two tokens, and the second one's id.
async fn two_administrators() -> (App, String, String, String) {
    let app = App::start().await;
    let root = app.root().await;
    let id = app.create(&root, "second", "administrator").await;
    let second = app.login("second").await;
    (app, root, second, id)
}

fn invitation() -> Value {
    json!({ "username": "planted", "displayName": "planted", "role": "administrator" })
}

#[tokio::test]
async fn a_held_request_of_a_caller_who_keeps_access_is_served() {
    let (app, _, second, _) = two_administrators().await;
    let held = Held::start(&app, "POST", "/admin/users/invite", &second, &invitation()).await;
    let (status, answer) = held.finish().await;
    assert_eq!(status, 201, "{answer}");
}

#[tokio::test]
async fn a_deleted_administrator_invites_nobody() {
    let (app, root, second, id) = two_administrators().await;
    let held = Held::start(&app, "POST", "/admin/users/invite", &second, &invitation()).await;
    let reply = app
        .send(delete(&format!("/admin/users/{id}")).token(&root))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    held.refused().await;
    assert_eq!(app.fakes.store.all_users().len(), 1);
}

#[tokio::test]
async fn a_demoted_administrator_stays_demoted() {
    let (app, root, second, id) = two_administrators().await;
    let path = format!("/admin/users/{id}");
    let held = Held::start(
        &app,
        "PATCH",
        &path,
        &second,
        &json!({ "role": "administrator" }),
    )
    .await;
    let reply = app
        .send(patch(&path).token(&root).json(json!({ "role": "user" })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    held.refused().await;
    let reply = app.send(get(&path).token(&root)).await;
    assert_eq!(reply.body["data"]["role"], "user");
}

#[tokio::test]
async fn a_held_decision_approves_nobody() {
    let app = crate::signup::app().await;
    let root = app.root().await;
    let (_, approve, _) = crate::signup::requested(&app).await;
    let held = Held::start(
        &app,
        "POST",
        "/auth/signup/decide",
        &root,
        &json!({ "token": approve }),
    )
    .await;
    logout(&app, &root).await;
    held.refused().await;
    let jane = app
        .fakes
        .store
        .all_users()
        .into_iter()
        .find(|user| user.username.as_str() == "jane")
        .expect("stored");
    assert!(jane.is_pending());
}

#[tokio::test]
async fn a_held_password_change_does_not_replace_the_owners() {
    let app = App::start().await;
    let owner = app.root().await;
    let thief = app.login("root").await;
    let start = app
        .send(
            post("/auth/opaque/password/start")
                .token(&thief)
                .json(json!({
                    "credentialRequest": encode(&FakeOpaque::request()),
                    "registrationRequest": encode(&FakeOpaque::request()),
                })),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let held = Held::start(
        &app,
        "POST",
        "/auth/opaque/password/finish",
        &thief,
        &json!({
            "change": start.body["data"]["change"],
            "credentialFinalization": encode(&FakeOpaque::finalization(PASSWORD)),
            "serverProof": FakeOpaque::proof(SERVER, PASSWORD),
            "registrationRecord":
                encode(&FakeOpaque::upload("the thief's password")),
        }),
    )
    .await;
    let changed = app.change(&owner, PASSWORD, NEW).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    held.refused().await;
    assert_eq!(app.sign_in("root", NEW).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_held_address_confirmation_changes_no_address() {
    let email = EmailConfig::builder(
        "https://app.example/auth/email",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .product("Example")
    .new_accounts(Signups::Off)
    .build()
    .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Password, AuthMethod::Email])
            .email(email),
    )
    .await;
    let token = app.root().await;
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&token)
                .json(json!({ "email": "thief@example.com" })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let mut mail = None;
    for _ in 0..1000 {
        mail = app.fakes.mailer.last("thief@example.com");
        if mail.is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let mail = mail.expect("mailed");
    let held = Held::start(
        &app,
        "POST",
        "/auth/email/confirm",
        &token,
        &json!({ "code": &mail.code()[..9] }),
    )
    .await;
    logout(&app, &token).await;
    held.refused().await;
    assert!(app.fakes.store.all_users()[0].verified_email().is_none());
}

#[tokio::test]
async fn a_held_request_makes_no_access_token() {
    let app = App::with(AuthConfig::builder().public_url(SERVER).access_tokens(true)).await;
    let token = app.root().await;
    let other = app.login("root").await;
    let held = Held::start(
        &app,
        "POST",
        "/auth/tokens",
        &token,
        &json!({ "name": "planted", "scopes": ["read"], "expiresInDays": 365 }),
    )
    .await;
    let changed = app.change(&other, PASSWORD, NEW).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    held.refused().await;
    let reply = app.send(get("/auth/tokens").token(&other)).await;
    assert_eq!(reply.body["items"], json!([]), "{}", reply.body);
}

#[tokio::test]
async fn a_held_request_starts_no_key_registration() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let held = Held::start(
        &app,
        "POST",
        "/auth/mfa/webauthn/register/begin",
        &token,
        &json!({}),
    )
    .await;
    logout(&app, &token).await;
    held.refused().await;
    assert!(app.fakes.store.all_ceremonies().is_empty());
}

#[tokio::test]
async fn a_held_request_registers_no_key() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let options = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(&token)
                .json(json!({})),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let credential = SoftKey::new("planted").registration(&options.body);
    let held = Held::start(
        &app,
        "POST",
        "/auth/mfa/webauthn/register/finish",
        &token,
        &json!({ "credential": credential }),
    )
    .await;
    logout(&app, &token).await;
    held.refused().await;
    assert!(app.fakes.store.all_passkeys().is_empty());
}

/// Time is paused, so the deadline passes as soon as nothing else can happen.
#[tokio::test(start_paused = true)]
async fn a_body_that_never_arrives_is_given_up() {
    let app = App::start().await;
    let token = app.root().await;
    let held = Held::start(&app, "PATCH", "/auth/me", &token, &json!({})).await;
    let (status, answer) = tokio::time::timeout(Duration::from_secs(120), answer(held.stream))
        .await
        .expect("answered within the deadline");
    assert_eq!(status, 408, "{answer}");
    assert!(answer.contains(r#""code":"REQUEST_TIMEOUT""#), "{answer}");
}

/// The route's body limit reaches the guard only from a layer outside it, and `stream` hands the
/// body to the handler unread.
#[tokio::test]
async fn the_guard_keeps_the_routes_body_limit() {
    let app = App::start().await;
    let token = app.root().await;
    let taken = async |router: Router| {
        let request = Request::post("/import")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(vec![b'x'; 3 * 1024 * 1024]))
            .expect("valid request");
        router.oneshot(request).await.expect("infallible").status()
    };
    let import = || Router::new().route("/import", routing::post(async |_: Request| {}));
    let larger = DefaultBodyLimit::max(4 * 1024 * 1024);

    let router = import().layer(app.state.guard()).layer(larger);
    assert_eq!(taken(router).await, StatusCode::OK);
    let router = import().layer(larger).layer(app.state.guard());
    assert_eq!(taken(router).await, StatusCode::PAYLOAD_TOO_LARGE);
    let router = import().layer(app.state.guard().stream());
    assert_eq!(taken(router).await, StatusCode::OK);
}

/// A caller that the application's own middleware inserted has no token, so no guard in the chain
/// asks for one after the body.
#[tokio::test]
async fn nested_guards_keep_a_caller_the_application_inserted() {
    let app = App::start().await;
    let token = app.root().await;
    let principal = app.state.auth().verify(&token).await.expect("verified");
    let router = Router::new()
        .route("/widgets", routing::post(async |_: AuthUser| {}))
        .layer(app.state.guard())
        .layer(app.state.guard());
    let mut request = Request::post("/widgets")
        .body(Body::from("{}"))
        .expect("valid request");
    request.extensions_mut().insert(AuthUser::new(principal));
    let reply = router.oneshot(request).await.expect("infallible");
    assert_eq!(reply.status(), StatusCode::OK);
}

/// A change proves the password of its start: one that another change overtook stores nothing,
/// also in the same session.
#[tokio::test]
async fn an_overtaken_password_change_stores_nothing() {
    let app = App::start().await;
    let token = app.root().await;
    let start = app
        .send(
            post("/auth/opaque/password/start")
                .token(&token)
                .json(json!({
                    "credentialRequest": encode(&FakeOpaque::request()),
                    "registrationRequest": encode(&FakeOpaque::request()),
                })),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let changed = app.change(&token, PASSWORD, NEW).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let finish = app
        .send(
            post("/auth/opaque/password/finish")
                .token(&token)
                .json(json!({
                    "change": start.body["data"]["change"],
                    "credentialFinalization": encode(&FakeOpaque::finalization(PASSWORD)),
                    "serverProof": FakeOpaque::proof(SERVER, PASSWORD),
                    "registrationRecord": encode(&FakeOpaque::upload("an older choice")),
                })),
        )
        .await;
    assert_eq!(finish.status, StatusCode::BAD_REQUEST, "{}", finish.body);
    assert_eq!(app.sign_in("root", NEW).await.status, StatusCode::OK);
}
