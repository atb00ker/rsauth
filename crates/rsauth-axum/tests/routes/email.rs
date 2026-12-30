//! Email sign-in over HTTP: `start` answers alike for every address and mails after the answer,
//! `verify` takes the code or the token once for a session, the setup route makes the first
//! administrator, an address is added by code, and with `email` off none of its routes exist.

use rsauth_core::testing::SERVER;
use std::future::{Future, poll_fn};
use std::task::Poll;

use axum::http::StatusCode;
use rsauth_core::testing::{FakeMailer, solve_captcha};
use rsauth_core::{AuthConfig, AuthMethod, EmailConfig, Mail, Purpose, Signups};
use serde_json::{Value, json};

use crate::support::{App, PASSWORD, SETUP, delete, get, patch, post};

const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn app(methods: &[AuthMethod], new_accounts: Signups) -> App {
    let email = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .captcha(false)
        .product("Example")
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(methods.to_vec())
            .email(email),
    )
    .await
}

/// Waits for the spawned delivery to mail `count` messages in all.
async fn mailed(app: &App, count: usize) -> Vec<Mail> {
    for _ in 0..1000 {
        let sent = app.fakes.mailer.sent();
        if sent.len() >= count {
            return sent;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "expected {count} mails, got {}",
        app.fakes.mailer.sent().len()
    );
}

/// Lets spawned deliveries run to the end.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// Starts a sign-in; returns the answer, whose `request` goes with the code.
async fn start(app: &App, email: &str) -> Value {
    let reply = app
        .send(post("/auth/email/start").json(json!({ "email": email })))
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let mut answer = reply.body;
    answer["data"].take()
}

#[tokio::test]
async fn signs_in_with_the_mailed_code() {
    let app = app(&[AuthMethod::Email], Signups::Pending).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["email"]));
    let body = start(&app, "Jane@Example.com").await;
    let request = &body["request"];
    assert!(request.is_string());
    assert_eq!(body, json!({ "expiresInSecs": 900, "request": request }));
    let mail = mailed(&app, 1).await.remove(0);
    assert_eq!(mail.to(), JANE);
    assert_eq!(mail.subject(), "Your sign-in code for Example");
    let reply = app
        .send(
            post("/auth/email/verify")
                .json(json!({ "email": JANE, "code": &mail.code()[..9], "request": request })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    assert_eq!(reply.body["data"]["user"]["email"], JANE);
    let session = reply.token();
    // Pending: the setup route admits the account and makes it the first administrator.
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    let reply = app
        .send(
            post("/auth/email/setup")
                .token(&session)
                .json(json!({ "setupToken": "wrong-setup-token-123" })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "SETUP_REQUIRED");
    let reply = app
        .send(
            post("/auth/email/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["email"]));
    // The code works once.
    let reply = app
        .send(
            post("/auth/email/verify")
                .json(json!({ "email": JANE, "code": &mail.code()[..9], "request": request })),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    assert_eq!(
        reply.body["error"],
        "The code or link is invalid or has expired. Request a new one."
    );
}

#[tokio::test]
async fn signs_in_with_the_link_token_once() {
    let app = app(&[AuthMethod::Email], Signups::Open).await;
    start(&app, JANE).await;
    let mail = mailed(&app, 1).await.remove(0);
    let token = FakeMailer::token(&mail).expect("a link");
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "token": token })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["pending"], false);
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "token": token })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    // A GET never redeems anything: there is no such route.
    let reply = app
        .send(get(&format!("/auth/email/verify?token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn start_answers_alike_for_every_address() {
    let app = app(&[AuthMethod::Email], Signups::Off).await;
    let unknown = start(&app, "nobody@example.com").await;
    let other = start(&app, "someone.else@example.org").await;
    // The handle is random: it says nothing about the address.
    let handles = [&unknown, &other].map(|answer| answer["request"].as_str().expect("a handle"));
    assert_ne!(handles[0], handles[1]);
    assert_eq!(unknown["expiresInSecs"], other["expiresInSecs"]);
    for answer in [&unknown, &other] {
        assert_eq!(answer.as_object().expect("an object").len(), 2);
    }
    settle().await;
    assert!(app.fakes.mailer.sent().is_empty(), "no account, no mail");
    // Redeeming fails the same way for an address that got nothing.
    let reply = app
        .send(
            post("/auth/email/verify")
                .json(json!({ "email": "nobody@example.com", "code": "ABCD-EFGH", "request": unknown["request"] })),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    let reply = app
        .send(post("/auth/email/start").json(json!({ "email": "not an address" })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "email");
}

#[tokio::test]
async fn verify_takes_exactly_one_form() {
    let app = app(&[AuthMethod::Email], Signups::Open).await;
    for (body, field) in [
        (json!({}), "email"),
        (json!({ "email": JANE }), "code"),
        (json!({ "email": JANE, "code": "ABCD" }), "request"),
        (json!({ "token": "t", "request": "r" }), "token"),
        (
            json!({ "email": JANE, "code": "ABCD", "token": "t" }),
            "token",
        ),
        (json!({ "code": "ABCD", "token": "t" }), "token"),
    ] {
        let reply = app.send(post("/auth/email/verify").json(body)).await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
        assert_eq!(reply.body["field"], field);
    }
}

#[tokio::test]
async fn adds_an_address_to_a_password_account() {
    let app = app(&[AuthMethod::Password, AuthMethod::Email], Signups::Off).await;
    let root = app.root().await;
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&root)
                .json(json!({ "email": JANE })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let mail = mailed(&app, 1).await.remove(0);
    assert_eq!(mail.link(), None);
    let reply = app
        .send(
            post("/auth/email/confirm")
                .token(&root)
                .json(json!({ "code": &mail.code()[..9] })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["email"], JANE);
    // Now the password account signs in by email too.
    let request = &start(&app, JANE).await["request"];
    let mail = mailed(&app, 2).await.remove(1);
    let reply = app
        .send(
            post("/auth/email/verify")
                .json(json!({ "email": JANE, "code": &mail.code()[..9], "request": request })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "root");
    // Signed-in routes need a session.
    let reply = app
        .send(post("/auth/email/change").json(json!({ "email": JANE })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn an_address_change_needs_a_recent_sign_in() {
    let app = app(&[AuthMethod::Password, AuthMethod::Email], Signups::Off).await;
    let root = app.root().await;
    app.fakes.clock.advance(jiff::SignedDuration::from_mins(11));
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&root)
                .json(json!({ "email": JANE })),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "REAUTH_REQUIRED");
    settle().await;
    assert!(app.fakes.mailer.sent().is_empty());
    // The session itself still works; a fresh sign-in may change the address.
    let reply = app.send(get("/auth/me").token(&root)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let fresh = app.login("root").await;
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&fresh)
                .json(json!({ "email": JANE })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    mailed(&app, 1).await;
}

#[tokio::test]
async fn routes_exist_only_while_email_is_on() {
    let app = App::start().await;
    for path in [
        "/auth/email/start",
        "/auth/email/verify",
        "/auth/email/change",
        "/auth/email/confirm",
        "/auth/email/device",
        "/auth/email/setup",
    ] {
        let reply = app.send(post(path).json(json!({}))).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let reply = app.send(get("/auth/email/captcha")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn verify_answers_as_before_while_mfa_is_off() {
    let email = || {
        EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .captcha(false)
            .product("Example")
            .new_accounts(Signups::Open)
            .build()
            .expect("valid")
    };
    let off = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Email])
            .email(email()),
    )
    .await;
    let enabled = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Email])
            .email(email())
            .mfa(
                rsauth_core::MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                    .build()
                    .expect("valid"),
            ),
    )
    .await;
    let without_id = |body: &Value| {
        let mut body = body.clone();
        body["data"]["user"]["id"] = Value::Null;
        body
    };
    let mut answers = Vec::new();
    for app in [&off, &enabled] {
        let request = &start(app, JANE).await["request"];
        let mail = mailed(app, 1).await.remove(0);
        let reply = app
            .send(
                post("/auth/email/verify")
                    .json(json!({ "email": JANE, "code": &mail.code()[..9], "request": request })),
            )
            .await;
        answers.push(reply);
    }
    let (before, after) = (&answers[0], &answers[1]);
    // While off: a `200` session body with exactly the fields it always had, never a `202`.
    assert_eq!(before.status, StatusCode::OK, "{}", before.body);
    let mut keys: Vec<&str> = before.body["data"]
        .as_object()
        .expect("data")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["expiresAt", "token", "user"]);
    assert!(before.body["data"]["user"].get("mfa").is_none());
    assert!(before.body["data"].get("status").is_none());
    // An account without a factor gets the very same answer while MFA is on.
    assert_eq!(after.status, before.status);
    assert_eq!(without_id(&after.body), without_id(&before.body));
}

/// Gives the caller of `token` the address `to` over HTTP.
async fn confirmed(app: &App, token: &str, to: &str) {
    let change = post("/auth/email/change").token(token);
    let reply = app.send(change.json(json!({ "email": to }))).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    settle().await;
    let mail = app.fakes.mailer.last(to).expect("mailed");
    let confirm = post("/auth/email/confirm").token(token);
    let reply = app
        .send(confirm.json(json!({ "code": &mail.code()[..9] })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn a_person_and_an_administrator_remove_an_address() {
    let app = app(&[AuthMethod::Password, AuthMethod::Email], Signups::Off).await;
    let root = app.root().await;
    let id = app.create(&root, "jane", "user").await;
    let jane = app.login("jane").await;
    confirmed(&app, &jane, JANE).await;
    let changed = app.change(&jane, PASSWORD, "a brand new passphrase").await;
    assert_eq!(changed.body["data"]["signInEmail"], JANE);

    let reply = app.send(delete("/auth/email")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let reply = app.send(delete("/auth/email").token(&jane)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["email"], Value::Null);

    confirmed(&app, &jane, JANE).await;
    let path = format!("/admin/users/{id}");
    let change = patch(&path).token(&root);
    let reply = app.send(change.json(json!({ "removeEmail": true }))).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["email"], Value::Null);
    let reply = app.send(get("/auth/me").token(&jane)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    start(&app, JANE).await;
    settle().await;
    let last = app.fakes.mailer.last(JANE).expect("mailed");
    assert_eq!(last.purpose(), Purpose::Changed);

    app.fakes.clock.advance(jiff::SignedDuration::from_mins(11));
    let reply = app.send(delete("/auth/email").token(&root)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "REAUTH_REQUIRED");
}

/// A client that hangs up as soon as its change is stored cannot stop the notice.
#[tokio::test]
async fn a_dropped_request_finishes_its_work() {
    let app = app(&[AuthMethod::Password, AuthMethod::Email], Signups::Off).await;
    let root = app.root().await;
    confirmed(&app, &root, JANE).await;
    let mut request = Box::pin(app.send(delete("/auth/email").token(&root)));
    // Polled once, then dropped, as a server does when the connection closes.
    let waits = poll_fn(|context| Poll::Ready(request.as_mut().poll(context).is_pending())).await;
    assert!(waits, "answered before it was dropped");
    drop(request);
    settle().await;
    assert_eq!(app.fakes.store.all_users()[0].email, None);
    let notice = app.fakes.mailer.last(JANE).expect("mailed");
    assert_eq!(notice.purpose(), Purpose::Changed);
}

/// Email sign-in and recovery with the captcha as it is by default.
async fn guarded() -> App {
    let email = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .recovery("https://app.example/auth/reset")
        .new_accounts(Signups::Open)
        .build()
        .expect("valid");
    let methods = vec![AuthMethod::Password, AuthMethod::Email];
    let config = AuthConfig::builder().public_url(SERVER);
    App::with(config.methods(methods).email(email)).await
}

/// The answer to a new challenge of the server.
async fn solved(app: &App) -> String {
    let reply = app.send(get("/auth/email/captcha")).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    // The widget reads the challenge as it is, not in `data`.
    let challenge = serde_json::from_value(reply.body).expect("a challenge");
    solve_captcha(app.fakes.tokens.as_ref(), &challenge)
}

#[tokio::test]
async fn asking_for_a_mail_needs_the_captcha() {
    let app = guarded().await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["emailCaptcha"], true);
    for path in ["/auth/email/start", "/auth/password/forgot"] {
        let ask = async |captcha: Option<&str>| {
            let mut body = json!({ "email": JANE });
            if let Some(captcha) = captcha {
                body["captcha"] = captcha.into();
            }
            app.send(post(path).json(body)).await
        };
        for captcha in [None, Some("wrong")] {
            let reply = ask(captcha).await;
            reply.assert_error(StatusCode::BAD_REQUEST, "INVALID_CAPTCHA");
        }
        let answer = solved(&app).await;
        let reply = ask(Some(&answer)).await;
        assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
        let reply = ask(Some(&answer)).await;
        reply.assert_error(StatusCode::BAD_REQUEST, "INVALID_CAPTCHA");
    }
    settle().await;
    // The one sign-in: the recovery has no account.
    assert_eq!(app.fakes.mailer.sent().len(), 1);
}

#[tokio::test]
async fn no_captcha_route_while_it_is_off() {
    let app = app(&[AuthMethod::Email], Signups::Open).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["emailCaptcha"], false);
    let reply = app.send(get("/auth/email/captcha")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    start(&app, JANE).await;
    mailed(&app, 1).await;
}

/// A signed-in person confirms an address without a captcha.
#[tokio::test]
async fn an_address_change_needs_no_captcha() {
    let app = guarded().await;
    let root = app.root().await;
    let change = post("/auth/email/change").token(&root);
    let reply = app.send(change.json(json!({ "email": JANE }))).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    assert_eq!(reply.body, json!({ "data": { "expiresInSecs": 900 } }));
}

/// Other clients use up what an address gets, and the person's own device still gets a mail,
/// whichever method it signed in with.
#[tokio::test]
async fn a_known_device_still_gets_a_mail() {
    let app = app(&[AuthMethod::Password, AuthMethod::Email], Signups::Off).await;
    let root = app.root().await;
    let reply = app.send(post("/auth/email/device")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let reply = app.send(post("/auth/email/device").token(&root)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "ENTITY_NOT_FOUND");
    confirmed(&app, &root, JANE).await;
    let reply = app.send(post("/auth/email/device").token(&root)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(reply.body["data"]["expiresAt"].is_string());
    let device = &reply.body["data"]["device"];
    app.fakes.clock.advance(jiff::SignedDuration::from_hours(2));
    let before = app.fakes.mailer.sent().len();
    for _ in 0..6 {
        start(&app, JANE).await;
    }
    settle().await;
    assert_eq!(app.fakes.mailer.sent().len(), before + 5);
    let ask = post("/auth/email/start").json(json!({ "email": JANE, "device": device }));
    let reply = app.send(ask).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    mailed(&app, before + 6).await;
    // Another token is no error, and changes nothing.
    let ask = post("/auth/email/start").json(json!({ "email": JANE, "device": "unknown" }));
    let reply = app.send(ask).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    settle().await;
    assert_eq!(app.fakes.mailer.sent().len(), before + 6);
}
