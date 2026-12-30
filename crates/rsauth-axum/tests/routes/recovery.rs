//! Password recovery over HTTP: `forgot` answers alike for every address and mails after the
//! answer, `reset` takes the code or the token once for an OPAQUE enrollment and signs out every
//! session, the enrollment registers the new password; and the routes exist only while recovery
//! is on.

use axum::http::StatusCode;
use rsauth_core::testing::SERVER;
use rsauth_core::testing::{FakeMailer, FakeOpaque};
use rsauth_core::values::base64;
use rsauth_core::{
    AuthConfig, AuthConfigBuilder, AuthMethod, EmailConfig, Mail, MfaConfig, Purpose,
};
use serde_json::{Value, json};

use crate::support::{App, PASSWORD, Reply, SETUP, get, post};

const JANE: &str = "jane@example.com";
const NEW: &str = "a brand new passphrase";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

fn config(recovery: bool) -> AuthConfigBuilder {
    let email = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .captcha(false)
        .product("Example");
    let email = if recovery {
        email.recovery("https://app.example/auth/reset")
    } else {
        email
    };
    AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .opaque_setup(base64::encode(&[5; 128]))
        .email(email.build().expect("valid"))
}

/// Registers `root` with OPAQUE and the setup token; returns the session token.
async fn register(app: &App) -> String {
    let start = app
        .send(post("/auth/opaque/register/start").json(json!({
            "username": "root",
            "registrationRequest": base64::encode(&FakeOpaque::request()),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let finish = app
        .send(post("/auth/opaque/register/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "displayName": "Root",
            "setupToken": SETUP,
            "registrationRecord": base64::encode(&FakeOpaque::upload(PASSWORD)),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::CREATED, "{}", finish.body);
    finish.token()
}

/// Both round trips of an OPAQUE sign-in of `root`.
async fn login(app: &App, password: &str) -> Reply {
    let start = app
        .send(post("/auth/opaque/login/start").json(json!({
            "username": "root",
            "credentialRequest": base64::encode(&FakeOpaque::request()),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    app.send(post("/auth/opaque/login/finish").json(json!({
        "login": start.body["data"]["login"],
        "credentialFinalization": base64::encode(&FakeOpaque::finalization(password)),
        "serverProof": FakeOpaque::proof(SERVER, password),
    })))
    .await
}

/// Registers `password` with the enrollment of a reset.
async fn enroll(app: &App, enrollment: &Value, password: &str) {
    let start = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": base64::encode(&FakeOpaque::request()),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert_eq!(start.body["data"]["username"], "root");
    let finish = app
        .send(post("/auth/opaque/enroll/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "registrationRecord": base64::encode(&FakeOpaque::upload(password)),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
}

/// Waits for the spawned delivery of a mail of `purpose` to `to`.
async fn mailed(app: &App, to: &str, purpose: Purpose) -> Mail {
    for _ in 0..1000 {
        if let Some(mail) = app
            .fakes
            .mailer
            .sent()
            .into_iter()
            .rev()
            .find(|mail| mail.to() == to && mail.purpose() == purpose)
        {
            return mail;
        }
        tokio::task::yield_now().await;
    }
    panic!("no {purpose} mail to {to}");
}

/// Lets spawned deliveries run to the end.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// The first account (`root`) with `JANE` confirmed as its address; returns its token.
async fn root(app: &App) -> String {
    let token = register(app).await;
    app.confirm(&token, "root").await;
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&token)
                .json(json!({ "email": JANE })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let mail = mailed(app, JANE, Purpose::Change).await;
    let reply = app
        .send(
            post("/auth/email/confirm")
                .token(&token)
                .json(json!({ "code": &mail.code()[..9] })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    token
}

/// Starts a recovery; returns the handle for its code.
async fn forgot(app: &App, email: &str) -> Value {
    let reply = app
        .send(post("/auth/password/forgot").json(json!({ "email": email })))
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    assert_eq!(reply.body["data"]["expiresInSecs"], 900);
    let request = reply.body["data"]["request"].clone();
    assert!(request.is_string());
    request
}

#[tokio::test]
async fn resets_with_the_link_to_an_enrollment_and_signs_out_everywhere() {
    let app = App::with(config(true)).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["passwordRecovery"], true);
    let session = root(&app).await;
    forgot(&app, "Jane@Example.com").await;
    let mail = mailed(&app, JANE, Purpose::Recover).await;
    assert_eq!(mail.subject(), "Reset your password for Example");
    let token = FakeMailer::token(&mail).expect("token");
    let reply = app
        .send(post("/auth/password/reset").json(json!({ "token": token })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "root");
    assert!(reply.body["data"]["expiresAt"].is_string());
    let enrollment = reply.body["data"]["enrollment"].clone();
    assert!(enrollment.is_string());
    // Signed out everywhere; the old password works until the new one is registered.
    let reply = app.send(get("/auth/me").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let interim = login(&app, PASSWORD).await;
    assert_eq!(interim.status, StatusCode::OK);
    let interim_token = interim.token();
    enroll(&app, &enrollment, NEW).await;
    let revoked = app.send(get("/auth/me").token(&interim_token)).await;
    revoked.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    assert_eq!(login(&app, NEW).await.status, StatusCode::OK);
    login(&app, PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    // Used once.
    let reply = app
        .send(post("/auth/password/reset").json(json!({ "token": token })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
}

#[tokio::test]
async fn resets_with_the_code_and_answers_alike_for_unknown_addresses() {
    let app = App::with(config(true)).await;
    root(&app).await;
    let before = app.fakes.mailer.sent().len();
    forgot(&app, "nobody@example.com").await;
    settle().await;
    assert_eq!(app.fakes.mailer.sent().len(), before, "no mail");
    let request = forgot(&app, JANE).await;
    let mail = mailed(&app, JANE, Purpose::Recover).await;
    let reply = app
        .send(post("/auth/password/reset").json(json!({ "email": JANE })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "code");
    let code = json!({ "email": JANE, "code": &mail.code()[..9] });
    let reply = app.send(post("/auth/password/reset").json(code)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "request");
    let reply = app
        .send(post("/auth/password/reset").json(json!({
            "email": JANE,
            "code": &mail.code()[..9],
            "token": "x",
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "token");
    let reply = app
        .send(
            post("/auth/password/reset")
                .json(json!({ "email": JANE, "code": &mail.code()[..9], "request": request })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    enroll(&app, &reply.body["data"]["enrollment"], NEW).await;
    assert_eq!(login(&app, NEW).await.status, StatusCode::OK);
}

#[tokio::test]
async fn no_routes_while_recovery_is_off() {
    let app = App::with(config(false)).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["passwordRecovery"], false);
    for path in ["/auth/password/forgot", "/auth/password/reset"] {
        let reply = app
            .send(post(path).json(json!({ "email": JANE, "token": "t" })))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn password_recovery_retains_the_existing_second_factor() {
    let mfa = MfaConfig::builder(crate::mfa::KEY)
        .build()
        .expect("MFA config");
    let app = App::with(config(true).mfa(mfa)).await;
    let session = root(&app).await;
    app.confirm(&session, "root").await;
    let secret = crate::mfa::enroll(&app, &session).await;
    forgot(&app, JANE).await;
    let mail = mailed(&app, JANE, Purpose::Recover).await;
    let token = FakeMailer::token(&mail).expect("token");
    let answer = app
        .send(post("/auth/password/reset").json(json!({ "token": token })))
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.body["data"].get("token").is_none());
    enroll(&app, &answer.body["data"]["enrollment"], NEW).await;
    let next = login(&app, NEW).await;
    assert_eq!(next.status, StatusCode::ACCEPTED);
    assert_eq!(next.body["data"]["status"], "mfa_required");
    assert_eq!(next.body["data"]["factors"], json!(["totp"]));
    assert!(next.body["data"].get("token").is_none());
    crate::mfa::tick(&app);
    let signed = app
        .send(post("/auth/mfa/verify").json(json!({
            "challenge": next.body["data"]["challenge"],
            "code": crate::mfa::code(&app, &secret),
        })))
        .await;
    assert_eq!(signed.status, StatusCode::OK);
}
