//! OPAQUE routes (ADR-011) over the transparent `FakeOpaque`: mounted only with password
//! sign-in, registration and sign-in in two round trips, malformed messages, no route taking a password,
//! password changes, administrators' invitations and resets to an enrollment, the rotation of
//! the server setup (ADR-017), and no route taking or logging a password.

use axum::http::StatusCode;
use rsauth_core::testing::SERVER;
use rsauth_core::testing::{FakeOpaque, Fakes};
use rsauth_core::values::base64;
use rsauth_core::{AuthConfig, AuthMethod, EmailConfig};
use serde_json::{Value, json};

use crate::support::{App, Capture, PASSWORD, SETUP, WRONG, get, patch, post};

const NEW_PASSWORD: &str = "another long passphrase";
const EMAIL_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn app() -> App {
    App::start().await
}

fn request() -> String {
    base64::encode(&FakeOpaque::request())
}

fn upload(password: &str) -> String {
    base64::encode(&FakeOpaque::upload(password))
}

fn finalization(password: &str) -> String {
    base64::encode(&FakeOpaque::finalization(password))
}

/// Registers `username` with OPAQUE (the setup token makes the first one the administrator)
/// and returns the session token.
async fn register(app: &App, username: &str, password: &str) -> String {
    let start = app
        .send(post("/auth/opaque/register/start").json(json!({
            "username": username,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["registrationResponse"].is_string());
    assert!(start.body["data"]["expiresAt"].is_string());
    let finish = app
        .send(post("/auth/opaque/register/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "displayName": username,
            "setupToken": SETUP,
            "registrationRecord": upload(password),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::CREATED, "{}", finish.body);
    finish.token()
}

/// Runs both round trips of a sign-in and returns the finish's reply.
async fn login(app: &App, username: &str, password: &str) -> crate::support::Reply {
    let start = app
        .send(post("/auth/opaque/login/start").json(json!({
            "username": username,
            "credentialRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["credentialResponse"].is_string());
    app.send(post("/auth/opaque/login/finish").json(json!({
        "login": start.body["data"]["login"],
        "credentialFinalization": finalization(password),
        "serverProof": FakeOpaque::proof(SERVER, password),
    })))
    .await
}

fn unmounted(status: StatusCode, route: &str) {
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
        "{route} answered {status}"
    );
}

#[tokio::test]
async fn only_password_sign_in_mounts_the_opaque_routes() {
    let email = EmailConfig::builder("https://app.example/auth/email", EMAIL_SECRET)
        .captcha(false)
        .build()
        .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Email])
            .email(email),
    )
    .await;
    for route in [
        "/auth/opaque/login/start",
        "/auth/opaque/login/finish",
        "/auth/opaque/register/start",
        "/auth/opaque/register/finish",
        "/auth/opaque/password/start",
        "/auth/opaque/password/finish",
        "/auth/opaque/enroll/start",
        "/auth/opaque/enroll/finish",
        "/auth/opaque/rekey/start",
        "/auth/opaque/rekey/finish",
    ] {
        let reply = app.send(post(route).json(json!({}))).await;
        unmounted(reply.status, route);
    }
    let counts = app.send(get("/admin/opaque/records")).await;
    unmounted(counts.status, "/admin/opaque/records");
}

#[tokio::test]
async fn no_route_takes_a_password() {
    let app = app().await;
    let token = register(&app, "root", PASSWORD).await;
    for route in [
        "/auth/login",
        "/auth/register",
        "/auth/password",
        "/admin/users",
    ] {
        let reply = app
            .send(post(route).token(&token).json(json!({
                "username": "someone",
                "password": PASSWORD,
                "current": PASSWORD,
                "new": NEW_PASSWORD,
            })))
            .await;
        unmounted(reply.status, route);
    }
}

#[tokio::test]
async fn registers_and_signs_in_in_two_round_trips() {
    let app = app().await;
    let token = register(&app, "root", PASSWORD).await;
    let profile = app.send(get("/auth/me").token(&token)).await;
    assert_eq!(profile.body["data"]["role"], "administrator");
    let reply = login(&app, "root", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(reply.body["data"]["token"].is_string());
    login(&app, "root", WRONG)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    // An unknown username gets a start like any other, and the same failure.
    login(&app, "nobody", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    // A spent token fails like a wrong password.
    let reply = app
        .send(post("/auth/opaque/login/finish").json(json!({
            "login": "not-a-token",
            "credentialFinalization": finalization(PASSWORD),
            "serverProof": FakeOpaque::proof(SERVER, PASSWORD),
        })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
}

#[tokio::test]
async fn malformed_messages_name_their_field() {
    let app = app().await;
    let reply = app
        .send(post("/auth/opaque/login/start").json(json!({
            "username": "root",
            "credentialRequest": "not base64!",
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "credentialRequest", "{}", reply.body);
    let reply = app
        .send(post("/auth/opaque/register/finish").json(json!({
            "registration": "token",
            "displayName": "Root",
            "registrationRecord": "",
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "registrationRecord", "{}", reply.body);
}

#[tokio::test]
async fn changes_the_password_after_proving_the_current_one() {
    let app = app().await;
    let token = register(&app, "root", PASSWORD).await;
    let start = app
        .send(
            post("/auth/opaque/password/start")
                .token(&token)
                .json(json!({
                    "credentialRequest": request(),
                    "registrationRequest": request(),
                })),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let data = &start.body["data"];
    assert!(data["credentialResponse"].is_string() && data["registrationResponse"].is_string());
    let finish = app
        .send(
            post("/auth/opaque/password/finish")
                .token(&token)
                .json(json!({
                    "change": data["change"],
                    "credentialFinalization": finalization(PASSWORD),
                    "serverProof": FakeOpaque::proof(SERVER, PASSWORD),
                    "registrationRecord": upload(NEW_PASSWORD),
                })),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    login(&app, "root", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    assert_eq!(
        login(&app, "root", NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    // Signed-in routes need a session.
    let reply = app
        .send(post("/auth/opaque/password/start").json(json!({
            "credentialRequest": request(),
            "registrationRequest": request(),
        })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

/// Runs both round trips of an enrollment and asserts it worked.
async fn enroll(app: &App, enrollment: &Value, password: &str) {
    let start = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["registrationResponse"].is_string());
    assert!(start.body["data"]["username"].is_string());
    let finish = app
        .send(post("/auth/opaque/enroll/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "registrationRecord": upload(password),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
}

#[tokio::test]
async fn an_invited_account_enrolls_and_signs_in() {
    let app = app().await;
    let admin = register(&app, "root", PASSWORD).await;
    let invited = app
        .send(post("/admin/users/invite").token(&admin).json(json!({
            "username": "bob",
            "displayName": "Bob",
            "role": "manager",
        })))
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{}", invited.body);
    let data = &invited.body["data"];
    assert_eq!(data["user"]["username"], "bob");
    assert_eq!(data["user"]["role"], "manager");
    assert!(data["expiresAt"].is_string());
    let enrollment = data["enrollment"].clone();
    login(&app, "bob", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    let start = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.body["data"]["username"], "bob", "{}", start.body);
    enroll(&app, &enrollment, PASSWORD).await;
    assert_eq!(login(&app, "bob", PASSWORD).await.status, StatusCode::OK);
    let reply = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": request(),
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "enrollment", "{}", reply.body);
    // Administrators only.
    let bob = login(&app, "bob", PASSWORD).await.token();
    let reply = app
        .send(post("/admin/users/invite").token(&bob).json(json!({
            "username": "carol",
            "displayName": "Carol",
            "role": "user",
        })))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
}

#[tokio::test]
async fn an_administrator_resets_a_password_to_an_enrollment() {
    let app = app().await;
    let admin = register(&app, "root", PASSWORD).await;
    let invited = app
        .send(post("/admin/users/invite").token(&admin).json(json!({
            "username": "bob",
            "displayName": "Bob",
            "role": "user",
        })))
        .await;
    let id = invited.body["data"]["user"]["id"]
        .as_str()
        .expect("user id")
        .to_owned();
    enroll(&app, &invited.body["data"]["enrollment"], PASSWORD).await;
    let session = login(&app, "bob", PASSWORD).await.token();
    let reset = app
        .send(post(&format!("/admin/users/{id}/enroll")).token(&admin))
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.body);
    assert_eq!(reset.body["data"]["user"]["id"], id.as_str());
    let reply = app.send(get("/auth/me").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    login(&app, "bob", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    enroll(&app, &reset.body["data"]["enrollment"], NEW_PASSWORD).await;
    assert_eq!(
        login(&app, "bob", NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    let missing = app
        .send(post("/admin/users/00000000-0000-0000-0000-000000000000/enroll").token(&admin))
        .await;
    missing.assert_error(StatusCode::NOT_FOUND, "ENTITY_NOT_FOUND");
}

#[tokio::test]
async fn a_new_password_is_only_an_enrollment() {
    let app = app().await;
    let admin = register(&app, "root", PASSWORD).await;
    let profile = app.send(get("/auth/me").token(&admin)).await;
    let id = profile.body["data"]["id"].as_str().expect("id").to_owned();
    // An unknown field of the update is ignored, and the password stays.
    let reply = app
        .send(
            patch(&format!("/admin/users/{id}"))
                .token(&admin)
                .json(json!({ "password": NEW_PASSWORD })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    login(&app, "root", NEW_PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    assert_eq!(login(&app, "root", PASSWORD).await.status, StatusCode::OK);
}

#[tokio::test]
async fn the_enrollment_routes_are_rate_limited() {
    let app = App::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .rate_limit_per_minute(2),
    )
    .await;
    for _ in 0..2 {
        let reply = app
            .send(post("/auth/opaque/enroll/start").json(json!({
                "enrollment": "unknown",
                "registrationRequest": request(),
            })))
            .await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    }
    let reply = app
        .send(post("/auth/opaque/enroll/finish").json(json!({
            "registration": "unknown",
            "registrationRecord": upload(PASSWORD),
        })))
        .await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED");
}

/// Field names that would carry a password in a request body.
/// The setup before the rotation in [`a_rotated_record_signs_in_and_moves_to_the_current_setup`].
fn old_setup() -> String {
    Fakes::setup(6)
}

async fn records(app: &App, token: &str) -> crate::support::Reply {
    app.send(get("/admin/opaque/records").token(token)).await
}

#[tokio::test]
async fn a_rotated_record_signs_in_and_moves_to_the_current_setup() {
    let fakes = Fakes::new();
    let before = App::on(
        fakes.clone(),
        AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(old_setup()),
    )
    .await;
    register(&before, "root", PASSWORD).await;
    let app = App::on(
        fakes,
        AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(Fakes::SETUP)
            .opaque_previous(old_setup()),
    )
    .await;

    let signed = login(&app, "root", PASSWORD).await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let rekey = signed.body["data"]["rekey"]
        .as_str()
        .expect("asked to register again")
        .to_owned();
    let token = signed.token();
    let counts = records(&app, &token).await;
    assert_eq!(counts.status, StatusCode::OK, "{}", counts.body);
    assert_eq!(counts.body["data"], json!({ "current": 0, "previous": 1 }));

    // Signed in only, and with the sign-in's token only.
    let anonymous = app
        .send(post("/auth/opaque/rekey/start").json(json!({
            "rekey": rekey,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.body
    );
    let unknown = app
        .send(post("/auth/opaque/rekey/start").token(&token).json(json!({
            "rekey": "not-a-rekey-token",
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    assert_eq!(unknown.body["field"], "rekey", "{}", unknown.body);
    let malformed = app
        .send(post("/auth/opaque/rekey/start").token(&token).json(json!({
            "rekey": rekey,
            "registrationRequest": "",
        })))
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.body["field"], "registrationRequest");
    // The sign-in's token does not finish a move: only the start's token does.
    let skipped = app
        .send(post("/auth/opaque/rekey/finish").token(&token).json(json!({
            "registration": rekey,
            "registrationRecord": upload("chosen by an attacker"),
        })))
        .await;
    assert_eq!(skipped.status, StatusCode::BAD_REQUEST, "{}", skipped.body);
    assert_eq!(skipped.body["field"], "rekey", "{}", skipped.body);
    let counts = records(&app, &token).await;
    assert_eq!(counts.body["data"], json!({ "current": 0, "previous": 1 }));

    let start = app
        .send(post("/auth/opaque/rekey/start").token(&token).json(json!({
            "rekey": rekey,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["registrationResponse"].is_string());
    let finish = app
        .send(post("/auth/opaque/rekey/finish").token(&token).json(json!({
            "registration": start.body["data"]["registration"],
            "registrationRecord": upload(PASSWORD),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::NO_CONTENT, "{}", finish.body);
    let counts = records(&app, &token).await;
    assert_eq!(counts.body["data"], json!({ "current": 1, "previous": 0 }));

    let again = login(&app, "root", PASSWORD).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert!(again.body["data"].get("rekey").is_none(), "{}", again.body);
    let profile = app.send(get("/auth/me").token(&token)).await;
    assert_eq!(profile.status, StatusCode::OK, "the session stays");
}

#[tokio::test]
async fn the_record_counts_are_for_administrators() {
    let app = app().await;
    let root = register(&app, "root", PASSWORD).await;
    let counts = records(&app, &root).await;
    assert_eq!(counts.status, StatusCode::OK, "{}", counts.body);
    assert_eq!(
        counts.body["data"],
        json!({ "current": 1 }),
        "no previous setup"
    );
    app.create(&root, "member", "user").await;
    let member = login(&app, "member", PASSWORD).await.token();
    assert_eq!(records(&app, &member).await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        app.send(get("/admin/opaque/records")).await.status,
        StatusCode::UNAUTHORIZED
    );
}

fn is_password_field(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("password") || name == "current" || name == "new" || name == "passphrase"
}

/// The password fields a request body schema accepts, following `$ref`s.
fn password_fields(document: &Value, schema: &Value) -> Vec<String> {
    let schema = match schema["$ref"].as_str() {
        Some(reference) => {
            let name = reference.trim_start_matches("#/components/schemas/");
            &document["components"]["schemas"][name]
        }
        None => schema,
    };
    schema["properties"]
        .as_object()
        .map(|properties| {
            properties
                .keys()
                .filter(|name| is_password_field(name))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// No route takes a password in its body, and nothing is logged with one.
#[tokio::test]
async fn no_route_takes_or_logs_a_password() {
    let app = app().await;
    let (_, document) = rsauth_axum::router::<()>(app.state.clone()).split_for_parts();
    let document = serde_json::to_value(&document).expect("serializes");
    let mut refusing = Vec::new();
    for (path, operations) in document["paths"].as_object().expect("paths") {
        for (method, operation) in operations.as_object().expect("operations") {
            let Some(schema) =
                operation["requestBody"]["content"]["application/json"].get("schema")
            else {
                continue;
            };
            let fields = password_fields(&document, schema);
            if !fields.is_empty() {
                refusing.push((method.clone(), path.clone(), fields));
            }
        }
    }
    assert!(
        refusing.is_empty(),
        "routes that take a password: {refusing:?}"
    );

    let capture = Capture::start();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let admin = register(&app, "root", PASSWORD).await;
    assert_eq!(
        app.change(&admin, PASSWORD, NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    // The OPAQUE flows with a wrong password and a right one, after the change.
    login(&app, "root", WRONG)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    assert_eq!(
        login(&app, "root", NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    let logs = capture.text();
    assert!(logs.contains("rsauth.login.succeeded"), "{logs}");
    for secret in [PASSWORD, WRONG, NEW_PASSWORD] {
        assert!(!logs.contains(secret), "a password in the logs: {logs}");
        let encoded = base64::encode(secret.as_bytes());
        assert!(!logs.contains(&encoded), "an encoded password in the logs");
    }
}

/// Starts a sign-in from `peer` and stops there, as a client does when the answer shows that the
/// password is wrong.
async fn start_from(app: &App, username: &str, peer: &str) -> StatusCode {
    let start = post("/auth/opaque/login/start")
        .peer(Some(peer))
        .json(json!({
            "username": username,
            "credentialRequest": request(),
        }));
    app.send(start).await.status
}

#[tokio::test]
async fn password_checks_locks_and_sessions_are_logged_with_their_source() {
    let app = App::start().await;
    let capture = Capture::start();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let session = register(&app, "root", PASSWORD).await;
    let line = |key: &str, field: &str| {
        let logs = capture.text();
        let found = logs
            .lines()
            .any(|line| line.contains(&format!("{key} ")) && line.contains(field));
        assert!(found, "no {key} with {field} in:\n{logs}");
    };
    line("rsauth.session.created", "203.0.113.10");
    for _ in 0..5 {
        assert_eq!(
            start_from(&app, "root", "203.0.113.66").await,
            StatusCode::OK
        );
    }
    assert_eq!(
        start_from(&app, "ghost", "203.0.113.67").await,
        StatusCode::OK
    );
    line("rsauth.login.started", "203.0.113.66");
    line("rsauth.login.started", "203.0.113.67");
    line("rsauth.login.started", "unknown");
    line("rsauth.login.locked", "203.0.113.66");
    app.fakes.clock.advance(jiff::SignedDuration::from_hours(2));
    let changed = app.change(&session, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(changed.status, StatusCode::OK);
    line("rsauth.password.changed", "session_id=");
}
