//! Two-factor authentication routes (ADR-008): mounted only while `AUTH_MFA` is on, sign-in
//! answers `202` with a challenge for accounts with a factor and exactly as before for the rest,
//! enrollment works signed in and through a challenge, sensitive routes ask for a step-up, and
//! wrong codes lock the second step.

use axum::http::StatusCode;
use jiff::SignedDuration;
use rsauth_core::testing::SERVER;
use rsauth_core::{
    AuthConfig, AuthConfigBuilder, Clock, MfaConfig, Role, SignupConfig, Signups, totp,
};
use serde_json::{Value, json};

use crate::support::{App, Call, PASSWORD, delete, get, patch, post};

pub(super) const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn enabled() -> AuthConfigBuilder {
    AuthConfig::builder()
        .public_url(SERVER)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
}

/// RFC 4648 base32 without padding.
fn decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
    for char in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|symbol| *symbol == char)
            .expect("base32");
        bits = (bits << 5) | u32::try_from(value).expect("small");
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
        }
    }
    bytes
}

/// The current authenticator code.
pub(super) fn code(app: &App, secret: &[u8]) -> String {
    let step = totp::step(app.fakes.clock.now());
    totp::format(totp::code(app.fakes.tokens.as_ref(), secret, step))
}

pub(super) fn tick(app: &App) {
    app.fakes.clock.advance(SignedDuration::from_secs(30));
}

/// Enrolls an authenticator for the caller with `token`; returns the secret.
pub(super) async fn enroll(app: &App, token: &str) -> Vec<u8> {
    let reply = app
        .send(post("/auth/mfa/totp/begin").token(token).json(json!({})))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let uri = reply.body["data"]["uri"].as_str().expect("uri");
    assert!(uri.starts_with("otpauth://totp/RSAuth:root?"));
    let secret = decode(reply.body["data"]["secret"].as_str().expect("secret"));
    let reply = app
        .send(
            post("/auth/mfa/totp/confirm")
                .token(token)
                .json(json!({ "code": code(app, &secret) })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    secret
}

#[tokio::test]
async fn while_off_there_are_no_routes_and_sign_in_answers_as_before() {
    let off = App::start().await;
    let enabled = App::with(enabled()).await;
    for app in [&off, &enabled] {
        app.root().await;
    }
    let before = off.sign_in("root", PASSWORD).await;
    let after = enabled.sign_in("root", PASSWORD).await;
    assert_eq!(before.status, StatusCode::OK);
    // An account without a factor gets the very same answer while MFA is on (but for its
    // random id).
    let without_id = |body: &Value| {
        let mut body = body.clone();
        body["data"]["user"]["id"] = Value::Null;
        body
    };
    assert_eq!(after.status, before.status);
    assert_eq!(without_id(&after.body), without_id(&before.body));
    let profile = off.send(get("/auth/me").token(&before.token())).await;
    assert!(
        profile.body["data"].get("mfa").is_none(),
        "{}",
        profile.body
    );
    for path in [
        "/auth/mfa/verify",
        "/auth/mfa/step-up",
        "/auth/mfa/totp/begin",
        "/auth/mfa/totp/confirm",
        "/auth/mfa/recovery-codes",
    ] {
        let reply = off
            .send(post(path).token(&before.token()).json(json!({})))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let reply = off
        .send(
            delete("/auth/mfa/totp")
                .token(&before.token())
                .json(json!({ "code": "1" })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_enrolled_account_signs_in_in_two_steps() {
    let app = App::with(enabled()).await;
    let token = app.root().await;
    let secret = enroll(&app, &token).await;
    let profile = app.send(get("/auth/me").token(&token)).await;
    assert_eq!(
        profile.body["data"]["mfa"],
        json!({ "factors": ["totp"], "recoveryCodes": 0, "required": false })
    );
    tick(&app);
    let reply = app.sign_in("root", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let data = &reply.body["data"];
    assert_eq!(data["status"], "mfa_required");
    assert_eq!(data["factors"], json!(["totp"]));
    assert!(data.get("token").is_none());
    let challenge = data["challenge"].as_str().expect("challenge").to_owned();
    let wrong = app
        .send(post("/auth/mfa/verify").json(json!({ "challenge": challenge, "code": "12" })))
        .await;
    wrong.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    let signed = app
        .send(
            post("/auth/mfa/verify")
                .json(json!({ "challenge": challenge, "code": code(&app, &secret) })),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let sessions = app.send(get("/auth/sessions").token(&signed.token())).await;
    let current = sessions.body["items"]
        .as_array()
        .expect("sessions")
        .iter()
        .find(|session| session["current"] == true)
        .expect("current session")
        .clone();
    assert_eq!(current["methods"], json!(["password", "totp"]));
    assert_eq!(current["assurance"], "aal2");
}

#[tokio::test]
async fn a_required_role_enrolls_through_the_challenge() {
    let app = App::with(
        AuthConfig::builder().public_url(SERVER).mfa(
            MfaConfig::builder(KEY)
                .required_roles(vec![Role::Administrator])
                .build()
                .expect("valid"),
        ),
    )
    .await;
    app.root().await;
    let reply = app.sign_in("root", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    assert_eq!(reply.body["data"]["status"], "mfa_enrollment_required");
    assert_eq!(reply.body["data"]["factors"], json!([]));
    let challenge = reply.body["data"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let anonymous = app.send(post("/auth/mfa/totp/begin").json(json!({}))).await;
    anonymous.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let begun = app
        .send(post("/auth/mfa/totp/begin").json(json!({ "challenge": challenge })))
        .await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
    let secret = decode(begun.body["data"]["secret"].as_str().expect("secret"));
    let signed = app
        .send(
            post("/auth/mfa/totp/confirm")
                .json(json!({ "challenge": challenge, "code": code(&app, &secret) })),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let profile = app.send(get("/auth/me").token(&signed.token())).await;
    assert_eq!(profile.body["data"]["mfa"]["required"], true);
    // The only factor of a required role stays.
    tick(&app);
    let last = app
        .send(
            delete("/auth/mfa/totp")
                .token(&signed.token())
                .json(json!({ "code": code(&app, &secret) })),
        )
        .await;
    last.assert_error(StatusCode::UNPROCESSABLE_ENTITY, "LAST_FACTOR");
}

#[tokio::test]
async fn sensitive_routes_ask_for_a_step_up() {
    let app = App::with(enabled()).await;
    let token = app.root().await;
    let secret = enroll(&app, &token).await;
    app.fakes.clock.advance(SignedDuration::from_mins(11));
    let refused = app.change(&token, PASSWORD, "a brand new password").await;
    refused.assert_error(StatusCode::UNAUTHORIZED, "STEP_UP_REQUIRED");
    let stepped = app
        .send(
            post("/auth/mfa/step-up")
                .token(&token)
                .json(json!({ "code": code(&app, &secret) })),
        )
        .await;
    assert_eq!(stepped.status, StatusCode::NO_CONTENT, "{}", stepped.body);
    let changed = app.change(&token, PASSWORD, "a brand new password").await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    tick(&app);
    let codes = app
        .send(
            post("/auth/mfa/recovery-codes")
                .token(&token)
                .json(json!({ "code": code(&app, &secret) })),
        )
        .await;
    assert_eq!(codes.status, StatusCode::OK, "{}", codes.body);
    let codes = codes.body["data"]["codes"]
        .as_array()
        .expect("codes")
        .clone();
    assert_eq!(codes.len(), 10);
    // A recovery code proves the removal.
    let removed = app
        .send(
            delete("/auth/mfa/totp")
                .token(&token)
                .json(json!({ "code": codes[0] })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let reply = app.sign_in("root", "a brand new password").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn wrong_codes_lock_the_second_step() {
    let app = App::with(enabled()).await;
    let token = app.root().await;
    let secret = enroll(&app, &token).await;
    tick(&app);
    let reply = app.sign_in("root", PASSWORD).await;
    let challenge = reply.body["data"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let wrong = if code(&app, &secret) == "111111" {
        "222222"
    } else {
        "111111"
    };
    for _ in 0..4 {
        let reply = app
            .send(post("/auth/mfa/verify").json(json!({ "challenge": challenge, "code": wrong })))
            .await;
        reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    }
    let locked = app
        .send(post("/auth/mfa/verify").json(json!({ "challenge": challenge, "code": wrong })))
        .await;
    locked.assert_error(StatusCode::TOO_MANY_REQUESTS, "MFA_LOCKED");
    assert_eq!(locked.headers["retry-after"], "900");
}

#[tokio::test]
async fn vault_writes_ask_for_a_step_up() {
    let app = App::with(enabled()).await;
    let token = app.root().await;
    enroll(&app, &token).await;
    app.fakes.clock.advance(SignedDuration::from_mins(11));
    let proof = rsauth_core::values::base64::encode(&[1; 32]);
    let seal = rsauth_core::values::base64::encode(&[2; 32]);
    let change = json!({ "epoch": 1, "proof": proof, "seal": &seal, "remove": [] });
    let refused = app
        .send(patch("/auth/vault").token(&token).json(change))
        .await;
    refused.assert_error(StatusCode::UNAUTHORIZED, "STEP_UP_REQUIRED");
    // Starting over asks for a new sign-in before anything else, since no key proves the caller.
    let start = json!({ "kid": rsauth_core::values::base64::encode(&[1; 16]) });
    let refused = app
        .send(post("/auth/vault/start-over").token(&token).json(start))
        .await;
    refused.assert_error(StatusCode::UNAUTHORIZED, "REAUTH_REQUIRED");
}

#[tokio::test]
async fn deciding_on_pending_accounts_asks_for_a_step_up() {
    let signup = SignupConfig::builder("https://app.example/admin/signup")
        .build()
        .expect("valid");
    let pending = || enabled().registration(Signups::Pending);
    for config in [pending(), pending().signup(signup)] {
        let app = App::with(config).await;
        let token = app.root().await;
        let secret = enroll(&app, &token).await;
        let jane = app.register("jane", None).await;
        assert_eq!(jane.status, StatusCode::CREATED, "{}", jane.body);
        let id = jane.body["data"]["user"]["id"].as_str().expect("id");
        app.fakes.clock.advance(SignedDuration::from_mins(11));
        for action in ["approve", "reject"] {
            let refused = app
                .send(post(&format!("/admin/users/{id}/{action}")).token(&token))
                .await;
            refused.assert_error(StatusCode::UNAUTHORIZED, "STEP_UP_REQUIRED");
        }
        let stepped = app
            .send(
                post("/auth/mfa/step-up")
                    .token(&token)
                    .json(json!({ "code": code(&app, &secret) })),
            )
            .await;
        assert_eq!(stepped.status, StatusCode::NO_CONTENT, "{}", stepped.body);
        let rejected = app
            .send(post(&format!("/admin/users/{id}/reject")).token(&token))
            .await;
        assert_eq!(rejected.status, StatusCode::NO_CONTENT, "{}", rejected.body);
    }
}

#[tokio::test]
async fn a_changed_factor_asks_about_access_tokens() {
    let choosing = enabled().access_tokens(true).factors_end_tokens(false);
    let app = App::with(choosing).await;
    let token = app.root().await;
    let setup = app.send(get("/auth/setup")).await;
    assert_eq!(setup.body["data"]["accessTokenChoice"], true);
    let created = json!({ "name": "Script", "scopes": ["read"], "expiresInDays": 30 });
    let created = app
        .send(post("/auth/tokens").token(&token).json(created))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let begun = app
        .send(post("/auth/mfa/totp/begin").token(&token).json(json!({})))
        .await;
    let secret = decode(begun.body["data"]["secret"].as_str().expect("secret"));
    let confirm = || post("/auth/mfa/totp/confirm").token(&token);
    let remove = || delete("/auth/mfa/totp").token(&token);
    let changes: [(&dyn Fn() -> Call, &str); 2] = [(&confirm, "keep"), (&remove, "end")];
    for (call, choice) in changes {
        tick(&app);
        let code = code(&app, &secret);
        let silent = app.send(call().json(json!({ "code": code }))).await;
        silent.assert_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "ACCESS_TOKEN_CHOICE_REQUIRED",
        );
        let chosen = json!({ "code": code, "accessTokens": choice });
        let reply = app.send(call().json(chosen)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
        let held = app.send(get("/auth/tokens").token(&token)).await;
        let kept = u64::from(choice == "keep");
        assert_eq!(held.body["total"], kept, "{}", held.body);
    }
}
