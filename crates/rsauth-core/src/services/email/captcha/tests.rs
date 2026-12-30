//! The captcha of requests for mails: on by default, and then no mail goes out without a valid
//! answer that was not used before.

use std::sync::Arc;

use jiff::SignedDuration;

use crate::config::{AuthConfig, EmailConfig, Signups};
use crate::error::AuthError;
use crate::ports::Clock;
use crate::services::fixture::{SETUP, client, client_at};
use crate::services::{AuthService, CaptchaChallenge, EmailService};
use crate::testing::{Fakes, SERVER, solve_captcha};
use crate::values::{AuthMethod, base64};

const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
const ROTATED: &str = "u8Rk2Lx7Pq1Wv5Nt9Yb3Hc6Gm0Df4Js2A";

async fn start(fakes: &Fakes, email: EmailConfig) -> AuthService {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(email)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

/// The defaults, with sign-ups and recovery on.
fn settings(secret: &str, previous: Option<&str>) -> EmailConfig {
    let builder = EmailConfig::builder("https://app.example/auth/email", secret)
        .recovery("https://app.example/auth/reset")
        .new_accounts(Signups::Open);
    match previous {
        Some(previous) => builder.previous_secret(previous),
        None => builder,
    }
    .build()
    .expect("valid")
}

fn challenge(email: &EmailService) -> CaptchaChallenge {
    email.captcha().expect("made").expect("on")
}

/// The answer to a new challenge.
fn answer(fakes: &Fakes, email: &EmailService) -> String {
    solve_captcha(fakes.tokens.as_ref(), &challenge(email))
}

/// Starts a sign-in with `captcha` and sends its mail.
async fn send(email: &Arc<EmailService>, captcha: Option<&str>) -> Result<(), AuthError> {
    let delivery = email.start(JANE, captcha, &client()).await?;
    delivery.send().await
}

fn assert_refused(result: Result<(), AuthError>) {
    let error = result.expect_err("refused");
    assert!(matches!(error, AuthError::InvalidCaptcha), "{error:?}");
}

#[tokio::test]
async fn a_start_needs_a_valid_answer_by_default() {
    let fakes = Fakes::new();
    let auth = start(&fakes, settings(TEST_SECRET, None)).await;
    let email = auth.email().expect("enabled").clone();
    assert!(auth.setup_status().await.expect("status").email_captcha);
    let recovery = auth.recovery().expect("on").clone();
    let long = "A".repeat(4_096);
    for captcha in [None, Some(""), Some("not an answer"), Some(long.as_str())] {
        assert_refused(send(&email, captcha).await);
        let refused = recovery.forgot(JANE, captcha, &client()).await;
        assert_refused(refused.map(drop));
    }
    assert!(fakes.store.all_challenges().is_empty());
    assert!(fakes.mailer.sent().is_empty());
    let solved = answer(&fakes, &email);
    send(&email, Some(&solved)).await.expect("mailed");
    assert_eq!(fakes.mailer.sent().len(), 1);
    // Once, for sign-in and recovery together.
    assert_refused(send(&email, Some(&solved)).await);
    let refused = recovery.forgot(JANE, Some(&solved), &client()).await;
    assert_refused(refused.map(drop));
    let solved = answer(&fakes, &email);
    let _ = recovery
        .forgot(JANE, Some(&solved), &client())
        .await
        .expect("started");
}

/// The same answer in another spelling is the same answer.
#[tokio::test]
async fn a_used_answer_stays_used_however_written() {
    let fakes = Fakes::new();
    let auth = start(&fakes, settings(TEST_SECRET, None)).await;
    let email = auth.email().expect("enabled").clone();
    let mut challenge = challenge(&email);
    let solved = solve_captcha(fakes.tokens.as_ref(), &challenge);
    send(&email, Some(&solved)).await.expect("mailed");
    assert_refused(send(&email, Some(solved.trim_end_matches('='))).await);
    challenge.signature = challenge.signature.to_uppercase();
    let respelled = solve_captcha(fakes.tokens.as_ref(), &challenge);
    assert_refused(send(&email, Some(&respelled)).await);
}

#[tokio::test]
async fn only_challenges_of_this_server_count() {
    let fakes = Fakes::new();
    let auth = start(&fakes, settings(TEST_SECRET, None)).await;
    let email = auth.email().expect("enabled").clone();
    let solve = |challenge: &CaptchaChallenge| solve_captcha(fakes.tokens.as_ref(), challenge);
    // Easier work, or more time, than the server signed.
    let mut easy = challenge(&email);
    easy.parameters.key_prefix = String::new();
    assert_refused(send(&email, Some(&solve(&easy))).await);
    let mut cheap = challenge(&email);
    cheap.parameters.cost = 1;
    assert_refused(send(&email, Some(&solve(&cheap))).await);
    let mut long = challenge(&email);
    long.parameters.expires_at += 3_600;
    assert_refused(send(&email, Some(&solve(&long))).await);
    // A counter that does not solve it.
    let solved = answer(&fakes, &email);
    let text = solved.replace('+', "-").replace('/', "_");
    let bytes = base64::decode(text.trim_end_matches('=')).expect("base64");
    let mut wrong: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    let counter = wrong["solution"]["counter"].as_u64().expect("a counter");
    wrong["solution"]["counter"] = (counter + 1).into();
    let wrong = base64::encode(wrong.to_string().as_bytes());
    assert_refused(send(&email, Some(&wrong)).await);
    send(&email, Some(&solved)).await.expect("the right one");
}

#[tokio::test]
async fn an_answer_expires_with_its_challenge() {
    let fakes = Fakes::new();
    let auth = start(&fakes, settings(TEST_SECRET, None)).await;
    let email = auth.email().expect("enabled").clone();
    let first = answer(&fakes, &email);
    let second = answer(&fakes, &email);
    let expires_at = challenge(&email).parameters.expires_at;
    let lifetime = expires_at - fakes.clock.now().as_second();
    assert_eq!(lifetime, 600);
    fakes.clock.advance(SignedDuration::from_mins(9));
    send(&email, Some(&first)).await.expect("in time");
    assert_eq!(email.purge().await.expect("purged"), 0);
    assert_refused(send(&email, Some(&first)).await);
    fakes.clock.advance(SignedDuration::from_mins(1));
    assert_refused(send(&email, Some(&second)).await);
    // The record of the used answer goes once the answer is expired anyway.
    fakes.clock.advance(SignedDuration::from_secs(1));
    assert_eq!(email.purge().await.expect("purged"), 1);
    assert_refused(send(&email, Some(&first)).await);
}

#[tokio::test]
async fn a_rotated_secret_keeps_open_challenges() {
    let fakes = Fakes::new();
    let before = start(&fakes, settings(TEST_SECRET, None)).await;
    let solved = answer(&fakes, before.email().expect("enabled"));
    let elsewhere = start(&fakes, settings(ROTATED, None)).await;
    let email = elsewhere.email().expect("enabled").clone();
    assert_refused(send(&email, Some(&solved)).await);
    let after = start(&fakes, settings(ROTATED, Some(TEST_SECRET))).await;
    let email = after.email().expect("enabled").clone();
    send(&email, Some(&solved)).await.expect("previous secret");
    let fresh = answer(&fakes, &email);
    let email = elsewhere.email().expect("enabled").clone();
    send(&email, Some(&fresh)).await.expect("current secret");
}

#[tokio::test]
async fn without_the_captcha_no_answer_is_needed() {
    let fakes = Fakes::new();
    let off = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(Signups::Open)
        .captcha(false)
        .build()
        .expect("valid");
    let auth = start(&fakes, off).await;
    let email = auth.email().expect("enabled").clone();
    assert!(!auth.setup_status().await.expect("status").email_captcha);
    assert!(email.captcha().expect("answers").is_none());
    send(&email, None).await.expect("mailed");
    send(&email, Some("anything")).await.expect("mailed");
    assert_eq!(fakes.mailer.sent().len(), 2);
}

/// Requests over the limit of a client are refused first, and use up no answer.
#[tokio::test]
async fn the_client_limit_comes_before_the_captcha() {
    let fakes = Fakes::new();
    let limited = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(Signups::Open)
        .ip_per_hour(1)
        .build()
        .expect("valid");
    let auth = start(&fakes, limited).await;
    let email = auth.email().expect("enabled").clone();
    let solved = answer(&fakes, &email);
    assert_refused(send(&email, None).await);
    let refused = send(&email, Some(&solved)).await;
    assert!(
        matches!(refused, Err(AuthError::RateLimited { .. })),
        "{refused:?}"
    );
    let other = client_at("192.0.2.78");
    let _ = email
        .start(JANE, Some(&solved), &other)
        .await
        .expect("still unused");
}

#[tokio::test]
async fn the_captcha_needs_the_record_of_used_answers() {
    let fakes = Fakes::new();
    let mut ports = fakes.ports();
    ports.replays = None;
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Email])
        .email(settings_without_recovery())
        .build()
        .expect("valid");
    let error = AuthService::new(ports, config)
        .await
        .expect_err("refuses to start");
    assert!(matches!(error, AuthError::Internal { .. }));
}

fn settings_without_recovery() -> EmailConfig {
    EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .build()
        .expect("valid")
}
