//! Known devices: a signed-in person's device has its own allowance of mails for its address, and
//! nothing else.

use std::sync::Arc;

use jiff::SignedDuration;

use crate::config::{AuthConfig, EmailConfig, Signups};
use crate::entities::Principal;
use crate::error::AuthError;
use crate::ports::Clock;
use crate::services::fixture::{SETUP, by_code, client, start_mail};
use crate::services::{AuthService, EmailService};
use crate::testing::{Fakes, SERVER};
use crate::values::{AuthMethod, base64};

const JANE: &str = "jane@example.com";
const JOHN: &str = "john@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
const ROTATED: &str = "u8Rk2Lx7Pq1Wv5Nt9Yb3Hc6Gm0Df4Js2A";

async fn start(fakes: &Fakes, secret: &str, previous: Option<&str>) -> AuthService {
    let mut email = EmailConfig::builder("https://app.example/auth/email", secret)
        .captcha(false)
        .new_accounts(Signups::Open)
        .ip_per_hour(1_000);
    if let Some(previous) = previous {
        email = email.previous_secret(previous);
    }
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(email.build().expect("valid"))
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

/// Signs in by a mailed code.
async fn signed_in(auth: &AuthService, fakes: &Fakes, address: &str) -> Principal {
    let email = auth.email().expect("enabled").clone();
    let request = start_mail(&email, address).await;
    let mail = fakes.mailer.last(address).expect("mailed");
    let signed = by_code(&email, address, &mail.code()[..9], &request, &client())
        .await
        .expect("signed in");
    auth.verify(signed.token.expose()).await.expect("session")
}

async fn remembered(email: &EmailService, principal: &Principal) -> String {
    let device = email.remember_device(principal).await.expect("known");
    device.token.expose().to_owned()
}

/// How many of `count` starts for `address` with the device token are mailed.
async fn mailed(
    fakes: &Fakes,
    email: &Arc<EmailService>,
    address: &str,
    device: Option<&str>,
    count: usize,
) -> usize {
    let before = fakes.mailer.sent().len();
    let from = client().with_device(device.map(str::to_owned));
    for _ in 0..count {
        let started = email.start(address, None, &from).await;
        started.expect("started").send().await.expect("delivered");
    }
    fakes.mailer.sent().len() - before
}

#[tokio::test]
async fn a_known_device_keeps_its_own_allowance() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let jane = signed_in(&auth, &fakes, JANE).await;
    let device = remembered(&email, &jane).await;
    let other = signed_in(&auth, &fakes, JANE).await;
    let second = remembered(&email, &other).await;
    fakes.clock.advance(SignedDuration::from_hours(2));
    // Other clients use up what the address gets.
    assert_eq!(mailed(&fakes, &email, JANE, None, 6).await, 5);
    // The device is limited too, by itself.
    assert_eq!(mailed(&fakes, &email, JANE, Some(&device), 7).await, 5);
    assert_eq!(mailed(&fakes, &email, JANE, Some(&second), 7).await, 5);
    // In the other order, it takes nothing from the others.
    fakes.clock.advance(SignedDuration::from_hours(2));
    assert_eq!(mailed(&fakes, &email, JANE, Some(&device), 7).await, 5);
    assert_eq!(mailed(&fakes, &email, JANE, None, 7).await, 5);
}

/// Asking again renews the token and gives no further allowance.
#[tokio::test]
async fn the_tokens_of_one_session_share_an_allowance() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let jane = signed_in(&auth, &fakes, JANE).await;
    let first = remembered(&email, &jane).await;
    fakes.clock.advance(SignedDuration::from_hours(2));
    let renewed = remembered(&email, &jane).await;
    assert_ne!(first, renewed);
    assert_eq!(mailed(&fakes, &email, JANE, Some(&first), 3).await, 3);
    assert_eq!(mailed(&fakes, &email, JANE, Some(&renewed), 3).await, 2);
}

#[tokio::test]
async fn a_pending_account_has_no_known_device() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let mut jane = signed_in(&auth, &fakes, JANE).await;
    jane.pending = true;
    let error = email.remember_device(&jane).await.expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
}

#[tokio::test]
async fn other_tokens_count_as_unknown_devices() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let jane = signed_in(&auth, &fakes, JANE).await;
    let john = signed_in(&auth, &fakes, JOHN).await;
    let device = remembered(&email, &jane).await;
    let foreign = remembered(&email, &john).await;
    fakes.clock.advance(SignedDuration::from_hours(2));
    assert_eq!(mailed(&fakes, &email, JANE, None, 5).await, 5);
    let bytes = base64::decode(&device).expect("base64");
    for index in [0, 16, 24, 55] {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        let changed = base64::encode(&changed);
        assert_eq!(mailed(&fakes, &email, JANE, Some(&changed), 1).await, 0);
    }
    for token in ["", "nope", &device[1..], &format!("{device}AAAA"), &foreign] {
        assert_eq!(mailed(&fakes, &email, JANE, Some(token), 1).await, 0);
    }
    // It holds for the mailbox, so for its plus-addressed variants as well.
    let variant = "jane+news@example.com";
    assert_eq!(mailed(&fakes, &email, variant, Some(&device), 1).await, 1);
}

#[tokio::test]
async fn a_device_token_works_for_90_days() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let jane = signed_in(&auth, &fakes, JANE).await;
    let device = email.remember_device(&jane).await.expect("known");
    let days = SignedDuration::from_hours(90 * 24);
    assert_eq!(device.expires_at, fakes.clock.now() + days);
    let token = device.token.expose();
    fakes.clock.advance(days - SignedDuration::from_secs(1));
    assert_eq!(mailed(&fakes, &email, JANE, None, 5).await, 5);
    assert_eq!(mailed(&fakes, &email, JANE, Some(token), 1).await, 1);
    fakes.clock.advance(SignedDuration::from_secs(1));
    assert_eq!(mailed(&fakes, &email, JANE, Some(token), 1).await, 0);
}

#[tokio::test]
async fn a_rotated_secret_keeps_known_devices() {
    let fakes = Fakes::new();
    let before = start(&fakes, TEST_SECRET, None).await;
    let jane = signed_in(&before, &fakes, JANE).await;
    let device = remembered(before.email().expect("enabled"), &jane).await;
    fakes.clock.advance(SignedDuration::from_hours(2));
    let after = start(&fakes, ROTATED, Some(TEST_SECRET)).await;
    let email = after.email().expect("enabled").clone();
    assert_eq!(mailed(&fakes, &email, JANE, None, 5).await, 5);
    assert_eq!(mailed(&fakes, &email, JANE, Some(&device), 1).await, 1);
    let only_new = start(&fakes, ROTATED, None).await;
    let email = only_new.email().expect("enabled").clone();
    assert_eq!(mailed(&fakes, &email, JANE, Some(&device), 1).await, 0);
}

#[tokio::test]
async fn only_a_verified_address_makes_a_known_device() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let password = auth.opaque().expect("enabled").clone();
    let root =
        crate::services::fixture::register(&password, "root", crate::services::fixture::PASSWORD)
            .await
            .expect("registered");
    let root = auth.verify(root.token.expose()).await.expect("session");
    let error = email.remember_device(&root).await.expect_err("no address");
    assert!(matches!(error, AuthError::NotFound { .. }), "{error:?}");
}

/// The mails of an address change are not the caller's own mailbox yet.
#[tokio::test]
async fn an_address_change_has_no_known_device() {
    let fakes = Fakes::new();
    let auth = start(&fakes, TEST_SECRET, None).await;
    let email = auth.email().expect("enabled").clone();
    let jane = signed_in(&auth, &fakes, JANE).await;
    let device = remembered(&email, &jane).await;
    let known = client().with_device(Some(device));
    let started = email.change(&jane, JANE, &known).await;
    started.expect("started").send().await.expect("delivered");
    let challenges = fakes.store.all_challenges();
    assert!(challenges.iter().all(|stored| stored.device.is_none()));
}
