//! `MfaService` rules (ADR-008): a confirmed authenticator turns sign-in into two steps; codes
//! never work twice, within the skew only; parallel requests with one code pass once; wrong
//! codes lock the second step for a while; recovery codes work once and only with a primary
//! factor; a required role enrolls before it gets a session; challenges expire and work once;
//! sensitive operations need a recent step-up; changes revoke the other sessions; and while
//! `AUTH_MFA` is off nothing here runs.

use crate::testing::SERVER;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use super::*;
use crate::config::{AuthConfig, EmailConfig, MfaBuilder, MfaConfig, SignupConfig, Signups};
use crate::entities::{
    AccessTokenChoice, Caller, Enrolling, Factors, Lockout, MfaChallenge, MustRemain, Removal,
    Reservation, TotpFactor, read_code,
};
use crate::ports::{Clock, MfaCrypto, MfaRepository};
use crate::services::fixture::start_mail;
use crate::services::fixture::{Harness, PASSWORD, SETUP, client, client_at};
use crate::services::{AuthService, Invitee, SignIn, SignupInput};
use crate::testing::{FakeMailer, Fakes};
use crate::values::{Email, Page, Role, SessionId};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_KEY: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

async fn harness(settings: MfaBuilder) -> (Harness, Arc<MfaService>) {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .mfa(settings.build().expect("valid settings"));
    let harness = Harness::with(config).await;
    let mfa = harness.auth.mfa().expect("two-factor on").clone();
    (harness, mfa)
}

async fn enabled() -> (Harness, Arc<MfaService>) {
    harness(MfaConfig::builder(KEY)).await
}

/// RFC 4648 base32 without padding, as `begin` returns it.
fn decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u32;
    let mut count = 0;
    let mut bytes = Vec::new();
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

/// The authenticator code `offset` steps from now.
fn code(harness: &Harness, secret: &[u8], offset: i64) -> String {
    let step = totp::step(harness.fakes.clock.now()) + offset;
    totp::format(totp::code(harness.fakes.tokens.as_ref(), secret, step))
}

/// A six-digit code that is not `code`.
fn other_code(code: &str) -> String {
    if code == "111111" { "222222" } else { "111111" }.to_owned()
}

/// Moves to the next time step, so a new code is due.
fn tick(harness: &Harness) {
    harness.fakes.clock.advance(SignedDuration::from_secs(30));
}

/// Enrolls an authenticator for the caller and returns its secret.
async fn enroll(harness: &Harness, mfa: &MfaService, principal: &Principal) -> Vec<u8> {
    let setup = mfa.begin(principal).await.expect("begins");
    let secret = decode(&setup.secret);
    assert_eq!(secret.len(), totp::SECRET_BYTES);
    mfa.confirm(principal, &code(harness, &secret, 0), &client(), None)
        .await
        .expect("confirms");
    secret
}

async fn sign_in(harness: &Harness, username: &str) -> SignIn {
    harness
        .sign_in(username, PASSWORD)
        .await
        .expect("correct password")
}

fn challenge(outcome: SignIn) -> String {
    match outcome {
        SignIn::MfaRequired(step) => step.challenge.expose().to_owned(),
        other => panic!("expected a second step, got {other:?}"),
    }
}

#[tokio::test]
async fn enrollment_confirms_with_a_code_raises_the_session_and_revokes_the_others() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let other = harness.login("root", PASSWORD).await.expect("signs in");
    let root = harness.principal(&first).await;
    let setup = mfa.begin(&root).await.expect("begins");
    assert!(setup.uri.starts_with("otpauth://totp/RSAuth:root?secret="));
    assert_eq!(
        format!("{setup:?}"),
        r#"TotpSetup { secret: "***", uri: "***" }"#
    );
    let secret = decode(&setup.secret);
    // Not a factor until confirmed: sign-in still answers a session.
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::Session(_)
    ));
    let wrong = mfa
        .confirm(
            &root,
            &other_code(&code(&harness, &secret, 0)),
            &client(),
            None,
        )
        .await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    mfa.confirm(&root, &code(&harness, &secret, 0), &client(), None)
        .await
        .expect("confirms");
    assert!(!harness.verifies(&other).await, "other sessions end");
    let current = harness.principal(&first).await;
    assert_eq!(current.assurance, Assurance::Aal2);
    let session = harness
        .fakes
        .store
        .all_sessions()
        .into_iter()
        .find(|session| session.id == first.session.id)
        .expect("kept");
    assert_eq!(
        session.methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    // A second authenticator is refused.
    let again = mfa.begin(&current).await.expect_err("one authenticator");
    assert!(matches!(again, AuthError::FactorExists));
    let summary = mfa
        .summary(
            &harness.auth.me(&current).await.expect("me"),
            AuthMethod::Password,
        )
        .await
        .expect("summary");
    assert_eq!(summary.factors, vec![FactorKind::Totp]);
    assert!(!summary.required);
}

#[tokio::test]
async fn sign_in_takes_a_second_step() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    tick(&harness);
    let sessions = harness.fakes.store.all_sessions().len();
    let SignIn::MfaRequired(step) = sign_in(&harness, "root").await else {
        panic!("second step");
    };
    assert_eq!(step.factors, vec![FactorKind::Totp]);
    assert_eq!(
        step.expires_at,
        harness.fakes.clock.now() + SignedDuration::from_mins(5)
    );
    assert_eq!(
        harness.fakes.store.all_sessions().len(),
        sessions,
        "no session yet"
    );
    let token = step.challenge.expose().to_owned();
    let wrong = mfa.verify(&token, "12345", &client()).await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    let signed = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await
        .expect("second factor");
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    let principal = harness.principal(&signed).await;
    assert_eq!(principal.method, AuthMethod::Password);
    assert_eq!(principal.assurance, Assurance::Aal2);
    // The challenge is spent.
    tick(&harness);
    let spent = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(spent, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn a_code_never_works_twice() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    // The code that confirmed the authenticator is spent.
    let replay = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, 0),
            &client(),
        )
        .await;
    assert!(matches!(replay, Err(AuthError::InvalidCode)));
    tick(&harness);
    let fresh = code(&harness, &secret, 0);
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &fresh,
        &client(),
    )
    .await
    .expect("fresh code");
    let again = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &fresh,
            &client(),
        )
        .await;
    assert!(matches!(again, Err(AuthError::InvalidCode)));
    // An older step than the last accepted one is refused too.
    let older = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, -1),
            &client(),
        )
        .await;
    assert!(matches!(older, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn codes_count_within_the_skew_only() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    harness.fakes.clock.advance(SignedDuration::from_mins(5));
    let outside = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, 2),
            &client(),
        )
        .await;
    assert!(matches!(outside, Err(AuthError::InvalidCode)));
    let outside = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, -2),
            &client(),
        )
        .await;
    assert!(matches!(outside, Err(AuthError::InvalidCode)));
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, -1),
        &client(),
    )
    .await
    .expect("one step behind");
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, 1),
        &client(),
    )
    .await
    .expect("one step ahead");
}

#[tokio::test]
async fn no_skew_accepts_the_current_step_only() {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).skew(0)).await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    harness.fakes.clock.advance(SignedDuration::from_mins(1));
    let behind = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, -1),
            &client(),
        )
        .await;
    assert!(matches!(behind, Err(AuthError::InvalidCode)));
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, 0),
        &client(),
    )
    .await
    .expect("current step");
}

#[tokio::test]
async fn parallel_requests_with_one_code_pass_once() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    tick(&harness);
    let first = challenge(sign_in(&harness, "root").await);
    let second = challenge(sign_in(&harness, "root").await);
    let current = code(&harness, &secret, 0);
    let (here, there) = (client(), client_at("192.0.2.11"));
    let (one, two) = tokio::join!(
        mfa.verify(&first, &current, &here),
        mfa.verify(&second, &current, &there),
    );
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    // One challenge used twice in parallel with a fresh code also passes once.
    tick(&harness);
    let shared = challenge(sign_in(&harness, "root").await);
    let ahead = code(&harness, &secret, 0);
    let (one, two) = tokio::join!(
        mfa.verify(&shared, &ahead, &here),
        mfa.verify(&shared, &ahead, &there),
    );
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
}

#[tokio::test]
async fn wrong_codes_lock_the_second_step_until_the_lock_ends() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    tick(&harness);
    let token = challenge(sign_in(&harness, "root").await);
    let wrong = &other_code(&code(&harness, &secret, 0));
    for attempt in 1..=4 {
        let error = mfa
            .verify(&token, wrong, &client())
            .await
            .expect_err("wrong code");
        assert!(matches!(error, AuthError::InvalidCode), "attempt {attempt}");
    }
    let locked = mfa
        .verify(&token, wrong, &client())
        .await
        .expect_err("fifth");
    assert!(matches!(
        locked,
        AuthError::MfaLocked {
            retry_after_secs: 900
        }
    ));
    // Even the right code waits, and so does a step-up.
    let right = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(right, Err(AuthError::MfaLocked { .. })));
    // The password lockout is separate: the first step still works.
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::MfaRequired(_)
    ));
    harness.fakes.clock.advance(SignedDuration::from_mins(15));
    let token = challenge(sign_in(&harness, "root").await);
    mfa.verify(&token, &code(&harness, &secret, 0), &client())
        .await
        .expect("unlocked");
}

#[tokio::test]
async fn recovery_codes_work_once_and_only_with_an_authenticator() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let codes = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("generated");
    assert_eq!(codes.len(), RECOVERY_CODES);
    assert!(
        codes
            .iter()
            .all(|code| code.len() == 11 && code.as_bytes()[5] == b'-')
    );
    let profile = harness.auth.me(&root).await.expect("me");
    let summary = mfa
        .summary(&profile, AuthMethod::Password)
        .await
        .expect("summary");
    assert_eq!(
        summary.factors,
        vec![FactorKind::Totp, FactorKind::RecoveryCode]
    );
    assert_eq!(summary.recovery_codes, 10);
    // Read leniently: lowercase, no hyphen, I for 1 and O for 0.
    let typed = codes[0].replace('-', " ").to_lowercase();
    let signed = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &typed,
            &client(),
        )
        .await
        .expect("recovery code");
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Password, AuthMethod::RecoveryCode]
    );
    let again = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &codes[0],
            &client(),
        )
        .await;
    assert!(matches!(again, Err(AuthError::InvalidCode)));
    assert_eq!(
        mfa.summary(&profile, AuthMethod::Password)
            .await
            .expect("summary")
            .recovery_codes,
        9
    );
    // Removing the authenticator deletes them.
    let current = harness.principal(&signed).await;
    tick(&harness);
    mfa.remove(&current, &code(&harness, &secret, 0), &client(), None)
        .await
        .expect("removed");
    assert_eq!(
        harness.fakes.store.factors(profile.id).await.expect("read"),
        Factors::default()
    );
    let hashes: Vec<TokenHash> = Vec::new();
    assert!(
        !harness
            .fakes
            .store
            .redeem_code(profile.id, &hashes, harness.fakes.clock.now())
            .await
            .expect("read")
    );
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::Session(_)
    ));
}

#[tokio::test]
async fn generating_replaces_the_earlier_codes() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let old = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("generated");
    tick(&harness);
    let new = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("generated again");
    assert_ne!(old, new);
    let stale = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &old[0],
            &client(),
        )
        .await;
    assert!(matches!(stale, Err(AuthError::InvalidCode)));
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &new[0],
        &client(),
    )
    .await
    .expect("new code");
    tick(&harness);
    mfa.clear(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("cleared");
    let profile = harness.auth.me(&root).await.expect("me");
    assert_eq!(
        mfa.summary(&profile, AuthMethod::Password)
            .await
            .expect("summary")
            .recovery_codes,
        0
    );
}

#[tokio::test]
async fn a_required_role_enrolls_before_it_gets_a_session() {
    let (harness, mfa) =
        harness(MfaConfig::builder(KEY).required_roles(vec![Role::Administrator])).await;
    let first = harness
        .register("root")
        .await
        .expect("registration signs in");
    let SignIn::EnrollmentRequired(step) = sign_in(&harness, "root").await else {
        panic!("enrollment step");
    };
    assert!(step.factors.is_empty());
    let token = step.challenge.expose().to_owned();
    // An enrollment challenge does not finish a sign-in.
    let wrong = mfa.verify(&token, "123456", &client()).await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    let setup = mfa.enroll(&token, &client()).await.expect("secret");
    let secret = decode(&setup.secret);
    let signed = mfa
        .finish(&token, &code(&harness, &secret, 0), &client(), None)
        .await
        .expect("enrolled and signed in");
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    assert!(
        !harness.verifies(&first).await,
        "every earlier session ends"
    );
    let spent = mfa.enroll(&token, &client()).await;
    assert!(matches!(spent, Err(AuthError::InvalidCode)));
    // From now on the account takes the second step.
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::MfaRequired(_)
    ));
    // And may not remove its only factor.
    let principal = harness.principal(&signed).await;
    tick(&harness);
    let last = mfa
        .remove(&principal, &code(&harness, &secret, 0), &client(), None)
        .await;
    assert!(matches!(last, Err(AuthError::LastFactor)));
    let profile = harness.auth.me(&principal).await.expect("me");
    assert!(
        mfa.summary(&profile, AuthMethod::Password)
            .await
            .expect("summary")
            .required
    );
}

#[tokio::test]
async fn challenges_expire() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    let token = challenge(sign_in(&harness, "root").await);
    harness.fakes.clock.advance(SignedDuration::from_mins(5));
    let expired = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(expired, Err(AuthError::InvalidCode)));
    assert_eq!(mfa.purge().await.expect("purged"), 1);
    assert!(harness.fakes.store.all_mfa_challenges().is_empty());
}

#[tokio::test]
async fn a_password_changed_after_the_challenge_spoils_it() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let token = challenge(sign_in(&harness, "root").await);
    harness.fakes.clock.advance(SignedDuration::from_secs(1));
    crate::services::fixture::change(
        &harness.opaque,
        &root,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await
    .expect("changed");
    tick(&harness);
    let spoiled = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(spoiled, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn sensitive_operations_need_a_recent_step_up() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    // Right after enrollment the session is a recent aal2 one.
    let root = harness.principal(&first).await;
    let account = |name: &str| Invitee::new(name, name, Role::User).expect("valid invitee");
    harness
        .admin
        .invite(&root, account("alice"))
        .await
        .expect("recent step-up");
    // Ten minutes later it is not recent any more.
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let root = harness.principal(&first).await;
    let stale = harness.admin.invite(&root, account("bob")).await;
    assert!(matches!(stale, Err(AuthError::StepUpRequired)));
    let change = crate::services::fixture::change(
        &harness.opaque,
        &root,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await;
    assert!(matches!(change, Err(AuthError::StepUpRequired)));
    let generate = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(generate, Err(AuthError::StepUpRequired)));
    // Reads are not sensitive.
    harness.admin.get(&root, root.user_id).await.expect("reads");
    mfa.step_up(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("stepped up");
    let root = harness.principal(&first).await;
    assert_eq!(root.assurance, Assurance::Aal2);
    assert!(root.stepped_up_at.is_some());
    harness
        .admin
        .invite(&root, account("bob"))
        .await
        .expect("after step-up");
    crate::services::fixture::change(
        &harness.opaque,
        &root,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await
    .expect("after step-up");
}

#[tokio::test]
async fn accounts_without_a_factor_need_no_step_up() {
    let (harness, _mfa) = enabled().await;
    let root = harness.root().await;
    harness.fakes.clock.advance(SignedDuration::from_hours(1));
    let account = Invitee::new("alice", "alice", Role::User).expect("valid invitee");
    harness
        .admin
        .invite(&root, account)
        .await
        .expect("no factor, no step-up");
}

#[tokio::test]
async fn removing_the_authenticator_revokes_the_other_sessions() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let other = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, 0),
            &client(),
        )
        .await
        .expect("second session");
    tick(&harness);
    let missing = mfa.remove(&root, "", &client(), None).await;
    assert!(matches!(missing, Err(AuthError::InvalidCode)));
    mfa.remove(&root, &code(&harness, &secret, 0), &client(), None)
        .await
        .expect("removed");
    assert!(!harness.verifies(&other).await);
    assert!(harness.verifies(&first).await);
    let gone = mfa.step_up(&root, "123456", &client()).await;
    assert!(matches!(gone, Err(AuthError::NotFound { .. })));
}

#[tokio::test]
async fn a_rotated_key_still_opens_secrets_and_seals_them_again() {
    let fakes = Fakes::new();
    let config = |settings: MfaBuilder| {
        AuthConfig::builder()
            .public_url(SERVER)
            .mfa(settings.build().expect("valid"))
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("valid config")
    };
    let auth = AuthService::new(fakes.ports(), config(MfaConfig::builder(OTHER_KEY)))
        .await
        .expect("starts");
    let password = auth.opaque().expect("password").clone();
    let signed = crate::services::fixture::register(&password, "root", PASSWORD)
        .await
        .expect("registers");
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&root)
            .await
            .expect("confirmed");
    }
    let mfa = auth.mfa().expect("on").clone();
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let at = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &at(0), &client(), None)
        .await
        .expect("confirms");
    let before = fakes
        .store
        .totp(root.user_id)
        .await
        .expect("read")
        .expect("stored");
    // The key rotates: the old one becomes the previous key.
    let rotated = AuthService::new(
        fakes.ports(),
        config(MfaConfig::builder(KEY).previous_key(OTHER_KEY)),
    )
    .await
    .expect("starts");
    let mfa = rotated.mfa().expect("on").clone();
    fakes.clock.advance(SignedDuration::from_secs(30));
    let outcome = crate::services::fixture::sign_in(
        rotated.opaque().expect("password"),
        "root",
        PASSWORD,
        &client(),
    )
    .await
    .expect("password");
    mfa.verify(&challenge(outcome), &at(0), &client())
        .await
        .expect("previous key opens");
    let after = fakes
        .store
        .totp(root.user_id)
        .await
        .expect("read")
        .expect("stored");
    assert_ne!(
        before.secret, after.secret,
        "sealed again under the current key"
    );
    // Without the previous key the new seal still opens.
    let current = AuthService::new(fakes.ports(), config(MfaConfig::builder(KEY)))
        .await
        .expect("starts");
    fakes.clock.advance(SignedDuration::from_secs(30));
    let outcome = crate::services::fixture::sign_in(
        current.opaque().expect("password"),
        "root",
        PASSWORD,
        &client(),
    )
    .await
    .expect("password");
    current
        .mfa()
        .expect("on")
        .verify(&challenge(outcome), &at(0), &client())
        .await
        .expect("current key opens");
}

#[tokio::test]
async fn email_sign_in_takes_the_second_step_too() {
    let fakes = Fakes::new();
    let email = EmailConfig::builder(
        "https://app.example/auth/email",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .captcha(false)
    .new_accounts(Signups::Open)
    .build()
    .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Email])
        .email(email)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(fakes.ports(), config)
        .await
        .expect("starts");
    let email = auth.email().expect("email").clone();
    let mfa = auth.mfa().expect("on").clone();
    let redeem = || async {
        let request = start_mail(&email, "jane@example.com").await;
        let mail = fakes.mailer.last("jane@example.com").expect("mail");
        let code = read_code(&mail.code()[..9]).expect("code");
        (code, request)
    };
    let (code_text, request) = redeem().await;
    let SignIn::Session(signed) = email
        .redeem_code("jane@example.com", &code_text, &request, &client())
        .await
        .expect("signs in")
    else {
        panic!("no factor yet");
    };
    let jane = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&jane)
            .await
            .expect("confirmed");
    }
    let setup = mfa.begin(&jane).await.expect("begins");
    let secret = decode(&setup.secret);
    let at = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&jane, &at(0), &client(), None)
        .await
        .expect("confirms");
    fakes.clock.advance(SignedDuration::from_secs(30));
    let (code_text, request) = redeem().await;
    let outcome = email
        .redeem_code("jane@example.com", &code_text, &request, &client())
        .await
        .expect("first step");
    let signed = mfa
        .verify(&challenge(outcome), &at(0), &client())
        .await
        .expect("second step");
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Email, AuthMethod::Totp]
    );
}

#[tokio::test]
async fn turning_mfa_off_downgrades_sessions_and_skips_every_check() {
    let fakes = Fakes::new();
    let enabled = AuthConfig::builder()
        .public_url(SERVER)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(fakes.ports(), enabled)
        .await
        .expect("starts");
    let signed =
        crate::services::fixture::register(auth.opaque().expect("password"), "root", PASSWORD)
            .await
            .expect("registers");
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&root)
            .await
            .expect("confirmed");
    }
    let mfa = auth.mfa().expect("on").clone();
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let step = totp::step(fakes.clock.now());
    let current = totp::format(totp::code(fakes.tokens.as_ref(), &secret, step));
    mfa.confirm(&root, &current, &client(), None)
        .await
        .expect("confirms");
    let off = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(fakes.ports(), off).await.expect("starts");
    assert!(auth.mfa().is_none());
    let principal = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&principal)
            .await
            .expect("confirmed");
    }
    assert_eq!(principal.assurance, Assurance::Aal1);
    let signed = crate::services::fixture::login(
        auth.opaque().expect("password"),
        "root",
        PASSWORD,
        &client(),
    )
    .await
    .expect("one factor while off");
    assert_eq!(signed.session.methods, vec![AuthMethod::Password]);
}

/// Ports that fail the test when called: two-factor authentication is off, so nothing may touch
/// them.
struct Sealed;

const SEALED: &str = "the two-factor ports were called while AUTH_MFA is off";

#[async_trait]
impl MfaRepository for Sealed {
    async fn factors(&self, _: UserId) -> AuthResult<Factors> {
        panic!("{SEALED}")
    }
    async fn totp(&self, _: UserId) -> AuthResult<Option<TotpFactor>> {
        panic!("{SEALED}")
    }
    async fn begin(&self, _: Option<&Caller>, _: &TotpFactor) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn confirm(
        &self,
        _: &TotpFactor,
        _: i64,
        _: Option<&[u8]>,
        _: Timestamp,
        _: &Enrolling<'_>,
    ) -> AuthResult<Option<u64>> {
        panic!("{SEALED}")
    }
    async fn advance(&self, _: &TotpFactor, _: i64, _: Option<&[u8]>) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn remove(&self, _: &Caller, _: MustRemain, _: AccessTokenChoice) -> AuthResult<Removal> {
        panic!("{SEALED}")
    }
    async fn replace_codes(&self, _: &Caller, _: &[TokenHash], _: Timestamp) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn redeem_code(&self, _: UserId, _: &[TokenHash], _: Timestamp) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn delete_codes(&self, _: UserId, _: bool) -> AuthResult<Option<u64>> {
        panic!("{SEALED}")
    }
    async fn issue(&self, _: &MfaChallenge) -> AuthResult<()> {
        panic!("{SEALED}")
    }
    async fn challenge(&self, _: &TokenHash, _: Timestamp) -> AuthResult<Option<MfaChallenge>> {
        panic!("{SEALED}")
    }
    async fn consume(&self, _: &TokenHash, _: Timestamp) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn revoke_challenges(&self, _: UserId) -> AuthResult<u64> {
        panic!("{SEALED}")
    }
    async fn reserve(
        &self,
        _: UserId,
        _: Timestamp,
        _: Timestamp,
        _: u32,
    ) -> AuthResult<Reservation> {
        panic!("{SEALED}")
    }
    async fn lock(&self, _: UserId, _: Lockout, _: Timestamp) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn clear(&self, _: UserId, _: Timestamp) -> AuthResult<Option<Lockout>> {
        panic!("{SEALED}")
    }
    async fn step_up(
        &self,
        _: UserId,
        _: SessionId,
        _: AuthMethod,
        _: Timestamp,
    ) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn purge(&self, _: Timestamp, _: Timestamp) -> AuthResult<u64> {
        panic!("{SEALED}")
    }
    async fn reset(&self, _: &Caller, _: UserId, _: Timestamp) -> AuthResult<(u64, u64)> {
        panic!("{SEALED}")
    }
}

impl MfaCrypto for Sealed {
    fn seal(&self, _: &[u8; 32], _: &[u8], _: &[u8]) -> Vec<u8> {
        panic!("{SEALED}")
    }
    fn open(&self, _: &[u8; 32], _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
        panic!("{SEALED}")
    }
    fn hmac_sha1(&self, _: &[u8], _: &[u8]) -> [u8; 20] {
        panic!("{SEALED}")
    }
    fn hmac_sha256(&self, _: &[u8], _: &[u8]) -> [u8; 32] {
        panic!("{SEALED}")
    }
    fn random(&self) -> [u8; 32] {
        panic!("{SEALED}")
    }
}

#[tokio::test]
async fn while_off_there_is_no_service_and_no_port_is_touched() {
    let fakes = Fakes::new();
    let ports = fakes
        .ports()
        .mfa(Arc::new(Sealed))
        .mfa_crypto(Arc::new(Sealed))
        .passkeys(Arc::new(keys::tests::SealedKeys))
        .webauthn(Arc::new(keys::tests::SealedKeys));
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(email_settings())
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let admin = crate::services::AdminService::new(ports.clone(), &config);
    let auth = AuthService::new(ports, config).await.expect("starts");
    assert!(auth.mfa().is_none());
    let password = auth.opaque().expect("password sign-in").clone();
    let signed = crate::services::fixture::register(&password, "root", PASSWORD)
        .await
        .expect("registers");
    let outcome = crate::services::fixture::sign_in(&password, "root", PASSWORD, &client())
        .await
        .expect("signs in");
    assert!(matches!(outcome, SignIn::Session(_)));
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&root)
            .await
            .expect("confirmed");
    }
    assert_eq!(root.assurance, Assurance::Aal1);
    fakes.clock.advance(SignedDuration::from_hours(1));
    let account = Invitee::new("alice", "alice", Role::User).expect("valid invitee");
    let invited = admin.invite(&root, account).await.expect("no step-up");
    crate::services::fixture::enroll(&password, invited.token.expose(), PASSWORD)
        .await
        .expect("enrolled");
    crate::services::fixture::change(
        &password,
        &root,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await
    .expect("no step-up");
    auth.session_service()
        .expect("sessions")
        .revoke_others(&root)
        .await
        .expect("revokes");
    let alice = crate::services::fixture::login(
        auth.opaque().expect("password"),
        "alice",
        PASSWORD,
        &client(),
    )
    .await
    .expect("signs in");
    admin
        .update(
            &root,
            alice.user.id,
            crate::services::UserChanges::new().disabled(true),
        )
        .await
        .expect("no step-up, no challenges to revoke");
    // Email sign-in answers a session, and an address change needs no step-up.
    let email = auth.email().expect("email sign-in").clone();
    let request = start_mail(&email, "jane@example.com").await;
    let mail = fakes.mailer.last("jane@example.com").expect("mail");
    let code = read_code(&mail.code()[..9]).expect("code");
    let outcome = email
        .redeem_code("jane@example.com", &code, &request, &client())
        .await
        .expect("signs in");
    let SignIn::Session(jane) = outcome else {
        panic!("one step while off");
    };
    let jane = auth.verify(jane.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&jane)
            .await
            .expect("confirmed");
    }
    email
        .change(&jane, "jane@example.org", &client())
        .await
        .expect("no step-up")
        .send()
        .await
        .expect("sent");
    // The vault's writes run past the step-up check to their own validation.
    let vault = auth.vault().clone();
    let input = || {
        let key = crate::entities::SharingInput::new(
            0,
            "",
            "",
            crate::entities::PublicKeyInput::default(),
            "",
            "",
        );
        crate::services::NewVault::new("rsauth/v1", "kid", "verifier", "seal", Vec::new(), key)
    };
    let create = vault.create(&jane, input()).await;
    assert!(matches!(create, Err(AuthError::Validation { .. })));
    let change = crate::services::VaultChange::new(1, "proof", "seal");
    let change = vault.change(&jane, change).await.expect_err("no vault");
    assert!(!matches!(change, AuthError::StepUpRequired));
    let rotation = crate::services::Rotation::new(1, "proof", input(), "seal", "wrap", Vec::new());
    let rotate = vault.rotate(&jane, rotation).await.expect_err("no vault");
    assert!(!matches!(rotate, AuthError::StepUpRequired));
    let over = vault.start_over(&jane, "kid").await;
    assert!(!matches!(over, Err(AuthError::StepUpRequired)));
    let opened = vault.open(&jane, "device").await;
    assert!(matches!(opened, Err(AuthError::VaultMissing)));
    auth.purge().await.expect("purges without MFA");
}

#[tokio::test]
async fn while_on_the_ports_are_required() {
    let fakes = Fakes::new();
    let mut ports = fakes.ports();
    ports.mfa_crypto = None;
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let error = AuthService::new(ports, config)
        .await
        .expect_err("refuses to start");
    assert!(matches!(error, AuthError::Internal { .. }));
}

/// An email sign-in configuration that creates accounts on first sign-in.
fn email_settings() -> EmailConfig {
    EmailConfig::builder(
        "https://app.example/auth/email",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .captcha(false)
    .new_accounts(Signups::Open)
    .build()
    .expect("valid")
}

/// Disables an account in storage directly, as a change on another instance would, without the
/// revocations an administrator's change makes.
async fn disable(harness: &Harness, user: UserId) {
    let patch = crate::entities::UserPatch {
        disabled: Some(true),
        ..crate::entities::UserPatch::default()
    };
    UserRepository::update(
        harness.fakes.store.as_ref(),
        None,
        user,
        &patch,
        harness.fakes.clock.now(),
        &AcceptedWays::default(),
    )
    .await
    .expect("disabled");
}

/// Replaces an account's password in storage directly, without revoking anything.
async fn replace_password(harness: &Harness, user: UserId) {
    let record = crate::entities::NewRecord {
        suite: crate::testing::FakeOpaque::SUITE.to_owned(),
        server_key: harness.opaque.server_key().to_owned(),
        identifier: b"replaced".to_vec(),
        record: crate::testing::FakeOpaque::upload("a replaced password"),
        at: harness.fakes.clock.now(),
    };
    let caller = Caller {
        user_id: user,
        session_id: None,
        role: Role::User,
    };
    let held = harness.fakes.store.record(user).expect("a record");
    OpaqueRepository::save(
        harness.fakes.store.as_ref(),
        &caller,
        &held.identifier,
        record,
        None,
    )
    .await
    .expect("replaced");
}

/// A role that requires a factor (managers) and an account `mgr` of it, created by `root`.
async fn manager() -> (Harness, Arc<MfaService>, Principal, User) {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).required_roles(vec![Role::Manager])).await;
    let root = harness.root().await;
    let mgr = harness.create(&root, "mgr", Role::Manager).await;
    (harness, mfa, root, mgr)
}

/// An enrollment challenge of `username` and the secret it enrolls.
async fn enrollment(harness: &Harness, mfa: &MfaService, username: &str) -> (String, Vec<u8>) {
    let SignIn::EnrollmentRequired(step) = sign_in(harness, username).await else {
        panic!("enrollment step");
    };
    let token = step.challenge.expose().to_owned();
    let setup = mfa.enroll(&token, &client()).await.expect("secret");
    (token, decode(&setup.secret))
}

async fn confirmed(harness: &Harness, user: UserId) -> bool {
    harness
        .fakes
        .store
        .totp(user)
        .await
        .expect("read")
        .is_some_and(|factor| factor.confirmed_at.is_some())
}

#[tokio::test]
async fn finish_confirms_no_factor_once_the_sign_in_no_longer_stands() {
    let (harness, mfa, root, mgr) = manager().await;
    // A password reset revokes the challenge: the enrollment cannot finish.
    let (token, secret) = enrollment(&harness, &mfa, "mgr").await;
    harness.admin.enroll(&root, mgr.id).await.expect("reset");
    assert!(harness.fakes.store.all_mfa_challenges().is_empty());
    let revoked = mfa
        .finish(&token, &code(&harness, &secret, 0), &client(), None)
        .await;
    assert!(matches!(revoked, Err(AuthError::InvalidCode)));
    assert!(!confirmed(&harness, mgr.id).await, "no factor planted");

    // A password replaced without revoking the challenge is caught before the code.
    let (harness, mfa, _, mgr) = manager().await;
    let (token, secret) = enrollment(&harness, &mfa, "mgr").await;
    harness.fakes.clock.advance(SignedDuration::from_secs(1));
    replace_password(&harness, mgr.id).await;
    let changed = mfa
        .finish(&token, &code(&harness, &secret, 0), &client(), None)
        .await;
    assert!(matches!(changed, Err(AuthError::InvalidCode)));
    assert!(!confirmed(&harness, mgr.id).await, "no factor planted");

    // So is a disabled account.
    let (harness, mfa, _, mgr) = manager().await;
    let (token, secret) = enrollment(&harness, &mfa, "mgr").await;
    disable(&harness, mgr.id).await;
    let disabled = mfa
        .finish(&token, &code(&harness, &secret, 0), &client(), None)
        .await;
    assert!(matches!(disabled, Err(AuthError::Forbidden { .. })));
    assert!(!confirmed(&harness, mgr.id).await, "no factor planted");
    assert_eq!(harness.fakes.store.all_mfa_challenges().len(), 1);
}

#[tokio::test]
async fn finish_consumes_the_challenge_with_the_confirmation() {
    let (harness, mfa, _, mgr) = manager().await;
    let (token, secret) = enrollment(&harness, &mfa, "mgr").await;
    // A spent challenge confirms nothing, even with a correct code.
    let hash = harness.fakes.tokens.hash(&token);
    assert!(
        harness
            .fakes
            .store
            .consume(&hash, harness.fakes.clock.now())
            .await
            .expect("consumed")
    );
    let spent = mfa
        .finish(&token, &code(&harness, &secret, 0), &client(), None)
        .await;
    assert!(matches!(spent, Err(AuthError::InvalidCode)));
    assert!(!confirmed(&harness, mgr.id).await);
    // A fresh challenge with a wrong code keeps the challenge for another try.
    let (token, secret) = enrollment(&harness, &mfa, "mgr").await;
    let wrong = mfa
        .finish(
            &token,
            &other_code(&code(&harness, &secret, 0)),
            &client(),
            None,
        )
        .await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    mfa.finish(&token, &code(&harness, &secret, 0), &client(), None)
        .await
        .expect("enrolled");
    assert!(confirmed(&harness, mgr.id).await);
    assert!(harness.fakes.store.all_mfa_challenges().is_empty());
}

#[tokio::test]
async fn verify_refuses_a_disabled_account_before_the_code() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let signed = harness.login("alice", PASSWORD).await.expect("signs in");
    let principal = harness.principal(&signed).await;
    let secret = enroll(&harness, &mfa, &principal).await;
    tick(&harness);
    let token = challenge(sign_in(&harness, "alice").await);
    disable(&harness, alice.id).await;
    let before = harness.fakes.store.totp(alice.id).await.expect("read");
    let refused = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
    assert_eq!(
        harness.fakes.store.totp(alice.id).await.expect("read"),
        before,
        "the code was not spent"
    );
}

#[tokio::test]
async fn security_revocations_close_the_open_challenges() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let signed = harness.login("alice", PASSWORD).await.expect("signs in");
    let alice_principal = harness.principal(&signed).await;
    enroll(&harness, &mfa, &alice_principal).await;
    let open = |name: &'static str| {
        let harness = &harness;
        async move { challenge(sign_in(harness, name).await) }
    };
    let challenges = || harness.fakes.store.all_mfa_challenges().len();
    // A password change.
    open("root").await;
    let root = harness.principal(&first).await;
    crate::services::fixture::change(
        &harness.opaque,
        &root,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await
    .expect("changed");
    assert_eq!(challenges(), 0);
    // Signing out the other sessions.
    harness
        .sign_in("root", "a brand new password")
        .await
        .expect("first step");
    assert_eq!(challenges(), 1);
    harness
        .auth
        .session_service()
        .expect("sessions")
        .revoke_others(&root)
        .await
        .expect("revoked");
    assert_eq!(challenges(), 0);
    // An administrator's change (disabling the account).
    open("alice").await;
    assert_eq!(challenges(), 1);
    tick(&harness);
    mfa.step_up(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("stepped up");
    let root = harness.principal(&first).await;
    harness
        .admin
        .update(
            &root,
            alice.id,
            crate::services::UserChanges::new().disabled(true),
        )
        .await
        .expect("disabled");
    assert_eq!(challenges(), 0);
}

#[tokio::test]
async fn a_required_role_without_a_factor_enrolls_before_sensitive_operations() {
    let (harness, mfa) =
        harness(MfaConfig::builder(KEY).required_roles(vec![Role::Administrator])).await;
    // Registration signs in at once, without a factor.
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let account = |name: &str| Invitee::new(name, name, Role::User).expect("valid invitee");
    let create = harness.admin.invite(&root, account("alice")).await;
    assert!(matches!(create, Err(AuthError::MfaEnrollmentRequired)));
    let change = crate::services::fixture::change(
        &harness.opaque,
        &root,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await;
    assert!(matches!(change, Err(AuthError::MfaEnrollmentRequired)));
    // Enrolling itself needs no step-up.
    enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    let invited = harness
        .admin
        .invite(&root, account("alice"))
        .await
        .expect("enrolled and stepped up");
    crate::services::fixture::enroll(&harness.opaque, invited.token.expose(), PASSWORD)
        .await
        .expect("enrolled");
    // With a factor, a stale session needs a step-up as before.
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let root = harness.principal(&first).await;
    let stale = harness.admin.invite(&root, account("bob")).await;
    assert!(matches!(stale, Err(AuthError::StepUpRequired)));
    // A role that does not require a factor passes without one.
    let alice = harness.login("alice", PASSWORD).await.expect("signs in");
    let alice = harness.principal(&alice).await;
    crate::services::fixture::change(
        &harness.opaque,
        &alice,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await
    .expect("no factor required");
    // The summary says the policy applies only to the methods it covers.
    let profile = harness.auth.me(&root).await.expect("me");
    assert!(
        mfa.summary(&profile, AuthMethod::Password)
            .await
            .expect("summary")
            .required
    );
    assert!(
        !mfa.summary(&profile, AuthMethod::Oidc)
            .await
            .expect("summary")
            .required
    );
    assert!(
        !mfa.summary(&profile, AuthMethod::Microsoft)
            .await
            .expect("summary")
            .required
    );
}

#[tokio::test]
async fn administrator_reads_need_a_session_that_meets_the_policy() {
    let (harness, mfa) =
        harness(MfaConfig::builder(KEY).required_roles(vec![Role::Administrator])).await;
    // A session that predates the policy: a required role without a factor reads nothing.
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let list = harness.admin.list(&root, Page::default()).await;
    assert!(
        matches!(list, Err(AuthError::MfaEnrollmentRequired)),
        "{list:?}"
    );
    let get = harness.admin.get(&root, root.user_id).await;
    assert!(
        matches!(get, Err(AuthError::MfaEnrollmentRequired)),
        "{get:?}"
    );
    // Enrolling raises the session: reads pass, and keep passing once the step-up is old,
    // while writes need a fresh one.
    enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    harness
        .admin
        .list(&root, Page::default())
        .await
        .expect("enrolled");
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let root = harness.principal(&first).await;
    harness
        .admin
        .get(&root, root.user_id)
        .await
        .expect("an old aal2 session reads");
    let write = harness.admin.unlock(&root, root.user_id).await;
    assert!(matches!(write, Err(AuthError::StepUpRequired)), "{write:?}");
    // An `aal1` session of an account with a factor (from before MFA was on) steps up first.
    let mut downgraded = root.clone();
    downgraded.assurance = Assurance::Aal1;
    let list = harness.admin.list(&downgraded, Page::default()).await;
    assert!(matches!(list, Err(AuthError::StepUpRequired)), "{list:?}");
    // A method MFA does not cover reads as before.
    let mut provider = downgraded.clone();
    provider.method = AuthMethod::Oidc;
    provider.session_id = None;
    harness
        .admin
        .list(&provider, Page::default())
        .await
        .expect("not covered");
}

#[tokio::test]
async fn administrator_reads_of_a_role_without_the_policy_need_no_factor() {
    let (harness, _mfa) = enabled().await;
    let root = harness.root().await;
    assert_eq!(root.assurance, Assurance::Aal1);
    harness
        .admin
        .list(&root, Page::default())
        .await
        .expect("no factor, none required");
    harness
        .admin
        .get(&root, root.user_id)
        .await
        .expect("no factor, none required");
}

#[tokio::test]
async fn consecutive_locks_double_until_a_correct_code() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    let lock = |round: u8| {
        let (harness, mfa, secret) = (&harness, &mfa, &secret);
        async move {
            tick(harness);
            let from = client_at(&format!("192.0.2.{}", 20 + round));
            let token = challenge(sign_in(harness, "root").await);
            let wrong = other_code(&code(harness, secret, 0));
            for _ in 1..5 {
                let error = mfa.verify(&token, &wrong, &from).await;
                assert!(matches!(error, Err(AuthError::InvalidCode)));
            }
            match mfa.verify(&token, &wrong, &from).await {
                Err(AuthError::MfaLocked { retry_after_secs }) => retry_after_secs,
                other => panic!("expected a lock, got {other:?}"),
            }
        }
    };
    assert_eq!(lock(1).await, 900);
    harness.fakes.clock.advance(SignedDuration::from_mins(15));
    assert_eq!(lock(2).await, 1800);
    harness.fakes.clock.advance(SignedDuration::from_mins(30));
    assert_eq!(lock(3).await, 3600);
    harness.fakes.clock.advance(SignedDuration::from_mins(60));
    // A correct code ends the run: the next lock is the first length again.
    tick(&harness);
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, 0),
        &client(),
    )
    .await
    .expect("unlocked");
    assert_eq!(lock(4).await, 900);
    // Purging keeps the count of a record that locked.
    harness
        .fakes
        .clock
        .advance(SignedDuration::from_hours(2 * 24));
    mfa.purge().await.expect("purged");
    assert_eq!(lock(5).await, 1800);
}

#[tokio::test]
async fn an_unreadable_secret_is_an_internal_error_that_counts_no_failure() {
    let fakes = Fakes::new();
    let config = |settings: MfaBuilder| {
        AuthConfig::builder()
            .public_url(SERVER)
            .mfa(settings.build().expect("valid"))
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("valid config")
    };
    let auth = AuthService::new(fakes.ports(), config(MfaConfig::builder(OTHER_KEY)))
        .await
        .expect("starts");
    let signed =
        crate::services::fixture::register(auth.opaque().expect("password"), "root", PASSWORD)
            .await
            .expect("registers");
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&root)
            .await
            .expect("confirmed");
    }
    let mfa = auth.mfa().expect("on").clone();
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let at = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &at(0), &client(), None)
        .await
        .expect("confirms");
    // The previous key was dropped too early: the secret names a key that is not configured.
    let dropped = AuthService::new(fakes.ports(), config(MfaConfig::builder(KEY)))
        .await
        .expect("starts");
    fakes.clock.advance(SignedDuration::from_secs(30));
    let outcome = crate::services::fixture::sign_in(
        dropped.opaque().expect("password"),
        "root",
        PASSWORD,
        &client(),
    )
    .await
    .expect("first step");
    let token = challenge(outcome);
    for _ in 0..6 {
        let error = dropped
            .mfa()
            .expect("on")
            .verify(&token, &at(0), &client())
            .await
            .expect_err("unreadable");
        match error {
            AuthError::Internal { key, .. } => assert_eq!(key, "rsauth.mfa.secret-key-unknown"),
            other => panic!("expected an internal error, got {other:?}"),
        }
    }
    // Restoring the previous key works at once: nothing was locked or spent.
    let restored = AuthService::new(
        fakes.ports(),
        config(MfaConfig::builder(KEY).previous_key(OTHER_KEY)),
    )
    .await
    .expect("starts");
    restored
        .mfa()
        .expect("on")
        .verify(&token, &at(0), &client())
        .await
        .expect("previous key restored");
}

#[tokio::test]
async fn every_sensitive_operation_needs_a_recent_step_up() {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(email_settings())
        .mfa(MfaConfig::builder(KEY).build().expect("valid"));
    let harness = Harness::with(config).await;
    let mfa = harness.auth.mfa().expect("on").clone();
    let email = harness.auth.email().expect("email").clone();
    let vault = harness.auth.vault().clone();
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    let alice = harness.create(&root, "alice", Role::User).await;
    // A recent sign-in that never took the second step: passes the recent sign-in checks only.
    let mut fresh = harness.principal(&first).await;
    fresh.assurance = Assurance::Aal1;
    fresh.stepped_up_at = None;
    // A session whose step-up is no longer recent.
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let stale = harness.principal(&first).await;
    fresh.signed_in_at = Some(harness.fakes.clock.now());
    let step_up = |result: AuthResult<()>, what: &str| {
        assert!(
            matches!(result, Err(AuthError::StepUpRequired)),
            "{what}: {result:?}"
        );
    };
    let admin = &harness.admin;
    let changes = crate::services::UserChanges::new().disabled(true);
    step_up(
        admin.update(&stale, alice.id, changes).await.map(drop),
        "update",
    );
    step_up(admin.approve(&stale, alice.id).await.map(drop), "approve");
    step_up(admin.reject(&stale, alice.id).await, "reject");
    step_up(admin.delete(&stale, alice.id).await, "delete");
    step_up(admin.unlock(&stale, alice.id).await, "unlock");
    step_up(
        email
            .change(&fresh, "root@example.com", &client())
            .await
            .map(drop),
        "address change",
    );
    let input = || {
        let key = crate::entities::SharingInput::new(
            0,
            "",
            "",
            crate::entities::PublicKeyInput::default(),
            "",
            "",
        );
        crate::services::NewVault::new("rsauth/v1", "kid", "verifier", "seal", Vec::new(), key)
    };
    step_up(
        vault.create(&fresh, input()).await.map(drop),
        "vault create",
    );
    let change = crate::services::VaultChange::new(1, "proof", "seal");
    step_up(vault.change(&stale, change).await.map(drop), "vault change");
    let rotation = crate::services::Rotation::new(1, "proof", input(), "seal", "wrap", Vec::new());
    step_up(
        vault.rotate(&stale, rotation).await.map(drop),
        "vault rotate",
    );
    step_up(vault.start_over(&fresh, "kid").await, "vault start over");
    step_up(vault.open(&fresh, "device").await.map(drop), "vault open");
}

#[tokio::test]
async fn deciding_on_an_account_needs_a_recent_step_up() {
    let signup = SignupConfig::builder("https://app.example/admin/signup")
        .notify(vec![Email::new("admin@example.com").expect("valid")])
        .build()
        .expect("valid");
    let harness = Harness::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .registration(Signups::Pending)
            .signup(signup)
            .mfa(MfaConfig::builder(KEY).build().expect("valid")),
    )
    .await;
    let mfa = harness.auth.mfa().expect("on").clone();
    let signup = harness.auth.signup().expect("on").clone();
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    enroll(&harness, &mfa, &root).await;
    let jane = harness.register("jane").await.expect("pending");
    let caller = harness
        .auth
        .identify(jane.token.expose())
        .await
        .expect("identifies");
    let notice = signup
        .request(&caller, SignupInput::default(), &client())
        .await
        .expect("requested");
    let approve = FakeMailer::token(&notice.mails()[0]).expect("link");
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let stale = harness.principal(&first).await;
    let mut weak = stale.clone();
    weak.assurance = Assurance::Aal1;
    let step_up = |result: AuthResult<()>, what: &str| {
        assert!(
            matches!(result, Err(AuthError::StepUpRequired)),
            "{what}: {result:?}"
        );
    };
    step_up(
        signup.review(&approve, Some(&weak)).await.map(drop),
        "review without the second factor",
    );
    signup
        .review(&approve, Some(&stale))
        .await
        .expect("a second factor of any age reads");
    step_up(
        signup.decide(&approve, Some(&stale)).await.map(drop),
        "decide",
    );
    let id = caller.user_id;
    step_up(signup.approve(&stale, id).await.map(drop), "approve");
    step_up(signup.reject(&stale, id).await.map(drop), "reject");
    let user = harness.auth.user(id).await.expect("reads").expect("kept");
    assert!(user.is_pending());
}

#[tokio::test]
async fn wrong_factors_count_until_a_right_one_at_any_pace() {
    let (harness, mfa) = enabled().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    let pause = SignedDuration::from_secs(15 * 60 + 1);
    let guess = async |right: bool| {
        let token = challenge(sign_in(&harness, "root").await);
        let mut entered = code(&harness, &secret, 0);
        if !right {
            entered = other_code(&entered);
        }
        let outcome = mfa.verify(&token, &entered, &client()).await;
        harness.fakes.clock.advance(pause);
        outcome
    };
    // Mistakes followed by a right code never add up.
    for _ in 0..3 {
        for _ in 0..4 {
            let wrong = guess(false).await;
            assert!(matches!(wrong, Err(AuthError::InvalidCode)), "{wrong:?}");
        }
        guess(true).await.expect("signs in");
    }
    let start = harness.fakes.clock.now();
    let mut guesses = 0;
    while harness.fakes.clock.now() < start + SignedDuration::from_hours(240) {
        match guess(false).await {
            Err(AuthError::InvalidCode) => guesses += 1,
            Err(AuthError::MfaLocked { .. }) => {}
            other => panic!("unexpected {other:?}"),
        }
        mfa.purge().await.expect("purged");
    }
    // Four between two locks; from the eighth lock on, each lasts a day.
    assert!(guesses <= 80, "{guesses} guesses in ten days");
}

#[tokio::test]
async fn an_unconfirmed_authenticator_expires_after_a_day() {
    let (harness, mfa) = enabled().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    harness.fakes.clock.advance(SignedDuration::from_hours(25));
    let root = harness
        .principal(&harness.login("root", PASSWORD).await.expect("signs in"))
        .await;
    let late = mfa
        .confirm(&root, &code(&harness, &secret, 0), &client(), None)
        .await;
    assert!(late.is_err(), "an expired setup was confirmed");
}
