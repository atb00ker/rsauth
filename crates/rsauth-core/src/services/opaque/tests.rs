//! `OpaqueService` rules (ADR-011), with the transparent `FakeOpaque` as the protocol: sign-in in
//! two round trips, unknown usernames answered like real ones, failures counted from the start
//! (abandoned starts too) and locked at the threshold, single-use states that expire, the second
//! factor after a proven password, registration, password changes, enrollments, and the sealed
//! ports while password sign-in is off.

use crate::config::Signups;
use crate::testing::SERVER;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use super::*;
use crate::config::{AuthConfig, AuthConfigBuilder, EmailConfig, MfaConfig};
use crate::entities::{Caller, Ended, Lockout, OpaqueEnrollment};
use crate::ports::{Clock, OpaqueRepository, TokenIssuer};
use crate::services::fixture::{Harness, PASSWORD, SETUP, WRONG, client, client_at};
use crate::services::{AdminService, AuthService, Invitee, MfaService, UserChanges};
use crate::testing::{FakeOpaque, Fakes};
use crate::totp;
use crate::values::{Assurance, Email, Role, SessionId, TokenHash};

const MFA_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn setup() -> String {
    Fakes::setup(5)
}

fn config() -> AuthConfigBuilder {
    AuthConfig::builder()
        .public_url(SERVER)
        .opaque_setup(setup())
}

async fn harness() -> (Harness, Arc<OpaqueService>) {
    with(config()).await
}

async fn with(config: AuthConfigBuilder) -> (Harness, Arc<OpaqueService>) {
    let harness = Harness::with(config).await;
    let opaque = harness.auth.opaque().expect("OPAQUE on").clone();
    (harness, opaque)
}

/// Registers `username` with OPAQUE and the setup token (the first account becomes the
/// administrator).
async fn register(opaque: &OpaqueService, username: &str, password: &str) -> SignedIn {
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await
        .expect("starts");
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP),
            &FakeOpaque::upload(password),
            &client(),
        )
        .await
        .expect("registers")
}

async fn login_from(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
    client: &ClientInfo,
) -> AuthResult<SignIn> {
    let step = opaque
        .login_start(username, &FakeOpaque::request(), client)
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            &FakeOpaque::proof(SERVER, password),
            client,
        )
        .await
        .map(|signed| signed.outcome)
}

/// Signs in as `client` and answers the new device token, `None` when the client has one.
async fn device_login(opaque: &OpaqueService, client: &ClientInfo) -> AuthResult<Option<String>> {
    let step = opaque
        .login_start("root", &FakeOpaque::request(), client)
        .await?;
    let signed = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            client,
        )
        .await?;
    Ok(signed.device.map(|token| token.expose().to_owned()))
}

/// Starts sign-ins until the account or name locks, and leaves them unfinished.
async fn lock_out(opaque: &OpaqueService, username: &str, client: &ClientInfo) {
    while opaque
        .login_start(username, &FakeOpaque::request(), client)
        .await
        .is_ok()
    {}
}

async fn login(opaque: &OpaqueService, username: &str, password: &str) -> AuthResult<SignIn> {
    login_from(opaque, username, password, &client()).await
}

fn session(outcome: SignIn) -> SignedIn {
    outcome.session().expect("signed in without a second step")
}

async fn lockout(harness: &Harness, username: &str) -> Lockout {
    let username = Username::new(username).expect("valid");
    let (user, _) = OpaqueRepository::find(harness.fakes.store.as_ref(), &username)
        .await
        .expect("reads")
        .expect("exists");
    user.lockout
}

// Devices and bounded locks.

#[tokio::test]
async fn a_known_device_signs_in_while_strangers_keep_the_account_locked() {
    let (harness, opaque) = harness().await;
    register(&opaque, "root", PASSWORD).await;
    let home = client_at("198.51.100.1");
    let token = device_login(&opaque, &home)
        .await
        .expect("signs in")
        .expect("a new device");
    let home = home.with_device(Some(token));
    let stranger = client_at("203.0.113.7");
    for hour in 0..24 * 30 {
        lock_out(&opaque, "root", &stranger).await;
        device_login(&opaque, &stranger)
            .await
            .expect_err("strangers are locked out");
        let kept = device_login(&opaque, &home)
            .await
            .unwrap_or_else(|error| panic!("hour {hour}: {error:?}"));
        assert_eq!(kept, None, "the device keeps its token");
        harness.fakes.clock.advance(SignedDuration::from_hours(1));
    }
    // The stranger's lock never grew past what an owner can wait for.
    let locked = lockout(&harness, "root").await;
    let now = harness.fakes.clock.now();
    assert!(locked.locked(now + SignedDuration::from_hours(1)).is_none());
}

#[tokio::test]
async fn a_device_token_counts_apart_only_for_its_account_and_password() {
    let (harness, opaque) = harness().await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let home = client();
    let token = device_login(&opaque, &home)
        .await
        .expect("signs in")
        .expect("a new device");
    let known = home.clone().with_device(Some(token));
    // Whoever holds the token gets the guesses of one device, not more.
    lock_out(&opaque, "root", &known).await;
    device_login(&opaque, &known)
        .await
        .expect_err("the device is locked");
    assert!(lockout(&harness, "root").await.is_clear());
    lock_out(&opaque, "root", &home).await;
    let made_up = home.clone().with_device(Some("made-up".to_owned()));
    let error = device_login(&opaque, &made_up).await.expect_err("stranger");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    // The device's own lock ends; a new password then forgets the device.
    harness.fakes.clock.advance(SignedDuration::from_hours(1));
    device_login(&opaque, &known).await.expect("signs in");
    let principal = harness.principal(&signed).await;
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    lock_out(&opaque, "root", &home).await;
    let error = device_login(&opaque, &known).await.expect_err("forgotten");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_password_change_keeps_the_device_that_made_it() {
    const NEW: &str = "another long password";
    let (harness, opaque) = harness().await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    let mut devices = Vec::new();
    for _ in 0..2 {
        let token = device_login(&opaque, &client()).await.expect("signs in");
        devices.push(client().with_device(token));
    }
    change_from(&opaque, &principal, PASSWORD, NEW, &devices[0])
        .await
        .expect("changed");
    lock_out(&opaque, "root", &client()).await;
    login_from(&opaque, "root", NEW, &devices[0])
        .await
        .expect("still a known device");
    let error = login_from(&opaque, "root", NEW, &devices[1])
        .await
        .expect_err("forgotten");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn past_the_limit_only_a_known_device_can_try_the_password() {
    let (harness, opaque) = harness().await;
    register(&opaque, "root", PASSWORD).await;
    let home = client_at("198.51.100.1");
    let token = device_login(&opaque, &home)
        .await
        .expect("signs in")
        .expect("a new device");
    let home = home.with_device(Some(token));
    let stranger = client_at("203.0.113.7");
    // Four a window never lock, and still add up.
    for guess in 0..Lockout::LIMIT {
        if guess % 4 == 0 {
            harness.fakes.clock.advance(SignedDuration::from_mins(16));
        }
        let error = login_from(&opaque, "root", WRONG, &stranger)
            .await
            .expect_err("wrong");
        assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    }
    harness.fakes.clock.advance(SignedDuration::from_hours(100));
    let error = login_from(&opaque, "root", PASSWORD, &stranger)
        .await
        .expect_err("a new device is stopped, right password or not");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    // The known device still signs in, which opens the way for new ones again.
    device_login(&opaque, &home).await.expect("known device");
    assert_eq!(lockout(&harness, "root").await.streak, 0);
    login_from(&opaque, "root", PASSWORD, &stranger)
        .await
        .expect("counted afresh");
}

/// Wrong sign-ins of a stranger until the account is past the limit, four a window, so that no
/// lock is set.
async fn pass_the_limit(harness: &Harness, opaque: &OpaqueService, username: &str) {
    let stranger = client_at("203.0.113.7");
    for guess in 0..=Lockout::LIMIT {
        if guess % 4 == 0 {
            harness.fakes.clock.advance(SignedDuration::from_mins(16));
        }
        login_from(opaque, username, WRONG, &stranger)
            .await
            .expect_err("wrong");
    }
    harness.fakes.clock.advance(SignedDuration::from_mins(16));
}

/// Both starts that answer with the account's record keep the limit, a sign-in (which a password
/// confirmation uses too) and a password change.
#[tokio::test]
async fn past_the_limit_a_change_needs_a_known_device_too() {
    const NEW: &str = "another long password";
    let (harness, opaque) = harness().await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    let token = device_login(&opaque, &client()).await.expect("signs in");
    let known = client().with_device(token);
    let elsewhere = client_at("198.51.100.9");
    for guess in 0..Lockout::LIMIT {
        if guess % 4 == 0 {
            harness.fakes.clock.advance(SignedDuration::from_mins(16));
        }
        let error = change_from(&opaque, &principal, WRONG, NEW, &elsewhere).await;
        assert!(matches!(error, Err(AuthError::Validation { .. })));
    }
    harness.fakes.clock.advance(SignedDuration::from_mins(16));
    let error = change_from(&opaque, &principal, PASSWORD, NEW, &elsewhere)
        .await
        .expect_err("past the limit");
    assert!(error.to_string().contains("in a row"), "{error}");
    login_from(&opaque, "root", PASSWORD, &elsewhere)
        .await
        .expect_err("a sign-in counts the same");

    change_from(&opaque, &principal, PASSWORD, NEW, &known)
        .await
        .expect("the known device");
    login_from(&opaque, "root", NEW, &elsewhere)
        .await
        .expect("the new password starts the count again");
}

#[tokio::test]
async fn an_enrolled_password_starts_the_count_again() {
    let (harness, opaque) = harness().await;
    let root = register(&opaque, "root", PASSWORD).await;
    let actor = harness.principal(&root).await;
    let invited = harness.admin.invite(&actor, invitee("bob")).await;
    let invited = invited.expect("invited");
    pass_the_limit(&harness, &opaque, "bob").await;
    enroll(&opaque, invited.token.expose(), PASSWORD)
        .await
        .expect("enrolled");
    login(&opaque, "bob", PASSWORD).await.expect("a new device");
}

#[tokio::test]
async fn a_device_token_is_looked_up_for_every_username() {
    let (harness, opaque) = harness().await;
    register(&opaque, "root", PASSWORD).await;
    let client = client().with_device(Some("made-up".to_owned()));
    for (index, username) in ["root", "nobody"].into_iter().enumerate() {
        login_from(&opaque, username, WRONG, &client)
            .await
            .expect_err("wrong password");
        assert_eq!(harness.fakes.store.device_lookups(), index + 1);
    }
}

#[tokio::test]
async fn a_sign_in_without_the_token_leaves_the_lock_of_a_device() {
    let (harness, opaque) = harness().await;
    register(&opaque, "root", PASSWORD).await;
    let token = device_login(&opaque, &client()).await.expect("signs in");
    let known = client().with_device(token);
    lock_out(&opaque, "root", &known).await;
    for _ in 0..4 {
        login(&opaque, "root", WRONG).await.expect_err("wrong");
    }
    // The fifth attempt locks the account and lifts only that lock.
    login(&opaque, "root", PASSWORD).await.expect("signs in");
    assert!(lockout(&harness, "root").await.is_clear());
    let error = device_login(&opaque, &known).await.expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_purge_forgets_locked_usernames_that_do_not_exist() {
    let (harness, opaque) = harness().await;
    for index in 0..20 {
        lock_out(&opaque, &format!("nobody{index}"), &ClientInfo::default()).await;
    }
    harness.fakes.clock.advance(SignedDuration::from_hours(1));
    opaque.purge().await.expect("purges");
    assert_eq!(harness.fakes.store.name_failures(), 20, "still counting");
    harness.fakes.clock.advance(Lockout::MEMORY);
    opaque.purge().await.expect("purges");
    assert_eq!(harness.fakes.store.name_failures(), 0);
}

// Registration and sign-in.

#[tokio::test]
async fn registers_and_signs_in() {
    let (harness, opaque) = harness().await;
    let signed = register(&opaque, "root", PASSWORD).await;
    assert_eq!(signed.user.role, Role::Administrator);
    assert_eq!(signed.session.methods, [AuthMethod::Password]);
    let (_, record) = OpaqueRepository::find(
        harness.fakes.store.as_ref(),
        &Username::new("ROOT").expect("valid"),
    )
    .await
    .expect("reads")
    .expect("exists");
    let record = record.expect("an OPAQUE record");
    assert_eq!(record.suite, FakeOpaque::SUITE);
    assert_eq!(record.server_key, opaque.server_key());
    assert!(!record.identifier.is_empty());
    assert_ne!(
        record.identifier, b"root",
        "a fresh random identifier, not the username"
    );
    let signed = session(login(&opaque, "Root", PASSWORD).await.expect("signs in"));
    assert_eq!(signed.session.methods, [AuthMethod::Password]);
    assert!(harness.verifies(&signed).await);
    assert!(
        harness.fakes.store.all_opaque_states().is_empty(),
        "states are used once"
    );
}

#[tokio::test]
async fn registration_follows_the_setup_rules() {
    let (_, opaque) = harness().await;
    let step = opaque
        .register_start("root", &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .register_finish(
            step.token.expose(),
            "Root",
            Some("wrong"),
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect_err("setup token");
    assert!(matches!(error, AuthError::SetupRequired), "{error:?}");
    // The refusal came before the state was spent.
    opaque
        .register_finish(
            step.token.expose(),
            "Root",
            Some(SETUP),
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect("the same state still works");
    let error = opaque
        .register_start("second", &FakeOpaque::request())
        .await
        .expect_err("closed");
    assert!(matches!(error, AuthError::RegistrationClosed), "{error:?}");
    let error = opaque
        .register_start("a", &FakeOpaque::request())
        .await
        .expect_err("invalid username");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
}

#[tokio::test]
async fn pending_registration_creates_accounts_that_wait_for_approval() {
    let (harness, opaque) = with(config().registration(Signups::Pending)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    assert!(!root.user.is_pending());
    let signed = register(&opaque, "alice", PASSWORD).await;
    assert_eq!(signed.user.role, Role::User);
    assert!(signed.user.is_pending());
    let error = harness
        .auth
        .verify(signed.token.expose())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
}

#[tokio::test]
async fn a_taken_username_shows_at_the_finish() {
    let (_, opaque) = with(config().registration(Signups::Open)).await;
    register(&opaque, "root", PASSWORD).await;
    let step = opaque
        .register_start("ROOT", &FakeOpaque::request())
        .await
        .expect("starts like any other name");
    let error = opaque
        .register_finish(
            step.token.expose(),
            "Root",
            None,
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken), "{error:?}");
}

#[tokio::test]
async fn malformed_messages_are_validation_errors() {
    let (_, opaque) = harness().await;
    let field = |error: AuthError| match error {
        AuthError::Validation { field, .. } => field,
        other => panic!("expected a validation error, got {other:?}"),
    };
    let error = opaque
        .register_start("root", &FakeOpaque::malformed())
        .await
        .expect_err("malformed");
    assert_eq!(field(error), "registrationRequest");
    let step = opaque
        .register_start("root", &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .register_finish(
            step.token.expose(),
            "Root",
            Some(SETUP),
            &FakeOpaque::malformed(),
            &client(),
        )
        .await
        .expect_err("malformed");
    assert_eq!(field(error), "registrationRecord");
    let error = opaque
        .login_start("root", &FakeOpaque::malformed(), &client())
        .await
        .expect_err("malformed");
    assert_eq!(field(error), "credentialRequest");
}

// Unknown usernames and brute-force protection.

#[tokio::test]
async fn unknown_usernames_get_the_same_answer_and_fail_the_same_way() {
    let (harness, opaque) = harness().await;
    register(&opaque, "root", PASSWORD).await;
    let known = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let unknown = opaque
        .login_start("ghost", &FakeOpaque::request(), &client())
        .await
        .expect("answered too");
    assert_eq!(known.response.len(), unknown.response.len());
    assert_eq!(known.expires_at, unknown.expires_at);
    assert_eq!(harness.fakes.opaque.starts(), 2, "the same server work");
    assert_eq!(
        harness.fakes.store.all_opaque_states().len(),
        2,
        "the same storage work"
    );
    let wrong = opaque
        .login_finish(
            known.token.expose(),
            &FakeOpaque::finalization(WRONG),
            &FakeOpaque::proof(SERVER, WRONG),
            &client(),
        )
        .await
        .expect_err("wrong password");
    let ghost = opaque
        .login_finish(
            unknown.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &client(),
        )
        .await
        .expect_err("no account");
    assert_eq!(wrong.code(), ghost.code());
    assert!(matches!(ghost, AuthError::InvalidCredentials));
}

#[tokio::test]
async fn accounts_without_a_record_answer_like_unknown_usernames() {
    let (harness, opaque) = harness().await;
    // An invited account that has not enrolled yet.
    let root = harness.root().await;
    harness
        .admin
        .invite(&root, invitee("user"))
        .await
        .expect("invited");
    let error = login(&opaque, "user", PASSWORD)
        .await
        .expect_err("no record");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(lockout(&harness, "user").await.failed_count, 1);
}

#[tokio::test]
async fn every_start_counts_and_a_proven_password_gives_it_back() {
    let config = config().lockout_threshold(3);
    let (harness, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    // Abandoned starts: the client could check its guesses against the answers alone.
    for _ in 0..2 {
        opaque
            .login_start("root", &FakeOpaque::request(), &client())
            .await
            .expect("answered");
    }
    assert_eq!(lockout(&harness, "root").await.failed_count, 2);
    session(
        login(&opaque, "root", PASSWORD)
            .await
            .expect("third attempt proves it"),
    );
    assert!(lockout(&harness, "root").await.is_clear());
}

#[tokio::test]
async fn the_start_that_fills_the_window_locks_until_it_proves_the_password() {
    let config = config().lockout_threshold(2);
    let (harness, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    let error = login(&opaque, "root", WRONG).await.expect_err("wrong");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    // The second start fills the window and locks at once.
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    assert!(lockout(&harness, "root").await.locked_until.is_some());
    let error = opaque
        .login_start("root", &FakeOpaque::request(), &client_at("198.51.100.7"))
        .await
        .expect_err("locked");
    assert_eq!(error.retry_after_secs(), Some(900));
    // Its own correct finish lifts the lock it set.
    session(
        opaque
            .login_finish(
                step.token.expose(),
                &FakeOpaque::finalization(PASSWORD),
                &FakeOpaque::proof(SERVER, PASSWORD),
                &client(),
            )
            .await
            .expect("proven")
            .outcome,
    );
    assert!(lockout(&harness, "root").await.is_clear());
}

#[tokio::test]
async fn wrong_passwords_lock_with_the_doubling_durations() {
    let config = config().lockout_threshold(2);
    let (harness, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    login(&opaque, "root", WRONG).await.expect_err("wrong");
    let error = login(&opaque, "root", WRONG).await.expect_err("locks");
    assert_eq!(error.retry_after_secs(), Some(900));
    // Even the correct password waits for the lock to end.
    let error = login(&opaque, "root", PASSWORD).await.expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    harness.fakes.clock.advance(SignedDuration::from_mins(16));
    // Two abandoned starts lock again, twice as long.
    opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let error = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect_err("locked again");
    assert_eq!(error.retry_after_secs(), Some(1800));
}

#[tokio::test]
async fn unknown_usernames_lock_like_accounts() {
    let config = config().lockout_threshold(2);
    let (_, opaque) = with(config).await;
    login(&opaque, "ghost", WRONG).await.expect_err("unknown");
    let error = login(&opaque, "Ghost", WRONG).await.expect_err("locks");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    let error = opaque
        .login_start("GHOST", &FakeOpaque::request(), &client())
        .await
        .expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn starts_count_against_the_client_ip() {
    let config = config().ip_failure_limit(2);
    let (_, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    let attacker = client_at("203.0.113.9");
    login_from(&opaque, "ghost", WRONG, &attacker)
        .await
        .expect_err("unknown");
    // A proven password gives its start back.
    session(
        login_from(&opaque, "root", PASSWORD, &attacker)
            .await
            .expect("signs in"),
    );
    opaque
        .login_start("other", &FakeOpaque::request(), &attacker)
        .await
        .expect("one failure left");
    let error = opaque
        .login_start("other", &FakeOpaque::request(), &attacker)
        .await
        .expect_err("limit");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
}

// States.

#[tokio::test]
async fn states_work_once_and_expire() {
    let (harness, opaque) = with(config().registration(Signups::Open)).await;
    register(&opaque, "root", PASSWORD).await;
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let finalization = FakeOpaque::finalization(PASSWORD);
    let proof = FakeOpaque::proof(SERVER, PASSWORD);
    opaque
        .login_finish(step.token.expose(), &finalization, &proof, &client())
        .await
        .expect("first use");
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &proof, &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    assert_eq!(
        step.expires_at,
        harness.fakes.clock.now() + SignedDuration::from_secs(60)
    );
    harness.fakes.clock.advance(SignedDuration::from_secs(61));
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &proof, &client())
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(opaque.purge().await.expect("purges"), 1);
    // A state of one purpose does not finish another.
    let step = opaque
        .register_start("someone", &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &proof, &client())
        .await
        .expect_err("not a sign-in");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
}

#[tokio::test]
async fn a_record_replaced_during_the_sign_in_withdraws_its_session() {
    let (harness, opaque) = harness().await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let principal = harness.principal(&signed).await;
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    let before = harness.fakes.store.all_sessions().len();
    let error = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &client(),
        )
        .await
        .expect_err("superseded");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(harness.fakes.store.all_sessions().len(), before);
}

#[tokio::test]
async fn disabled_accounts_fail_only_after_the_password() {
    let (harness, opaque) = with(config().registration(Signups::Open)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let user = register(&opaque, "user", PASSWORD).await;
    let actor = harness.principal(&root).await;
    harness
        .admin
        .update(&actor, user.user.id, UserChanges::new().disabled(true))
        .await
        .expect("disabled");
    let error = login(&opaque, "user", WRONG).await.expect_err("wrong");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    let error = login(&opaque, "user", PASSWORD)
        .await
        .expect_err("disabled");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
}

// Two-factor authentication.

fn decode32(text: &str) -> Vec<u8> {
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

fn code(harness: &Harness, secret: &[u8]) -> String {
    let step = totp::step(harness.fakes.clock.now());
    totp::format(totp::code(harness.fakes.tokens.as_ref(), secret, step))
}

#[tokio::test]
async fn a_second_factor_follows_a_proven_password() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let (harness, opaque) = with(config().mfa(mfa)).await;
    let mfa: Arc<MfaService> = harness.auth.mfa().expect("on").clone();
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    let setup = mfa.begin(&principal).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&principal, &code(&harness, &secret), &client(), None)
        .await
        .expect("confirms");
    harness.fakes.clock.advance(SignedDuration::from_secs(30));
    let outcome = login(&opaque, "root", PASSWORD).await.expect("proven");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("expected a second step, got {outcome:?}");
    };
    let signed = mfa
        .verify(step.challenge.expose(), &code(&harness, &secret), &client())
        .await
        .expect("second step passes");
    assert_eq!(
        signed.session.methods,
        [AuthMethod::Password, AuthMethod::Totp]
    );
    assert_eq!(signed.session.assurance, Assurance::Aal2);
}

// Password changes.

async fn change(
    opaque: &OpaqueService,
    principal: &Principal,
    current: &str,
    new: &str,
) -> AuthResult<()> {
    change_from(opaque, principal, current, new, &client()).await
}

async fn change_from(
    opaque: &OpaqueService,
    principal: &Principal,
    current: &str,
    new: &str,
    client: &ClientInfo,
) -> AuthResult<()> {
    let step = opaque
        .change_start(
            principal,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            client,
        )
        .await?;
    assert!(!step.registration_response.is_empty());
    opaque
        .change_finish(
            principal,
            step.token.expose(),
            &FakeOpaque::finalization(current),
            &FakeOpaque::proof(SERVER, current),
            &FakeOpaque::upload(new),
            client,
        )
        .await
        .map(drop)
}

#[tokio::test]
async fn changes_the_password_after_proving_the_current_one() {
    let (harness, opaque) = harness().await;
    let first = register(&opaque, "root", PASSWORD).await;
    let other = session(login(&opaque, "root", PASSWORD).await.expect("signs in"));
    let principal = harness.principal(&first).await;
    let error = change(&opaque, &principal, WRONG, "another long password")
        .await
        .expect_err("wrong current");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "current"),
        "{error:?}"
    );
    assert_eq!(lockout(&harness, "root").await.failed_count, 1);
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    assert!(lockout(&harness, "root").await.is_clear());
    assert!(harness.verifies(&first).await, "the current session stays");
    assert!(!harness.verifies(&other).await, "the others are revoked");
    login(&opaque, "root", PASSWORD)
        .await
        .expect_err("old password");
    session(
        login(&opaque, "root", "another long password")
            .await
            .expect("new password"),
    );
}

#[tokio::test]
async fn a_change_state_belongs_to_its_caller() {
    let (harness, opaque) = with(config().registration(Signups::Open)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let user = register(&opaque, "user", PASSWORD).await;
    let root = harness.principal(&root).await;
    let user = harness.principal(&user).await;
    let step = opaque
        .change_start(
            &root,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect("starts");
    let error = opaque
        .change_finish(
            &user,
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &FakeOpaque::upload(WRONG),
            &client(),
        )
        .await
        .expect_err("another caller");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "change"),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_record_replaced_before_the_second_step_gets_no_challenge() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let (harness, opaque) = with(config().mfa(mfa)).await;
    let mfa: Arc<MfaService> = harness.auth.mfa().expect("on").clone();
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    let setup = mfa.begin(&principal).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&principal, &code(&harness, &secret), &client(), None)
        .await
        .expect("confirms");
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    // A password change or reset lands between the two round trips.
    let principal = harness.principal(&signed).await;
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    let error = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &client(),
        )
        .await
        .expect_err("the old password proves nothing now");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert!(
        harness.fakes.store.all_mfa_challenges().is_empty(),
        "no challenge for the old password"
    );
}

#[tokio::test]
async fn a_proven_password_gives_back_the_slot_of_its_start() {
    let config = config().ip_failure_limit(1);
    let (_, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    let home = client_at("203.0.113.9");
    let roaming = client_at("198.51.100.4");
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &home)
        .await
        .expect("answered");
    // Finished from another address: the start's address gets its slot back.
    session(
        opaque
            .login_finish(
                step.token.expose(),
                &FakeOpaque::finalization(PASSWORD),
                &FakeOpaque::proof(SERVER, PASSWORD),
                &roaming,
            )
            .await
            .expect("signs in")
            .outcome,
    );
    opaque
        .login_start("root", &FakeOpaque::request(), &home)
        .await
        .expect("the slot was given back");
}

#[tokio::test]
async fn changing_without_a_record_fails_before_anything_counts() {
    let config = config().ip_failure_limit(1);
    let (harness, opaque) = with(config).await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    // The record goes (as by an administrator's reset) while the session stays.
    let enrollment = OpaqueEnrollment {
        user_id: signed.user.id,
        token_hash: TokenHash::new([3; 32]),
        created_at: harness.fakes.clock.now(),
        expires_at: harness.fakes.clock.now() + SignedDuration::from_hours(1),
    };
    let caller = Caller {
        user_id: principal.user_id,
        session_id: principal.session_id,
        role: Role::Administrator,
    };
    OpaqueRepository::reset(harness.fakes.store.as_ref(), &caller, &enrollment)
        .await
        .expect("reset");
    let error = opaque
        .change_start(
            &principal,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect_err("no OPAQUE password");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "current"),
        "{error:?}"
    );
    assert!(lockout(&harness, "root").await.is_clear());
    assert!(harness.fakes.store.all_opaque_states().is_empty());
    // Not counted against the client either.
    opaque
        .login_start("ghost", &FakeOpaque::request(), &client())
        .await
        .expect("the IP limit is untouched");
}

// Enrollments.

async fn enroll(opaque: &OpaqueService, token: &str, password: &str) -> AuthResult<()> {
    let step = opaque.enroll_start(token, &FakeOpaque::request()).await?;
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(password))
        .await
        .map(drop)
}

fn invitee(name: &str) -> Invitee {
    Invitee::new(name, name, Role::User).expect("valid")
}

#[tokio::test]
async fn an_invited_account_enrolls_and_then_signs_in() {
    let (harness, opaque) = harness().await;
    let root = register(&opaque, "root", PASSWORD).await;
    let actor = harness.principal(&root).await;
    let invited = harness
        .admin
        .invite(&actor, invitee("bob"))
        .await
        .expect("invited");
    assert_eq!(invited.user.username.as_str(), "bob");
    assert_eq!(
        invited.expires_at,
        harness.fakes.clock.now() + SignedDuration::from_hours(72)
    );
    assert!(harness.fakes.store.record(invited.user.id).is_none());
    let stored = harness.fakes.store.all_enrollments();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].token_hash,
        harness.fakes.tokens.hash(invited.token.expose()),
        "only the hash is stored"
    );
    login(&opaque, "bob", PASSWORD)
        .await
        .expect_err("no password yet");
    let step = opaque
        .enroll_start(invited.token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    assert_eq!(step.username.as_ref().map(Username::as_str), Some("bob"));
    assert_eq!(
        harness.fakes.store.all_enrollments().len(),
        1,
        "a start does not spend the enrollment"
    );
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect("enrolled");
    assert!(harness.fakes.store.all_enrollments().is_empty());
    session(login(&opaque, "bob", PASSWORD).await.expect("signs in"));
    let error = enroll(&opaque, invited.token.expose(), WRONG)
        .await
        .expect_err("spent");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    let error = harness
        .admin
        .invite(&actor, invitee("BOB"))
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken), "{error:?}");
}

#[tokio::test]
async fn a_reset_to_an_enrollment_replaces_every_credential() {
    let (harness, opaque) = with(config().registration(Signups::Open)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let user = register(&opaque, "user", PASSWORD).await;
    let actor = harness.principal(&root).await;
    for _ in 0..2 {
        login(&opaque, "user", WRONG).await.expect_err("wrong");
    }
    assert_eq!(lockout(&harness, "user").await.failed_count, 2);
    let first = harness
        .admin
        .enroll(&actor, user.user.id)
        .await
        .expect("reset");
    assert!(first.user.lockout.is_clear());
    assert!(lockout(&harness, "user").await.is_clear());
    assert!(harness.fakes.store.record(user.user.id).is_none());
    assert!(!harness.verifies(&user).await, "sessions are revoked");
    login(&opaque, "user", PASSWORD)
        .await
        .expect_err("the old password is gone");
    // A start under the first enrollment, then a newer one replaces it.
    let stale = opaque
        .enroll_start(first.token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    let second = harness
        .admin
        .enroll(&actor, user.user.id)
        .await
        .expect("reset again");
    assert_eq!(harness.fakes.store.all_enrollments().len(), 1);
    let error = opaque
        .enroll_finish(stale.token.expose(), &FakeOpaque::upload(WRONG))
        .await
        .expect_err("replaced");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    let error = enroll(&opaque, first.token.expose(), WRONG)
        .await
        .expect_err("replaced");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    enroll(&opaque, second.token.expose(), "a brand new password")
        .await
        .expect("enrolled");
    session(
        login(&opaque, "user", "a brand new password")
            .await
            .expect("signs in"),
    );
}

#[tokio::test]
async fn an_enrollment_reset_needs_a_fresh_step_up() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let (harness, opaque) = with(config().mfa(mfa)).await;
    let mfa: Arc<MfaService> = harness.auth.mfa().expect("on").clone();
    let first = register(&opaque, "root", PASSWORD).await;
    let actor = harness.principal(&first).await;
    let setup = mfa.begin(&actor).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&actor, &code(&harness, &secret), &client(), None)
        .await
        .expect("confirms");
    let user = harness
        .create(&harness.principal(&first).await, "user", Role::User)
        .await;
    let actor = harness.principal(&first).await;
    let outcome = login(&opaque, "user", PASSWORD).await.expect("proven");
    assert!(matches!(outcome, SignIn::Session(_)));
    let reset = harness.admin.enroll(&actor, user.id).await.expect("reset");
    assert!(harness.fakes.store.record(user.id).is_none());
    login(&opaque, "user", PASSWORD)
        .await
        .expect_err("the old password is gone");
    enroll(&opaque, reset.token.expose(), "a brand new password")
        .await
        .expect("enrolled");
    session(
        login(&opaque, "user", "a brand new password")
            .await
            .expect("OPAQUE sign-in"),
    );
    // Step-up rules apply: ten minutes later the administrator needs a fresh second factor.
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let actor = harness.principal(&first).await;
    let error = harness
        .admin
        .enroll(&actor, user.id)
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthError::StepUpRequired), "{error:?}");
    let error = harness
        .admin
        .invite(&actor, invitee("bob"))
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthError::StepUpRequired), "{error:?}");
}

#[tokio::test]
async fn enrollments_expire_and_are_purged() {
    let config = config().opaque_enrollment(SignedDuration::from_hours(1));
    let (harness, opaque) = with(config).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let actor = harness.principal(&root).await;
    let invited = harness
        .admin
        .invite(&actor, invitee("bob"))
        .await
        .expect("invited");
    assert_eq!(
        invited.expires_at,
        harness.fakes.clock.now() + SignedDuration::from_hours(1)
    );
    // A state never outlives its enrollment.
    harness
        .fakes
        .clock
        .advance(SignedDuration::from_mins(59) + SignedDuration::from_secs(30));
    let step = opaque
        .enroll_start(invited.token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    assert_eq!(step.expires_at, invited.expires_at);
    harness.fakes.clock.advance(SignedDuration::from_secs(31));
    let error = opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
    let error = enroll(&opaque, invited.token.expose(), PASSWORD)
        .await
        .expect_err("expired");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    // The enrollment and the state of its expired start.
    assert_eq!(opaque.purge().await.expect("purges"), 2);
    assert!(harness.fakes.store.all_enrollments().is_empty());
    assert!(harness.fakes.store.all_opaque_states().is_empty());
    let error = opaque
        .enroll_start("not a token", &FakeOpaque::malformed())
        .await
        .expect_err("unknown");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_ports_need_a_readable_setup() {
    let fakes = Fakes::new();
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .opaque_setup(setup())
        .build()
        .expect("valid");
    let mut ports = fakes.ports();
    ports.opaque = None;
    let error = AuthService::new(ports, config)
        .await
        .expect_err("missing port");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.opaque.ports-missing"),
        "{error:?}"
    );
}

/// An OPAQUE port that fails the test when called.
struct Sealed;

impl OpaqueServer for Sealed {
    fn suite(&self) -> &'static str {
        panic!("the OPAQUE server was called while password sign-in is off")
    }
    fn public_key(&self, _: &[u8]) -> AuthResult<Vec<u8>> {
        panic!("the OPAQUE server was called while password sign-in is off")
    }
    fn register(&self, _: &[u8], _: &[u8], _: &[u8]) -> AuthResult<Option<Vec<u8>>> {
        panic!("the OPAQUE server was called while password sign-in is off")
    }
    fn record(&self, _: &[u8]) -> Option<Vec<u8>> {
        panic!("the OPAQUE server was called while password sign-in is off")
    }
    fn start(
        &self,
        _: &[u8],
        _: Option<&[u8]>,
        _: &[u8],
        _: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        panic!("the OPAQUE server was called while password sign-in is off")
    }
    fn finish(&self, _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
        panic!("the OPAQUE server was called while password sign-in is off")
    }
}

#[async_trait]
impl OpaqueRepository for Sealed {
    async fn device(&self, _: &TokenHash) -> AuthResult<Option<(UserId, Vec<u8>)>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn remember(&self, _: UserId, _: &TokenHash, _: &[u8], _: Timestamp) -> AuthResult<()> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }

    async fn find(&self, _: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn identifier(&self, _: UserId, _: &str, _: &[String]) -> AuthResult<Option<Vec<u8>>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn count(&self, _: &str, _: &str) -> AuthResult<u64> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn rekey(&self, _: &Caller, _: &str, _: &[u8], _: NewRecord) -> AuthResult<bool> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn outdated(&self, _: SessionId) -> AuthResult<bool> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn sign_up(&self, _: NewUser, _: NewRecord, _: RegisterPolicy) -> AuthResult<User> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn save(
        &self,
        _: &Caller,
        _: &[u8],
        _: NewRecord,
        _: Option<&TokenHash>,
    ) -> AuthResult<Option<Ended>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn invite(&self, _: &Caller, _: NewUser, _: &OpaqueEnrollment) -> AuthResult<User> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn reset(&self, _: &Caller, _: &OpaqueEnrollment) -> AuthResult<Ended> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn offer(&self, _: &OpaqueEnrollment, _: &Email) -> AuthResult<Ended> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn enrollment(
        &self,
        _: &TokenHash,
        _: Timestamp,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn enroll(&self, _: UserId, _: &TokenHash, _: NewRecord) -> AuthResult<Option<Ended>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn start(&self, _: &OpaqueState) -> AuthResult<()> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn take(
        &self,
        _: &TokenHash,
        _: OpaquePurpose,
        _: Timestamp,
    ) -> AuthResult<Option<OpaqueState>> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
    async fn purge(&self, _: Timestamp) -> AuthResult<u64> {
        panic!("OPAQUE storage was called while password sign-in is off")
    }
}

#[tokio::test]
async fn disabled_password_sign_in_seals_the_opaque_ports() {
    let fakes = Fakes::new();
    let ports = fakes
        .ports()
        .opaque(Arc::new(Sealed))
        .opaque_records(Arc::new(Sealed));
    let email = EmailConfig::builder(
        "https://app.example/auth/email",
        "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya",
    )
    .captcha(false)
    .build()
    .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Email])
        .email(email)
        .setup_token(SETUP)
        // A setup given anyway is not used while password sign-in is off.
        .opaque_setup(setup())
        .build()
        .expect("valid");
    let admin = AdminService::new(ports.clone(), &config);
    let auth = AuthService::new(ports, config).await.expect("starts");
    assert!(auth.opaque().is_none());
    let principal = Principal {
        user_id: UserId::generate(),
        username: Username::new("root").expect("valid"),
        role: Role::Administrator,
        session_id: None,
        method: AuthMethod::Email,
        assurance: Assurance::Aal1,
        pending: false,
        signed_in_at: Some(fakes.clock.now()),
        stepped_up_at: None,
        access: None,
    };
    let invited = admin
        .invite(
            &principal,
            Invitee::new("bob", "Bob", Role::User).expect("valid"),
        )
        .await;
    assert!(
        matches!(
            invited,
            Err(AuthError::MethodDisabled { method: "password" })
        ),
        "{invited:?}"
    );
    let reset = admin.enroll(&principal, principal.user_id).await;
    assert!(
        matches!(reset, Err(AuthError::MethodDisabled { method: "password" })),
        "{reset:?}"
    );
    auth.purge().await.expect("purges");
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.registration, Signups::Off);
}

/// A server that passes the OPAQUE messages on: the client is connected to it, so the proof it
/// sends with the right password is made for its address. Sign-in, confirmation, and password
/// change all refuse it.
#[tokio::test]
async fn refuses_a_password_proof_made_for_another_server() {
    let (harness, opaque) = with(config().registration(Signups::Open)).await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let root = harness.principal(&signed).await;
    let finalization = FakeOpaque::finalization(PASSWORD);
    let relayed = FakeOpaque::proof("https://other.example", PASSWORD);
    let request = FakeOpaque::request();
    let caller = client();
    let start = || opaque.login_start("root", &request, &caller);
    let step = start().await.expect("answered");
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &relayed, &client())
        .await
        .expect_err("relayed");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    let step = start().await.expect("answered");
    let error = opaque
        .confirm_finish(
            &root,
            step.token.expose(),
            &finalization,
            &relayed,
            &client(),
        )
        .await
        .expect_err("relayed");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
    let step = opaque
        .change_start(&root, &request, &request, &client())
        .await
        .expect("answered");
    let error = opaque
        .change_finish(
            &root,
            step.token.expose(),
            &finalization,
            &relayed,
            &FakeOpaque::upload("another long passphrase"),
            &client(),
        )
        .await
        .expect_err("relayed");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
}
