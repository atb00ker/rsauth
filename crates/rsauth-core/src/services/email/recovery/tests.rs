//! `RecoveryService` rules: only an enabled account with a password and a verified address gets
//! a mail; a code or link offers a new password once (the old one stays until it is set), revokes every session, and clears the
//! lockout; recovery challenges never sign in, and sign-in challenges never reset; and recovery
//! exists only while both methods and the recovery page are configured.

use crate::services::fixture::{by_code, by_token, start_mail};
use crate::testing::SERVER;
use std::sync::Arc;

use jiff::SignedDuration;

use super::*;
use crate::config::{AuthConfig, EmailConfig, Signups};
use crate::entities::{AcceptedWays, Caller, Principal, UserPatch};
use crate::ports::{EmailRepository, Mail, UserRepository};
use crate::services::fixture::{PASSWORD, SETUP, WRONG, client, client_at};
use crate::services::{
    AdminService, AuthService, NewAccessToken, OpaqueService, SignIn, SignedIn, UserChanges,
};
use crate::testing::{FakeMailer, FakeOpaque, Fakes};
use crate::values::{AuthMethod, Role, Scope, UserId};

const JANE: &str = "jane@example.com";
const NEW: &str = "a brand new passphrase";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
const RESET_PAGE: &str = "https://app.example/auth/reset";

fn settings(recovery: bool) -> EmailConfig {
    let builder = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .captcha(false)
        .new_accounts(Signups::Open)
        .product("Example");
    let builder = if recovery {
        builder.recovery(RESET_PAGE)
    } else {
        builder
    };
    builder.build().expect("valid")
}

async fn start(fakes: &Fakes, methods: &[AuthMethod], recovery: bool) -> AuthService {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(methods.to_vec())
        .opaque_setup(Fakes::setup(5))
        .email(settings(recovery))
        .registration(Signups::Open)
        .access_tokens(true)
        .setup_token(SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

async fn both(fakes: &Fakes) -> (AuthService, Arc<RecoveryService>) {
    let auth = start(fakes, &[AuthMethod::Password, AuthMethod::Email], true).await;
    let recovery = auth.recovery().expect("recovery is on").clone();
    (auth, recovery)
}

fn opaque(auth: &AuthService) -> Arc<OpaqueService> {
    auth.opaque().expect("OPAQUE on").clone()
}

/// Registers `name` with OPAQUE and [`PASSWORD`] (the first account with the setup token).
async fn register(auth: &AuthService, name: &str) -> SignedIn {
    let opaque = opaque(auth);
    let step = opaque
        .register_start(name, &FakeOpaque::request())
        .await
        .expect("starts");
    let setup = (name == "root").then_some(SETUP);
    opaque
        .register_finish(
            step.token.expose(),
            name,
            setup,
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect("registers")
}

/// Signs `name` in with `password` from `from`.
async fn login(
    auth: &AuthService,
    name: &str,
    password: &str,
    from: &ClientInfo,
) -> AuthResult<SignIn> {
    let opaque = opaque(auth);
    let step = opaque
        .login_start(name, &FakeOpaque::request(), from)
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            &FakeOpaque::proof(SERVER, password),
            from,
        )
        .await
        .map(|signed| signed.outcome)
}

/// Registers the new password with the enrollment of a reset.
async fn enroll(auth: &AuthService, enrollment: &Enrollment, password: &str) {
    let opaque = opaque(auth);
    let step = opaque
        .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
        .await
        .expect("enrollment starts");
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(password))
        .await
        .expect("enrolled");
}

/// A password account `name` whose address `email` is verified, its signed-in caller, and the
/// session token.
async fn account(
    fakes: &Fakes,
    auth: &AuthService,
    name: &str,
    email: &str,
) -> (Principal, String) {
    let signed = register(auth, name).await;
    let address = Email::new(email).expect("valid");
    fakes
        .store
        .verify(
            &owner(signed.user.id),
            &address,
            Clock::now(fakes.clock.as_ref()),
        )
        .await
        .expect("verified");
    let token = signed.token.expose().to_owned();
    (auth.verify(&token).await.expect("session"), token)
}

/// A caller without a session, for writes made straight in the store.
fn owner(user_id: UserId) -> Caller {
    Caller {
        user_id,
        session_id: None,
        role: Role::User,
    }
}

/// Starts a recovery and sends its mail; returns the handle.
async fn forgot(recovery: &RecoveryService, address: &str) -> String {
    let started = recovery.forgot(address, None, &client()).await;
    let delivery = started.expect("started");
    let request = delivery.request().expose().to_owned();
    delivery.send().await.expect("delivered");
    request
}

fn last(fakes: &Fakes, address: &str) -> Mail {
    fakes.mailer.last(address).expect("a mail was sent")
}

fn token(mail: &Mail) -> String {
    FakeMailer::token(mail).expect("a link with a token")
}

#[tokio::test]
async fn a_link_resets_to_an_enrollment_once_and_revokes_every_session() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    let (jane, session) = account(&fakes, &auth, "root", JANE).await;
    let tokens = auth.access_tokens().expect("on").clone();
    let script = tokens
        .create(&jane, NewAccessToken::new("script", vec![Scope::Read], 30))
        .await
        .expect("created");
    let made = Clock::now(fakes.clock.as_ref());
    let admitted = async |created_at| {
        let user = auth.user(jane.user_id).await.expect("read");
        user.expect("exists").admits(created_at)
    };
    assert!(admitted(made).await);
    forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    assert_eq!(mail.purpose(), Purpose::Recover);
    assert_eq!(mail.subject(), "Reset your password for Example");
    assert!(
        mail.link()
            .is_some_and(|link| link.starts_with("https://app.example/auth/reset#token="))
    );
    let enrollment = recovery
        .reset_token(&token(&mail), &client())
        .await
        .expect("reset");
    assert_eq!(enrollment.user.id, jane.user_id);
    assert_eq!(
        enrollment.expires_at,
        Clock::now(fakes.clock.as_ref()) + SignedDuration::from_mins(15)
    );
    assert_eq!(enrollment.user.access_ended_at, Some(made));
    assert!(!admitted(made).await);
    // Every session and access token is gone; the old password works until the new one is
    // registered.
    assert!(auth.verify(&session).await.is_err());
    assert!(
        tokens
            .verify(script.token.expose(), Scope::Read)
            .await
            .is_err()
    );
    login(&auth, "root", PASSWORD, &client())
        .await
        .expect("old password until the enrollment is used");
    // The client registers the new password with the enrollment, and signs in with it.
    fakes.clock.advance(SignedDuration::from_mins(1));
    let meanwhile = Clock::now(fakes.clock.as_ref());
    assert!(admitted(meanwhile).await);
    enroll(&auth, &enrollment, NEW).await;
    assert!(!admitted(meanwhile).await);
    login(&auth, "root", NEW, &client())
        .await
        .expect("new password");
    let error = login(&auth, "root", PASSWORD, &client())
        .await
        .expect_err("old password");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    // Used once.
    let error = recovery
        .reset_token(&token(&mail), &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

#[tokio::test]
async fn a_code_resets_and_clears_the_lockout() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    // Lock the account with wrong passwords from several addresses.
    for index in 0..5 {
        let from = client_at(&format!("192.0.2.{}", 100 + index));
        let _ = login(&auth, "root", WRONG, &from).await;
    }
    let error = login(&auth, "root", PASSWORD, &client_at("192.0.2.200"))
        .await
        .expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    let request = forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    let enrollment = recovery
        .reset_code(
            "Jane@Example.com",
            &mail.code()[..9].to_lowercase(),
            &request,
            &client(),
        )
        .await
        .expect("reset");
    enroll(&auth, &enrollment, NEW).await;
    login(&auth, "root", NEW, &client_at("192.0.2.201"))
        .await
        .expect("unlocked, new password");
}

#[tokio::test]
async fn only_enabled_password_accounts_with_a_verified_address_are_mailed() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    // No account: the start answers alike and nothing is mailed.
    forgot(&recovery, "nobody@example.com").await;
    // An account that signs in by email only has no password.
    let email = auth.email().expect("enabled").clone();
    start_mail(&email, "mail@example.com").await;
    let sign_in = last(&fakes, "mail@example.com");
    by_token(&email, &token(&sign_in), &client())
        .await
        .expect("account created");
    forgot(&recovery, "mail@example.com").await;
    // A password account whose address is not verified.
    register(&auth, "root").await;
    forgot(&recovery, "root@example.com").await;
    // A disabled password account.
    let (bob, _) = account(&fakes, &auth, "bob", "bob@example.com").await;
    let patch = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    fakes
        .store
        .update(
            None,
            bob.user_id,
            &patch,
            Clock::now(fakes.clock.as_ref()),
            &AcceptedWays::default(),
        )
        .await
        .expect("disabled");
    forgot(&recovery, "bob@example.com").await;
    // Each has a request of nobody all the same.
    for address in ["nobody", "mail", "root", "bob"] {
        let email = Email::new(&format!("{address}@example.com")).expect("valid");
        let stored = fakes.store.all_challenges().into_iter();
        let stored: Vec<_> = stored
            .filter(|stored| stored.purpose == Purpose::Recover && stored.email == email)
            .collect();
        assert_eq!(stored.len(), 1, "{address}");
        assert_eq!(stored[0].user_id, None, "{address}");
    }
    let recover: Vec<Mail> = fakes
        .mailer
        .sent()
        .into_iter()
        .filter(|mail| mail.purpose() == Purpose::Recover)
        .collect();
    assert!(recover.is_empty(), "{recover:?}");
}

#[tokio::test]
async fn recovery_and_sign_in_challenges_do_not_mix() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    let email = auth.email().expect("enabled").clone();
    let request = forgot(&recovery, JANE).await;
    let reset = last(&fakes, JANE);
    // A recovery link or code does not sign in.
    let error = by_token(&email, &token(&reset), &client())
        .await
        .expect_err("not a sign-in link");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let error = by_code(&email, JANE, reset.code(), &request, &client())
        .await
        .expect_err("not a sign-in code");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // A sign-in link or code does not reset.
    let request = start_mail(&email, JANE).await;
    let sign_in = last(&fakes, JANE);
    assert_eq!(sign_in.purpose(), Purpose::SignIn);
    let error = recovery
        .reset_token(&token(&sign_in), &client())
        .await
        .expect_err("not a recovery link");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let error = recovery
        .reset_code(JANE, sign_in.code(), &request, &client())
        .await
        .expect_err("not a recovery code");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // The recovery challenge is still open after all that.
    recovery
        .reset_token(&token(&reset), &client())
        .await
        .expect("reset");
}

#[tokio::test]
async fn expired_and_moved_challenges_fail() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    let (jane, _) = account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    let first = last(&fakes, JANE);
    fakes.clock.advance(SignedDuration::from_mins(15));
    let error = recovery
        .reset_token(&token(&first), &client())
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // The address moved to another one after the mail went out.
    forgot(&recovery, JANE).await;
    let second = last(&fakes, JANE);
    let moved = Email::new("jane@example.org").expect("valid");
    fakes
        .store
        .verify(
            &owner(jane.user_id),
            &moved,
            Clock::now(fakes.clock.as_ref()),
        )
        .await
        .expect("moved");
    let error = recovery
        .reset_token(&token(&second), &client())
        .await
        .expect_err("moved");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

#[tokio::test]
async fn another_client_leaves_the_recovery_usable() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    let owner = forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    let stranger = forgot(&recovery, JANE).await;
    let from = client_at("192.0.2.66");
    for _ in 0..6 {
        let guess = recovery
            .reset_code(JANE, "AAAA-AAAA", &stranger, &from)
            .await;
        assert!(matches!(guess, Err(AuthError::InvalidCode)), "{guess:?}");
    }
    let code = &mail.code()[..9];
    let unknown = recovery.reset_code(JANE, code, "unknown", &from).await;
    assert!(
        matches!(unknown, Err(AuthError::InvalidCode)),
        "{unknown:?}"
    );
    recovery
        .reset_code(JANE, code, &owner, &client())
        .await
        .expect("the owner's code");
}

/// One recovery ends the others of the account, by code and by link; sign-in mails stay.
#[tokio::test]
async fn a_recovery_ends_the_other_recovery_mails() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    let email = auth.email().expect("enabled").clone();
    let request = start_mail(&email, JANE).await;
    let sign_in = last(&fakes, JANE);
    let earlier = forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    forgot(&recovery, JANE).await;
    recovery
        .reset_token(&token(&last(&fakes, JANE)), &client())
        .await
        .expect("reset");
    for result in [
        recovery.reset_token(&token(&mail), &client()).await,
        recovery
            .reset_code(JANE, &mail.code()[..9], &earlier, &client())
            .await,
    ] {
        assert!(matches!(result, Err(AuthError::InvalidCode)), "{result:?}");
    }
    by_code(&email, JANE, &sign_in.code()[..9], &request, &client())
        .await
        .expect("signed in");
}

/// Sign-in and recovery share the allowance of an address, and each account's own limit is for
/// its address changes alone.
#[tokio::test]
async fn sign_ins_and_recoveries_count_together() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    let email = auth.email().expect("enabled").clone();
    for _ in 0..3 {
        start_mail(&email, JANE).await;
        forgot(&recovery, JANE).await;
    }
    assert_eq!(fakes.mailer.sent().len(), 5);
}

#[tokio::test]
async fn a_known_device_recovers_with_its_own_allowance() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    let (jane, _) = account(&fakes, &auth, "root", JANE).await;
    let email = auth.email().expect("enabled").clone();
    let device = email.remember_device(&jane).await.expect("known");
    for _ in 0..6 {
        forgot(&recovery, JANE).await;
    }
    assert_eq!(fakes.mailer.sent().len(), 5);
    let known = client().with_device(Some(device.token.expose().to_owned()));
    for _ in 0..6 {
        let started = recovery.forgot(JANE, None, &known).await;
        started.expect("started").send().await.expect("delivered");
    }
    assert_eq!(fakes.mailer.sent().len(), 10);
}

#[tokio::test]
async fn wrong_codes_count_against_the_client() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    let request = forgot(&recovery, JANE).await;
    let mut limited = false;
    for _ in 0..40 {
        match recovery
            .reset_code(JANE, "AAAA-AAAA", &request, &client())
            .await
        {
            Err(AuthError::InvalidCode) => {}
            Err(AuthError::RateLimited { .. }) => {
                limited = true;
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(limited, "failures are limited per client IP");
    // The guesses did not cancel the person's mail: its link still resets.
    recovery
        .reset_token(&token(&last(&fakes, JANE)), &client_at("192.0.2.98"))
        .await
        .expect("the link still works");
    let error = recovery
        .reset_token("not-a-token", &client_at("192.0.2.99"))
        .await
        .expect_err("unknown");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

/// A wrong code does the same work, and an address has the same limit, with and without an account.
#[tokio::test]
async fn an_address_without_an_account_recovers_alike() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    for address in [JANE, "nobody@example.com"] {
        let request = forgot(&recovery, address).await;
        let error = recovery
            .reset_code(address, "AAAA-AAAA", &request, &client())
            .await
            .expect_err("wrong");
        assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
        for _ in 0..10 {
            forgot(&recovery, address).await;
        }
    }
    let count = |address: &str| {
        let email = Email::new(address).expect("valid");
        let stored = fakes.store.all_challenges().into_iter();
        let attempts: Vec<_> = stored
            .filter(|stored| stored.purpose == Purpose::Recover && stored.email == email)
            .map(|stored| stored.attempts)
            .collect();
        (attempts.len(), attempts.iter().sum::<u32>())
    };
    assert_eq!(count(JANE), (5, 1));
    assert_eq!(count("nobody@example.com"), count(JANE));
}

#[tokio::test]
async fn recovery_exists_only_with_both_methods_and_the_page() {
    let fakes = Fakes::new();
    let auth = start(&fakes, &[AuthMethod::Password, AuthMethod::Email], false).await;
    assert!(auth.recovery().is_none());
    assert!(!auth.setup_status().await.expect("status").password_recovery);
    let (auth, _) = both(&fakes).await;
    assert!(auth.setup_status().await.expect("status").password_recovery);
    let error = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Email])
        .email(settings(true))
        .build()
        .expect_err("no password sign-in");
    assert_eq!(error.fields, ["AUTH_PASSWORD_RECOVERY_URL"]);
}

#[tokio::test]
async fn an_unfinished_recovery_keeps_the_password_and_can_start_again() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    recovery
        .reset_token(&token(&last(&fakes, JANE)), &client())
        .await
        .expect("reset");
    // The person never registers a new password, and the enrollment runs out.
    fakes.clock.advance(SignedDuration::from_hours(2));
    login(&auth, "root", PASSWORD, &client())
        .await
        .expect("the old password still signs in");
    let before = fakes.mailer.sent().len();
    forgot(&recovery, JANE).await;
    assert_eq!(fakes.mailer.sent().len(), before + 1, "mailed again");
    let enrollment = recovery
        .reset_token(&token(&last(&fakes, JANE)), &client())
        .await
        .expect("second reset");
    enroll(&auth, &enrollment, NEW).await;
    login(&auth, "root", NEW, &client())
        .await
        .expect("new password");
}

#[tokio::test]
async fn the_new_password_ends_what_the_old_one_opened_after_the_reset() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    let enrollment = recovery
        .reset_token(&token(&last(&fakes, JANE)), &client())
        .await
        .expect("reset");
    // Someone who knows the old password signs in before the new one is registered.
    let SignIn::Session(signed) = login(&auth, "root", PASSWORD, &client())
        .await
        .expect("old password until the enrollment is used")
    else {
        panic!("no second step");
    };
    let session = signed.token.expose().to_owned();
    let stranger = auth.verify(&session).await.expect("session");
    let tokens = auth.access_tokens().expect("on").clone();
    let script = tokens
        .create(
            &stranger,
            NewAccessToken::new("script", vec![Scope::Read], 30),
        )
        .await
        .expect("created");
    enroll(&auth, &enrollment, NEW).await;
    assert!(auth.verify(&session).await.is_err());
    assert!(
        tokens
            .verify(script.token.expose(), Scope::Read)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_administrator_removes_a_planted_address() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    let email = auth.email().expect("on").clone();
    let admin = register(&auth, "root").await;
    let admin = auth.verify(admin.token.expose()).await.expect("session");
    let (jane, _) = account(&fakes, &auth, "jane", JANE).await;
    // A code and a recovery link are already in the mailbox.
    start_mail(&email, JANE).await;
    let code = last(&fakes, JANE).code().to_owned();
    let request = forgot(&recovery, JANE).await;
    let link = token(&last(&fakes, JANE));

    let users = AdminService::new(fakes.ports(), auth.config());
    let updated = users
        .update(&admin, jane.user_id, UserChanges::new().remove_email())
        .await
        .expect("removed");
    assert_eq!(updated.email, None);
    assert_eq!(updated.email_verified_at, None);
    let notice = last(&fakes, JANE);
    assert_eq!(notice.purpose(), Purpose::Changed);
    assert_eq!(
        notice.subject(),
        "Your email address for Example was removed"
    );
    let reset = users.enroll(&admin, jane.user_id).await.expect("reset");
    assert_eq!(reset.access.sign_in_email, None);
    enroll(&auth, &reset, NEW).await;

    let error = by_code(&email, JANE, &code, &request, &client()).await;
    assert!(matches!(error, Err(AuthError::InvalidCode)), "{error:?}");
    let error = recovery.reset_token(&link, &client()).await;
    assert!(matches!(error, Err(AuthError::InvalidCode)), "{error:?}");
    let before = fakes.mailer.sent().len();
    forgot(&recovery, JANE).await;
    assert_eq!(fakes.mailer.sent().len(), before);
}

#[tokio::test]
async fn a_password_change_and_a_reset_name_the_address_that_still_signs_in() {
    let fakes = Fakes::new();
    let (auth, _) = both(&fakes).await;
    let admin = register(&auth, "root").await;
    let admin = auth.verify(admin.token.expose()).await.expect("session");
    let (jane, _) = account(&fakes, &auth, "jane", JANE).await;
    let opaque = opaque(&auth);
    let step = opaque
        .change_start(
            &jane,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect("starts");
    let access = opaque
        .change_finish(
            &jane,
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &FakeOpaque::upload(NEW),
            &client(),
        )
        .await
        .expect("changed");
    assert_eq!(access.sign_in_email.as_ref().map(Email::as_str), Some(JANE));
    let users = AdminService::new(fakes.ports(), auth.config());
    let reset = users.enroll(&admin, jane.user_id).await.expect("reset");
    assert_eq!(
        reset.access.sign_in_email.as_ref().map(Email::as_str),
        Some(JANE)
    );
}

/// Whoever read the mailbox may hold the enrollment of a recovery already. It ends with the
/// address, whoever removes or replaces it.
#[tokio::test]
async fn an_enrollment_of_a_recovery_ends_with_the_address() {
    for way in 0..3 {
        let fakes = Fakes::new();
        let (auth, recovery) = both(&fakes).await;
        let email = auth.email().expect("on").clone();
        let admin = register(&auth, "root").await;
        let admin = auth.verify(admin.token.expose()).await.expect("session");
        account(&fakes, &auth, "jane", JANE).await;
        forgot(&recovery, JANE).await;
        let link = token(&last(&fakes, JANE));
        let held = recovery
            .reset_token(&link, &client())
            .await
            .expect("offered");

        // The owner still knows the password.
        let signed = login(&auth, "jane", PASSWORD, &client())
            .await
            .expect("signs in")
            .session()
            .expect("no second step");
        let jane = auth.verify(signed.token.expose()).await.expect("session");
        auth.session_service()
            .expect("sessions")
            .vouch(&jane)
            .await
            .expect("confirmed");
        match way {
            0 => {
                let changes = UserChanges::new().remove_email();
                AdminService::new(fakes.ports(), auth.config())
                    .update(&admin, jane.user_id, changes)
                    .await
                    .expect("removed");
            }
            1 => {
                email.remove(&jane).await.expect("removed");
            }
            _ => {
                let own = "own@example.com";
                let change = email.change(&jane, own, &client()).await.expect("started");
                change.send().await.expect("delivered");
                let mail = last(&fakes, own);
                email
                    .confirm(&jane, &mail.code()[..9], &client())
                    .await
                    .expect("changed");
            }
        }
        let error = opaque(&auth)
            .enroll_start(held.token.expose(), &FakeOpaque::request())
            .await
            .expect_err("spent");
        assert!(
            matches!(error, AuthError::Validation { ref field, .. } if field == "enrollment"),
            "way {way}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_disabled_account_cannot_redeem_a_recovery_mail() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    register(&auth, "root").await;
    let (jane, _) = account(&fakes, &auth, "jane", JANE).await;
    forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    let patch = UserPatch {
        disabled: Some(true),
        ..Default::default()
    };
    let now = Clock::now(fakes.clock.as_ref());
    fakes
        .store
        .update(None, jane.user_id, &patch, now, &AcceptedWays::default())
        .await
        .expect("disabled");
    let error = recovery
        .reset_token(&token(&mail), &client())
        .await
        .expect_err("disabled");
    assert_eq!(error.code(), "FORBIDDEN");
}
