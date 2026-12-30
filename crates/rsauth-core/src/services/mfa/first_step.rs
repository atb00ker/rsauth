//! The first step racing a change of the account: a password change or a removed address that
//! lands after the first factor was checked but before its second-step challenge is stored. The
//! challenge is bound to what the first factor proved, so it never outlives the change. And a
//! lock of the second step while a new authenticator is confirmed.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use crate::config::{AuthConfig, EmailConfig, MfaConfig, Signups};
use crate::entities::*;
use crate::error::{AuthError, AuthResult};
use crate::ports::*;
use crate::services::fixture::{PASSWORD, SETUP, client, enroll, login, register, sign_in};
use crate::services::fixture::{by_code, start_mail};
use crate::services::{AdminService, AuthService, Invitee, OpaqueService, SignIn};
use crate::testing::{FakeClock, FakeOpaque, Fakes, MemoryStore, SERVER};
use crate::totp;
use crate::values::*;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

type Hook = Box<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The fake MFA store; `on_factors` runs once inside the next read of the factors, and the
/// next `clear` locks the second step or fails when asked to.
struct Racing {
    store: Arc<MemoryStore>,
    clock: Arc<FakeClock>,
    on_factors: Mutex<Option<Hook>>,
    lock_on_clear: Mutex<bool>,
    fail_on_clear: Mutex<bool>,
}

#[async_trait]
impl MfaRepository for Racing {
    async fn factors(&self, user: UserId) -> AuthResult<Factors> {
        let hook = self.on_factors.lock().unwrap().take();
        let found = self.store.factors(user).await;
        if let Some(hook) = hook {
            hook().await;
        }
        found
    }
    async fn totp(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        self.store.totp(user).await
    }
    async fn begin(&self, caller: Option<&Caller>, factor: &TotpFactor) -> AuthResult<bool> {
        self.store.begin(caller, factor).await
    }
    async fn confirm(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
        at: Timestamp,
        enrolling: &Enrolling<'_>,
    ) -> AuthResult<Option<u64>> {
        MfaRepository::confirm(self.store.as_ref(), seen, step, secret, at, enrolling).await
    }
    async fn advance(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
    ) -> AuthResult<bool> {
        self.store.advance(seen, step, secret).await
    }
    async fn remove(
        &self,
        caller: &Caller,
        required: MustRemain,
        tokens: AccessTokenChoice,
    ) -> AuthResult<Removal> {
        MfaRepository::remove(self.store.as_ref(), caller, required, tokens).await
    }
    async fn replace_codes(
        &self,
        caller: &Caller,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool> {
        self.store.replace_codes(caller, hashes, at).await
    }
    async fn redeem_code(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool> {
        self.store.redeem_code(user, hashes, at).await
    }
    async fn delete_codes(&self, user: UserId, keys: bool) -> AuthResult<Option<u64>> {
        self.store.delete_codes(user, keys).await
    }
    async fn issue(&self, challenge: &MfaChallenge) -> AuthResult<()> {
        MfaRepository::issue(self.store.as_ref(), challenge).await
    }
    async fn challenge(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<Option<MfaChallenge>> {
        self.store.challenge(hash, at).await
    }
    async fn consume(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<bool> {
        self.store.consume(hash, at).await
    }
    async fn revoke_challenges(&self, user: UserId) -> AuthResult<u64> {
        self.store.revoke_challenges(user).await
    }
    async fn reserve(
        &self,
        user: UserId,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        MfaRepository::reserve(self.store.as_ref(), user, at, since, threshold).await
    }
    async fn lock(&self, user: UserId, seen: Lockout, until: Timestamp) -> AuthResult<bool> {
        MfaRepository::lock(self.store.as_ref(), user, seen, until).await
    }
    async fn clear(&self, user: UserId, at: Timestamp) -> AuthResult<Option<Lockout>> {
        if std::mem::take(&mut *self.fail_on_clear.lock().unwrap()) {
            return Err(AuthError::internal(
                "rsauth.mfa.clear.failed",
                "connection lost",
            ));
        }
        if std::mem::take(&mut *self.lock_on_clear.lock().unwrap()) {
            // Other wrong codes of the same moment reach the limit.
            let mut seen = None;
            while let Reservation::Granted(lockout) = MfaRepository::reserve(
                self.store.as_ref(),
                user,
                at,
                at - SignedDuration::from_mins(15),
                5,
            )
            .await?
            {
                seen = Some(lockout);
            }
            let seen = seen.expect("counted");
            assert!(
                MfaRepository::lock(
                    self.store.as_ref(),
                    user,
                    seen,
                    at + SignedDuration::from_mins(15)
                )
                .await?
            );
        }
        MfaRepository::clear(self.store.as_ref(), user, at).await
    }
    async fn step_up(
        &self,
        user: UserId,
        session: SessionId,
        method: AuthMethod,
        at: Timestamp,
    ) -> AuthResult<bool> {
        self.store.step_up(user, session, method, at).await
    }
    async fn purge(&self, expired: Timestamp, stale: Timestamp) -> AuthResult<u64> {
        MfaRepository::purge(self.store.as_ref(), expired, stale).await
    }
    async fn reset(&self, caller: &Caller, user: UserId, at: Timestamp) -> AuthResult<(u64, u64)> {
        MfaRepository::reset(self.store.as_ref(), caller, user, at).await
    }
}

fn decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
    for char in text.bytes() {
        let value = ALPHABET.iter().position(|symbol| *symbol == char).unwrap();
        bits = (bits << 5) | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push(((bits >> count) & 0xff) as u8);
        }
    }
    bytes
}

fn code(fakes: &Fakes, secret: &[u8]) -> String {
    totp::format(totp::code(
        fakes.tokens.as_ref(),
        secret,
        totp::step(fakes.clock.now()),
    ))
}

async fn setup() -> (
    Fakes,
    Arc<AuthService>,
    Arc<OpaqueService>,
    AdminService,
    Arc<Racing>,
) {
    let fakes = Fakes::new();
    let racing = Arc::new(Racing {
        store: fakes.store.clone(),
        clock: fakes.clock.clone(),
        on_factors: Mutex::new(None),
        lock_on_clear: Mutex::new(false),
        fail_on_clear: Mutex::new(false),
    });
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(
            EmailConfig::builder("https://app.example/auth/email", SECRET)
                .captcha(false)
                .new_accounts(Signups::Open)
                .build()
                .unwrap(),
        )
        .mfa(
            MfaConfig::builder(KEY)
                .required_roles(vec![Role::Manager])
                .build()
                .unwrap(),
        )
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .unwrap();
    let ports = fakes.ports().mfa(racing.clone());
    let admin = AdminService::new(ports.clone(), &config);
    let auth = Arc::new(AuthService::new(ports, config).await.unwrap());
    let opaque = auth.opaque().unwrap().clone();
    (fakes, auth, opaque, admin, racing)
}

/// A manager who must enroll: a recovery finishes (the new password is stored) between the last
/// check of the old password and the storing of the second-step challenge. The challenge does
/// not enroll an authenticator.
#[tokio::test]
async fn a_password_change_during_the_sign_in_voids_its_challenge() {
    let (fakes, auth, opaque, admin, racing) = setup().await;
    let root = register(&opaque, "root", PASSWORD).await.unwrap();
    let root = auth.verify(root.token.expose()).await.unwrap();
    let invited = admin
        .invite(&root, Invitee::new("mgr", "mgr", Role::Manager).unwrap())
        .await
        .unwrap();
    enroll(&opaque, invited.token.expose(), PASSWORD)
        .await
        .unwrap();
    let mgr = invited.user.id;
    // A recovery by mail is under way: the old password works until it is finished.
    let address = Email::new("mgr@example.com").unwrap();
    let caller = Caller {
        user_id: mgr,
        session_id: None,
        role: Role::User,
    };
    EmailRepository::verify(fakes.store.as_ref(), &caller, &address, fakes.clock.now())
        .await
        .unwrap();
    let hash = TokenHash::new([9; 32]);
    let offer = OpaqueEnrollment {
        user_id: mgr,
        token_hash: hash,
        created_at: fakes.clock.now(),
        expires_at: fakes.clock.now() + SignedDuration::from_mins(15),
    };
    OpaqueRepository::offer(fakes.store.as_ref(), &offer, &address)
        .await
        .unwrap();
    fakes.clock.advance(SignedDuration::from_secs(60));

    let step = opaque
        .login_start("mgr", &FakeOpaque::request(), &client())
        .await
        .unwrap();
    // What `enroll_finish` of the recovery stores, landing right after the old password was
    // checked.
    let (store, clock) = (racing.store.clone(), racing.clock.clone());
    *racing.on_factors.lock().unwrap() = Some(Box::new(move || {
        let (store, clock) = (store.clone(), clock.clone());
        Box::pin(async move {
            let hash = TokenHash::new([9; 32]);
            let record = NewRecord {
                suite: FakeOpaque::SUITE.to_owned(),
                server_key: store.record(mgr).unwrap().server_key,
                identifier: b"new".to_vec(),
                record: FakeOpaque::upload("the new password"),
                at: clock.now(),
            };
            OpaqueRepository::enroll(store.as_ref(), mgr, &hash, record)
                .await
                .unwrap()
                .expect("enrolled");
            clock.advance(SignedDuration::from_millis(1));
        })
    }));
    let outcome = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &client(),
        )
        .await
        .map(|signed| signed.outcome);
    assert!(
        racing.on_factors.lock().unwrap().is_none(),
        "the change landed"
    );
    let Ok(SignIn::EnrollmentRequired(step)) = outcome else {
        panic!("the challenge of the old password: {outcome:?}");
    };
    let mfa = auth.mfa().unwrap();
    let enrolled = mfa.enroll(step.challenge.expose(), &client()).await;
    assert!(
        matches!(enrolled, Err(AuthError::InvalidCode)),
        "{enrolled:?}"
    );
    let finished = mfa
        .finish(step.challenge.expose(), "000000", &client(), None)
        .await;
    assert!(
        matches!(finished, Err(AuthError::InvalidCode)),
        "{finished:?}"
    );
    assert!(
        MfaRepository::totp(fakes.store.as_ref(), mgr)
            .await
            .unwrap()
            .is_none()
    );
}

/// Email sign-in with a second step: the account's address is removed right after it was looked
/// up. The challenge does not sign in.
#[tokio::test]
async fn a_removed_address_voids_the_challenge_of_its_mailed_code() {
    let (fakes, auth, _opaque, _admin, racing) = setup().await;
    let email = auth.email().unwrap().clone();
    let first =
        |fakes: &Fakes| fakes.mailer.last("jane@example.com").unwrap().code()[..9].to_owned();
    let request = start_mail(&email, "jane@example.com").await;
    let signed = by_code(
        &email,
        "jane@example.com",
        &first(&fakes),
        &request,
        &client(),
    )
    .await
    .unwrap();
    let jane = auth.verify(signed.token.expose()).await.unwrap();
    auth.session_service().unwrap().vouch(&jane).await.unwrap();
    let mfa = auth.mfa().unwrap();
    let setup = mfa.begin(&jane).await.unwrap();
    let secret = decode(&setup.secret);
    mfa.confirm(&jane, &code(&fakes, &secret), &client(), None)
        .await
        .unwrap();
    fakes.clock.advance(SignedDuration::from_secs(90));

    let request = start_mail(&email, "jane@example.com").await;
    let mailed = first(&fakes);
    let (store, clock) = (racing.store.clone(), racing.clock.clone());
    let caller = Caller {
        user_id: jane.user_id,
        session_id: jane.session_id,
        role: Role::User,
    };
    *racing.on_factors.lock().unwrap() = Some(Box::new(move || {
        let (store, clock) = (store.clone(), clock.clone());
        Box::pin(async move {
            EmailRepository::remove(
                store.as_ref(),
                &caller,
                clock.now(),
                &AcceptedWays::default(),
            )
            .await
            .expect("removed");
            clock.advance(SignedDuration::from_millis(1));
        })
    }));
    let outcome = email
        .redeem_code("jane@example.com", &mailed, &request, &client())
        .await;
    let Ok(SignIn::MfaRequired(step)) = outcome else {
        panic!("the challenge of the mailed code: {outcome:?}");
    };
    let user = UserRepository::get(fakes.store.as_ref(), jane.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.verified_email().is_none(), "the address is gone");
    let signed = mfa
        .verify(step.challenge.expose(), &code(&fakes, &secret), &client())
        .await;
    assert!(matches!(signed, Err(AuthError::InvalidCode)), "{signed:?}");
}

/// Confirming the first authenticator while the session is signed in and other wrong codes
/// lock the second step: the authenticator is stored, so the other sessions end and the notice
/// goes out before the lock is reported.
#[tokio::test]
async fn a_lock_during_the_confirmation_still_ends_the_other_sessions_and_sends_the_notice() {
    let (fakes, auth, opaque, _admin, racing) = setup().await;
    register(&opaque, "root", PASSWORD).await.unwrap();
    let SignIn::Session(other) = sign_in(&opaque, "root", PASSWORD, &client()).await.unwrap()
    else {
        panic!()
    };
    let SignIn::Session(own) = sign_in(&opaque, "root", PASSWORD, &client()).await.unwrap() else {
        panic!()
    };
    let root = auth.verify(own.token.expose()).await.unwrap();
    auth.session_service().unwrap().vouch(&root).await.unwrap();
    let caller = Caller {
        user_id: root.user_id,
        session_id: root.session_id,
        role: Role::User,
    };
    EmailRepository::verify(
        fakes.store.as_ref(),
        &caller,
        &Email::new("root@example.com").unwrap(),
        fakes.clock.now(),
    )
    .await
    .unwrap();
    let mfa = auth.mfa().unwrap();
    let setup = mfa.begin(&root).await.unwrap();
    let secret = decode(&setup.secret);
    let sent = fakes.mailer.sent().len();
    *racing.lock_on_clear.lock().unwrap() = true;
    let answer = mfa
        .confirm(&root, &code(&fakes, &secret), &client(), None)
        .await;
    assert!(
        matches!(answer, Err(AuthError::MfaLocked { .. })),
        "{answer:?}"
    );
    assert!(
        MfaRepository::factors(fakes.store.as_ref(), root.user_id)
            .await
            .unwrap()
            .totp,
        "stored"
    );
    assert!(
        auth.verify(other.token.expose()).await.is_err(),
        "the other session ended"
    );
    assert_eq!(fakes.mailer.sent().len(), sent + 1, "the notice went out");
}

/// The same lock while a manager enrolls the first authenticator during a sign-in: the
/// authenticator is stored, the notice goes out, and no session is issued.
#[tokio::test]
async fn a_lock_during_an_enrollment_at_sign_in_still_sends_the_notice() {
    let (fakes, auth, opaque, admin, racing) = setup().await;
    let root = register(&opaque, "root", PASSWORD).await.unwrap();
    let root = auth.verify(root.token.expose()).await.unwrap();
    let invited = admin
        .invite(&root, Invitee::new("mgr", "mgr", Role::Manager).unwrap())
        .await
        .unwrap();
    enroll(&opaque, invited.token.expose(), PASSWORD)
        .await
        .unwrap();
    let mgr = invited.user.id;
    let caller = Caller {
        user_id: mgr,
        session_id: None,
        role: Role::User,
    };
    EmailRepository::verify(
        fakes.store.as_ref(),
        &caller,
        &Email::new("mgr@example.com").unwrap(),
        fakes.clock.now(),
    )
    .await
    .unwrap();
    let outcome = sign_in(&opaque, "mgr", PASSWORD, &client()).await.unwrap();
    let SignIn::EnrollmentRequired(step) = outcome else {
        panic!("{outcome:?}")
    };
    let mfa = auth.mfa().unwrap();
    let setup = mfa
        .enroll(step.challenge.expose(), &client())
        .await
        .unwrap();
    let secret = decode(&setup.secret);
    let sent = fakes.mailer.sent().len();
    *racing.lock_on_clear.lock().unwrap() = true;
    let answer = mfa
        .finish(
            step.challenge.expose(),
            &code(&fakes, &secret),
            &client(),
            None,
        )
        .await;
    assert!(
        matches!(answer, Err(AuthError::MfaLocked { .. })),
        "{answer:?}"
    );
    assert!(
        MfaRepository::factors(fakes.store.as_ref(), mgr)
            .await
            .unwrap()
            .totp,
        "stored"
    );
    assert_eq!(fakes.mailer.sent().len(), sent + 1, "the notice went out");
    assert!(
        SessionRepository::list(fakes.store.as_ref(), mgr)
            .await
            .unwrap()
            .is_empty(),
        "no session"
    );
}

/// A failure right after the authenticator was stored: the other sessions have ended with it, and
/// the notice goes out all the same.
#[tokio::test]
async fn a_failure_after_the_confirmation_still_sends_the_notice() {
    let (fakes, auth, opaque, _admin, racing) = setup().await;
    register(&opaque, "root", PASSWORD).await.unwrap();
    let other = login(&opaque, "root", PASSWORD, &client()).await.unwrap();
    let own = login(&opaque, "root", PASSWORD, &client()).await.unwrap();
    let root = auth.verify(own.token.expose()).await.unwrap();
    auth.session_service().unwrap().vouch(&root).await.unwrap();
    EmailRepository::verify(
        fakes.store.as_ref(),
        &root.caller(Role::User),
        &Email::new("root@example.com").unwrap(),
        fakes.clock.now(),
    )
    .await
    .unwrap();
    let mfa = auth.mfa().unwrap();
    let setup = mfa.begin(&root).await.unwrap();
    let secret = decode(&setup.secret);
    let sent = fakes.mailer.sent().len();
    *racing.fail_on_clear.lock().unwrap() = true;
    let answer = mfa
        .confirm(&root, &code(&fakes, &secret), &client(), None)
        .await;
    assert!(
        matches!(answer, Err(AuthError::Internal { .. })),
        "{answer:?}"
    );
    assert!(
        auth.verify(other.token.expose()).await.is_err(),
        "the other session ended"
    );
    assert_eq!(fakes.mailer.sent().len(), sent + 1, "the notice went out");
}

/// The next read of the factors is followed by `person` confirming an authenticator.
async fn confirm_next(fakes: &Fakes, auth: &Arc<AuthService>, racing: &Racing, person: &Principal) {
    let setup = auth.mfa().unwrap().begin(person).await.unwrap();
    let code = code(fakes, &decode(&setup.secret));
    let (auth, person) = (auth.clone(), person.clone());
    *racing.on_factors.lock().unwrap() = Some(Box::new(move || {
        let (auth, person, code) = (auth.clone(), person.clone(), code.clone());
        Box::pin(async move {
            let mfa = auth.mfa().unwrap();
            mfa.confirm(&person, &code, &client(), None).await.unwrap();
        })
    }));
}

/// A password sign-in that found no second factor, while the first one is confirmed before its
/// session is stored: the person's own session is the only one left.
#[tokio::test]
async fn a_password_sign_in_during_an_enrollment_gets_no_session() {
    let (fakes, auth, opaque, _admin, racing) = setup().await;
    let own = register(&opaque, "root", PASSWORD).await.unwrap();
    let root = auth.verify(own.token.expose()).await.unwrap();
    auth.session_service().unwrap().vouch(&root).await.unwrap();
    confirm_next(&fakes, &auth, &racing, &root).await;
    let raced = sign_in(&opaque, "root", PASSWORD, &client()).await;
    assert!(
        racing.on_factors.lock().unwrap().is_none(),
        "the enrollment landed"
    );
    assert!(
        matches!(raced, Err(AuthError::InvalidCredentials)),
        "{raced:?}"
    );
    let left = fakes.store.all_sessions();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, own.session.id);
    let next = sign_in(&opaque, "root", PASSWORD, &client()).await.unwrap();
    assert!(matches!(next, SignIn::MfaRequired(_)), "{next:?}");
}

/// The same for a sign-in with a mailed code.
#[tokio::test]
async fn an_email_sign_in_during_an_enrollment_gets_no_session() {
    let (fakes, auth, _opaque, _admin, racing) = setup().await;
    let email = auth.email().unwrap().clone();
    let mailed = async || {
        let request = start_mail(&email, "jane@example.com").await;
        let mail = fakes.mailer.last("jane@example.com").unwrap();
        (mail.code()[..9].to_owned(), request)
    };
    let (code, request) = mailed().await;
    let own = by_code(&email, "jane@example.com", &code, &request, &client())
        .await
        .unwrap();
    let jane = auth.verify(own.token.expose()).await.unwrap();
    auth.session_service().unwrap().vouch(&jane).await.unwrap();
    let (code, request) = mailed().await;
    confirm_next(&fakes, &auth, &racing, &jane).await;
    let raced = email
        .redeem_code("jane@example.com", &code, &request, &client())
        .await;
    assert!(
        racing.on_factors.lock().unwrap().is_none(),
        "the enrollment landed"
    );
    assert!(matches!(raced, Err(AuthError::InvalidCode)), "{raced:?}");
    let left = fakes.store.all_sessions();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, own.session.id);
}
