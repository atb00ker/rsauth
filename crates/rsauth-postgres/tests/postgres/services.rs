//! Core's services on the Postgres repositories (with the in-memory OPAQUE server, tokens, and
//! clock from core's `testing` feature): the adapters must uphold the rules the services rely on.

use rsauth_core::testing::SERVER;
use std::sync::Arc;

use jiff::SignedDuration;
use rsauth_core::testing::{FakeMailer, FakeOpaque, Fakes};
use rsauth_core::{
    AdminService, AuthConfig, AuthError, AuthResult, AuthService, ClientInfo, Email, Invitee,
    OpaqueServer, OpaqueService, Ports, Purpose, Role, SignIn, SignedIn, SignupConfig, SignupInput,
    Signups, UserChanges,
};
use rsauth_postgres::{
    SqlxOpaqueRepository, SqlxSessionRepository, SqlxSignupRepository, SqlxUserRepository,
};
use sqlx::PgPool;

const SETUP_TOKEN: &str = "a-long-enough-setup-token";
const PASSWORD: &str = "correct horse battery staple";

/// The fake OPAQUE server under the one suite the schema accepts.
struct Suited(Arc<FakeOpaque>);

impl OpaqueServer for Suited {
    fn suite(&self) -> &'static str {
        "opaque-v1"
    }

    fn public_key(&self, setup: &[u8]) -> AuthResult<Vec<u8>> {
        self.0.public_key(setup)
    }

    fn register(
        &self,
        setup: &[u8],
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>> {
        self.0.register(setup, request, identifier)
    }

    fn record(&self, upload: &[u8]) -> Option<Vec<u8>> {
        self.0.record(upload)
    }

    fn start(
        &self,
        setup: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        self.0.start(setup, record, request, identifier)
    }

    fn finish(&self, state: &[u8], finalization: &[u8]) -> Option<Vec<u8>> {
        self.0.finish(state, finalization)
    }
}

fn ports(pool: &PgPool, fakes: &Fakes) -> Ports {
    crate::support::with_vaults(
        Ports::new(
            Arc::new(SqlxUserRepository::new(
                pool.clone(),
                crate::support::names(),
            )),
            Arc::new(SqlxSessionRepository::new(
                pool.clone(),
                crate::support::names(),
            )),
            fakes.tokens.clone(),
            fakes.clock.clone(),
        ),
        pool,
    )
    .opaque_records(Arc::new(SqlxOpaqueRepository::new(
        pool.clone(),
        crate::support::names(),
    )))
    .opaque(Arc::new(Suited(fakes.opaque.clone())))
}

/// The fake's setup under the suite `Suited` claims: a setup names its suite, and the server
/// refuses one of another suite.
fn setup() -> String {
    let (_, encoded) = Fakes::SETUP.split_once(':').expect("named");
    format!("opaque-v1:{encoded}")
}

async fn services(pool: &PgPool, fakes: &Fakes) -> (AuthService, AdminService) {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP_TOKEN)
        .opaque_setup(setup())
        .lockout_threshold(3)
        .build()
        .expect("valid config");
    let ports = ports(pool, fakes);
    let auth = AuthService::new(ports.clone(), config)
        .await
        .expect("auth service");
    let admin = AdminService::new(ports, auth.config());
    (auth, admin)
}

fn client() -> ClientInfo {
    ClientInfo::new(
        Some("198.51.100.4".parse().expect("valid address")),
        "example-agent/1.0",
    )
}

fn opaque(auth: &AuthService) -> &OpaqueService {
    auth.opaque().expect("password sign-in")
}

/// Registers `username` with the setup token, in two round trips.
async fn register(auth: &AuthService, username: &str) -> SignedIn {
    let opaque = opaque(auth);
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await
        .expect("started");
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP_TOKEN),
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect("registered")
}

/// Signs in with `password`, in two round trips.
async fn login(auth: &AuthService, username: &str, password: &str) -> AuthResult<SignedIn> {
    let opaque = opaque(auth);
    let step = opaque
        .login_start(username, &FakeOpaque::request(), &client())
        .await?;
    let signed = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            &FakeOpaque::proof(SERVER, password),
            &client(),
        )
        .await?;
    match signed.outcome {
        SignIn::Session(signed) => Ok(*signed),
        _ => panic!("a second step is due"),
    }
}

/// An account `actor` invites, which then enrolls [`PASSWORD`].
async fn create(
    auth: &AuthService,
    admin: &AdminService,
    actor: &rsauth_core::Principal,
    username: &str,
) -> rsauth_core::User {
    let invitee = Invitee::new(username, username, Role::User).expect("valid invitee");
    let enrollment = admin.invite(actor, invitee).await.expect("invited");
    let opaque = opaque(auth);
    let step = opaque
        .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
        .await
        .expect("started");
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect("enrolled");
    enrollment.user
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn sets_up_signs_in_verifies_and_slides_sessions(pool: PgPool) {
    let fakes = Fakes::new();
    let (auth, _) = services(&pool, &fakes).await;
    assert!(auth.setup_status().await.expect("status").needs_setup);

    let first = register(&auth, "Alice").await;
    assert_eq!(first.user.role, Role::Administrator);
    assert!(!auth.setup_status().await.expect("status").needs_setup);

    let second = login(&auth, "alice", PASSWORD).await.expect("signed in");
    let principal = auth.verify(second.token.expose()).await.expect("verified");
    assert_eq!(
        (principal.user_id, principal.role),
        (first.user.id, Role::Administrator)
    );
    let sessions = auth.session_service().expect("session sign-in");
    assert_eq!(sessions.list(&principal).await.expect("listed").len(), 2);

    // Used again after the touch interval: the session slides forward in the database.
    fakes.clock.advance(SignedDuration::from_hours(2));
    auth.verify(second.token.expose()).await.expect("verified");
    let slid = sessions
        .list(&principal)
        .await
        .expect("listed")
        .into_iter()
        .find(|session| Some(session.id) == principal.session_id)
        .expect("current session");
    assert_eq!(
        slid.last_used_at,
        second.session.created_at + SignedDuration::from_hours(2)
    );
    assert!(slid.expires_at > second.session.expires_at);

    assert_eq!(
        sessions.revoke_others(&principal).await.expect("revoked"),
        1
    );
    let revoked = auth
        .verify(first.token.expose())
        .await
        .expect_err("revoked");
    assert!(matches!(revoked, AuthError::Unauthorized));
    sessions.logout(&principal).await.expect("signed out");
    let signed_out = auth
        .verify(second.token.expose())
        .await
        .expect_err("signed out");
    assert!(matches!(signed_out, AuthError::Unauthorized));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn locks_accounts_in_the_database_until_unlocked(pool: PgPool) {
    let fakes = Fakes::new();
    let (auth, admin) = services(&pool, &fakes).await;
    let signed_in = register(&auth, "admin").await;
    let actor = auth
        .verify(signed_in.token.expose())
        .await
        .expect("verified");
    let bob = create(&auth, &admin, &actor, "bob").await;

    for _ in 0..2 {
        let error = login(&auth, "bob", "wrong password")
            .await
            .expect_err("wrong password");
        assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    }
    let locked = login(&auth, "bob", "wrong password")
        .await
        .expect_err("third failure locks");
    assert!(
        matches!(locked, AuthError::AccountLocked { .. }),
        "{locked:?}"
    );
    let starts = fakes.opaque.starts();
    let refused = login(&auth, "bob", PASSWORD)
        .await
        .expect_err("locked even with the right password");
    assert!(matches!(refused, AuthError::AccountLocked { .. }));
    assert_eq!(fakes.opaque.starts(), starts, "no exchange while locked");

    admin.unlock(&actor, bob.id).await.expect("unlocked");
    let signed_in = login(&auth, "bob", PASSWORD)
        .await
        .expect("signed in after the unlock");

    // An administrator's change revokes the user's sessions; the guard keeps the last admin.
    let changes = UserChanges::new().role(Role::Manager);
    admin
        .update(&actor, bob.id, changes)
        .await
        .expect("changed");
    let revoked = auth
        .verify(signed_in.token.expose())
        .await
        .expect_err("revoked");
    assert!(matches!(revoked, AuthError::Unauthorized));
    let demote = UserChanges::new().role(Role::User);
    let error = admin
        .update(&actor, actor.user_id, demote)
        .await
        .expect_err("last administrator");
    assert!(matches!(error, AuthError::LastAdministrator));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn unknown_usernames_lock_like_accounts_across_instances(pool: PgPool) {
    let fakes = Fakes::new();
    // Two instances on one database, as in a deployment with several servers.
    let (first, admin) = services(&pool, &fakes).await;
    let (second, _) = services(&pool, &fakes).await;
    let signed_in = register(&first, "admin").await;
    let actor = first
        .verify(signed_in.token.expose())
        .await
        .expect("verified");
    create(&first, &admin, &actor, "bob").await;

    // The threshold is three: alternate instances for every attempt.
    for attempt in 1..=4 {
        let service = if attempt % 2 == 1 { &first } else { &second };
        let real = login(service, "bob", "wrong password")
            .await
            .expect_err("wrong password");
        let missing = login(service, "nobody", "wrong password")
            .await
            .expect_err("unknown");
        let expected = if attempt < 3 {
            "INVALID_CREDENTIALS"
        } else {
            "ACCOUNT_LOCKED"
        };
        assert_eq!(
            (real.code(), missing.code()),
            (expected, expected),
            "attempt {attempt}"
        );
        assert_eq!(real.retry_after_secs(), missing.retry_after_secs());
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn device_authorization_obeys_cancellation_expiry_refusal_and_poll_interval(pool: PgPool) {
    use rsauth_core::{DevicePoll, DeviceService};
    let fakes = Fakes::new();
    let (auth, _) = services(&pool, &fakes).await;
    let signed = register(&auth, "Alice").await;
    let browser = auth.verify(signed.token.expose()).await.expect("verified");
    let sessions = auth.session_service().expect("sessions");
    let ports = ports(&pool, &fakes).devices(Arc::new(SqlxSessionRepository::new(
        pool,
        crate::support::names(),
    )));
    let id = "example";
    let devices = DeviceService::new(
        &ports,
        auth.config(),
        sessions.clone(),
        id.to_owned(),
        "/device",
    )
    .expect("device client");
    let client = client();
    let grant = devices.issue(id).await.expect("issued");
    let poll = || devices.poll(id, grant.device_code.expose(), &client);
    assert!(matches!(poll().await, Ok(DevicePoll::SlowDown)));
    fakes.clock.advance(SignedDuration::from_secs(10));
    assert!(matches!(poll().await, Ok(DevicePoll::Pending)));
    devices
        .decide(&browser, grant.user_code.expose(), false, &client)
        .await
        .expect("refused");
    assert!(
        devices
            .decide(&browser, grant.user_code.expose(), true, &client)
            .await
            .is_err()
    );
    assert!(matches!(poll().await, Ok(DevicePoll::Denied)));

    let grant = devices.issue(id).await.expect("issued");
    devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await
        .expect("approved");
    devices
        .cancel(id, grant.device_code.expose())
        .await
        .expect("canceled");
    devices
        .cancel(id, grant.device_code.expose())
        .await
        .expect("idempotent");
    assert!(matches!(
        devices.poll(id, grant.device_code.expose(), &client).await,
        Ok(DevicePoll::Expired)
    ));

    let grant = devices.issue(id).await.expect("issued");
    fakes.clock.advance(SignedDuration::from_mins(5));
    assert!(
        devices
            .decide(&browser, grant.user_code.expose(), true, &client)
            .await
            .is_err()
    );
    assert!(matches!(
        devices.poll(id, grant.device_code.expose(), &client).await,
        Ok(DevicePoll::Expired)
    ));
    assert_eq!(sessions.list(&browser).await.expect("sessions").len(), 1);
}

fn base32_decode(text: &str) -> Vec<u8> {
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
            bytes.push(u8::try_from((bits >> count) & 0xff).expect("a byte"));
        }
    }
    bytes
}

/// A sign-in with the old password that finishes beside a password change never leaves a
/// second-step challenge that still works, however the two interleave.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn no_second_step_finishes_with_a_password_changed_meanwhile(pool: PgPool) {
    use rsauth_core::{MfaConfig, SystemClock};
    let fakes = Fakes::new();
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP_TOKEN)
        .opaque_setup(setup())
        .lockout_threshold(100_000)
        .ip_failure_limit(100_000)
        .rate_limit_per_minute(100_000)
        .mfa(
            MfaConfig::builder(crate::support::ENCRYPTION_KEY)
                .build()
                .expect("mfa"),
        )
        .build()
        .expect("config");
    let mut ports = ports(&pool, &fakes)
        .mfa(Arc::new(rsauth_postgres::SqlxMfaRepository::new(
            pool.clone(),
        )))
        .mfa_crypto(fakes.tokens.clone());
    ports.clock = Arc::new(SystemClock);
    let auth = AuthService::new(ports, config).await.expect("service");
    let signed = register(&auth, "alice").await;
    let principal = auth.verify(signed.token.expose()).await.expect("principal");
    // Confirm the password in the session, then enroll an authenticator.
    let step = opaque(&auth)
        .login_start("alice", &FakeOpaque::request(), &client())
        .await
        .expect("started");
    opaque(&auth)
        .confirm_finish(
            &principal,
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &client(),
        )
        .await
        .expect("confirmed");
    let mfa = auth.mfa().expect("mfa").clone();
    let begun = mfa.begin(&principal).await.expect("begun");
    let secret = base32_decode(&begun.secret);
    let now = rsauth_core::totp::step(jiff::Timestamp::now());
    let code = |step| {
        rsauth_core::totp::format(rsauth_core::totp::code(
            fakes.tokens.as_ref(),
            &secret,
            step,
        ))
    };
    mfa.confirm(&principal, &code(now), &client())
        .await
        .expect("enrolled");
    let principal = auth.verify(signed.token.expose()).await.expect("principal");
    // The next step's code is allowed by the skew.
    let codes = mfa
        .generate(&principal, code(now + 1).as_str(), &client())
        .await
        .expect("codes");

    let mut old = PASSWORD.to_owned();
    let mut challenges = 0;
    for round in 0..100 {
        let new = format!("password number {round} is new");
        let login = opaque(&auth)
            .login_start("alice", &FakeOpaque::request(), &client())
            .await
            .expect("started");
        let change = opaque(&auth)
            .change_start(
                &principal,
                &FakeOpaque::request(),
                &FakeOpaque::request(),
                &client(),
            )
            .await
            .expect("change started");
        let (finalization, proof) = (
            FakeOpaque::finalization(&old),
            FakeOpaque::proof(SERVER, &old),
        );
        let attacker_client = client();
        let attacker = async {
            opaque(&auth)
                .login_finish(
                    login.token.expose(),
                    &finalization,
                    &proof,
                    &attacker_client,
                )
                .await
        };
        let upload = FakeOpaque::upload(&new);
        let owner_client = client();
        let owner = async {
            tokio::time::sleep(std::time::Duration::from_micros(round % 40 * 250)).await;
            opaque(&auth)
                .change_finish(
                    &principal,
                    change.token.expose(),
                    &finalization,
                    &proof,
                    &upload,
                    &owner_client,
                )
                .await
        };
        let (raced, changed) = tokio::join!(attacker, owner);
        changed.expect("changed");
        old = new;
        if let Ok(signed) = raced
            && let SignIn::MfaRequired(step) = signed.outcome
        {
            challenges += 1;
            let finished = mfa
                .verify(step.challenge.expose(), codes[0].as_str(), &client())
                .await;
            assert!(
                matches!(finished, Err(AuthError::InvalidCode)),
                "round {round}: {finished:?}"
            );
        }
    }
    assert!(challenges > 0, "some sign-ins reached the second step");
}

/// A browser session that outlived a password change cannot approve a device that the exchange
/// would then refuse, and an approval whose sign-in grew too old ends with `expired_token`.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn device_approval_answers_what_the_exchange_will_do(pool: PgPool) {
    use rsauth_core::{DevicePoll, DeviceService};
    let fakes = Fakes::new();
    let (auth, _) = services(&pool, &fakes).await;
    let signed = register(&auth, "alice").await;
    let browser = auth.verify(signed.token.expose()).await.expect("verified");
    let sessions = auth.session_service().expect("sessions");
    let ports = ports(&pool, &fakes).devices(Arc::new(SqlxSessionRepository::new(
        pool.clone(),
        crate::support::names(),
    )));
    let id = "example";
    let devices = DeviceService::new(
        &ports,
        auth.config(),
        sessions.clone(),
        id.to_owned(),
        "/device",
    )
    .expect("device client");
    let client = client();

    let new = "a new and long enough password";
    let change = opaque(&auth)
        .change_start(
            &browser,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client,
        )
        .await
        .expect("change started");
    opaque(&auth)
        .change_finish(
            &browser,
            change.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &FakeOpaque::upload(new),
            &client,
        )
        .await
        .expect("changed");
    let browser = auth.verify(signed.token.expose()).await.expect("kept");
    let grant = devices.issue(id).await.expect("issued");
    let refused = devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await;
    assert!(
        matches!(refused, Err(AuthError::ReauthRequired)),
        "{refused:?}"
    );
    fakes.clock.advance(SignedDuration::from_secs(1));
    let again = login(&auth, "alice", new).await.expect("signed in again");
    let browser = auth.verify(again.token.expose()).await.expect("verified");
    devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await
        .expect("approved");
    fakes.clock.advance(SignedDuration::from_secs(10));
    assert!(matches!(
        devices.poll(id, grant.device_code.expose(), &client).await,
        Ok(DevicePoll::Approved(_))
    ));

    fakes
        .clock
        .advance(auth.config().recent_sign_in() - SignedDuration::from_mins(1));
    let grant = devices.issue(id).await.expect("issued");
    devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await
        .expect("approved while recent");
    fakes.clock.advance(SignedDuration::from_mins(2));
    assert!(matches!(
        devices.poll(id, grant.device_code.expose(), &client).await,
        Ok(DevicePoll::Expired)
    ));
}

/// Approving needs a recent sign-in and the second factor that the role demands, and both the
/// service and the exchange check the account again before the device gets its session.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn device_approval_and_exchange_check_the_browser_session(pool: PgPool) {
    use rsauth_core::{
        Caller, Clock, DeviceClient, DevicePoll, DeviceRepository, DeviceService, MfaConfig,
        TokenIssuer,
    };
    let fakes = Fakes::new();
    let (auth, _) = services(&pool, &fakes).await;
    let signed = register(&auth, "alice").await;
    let sessions = auth.session_service().expect("sessions");
    let repo = Arc::new(SqlxSessionRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    let ports = ports(&pool, &fakes).devices(repo.clone());
    let id = "example";
    let devices = DeviceService::new(
        &ports,
        auth.config(),
        sessions.clone(),
        id.to_owned(),
        "/device",
    )
    .expect("device client");
    let client = client();

    // A sign-in older than the recent window cannot approve.
    fakes
        .clock
        .advance(auth.config().recent_sign_in() + SignedDuration::from_secs(1));
    let browser = auth.verify(signed.token.expose()).await.expect("verified");
    let grant = devices.issue(id).await.expect("issued");
    let old = devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await;
    assert!(matches!(old, Err(AuthError::ReauthRequired)), "{old:?}");

    // A role that must use a second factor cannot approve before it enrolls one.
    let strict = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP_TOKEN)
        .opaque_setup(setup())
        .mfa(
            MfaConfig::builder(crate::support::ENCRYPTION_KEY)
                .required_roles(vec![Role::Administrator])
                .build()
                .expect("mfa"),
        )
        .build()
        .expect("config");
    let mfa_ports = ports
        .clone()
        .mfa(Arc::new(rsauth_postgres::SqlxMfaRepository::new(
            pool.clone(),
        )))
        .mfa_crypto(fakes.tokens.clone());
    let strict_auth = AuthService::new(mfa_ports.clone(), strict)
        .await
        .expect("service");
    let strict_devices = DeviceService::new(
        &mfa_ports,
        strict_auth.config(),
        strict_auth.session_service().expect("sessions").clone(),
        id.to_owned(),
        "/device",
    )
    .expect("device client");
    let fresh = login(&auth, "alice", PASSWORD).await.expect("signed in");
    let browser = strict_auth
        .verify(fresh.token.expose())
        .await
        .expect("verified");
    let unenrolled = strict_devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await;
    assert!(
        matches!(unenrolled, Err(AuthError::MfaEnrollmentRequired)),
        "{unenrolled:?}"
    );

    // Access that ends after the approval stops the exchange, in the service and in storage.
    let browser = auth.verify(fresh.token.expose()).await.expect("verified");
    devices
        .decide(&browser, grant.user_code.expose(), true, &client)
        .await
        .expect("approved");
    fakes.clock.advance(SignedDuration::from_secs(10));
    sqlx::query("UPDATE auth.users SET access_ended_at = $2 WHERE id = $1")
        .bind(browser.user_id.as_uuid())
        .bind(jiff_sqlx::Timestamp::from(fakes.clock.now()))
        .execute(&pool)
        .await
        .expect("access ended");
    assert!(matches!(
        devices.poll(id, grant.device_code.expose(), &client).await,
        Ok(DevicePoll::Denied)
    ));
    let caller = Caller {
        user_id: browser.user_id,
        session_id: browser.session_id,
        role: browser.role,
    };
    let device = DeviceClient::new(SERVER, id.to_owned(), "/device").expect("client");
    let exchanged = repo
        .exchange(
            &device,
            fakes.tokens.hash(grant.device_code.expose()),
            &caller,
            &crate::support::session(browser.user_id, 9),
            fakes.clock.now(),
        )
        .await
        .expect("checked");
    assert!(!exchanged, "storage refuses the exchange on its own");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_failed_approval_keeps_the_request_and_its_link(pool: PgPool) {
    const ADMIN_MAIL: &str = "admin@example.com";
    let fakes = Fakes::new();
    let signup = SignupConfig::builder("https://app.example/admin/signup")
        .notify(vec![Email::new(ADMIN_MAIL).expect("valid")])
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP_TOKEN)
        .opaque_setup(setup())
        .registration(Signups::Pending)
        .signup(signup)
        .build()
        .expect("valid config");
    let ports = ports(&pool, &fakes)
        .signups(Arc::new(SqlxSignupRepository::new(pool.clone())))
        .mailer(fakes.mailer.clone());
    let auth = AuthService::new(ports, config).await.expect("starts");
    let root = register(&auth, "root").await;
    let root = auth.verify(root.token.expose()).await.expect("session");
    let jane = register(&auth, "jane").await;
    let jane = auth.identify(jane.token.expose()).await.expect("session");
    let service = auth.signup().expect("signup on");
    let input = SignupInput {
        email: Some("jane@example.com".to_owned()),
        note: None,
    };
    let notice = service.request(&jane, input, &client()).await;
    notice.expect("requested").send().await;
    let mail = fakes.mailer.last(ADMIN_MAIL).expect("mailed");
    let approve = FakeMailer::token(&mail).expect("link");

    sqlx::raw_sql(
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'refused'; END $$; \
         CREATE TRIGGER refuse BEFORE UPDATE ON auth.users \
         FOR EACH ROW WHEN (OLD.pending_since IS NOT NULL) EXECUTE FUNCTION refuse()",
    )
    .execute(&pool)
    .await
    .expect("trigger");
    let error = service
        .decide(&approve, Some(&root))
        .await
        .expect_err("the change of the account fails");
    assert!(matches!(error, AuthError::Internal { .. }), "{error:?}");
    sqlx::raw_sql("DROP TRIGGER refuse ON auth.users")
        .execute(&pool)
        .await
        .expect("dropped");

    let decided = service.decide(&approve, Some(&root)).await.expect("again");
    assert!(!decided.user.is_pending());
    decided.notice.send().await;
    let told = fakes.mailer.last("jane@example.com").expect("told");
    assert_eq!(told.purpose(), Purpose::Approved);
    let error = service.decide(&approve, Some(&root)).await;
    assert!(matches!(error, Err(AuthError::InvalidCode)), "spent");
}
