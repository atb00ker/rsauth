//! `AuthService` rules: only the enabled sign-in methods are built, each bearer token reaches
//! only the method that issues its kind, and the code of a method that is off never runs (its
//! ports are sealed here: any call to them fails the test).

use crate::services::fixture::{by_code, start_mail};
use crate::testing::SERVER;
use crate::testing::bind;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use crate::config::{AuthConfig, EmailConfig, MicrosoftConfig, OidcConfig, Signups};
use crate::entities::{
    AcceptedWays, Caller, Challenge, Ended, Guess, Identity, IdentityKey, NewRecord, NewUser,
    OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState, Principal, Purpose, RegisterPolicy,
    Session, User, UserPatch,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, EmailRepository, IdentityRepository, IdentityVerifier, KeyedHasher, Mail, Mailer,
    OpaqueRepository, OpaqueServer, Ports, ReplayRepository, SessionRepository, UserRepository,
};
use crate::services::fixture::{Harness, PASSWORD, SETUP, client, register};
use crate::services::{AdminService, AuthService, Invitee, SignedIn, UserChanges};
use crate::testing::{FAKE_ISSUER, FAKE_TENANT, FakeVerifier, Fakes};
use crate::values::{AuthMethod, DisplayName, Email, Role, SessionId, TokenHash, UserId, Username};

const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

/// Ports of a sign-in method that must stay untouched: every call panics.
struct Sealed(&'static str);

impl Sealed {
    fn touched(&self) -> ! {
        panic!(
            "the {} port of a disabled sign-in method was called",
            self.0
        )
    }
}

impl OpaqueServer for Sealed {
    fn suite(&self) -> &'static str {
        self.touched()
    }

    fn public_key(&self, _setup: &[u8]) -> AuthResult<Vec<u8>> {
        self.touched()
    }

    fn register(
        &self,
        _setup: &[u8],
        _request: &[u8],
        _identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>> {
        self.touched()
    }

    fn record(&self, _upload: &[u8]) -> Option<Vec<u8>> {
        self.touched()
    }

    fn start(
        &self,
        _setup: &[u8],
        _record: Option<&[u8]>,
        _request: &[u8],
        _identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        self.touched()
    }

    fn finish(&self, _state: &[u8], _finalization: &[u8]) -> Option<Vec<u8>> {
        self.touched()
    }
}

#[async_trait]
impl OpaqueRepository for Sealed {
    async fn device(&self, _: &TokenHash) -> AuthResult<Option<(UserId, Vec<u8>)>> {
        self.touched()
    }
    async fn remember(&self, _: UserId, _: &TokenHash, _: &[u8], _: Timestamp) -> AuthResult<()> {
        self.touched()
    }

    async fn find(&self, _username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        self.touched()
    }

    async fn identifier(
        &self,
        _user: UserId,
        _suite: &str,
        _keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>> {
        self.touched()
    }

    async fn count(&self, _suite: &str, _server_key: &str) -> AuthResult<u64> {
        self.touched()
    }

    async fn rekey(
        &self,
        _caller: &Caller,
        _from: &str,
        _proved: &[u8],
        _record: NewRecord,
    ) -> AuthResult<bool> {
        self.touched()
    }

    async fn outdated(&self, _session: SessionId) -> AuthResult<bool> {
        self.touched()
    }

    async fn sign_up(
        &self,
        _user: NewUser,
        _record: NewRecord,
        _policy: RegisterPolicy,
    ) -> AuthResult<User> {
        self.touched()
    }

    async fn save(
        &self,
        _caller: &Caller,
        _proved: &[u8],
        _record: NewRecord,
        _device: Option<&TokenHash>,
    ) -> AuthResult<Option<Ended>> {
        self.touched()
    }

    async fn invite(
        &self,
        _caller: &Caller,
        _user: NewUser,
        _enrollment: &OpaqueEnrollment,
    ) -> AuthResult<User> {
        self.touched()
    }

    async fn reset(&self, _caller: &Caller, _enrollment: &OpaqueEnrollment) -> AuthResult<Ended> {
        self.touched()
    }

    async fn offer(&self, _enrollment: &OpaqueEnrollment, _email: &Email) -> AuthResult<Ended> {
        self.touched()
    }

    async fn enrollment(
        &self,
        _hash: &TokenHash,
        _at: Timestamp,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        self.touched()
    }

    async fn enroll(
        &self,
        _user: UserId,
        _hash: &TokenHash,
        _record: NewRecord,
    ) -> AuthResult<Option<Ended>> {
        self.touched()
    }

    async fn start(&self, _state: &OpaqueState) -> AuthResult<()> {
        self.touched()
    }

    async fn take(
        &self,
        _hash: &TokenHash,
        _purpose: OpaquePurpose,
        _at: Timestamp,
    ) -> AuthResult<Option<OpaqueState>> {
        self.touched()
    }

    async fn purge(&self, _before: Timestamp) -> AuthResult<u64> {
        self.touched()
    }
}

#[async_trait]
impl IdentityVerifier for Sealed {
    async fn verify(&self, _token: &str, _now: Timestamp) -> AuthResult<Identity> {
        self.touched()
    }
}

#[async_trait]
impl IdentityRepository for Sealed {
    async fn find(&self, _key: &IdentityKey) -> AuthResult<Option<User>> {
        self.touched()
    }

    async fn link(
        &self,
        _key: &IdentityKey,
        _user: NewUser,
        _pending: bool,
    ) -> AuthResult<(User, bool)> {
        self.touched()
    }

    async fn claim(&self, _user: UserId, _at: Timestamp) -> AuthResult<User> {
        self.touched()
    }
}

#[async_trait]
impl SessionRepository for Sealed {
    async fn insert(&self, _session: &Session) -> AuthResult<()> {
        self.touched()
    }

    async fn find(&self, _hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        self.touched()
    }

    async fn touch(
        &self,
        _id: SessionId,
        _last_used_at: Timestamp,
        _expires_at: Timestamp,
    ) -> AuthResult<()> {
        self.touched()
    }

    async fn list(&self, _user: UserId) -> AuthResult<Vec<Session>> {
        self.touched()
    }

    async fn delete(&self, _user: UserId, _id: SessionId) -> AuthResult<bool> {
        self.touched()
    }

    async fn delete_all(&self, _user: UserId, _except: Option<SessionId>) -> AuthResult<u64> {
        self.touched()
    }

    async fn purge_expired(&self, _before: Timestamp) -> AuthResult<u64> {
        self.touched()
    }

    async fn prove(&self, _user: UserId, _session: SessionId, _at: Timestamp) -> AuthResult<bool> {
        self.touched()
    }

    async fn proven(&self, _session: SessionId, _since: Timestamp) -> AuthResult<bool> {
        self.touched()
    }
}

#[async_trait]
impl EmailRepository for Sealed {
    async fn issue(
        &self,
        _challenge: &Challenge,
        _since: Timestamp,
        _limit: u32,
    ) -> AuthResult<bool> {
        self.touched()
    }

    async fn redeem(
        &self,
        _guess: &Guess,
        _at: Timestamp,
        _max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        self.touched()
    }

    async fn redeem_link(
        &self,
        _purpose: Purpose,
        _token_hashes: &[TokenHash],
        _at: Timestamp,
    ) -> AuthResult<Option<Challenge>> {
        self.touched()
    }

    async fn enroll(
        &self,
        _user: NewUser,
        _email: &Email,
        _pending: bool,
    ) -> AuthResult<(User, bool)> {
        self.touched()
    }

    async fn verify(
        &self,
        _caller: &Caller,
        _email: &Email,
        _at: Timestamp,
    ) -> AuthResult<(User, Option<Email>)> {
        self.touched()
    }

    async fn remove(
        &self,
        _caller: &Caller,
        _at: Timestamp,
        _accepted: &AcceptedWays,
    ) -> AuthResult<(User, Option<Email>)> {
        self.touched()
    }

    async fn promote(&self, _user: UserId, _at: Timestamp) -> AuthResult<User> {
        self.touched()
    }

    async fn purge(&self, _before: Timestamp) -> AuthResult<u64> {
        self.touched()
    }
}

#[async_trait]
impl Mailer for Sealed {
    async fn send(&self, _mail: &Mail) -> AuthResult<()> {
        self.touched()
    }
}

impl KeyedHasher for Sealed {
    fn hash(&self, _key: &[u8], _message: &str) -> TokenHash {
        self.touched()
    }

    fn stretch(&self, _password: &[u8], _salt: &[u8], _rounds: u32) -> [u8; 32] {
        self.touched()
    }
}

#[async_trait]
impl ReplayRepository for Sealed {
    async fn take(
        &self,
        _hash: &TokenHash,
        _until: Timestamp,
        _now: Timestamp,
    ) -> AuthResult<bool> {
        self.touched()
    }

    async fn release(&self, _hash: &TokenHash) -> AuthResult<()> {
        self.touched()
    }

    async fn purge(&self, _before: Timestamp) -> AuthResult<u64> {
        self.touched()
    }
}

fn microsoft() -> MicrosoftConfig {
    MicrosoftConfig::builder(FAKE_TENANT, CLIENT)
        .build()
        .expect("valid")
}

fn oidc() -> OidcConfig {
    OidcConfig::builder(FAKE_ISSUER, "my-app")
        .build()
        .expect("valid")
}

const NONCE: &str = "nonce-for-tests";

fn email() -> EmailConfig {
    EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .captcha(false)
        .new_accounts(Signups::Open)
        .build()
        .expect("valid")
}

fn config(methods: &[AuthMethod]) -> AuthConfig {
    AuthConfig::builder()
        .public_url(SERVER)
        .methods(methods.to_vec())
        .microsoft(microsoft())
        .oidc(oidc())
        .email(email())
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid config")
}

/// Fakes for Microsoft sign-in; the password and session ports (OPAQUE, sessions) and the
/// OpenID Connect verifier are sealed.
fn microsoft_only(fakes: &Fakes) -> Ports {
    Ports {
        sessions: Arc::new(Sealed("session")),
        ..fakes.ports()
    }
    .opaque(Arc::new(Sealed("OPAQUE server")))
    .opaque_records(Arc::new(Sealed("OPAQUE storage")))
    .oidc(Arc::new(Sealed("OpenID Connect verifier")))
    .google(Arc::new(Sealed("Google verifier")))
    .apple(Arc::new(Sealed("Apple verifier")))
    .okta(Arc::new(Sealed("Okta verifier")))
    .auth0(Arc::new(Sealed("Auth0 verifier")))
    .replays(Arc::new(Sealed("ID token record")))
    .emails(Arc::new(Sealed("email storage")))
    .mailer(Arc::new(Sealed("mailer")))
    .keyed(Arc::new(Sealed("email hash")))
}

/// Fakes for password sign-in; the Microsoft and OpenID Connect ports are sealed.
fn password_only(fakes: &Fakes) -> Ports {
    fakes
        .ports()
        .microsoft(Arc::new(Sealed("Microsoft verifier")))
        .oidc(Arc::new(Sealed("OpenID Connect verifier")))
        .google(Arc::new(Sealed("Google verifier")))
        .apple(Arc::new(Sealed("Apple verifier")))
        .okta(Arc::new(Sealed("Okta verifier")))
        .auth0(Arc::new(Sealed("Auth0 verifier")))
        .identities(Arc::new(Sealed("identity")))
        .replays(Arc::new(Sealed("ID token record")))
        .emails(Arc::new(Sealed("email storage")))
        .mailer(Arc::new(Sealed("mailer")))
        .keyed(Arc::new(Sealed("email hash")))
}

/// Fakes for OpenID Connect sign-in; the OPAQUE ports and the Microsoft verifier are sealed.
fn oidc_only(fakes: &Fakes) -> Ports {
    fakes
        .ports()
        .opaque(Arc::new(Sealed("OPAQUE server")))
        .google(Arc::new(Sealed("Google verifier")))
        .apple(Arc::new(Sealed("Apple verifier")))
        .okta(Arc::new(Sealed("Okta verifier")))
        .auth0(Arc::new(Sealed("Auth0 verifier")))
        .opaque_records(Arc::new(Sealed("OPAQUE storage")))
        .microsoft(Arc::new(Sealed("Microsoft verifier")))
        .emails(Arc::new(Sealed("email storage")))
        .mailer(Arc::new(Sealed("mailer")))
        .keyed(Arc::new(Sealed("email hash")))
}

/// Fakes for email sign-in; the OPAQUE ports, both verifiers, and the identity storage are
/// sealed.
fn email_only(fakes: &Fakes) -> Ports {
    fakes
        .ports()
        .opaque(Arc::new(Sealed("OPAQUE server")))
        .opaque_records(Arc::new(Sealed("OPAQUE storage")))
        .microsoft(Arc::new(Sealed("Microsoft verifier")))
        .oidc(Arc::new(Sealed("OpenID Connect verifier")))
        .google(Arc::new(Sealed("Google verifier")))
        .apple(Arc::new(Sealed("Apple verifier")))
        .okta(Arc::new(Sealed("Okta verifier")))
        .auth0(Arc::new(Sealed("Auth0 verifier")))
        .identities(Arc::new(Sealed("identity")))
        .replays(Arc::new(Sealed("ID token record")))
}

/// Signs in by email through `auth` with the mail the fake mailer kept.
async fn email_sign_in(auth: &AuthService, fakes: &Fakes, address: &str) -> SignedIn {
    let email = auth.email().expect("email").clone();
    let request = start_mail(&email, address).await;
    let mail = fakes.mailer.last(address).expect("mailed");
    by_code(&email, address, &mail.code()[..9], &request, &client())
        .await
        .expect("signed in")
}

fn alice() -> Identity {
    FakeVerifier::identity(
        "oid-alice",
        Some("alice@example.com"),
        Some("Alice Example"),
    )
}

#[tokio::test]
async fn finds_the_account_a_person_names() {
    let fakes = Fakes::new();
    let auth = AuthService::new(email_only(&fakes), config(&[AuthMethod::Email]))
        .await
        .expect("built");
    let user = email_sign_in(&auth, &fakes, "jane@example.com").await.user;
    let username = user.username.as_str().to_uppercase();
    for handle in [username.as_str(), " Jane@Example.com "] {
        let found = auth.find_user(handle).await.expect("read");
        assert_eq!(found.map(|found| found.id), Some(user.id), "{handle}");
    }
    for handle in ["", "nobody", "not a name", "other@example.com", "jane@"] {
        assert!(
            auth.find_user(handle).await.expect("read").is_none(),
            "{handle}"
        );
    }
}

#[tokio::test]
async fn finds_no_disabled_or_pending_account() {
    let fakes = Fakes::new();
    let auth = AuthService::new(email_only(&fakes), config(&[AuthMethod::Email]))
        .await
        .expect("built");
    let user = email_sign_in(&auth, &fakes, "jane@example.com").await.user;
    let handles = [user.username.as_str(), "jane@example.com"];
    let disable = |disabled| UserPatch {
        disabled: Some(disabled),
        ..UserPatch::default()
    };
    let now = fakes.clock.now();
    for (disabled, found) in [(true, false), (false, true)] {
        fakes
            .store
            .update(None, user.id, &disable(disabled), now)
            .await
            .expect("updated");
        for handle in handles {
            let account = auth.find_user(handle).await.expect("read");
            assert_eq!(account.is_some(), found, "{handle}, disabled: {disabled}");
        }
    }

    let waiting = NewUser {
        id: UserId::generate(),
        username: Username::new("waiting").expect("valid"),
        display_name: DisplayName::new("Waiting").expect("valid"),
        role: Role::User,
        created_at: now,
    };
    let email = Email::new("waiting@example.com").expect("valid");
    EmailRepository::enroll(fakes.store.as_ref(), waiting, &email, true)
        .await
        .expect("enrolled");
    for handle in ["waiting", "waiting@example.com"] {
        let account = auth.find_user(handle).await.expect("read");
        assert!(account.is_none(), "{handle}");
    }
}

#[tokio::test]
async fn builds_only_the_enabled_methods() {
    let fakes = Fakes::new();
    let both = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Microsoft]),
    )
    .await
    .expect("starts");
    assert!(both.opaque().is_some() && both.microsoft().is_some());
    let password = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    assert!(password.opaque().is_some() && password.microsoft().is_none());
    let microsoft = AuthService::new(microsoft_only(&fakes), config(&[AuthMethod::Microsoft]))
        .await
        .expect("starts without hashing anything");
    assert!(microsoft.opaque().is_none() && microsoft.microsoft().is_some());
    assert!(microsoft.oidc().is_none() && microsoft.session_service().is_none());
    let oidc = AuthService::new(oidc_only(&fakes), config(&[AuthMethod::Oidc]))
        .await
        .expect("starts without hashing anything");
    assert!(oidc.opaque().is_none() && oidc.microsoft().is_none());
    assert!(oidc.oidc().is_some() && oidc.session_service().is_some());
    assert!(password.oidc().is_none() && password.session_service().is_some());
}

#[tokio::test]
async fn oidc_sign_in_needs_its_ports() {
    let fakes = Fakes::new();
    let ports = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .identities(fakes.store.clone());
    let error = AuthService::new(ports, config(&[AuthMethod::Oidc]))
        .await
        .expect_err("missing verifier");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.oidc.ports-missing"),
        "{error:?}"
    );
}

#[tokio::test]
async fn with_oidc_only_password_and_microsoft_code_never_runs() {
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.alice",
        FakeVerifier::openid("sub-alice", Some("alice"), None, &bind(SERVER, NONCE)),
    );
    let config = config(&[AuthMethod::Oidc]);
    let auth = AuthService::new(oidc_only(&fakes), config.clone())
        .await
        .expect("starts");
    let admin = AdminService::new(oidc_only(&fakes), &config);
    // Web tokens are refused before they are read (the sealed Microsoft verifier would panic).
    for token in ["jwt.alice", "id.alice", "a.b.c"] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let signed = auth
        .oidc()
        .expect("oidc")
        .sign_in("id.alice", NONCE, &client())
        .await
        .expect("signed in");
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Oidc);
    let root = auth
        .oidc()
        .expect("oidc")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let actor = auth.verify(signed.token.expose()).await.expect("approved");
    assert_eq!(actor.role, Role::Administrator);
    // The password operations of administration fail before any OPAQUE code runs.
    let invitee = Invitee::new("bob", "Bob", Role::User).expect("valid");
    let error = admin.invite(&actor, invitee).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let error = admin.unlock(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    // Administrative changes still revoke the account's sessions.
    admin
        .update(
            &actor,
            root.id,
            UserChanges::new().display_name(DisplayName::new("Root").expect("valid")),
        )
        .await
        .expect("renamed");
    assert!(auth.verify(signed.token.expose()).await.is_err(), "revoked");
    auth.purge().await.expect("purged");
    assert_eq!(fakes.opaque.starts(), 0);
}

#[tokio::test]
async fn email_sign_in_needs_its_ports() {
    let fakes = Fakes::new();
    let ports = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .emails(fakes.store.clone());
    let error = AuthService::new(ports, config(&[AuthMethod::Email]))
        .await
        .expect_err("missing mailer");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.email.ports-missing"),
        "{error:?}"
    );
}

#[tokio::test]
async fn with_email_only_other_methods_never_run() {
    let fakes = Fakes::new();
    let config = config(&[AuthMethod::Email]);
    let auth = AuthService::new(email_only(&fakes), config.clone())
        .await
        .expect("starts without hashing anything");
    assert!(auth.email().is_some() && auth.session_service().is_some());
    assert!(auth.opaque().is_none() && auth.microsoft().is_none() && auth.oidc().is_none());
    let admin = AdminService::new(email_only(&fakes), &config);
    for token in ["jwt.alice", "a.b.c"] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let signed = email_sign_in(&auth, &fakes, "alice@example.com").await;
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
    let root = auth
        .email()
        .expect("email")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let actor = auth.verify(signed.token.expose()).await.expect("approved");
    assert_eq!(actor.role, Role::Administrator);
    let invitee = Invitee::new("bob", "Bob", Role::User).expect("valid");
    let error = admin.invite(&actor, invitee).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let error = admin.unlock(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    auth.purge().await.expect("purged");
    assert_eq!(fakes.opaque.starts(), 0);
}

#[tokio::test]
async fn email_sessions_stop_verifying_when_email_is_off() {
    let fakes = Fakes::new();
    let both = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Email]),
    )
    .await
    .expect("starts");
    let signed = email_sign_in(&both, &fakes, "alice@example.com").await;
    assert!(both.identify(signed.token.expose()).await.is_ok());
    let password = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    assert!(password.email().is_none());
    let error = password
        .identify(signed.token.expose())
        .await
        .expect_err("off");
    assert!(matches!(error, AuthError::Unauthorized));
    password
        .purge()
        .await
        .expect("purged without email storage");
}

#[tokio::test]
async fn sessions_of_a_disabled_method_stop_verifying() {
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.alice",
        FakeVerifier::openid("sub-alice", Some("alice"), None, &bind(SERVER, NONCE)),
    );
    let both = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Oidc]),
    )
    .await
    .expect("starts");
    let password = register(both.opaque().expect("password"), "root", PASSWORD)
        .await
        .expect("registered");
    let openid = both
        .oidc()
        .expect("oidc")
        .sign_in("id.alice", NONCE, &client())
        .await
        .expect("signed in");
    assert!(both.identify(password.token.expose()).await.is_ok());
    assert!(both.identify(openid.token.expose()).await.is_ok());
    // The same database, with only one of the methods on.
    let oidc = AuthService::new(oidc_only(&fakes), config(&[AuthMethod::Oidc]))
        .await
        .expect("starts");
    assert!(oidc.identify(openid.token.expose()).await.is_ok());
    let error = oidc
        .identify(password.token.expose())
        .await
        .expect_err("off");
    assert!(matches!(error, AuthError::Unauthorized));
    let password_only = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    assert!(
        password_only
            .identify(password.token.expose())
            .await
            .is_ok()
    );
    let error = password_only
        .identify(openid.token.expose())
        .await
        .expect_err("off");
    assert!(matches!(error, AuthError::Unauthorized));
}

#[tokio::test]
async fn microsoft_sign_in_needs_its_ports() {
    let fakes = Fakes::new();
    let ports = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    );
    let error = AuthService::new(ports, config(&[AuthMethod::Microsoft]))
        .await
        .expect_err("missing ports");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.microsoft.ports-missing"),
        "{error:?}"
    );
}

#[tokio::test]
async fn with_password_only_web_tokens_are_refused_unread() {
    let fakes = Fakes::new();
    let auth = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    for token in ["jwt.alice", "a.b.c", "."] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    // Session tokens still work.
    let signed = register(auth.opaque().expect("password"), "root", PASSWORD)
        .await
        .expect("registered");
    let principal = auth.verify(signed.token.expose()).await.expect("verified");
    assert_eq!(principal.method, AuthMethod::Password);
    assert_eq!(principal.session_id, Some(signed.session.id));
}

#[tokio::test]
async fn with_microsoft_only_password_code_never_runs() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let config = config(&[AuthMethod::Microsoft]);
    let auth = AuthService::new(microsoft_only(&fakes), config.clone())
        .await
        .expect("starts");
    let admin = AdminService::new(microsoft_only(&fakes), &config);
    // Session tokens are refused before any lookup (the sealed session port would panic).
    for token in ["token-1", "anything-without-a-dot"] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let principal = auth.identify("jwt.alice").await.expect("verified");
    assert_eq!(principal.method, AuthMethod::Microsoft);
    assert_eq!(principal.session_id, None);
    // The password operations of administration fail before any OPAQUE code runs.
    let root = auth
        .microsoft()
        .expect("microsoft")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let actor = Principal::external(
        root.id,
        root.username,
        Role::Administrator,
        AuthMethod::Microsoft,
    );
    let invitee = Invitee::new("bob", "Bob", Role::User).expect("valid");
    let error = admin.invite(&actor, invitee).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let error = admin.enroll(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let error = admin.unlock(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    // Changes that belong to no method still work.
    let renamed = admin
        .update(
            &actor,
            root.id,
            UserChanges::new().display_name(DisplayName::new("Root").expect("valid")),
        )
        .await
        .expect("renamed");
    assert_eq!(renamed.display_name.as_str(), "Root");
    assert_eq!(auth.purge().await.expect("nothing to purge"), 0);
    assert_eq!(fakes.opaque.starts(), 0);
}

#[tokio::test]
async fn each_token_kind_reaches_its_own_method_when_both_are_on() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let auth = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Microsoft]),
    )
    .await
    .expect("starts");
    let signed = register(auth.opaque().expect("password"), "root", PASSWORD)
        .await
        .expect("registered");
    assert_eq!(
        auth.verify(signed.token.expose())
            .await
            .expect("session")
            .method,
        AuthMethod::Password
    );
    assert_eq!(fakes.verifier.calls(), 0);
    assert_eq!(
        auth.identify("jwt.alice").await.expect("token").method,
        AuthMethod::Microsoft
    );
    assert_eq!(fakes.verifier.calls(), 1);
    // A session token that happens to be unknown never reaches the verifier.
    assert!(auth.verify("token-404").await.is_err());
    assert_eq!(fakes.verifier.calls(), 1);
    assert!(auth.verify("").await.is_err());
}

#[tokio::test]
async fn setup_status_reports_the_methods_and_active_administrators() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let auth = AuthService::new(
        fakes.ports(),
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Microsoft])
            .microsoft(microsoft())
            .registration(Signups::Open)
            .setup_token(SETUP)
            .build()
            .expect("valid"),
    )
    .await
    .expect("starts");
    let status = auth.setup_status().await.expect("status");
    assert!(status.needs_setup);
    assert_eq!(
        status.registration,
        Signups::Off,
        "password sign-ups need password sign-in"
    );
    assert_eq!(status.methods, [AuthMethod::Microsoft]);
    // A pending account is no administrator: setup stays open.
    let principal = auth.identify("jwt.alice").await.expect("verified");
    assert!(principal.pending);
    assert!(auth.setup_status().await.expect("status").needs_setup);
    auth.microsoft()
        .expect("microsoft")
        .setup(&principal, Some(SETUP))
        .await
        .expect("claimed");
    assert!(!auth.setup_status().await.expect("status").needs_setup);
}

#[tokio::test]
async fn the_application_approves_pending_accounts() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let auth = AuthService::new(fakes.ports(), config(&[AuthMethod::Microsoft]))
        .await
        .expect("starts");
    let pending = auth.identify("jwt.alice").await.expect("verified");
    assert!(pending.pending);
    // `verify` is for callers that may use the application: pending ones fail.
    let error = auth.verify("jwt.alice").await.expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
    let user = auth.approve(pending.user_id).await.expect("approved");
    assert!(!user.is_pending());
    assert!(auth.verify("jwt.alice").await.is_ok());
    assert!(!auth.identify("jwt.alice").await.expect("verified").pending);
    // Approving again changes nothing; a missing account is not found.
    assert!(
        !auth
            .approve(pending.user_id)
            .await
            .expect("approved")
            .is_pending()
    );
    let error = auth.approve(UserId::generate()).await.expect_err("missing");
    assert_eq!(error.code(), "ENTITY_NOT_FOUND");
    let profile = auth.me(&pending).await.expect("found");
    assert_eq!(profile.username, Username::new("alice").expect("valid"));
}

/// Password vault slots (ADR-016) exist only while password sign-in is enabled: with email
/// sign-in alone the kind is refused and a stored password slot reads as stale, and the sealed
/// OPAQUE storage is never called.
#[tokio::test]
async fn password_vault_slots_need_password_sign_in() {
    use crate::entities::KeySlot;
    use crate::entities::{PublicKeyInput, SharingInput};
    use crate::ports::{Digest, VaultRepository};
    use crate::services::{NewVault, SlotInput};
    use crate::values::{Label, Salt, SlotId, SlotKind, VaultScheme, Wrap};

    let fakes = Fakes::new();
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Email])
        .email(email())
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid config");
    let auth = AuthService::new(email_only(&fakes), config)
        .await
        .expect("starts");
    let vault = auth.vault().clone();
    let signed = email_sign_in(&auth, &fakes, "alice@example.com").await;
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    auth.email()
        .expect("email")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let caller = auth.verify(signed.token.expose()).await.expect("approved");

    let encode = crate::values::base64::encode;
    let wrap = |byte: u8| format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48]));
    let recovery = SlotInput::new(
        "0195a2b4-7c1d-7e3f-8a9b-000000000002",
        "recovery_key",
        "rsauth/v1",
        "",
        wrap(2),
    );
    let password = SlotInput::new(
        "0195a2b4-7c1d-7e3f-8a9b-000000000004",
        "password",
        "rsauth/v1",
        "",
        wrap(4),
    )
    .password(encode(&[4; 32]));
    let digest = Digest::sha256(fakes.tokens.as_ref(), &[1; 32]);
    let input = |slots| {
        NewVault::new(
            "rsauth/v1",
            encode(&[1; 16]),
            encode(&digest),
            encode(&[1; 32]),
            slots,
            SharingInput::new(
                0,
                encode(&[1; 32]),
                encode(&[1; 16]),
                PublicKeyInput {
                    scheme: crate::entities::SHARING_SCHEME.into(),
                    encryption: encode(&[1; 1216]),
                    signing: encode(&[1; 32]),
                    vouch: None,
                },
                encode(&[1; 73]),
                encode(&[1; 80]),
            ),
        )
    };
    let error = vault
        .create(&caller, input(vec![recovery.clone(), password]))
        .await
        .expect_err("password sign-in is off");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "slots[1].kind"),
        "{error:?}"
    );
    vault
        .create(&caller, input(vec![recovery]))
        .await
        .expect("other kinds work");

    // A password slot stored while password sign-in was on can no longer be used.
    let mut stored = VaultRepository::find(fakes.store.as_ref(), caller.user_id)
        .await
        .expect("read")
        .expect("stored");
    let now = Timestamp::now();
    stored.slots.push(
        KeySlot::new(
            SlotId::parse("0195a2b4-7c1d-7e3f-8a9b-000000000004", "id").expect("id"),
            SlotKind::Password,
            VaultScheme::RsAuthV1,
            Label::default(),
            Some(Wrap::parse(&wrap(4), "wrap").expect("wrap")),
            now,
        )
        .password(
            Salt::parse(&encode(&[4; 32]), "salt").expect("salt"),
            vec![4; 32],
        ),
    );
    let epoch = stored.epoch;
    assert!(
        VaultRepository::save(fakes.store.as_ref(), &stored, epoch, None, None)
            .await
            .expect("saved")
    );
    let read = vault.get(&caller).await.expect("read");
    let slot = read
        .slots
        .iter()
        .find(|slot| slot.kind == SlotKind::Password)
        .expect("kept");
    assert!(slot.stale);
}

/// Sessions of 30 days, and of `max` days at most.
fn lifetimes(max: i64) -> crate::config::AuthConfigBuilder {
    AuthConfig::builder()
        .public_url(SERVER)
        .session_ttl(SignedDuration::from_hours(30 * 24))
        .session_max(SignedDuration::from_hours(max * 24))
}

#[tokio::test]
async fn an_unused_session_ends_after_its_lifetime() {
    let harness = Harness::with(lifetimes(90)).await;
    let signed = harness.register("root").await.expect("registered");
    harness
        .fakes
        .clock
        .advance(SignedDuration::from_hours(30 * 24));
    assert!(!harness.verifies(&signed).await);
}

#[tokio::test]
async fn a_used_session_ends_after_the_maximum() {
    let harness = Harness::with(lifetimes(90)).await;
    let signed = harness.register("root").await.expect("registered");
    let principal = harness.principal(&signed).await;
    for _ in 0..4 {
        harness
            .fakes
            .clock
            .advance(SignedDuration::from_hours(20 * 24));
        assert!(harness.verifies(&signed).await);
    }
    let sessions = harness.auth.session_service().expect("sessions");
    let listed = sessions.list(&principal).await.expect("listed");
    let [session] = listed.as_slice() else {
        panic!("one session");
    };
    let max = SignedDuration::from_hours(90 * 24);
    assert_eq!(session.expires_at, session.created_at + max);
    harness
        .fakes
        .clock
        .advance(SignedDuration::from_hours(10 * 24));
    assert!(!harness.verifies(&signed).await);
}

#[tokio::test]
async fn a_lowered_maximum_ends_older_sessions() {
    let harness = Harness::with(lifetimes(90)).await;
    let signed = harness.register("root").await.expect("registered");
    harness
        .fakes
        .clock
        .advance(SignedDuration::from_hours(20 * 24));
    assert!(harness.verifies(&signed).await);
    let lowered = Harness::on(harness.fakes, lifetimes(30)).await;
    assert!(lowered.verifies(&signed).await);
    lowered
        .fakes
        .clock
        .advance(SignedDuration::from_hours(10 * 24));
    assert!(!lowered.verifies(&signed).await);
}
