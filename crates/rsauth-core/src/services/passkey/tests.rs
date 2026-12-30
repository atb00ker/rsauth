//! Passkey sign-in (ADR-015): registration of sign-in passkeys, the usernameless ceremony, each
//! rule of the assertion check, the lockout, accounts that may not sign in, the sealed ports
//! while the method is off, and the administrator reset of second factors.

use crate::services::fixture::{by_code, start_mail};
use crate::testing::SERVER;
use crate::testing::bind_challenge;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use super::*;
#[cfg(all(feature = "email", feature = "password"))]
use crate::config::EmailConfig;
use crate::config::{AuthConfigBuilder, MfaConfig, Signups};
use crate::entities::{
    AcceptedWays, AccessTokenChoice, Added, Attestation, Caller, Ceremony, CeremonyPurpose,
    Enrolling, Expectation, Lockout, MAX_PASSKEYS, NewCredential, Passkey, Principal, Rejection,
    Removal, Session, User, Verified,
};
#[cfg(all(feature = "email", feature = "password"))]
use crate::entities::{Purpose, read_code};
use crate::ports::{MfaRepository, PasskeyVerifier, SessionRepository};
use crate::services::fixture::{Harness, PASSWORD, client, client_at};
use crate::services::{AuthService, NewAccessToken, SignIn, UserChanges};
use crate::testing::{FAKE_PRESENT, FakeKeys, FakeOpaque, Fakes, MemoryStore};
use crate::values::{FactorKind, PasskeyId, Role, Scope, SessionId, TokenHash, UserId};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
/// Flags of an assertion whose authenticator verified the user.
const VERIFIED: u8 = FAKE_PRESENT | 4;

fn relying_party() -> WebAuthnConfig {
    WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
        .name("Example")
        .build()
        .expect("valid relying party")
}

fn mfa_settings(reset: bool) -> MfaConfig {
    MfaConfig::builder(KEY)
        .webauthn(relying_party())
        .admin_reset(reset)
        .build()
        .expect("valid settings")
}

/// Password and passkey sign-in, security keys on.
fn settings(reset: bool) -> AuthConfigBuilder {
    AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Passkey])
        .mfa(mfa_settings(reset))
}

async fn on() -> (Harness, Arc<PasskeyService>, Arc<MfaService>) {
    started(Harness::with(settings(false)).await)
}

fn started(harness: Harness) -> (Harness, Arc<PasskeyService>, Arc<MfaService>) {
    let passkey = harness.auth.passkey().expect("passkey sign-in on").clone();
    let mfa = harness.auth.mfa().expect("two-factor on").clone();
    (harness, passkey, mfa)
}

/// A fake authenticator: its credential id and public key, and the user handle it stores.
struct SoftKey {
    id: Vec<u8>,
    public: Vec<u8>,
    handle: Vec<u8>,
}

impl SoftKey {
    fn new(name: &str) -> Self {
        Self {
            id: format!("id-{name}").into_bytes(),
            public: format!("public-{name}").into_bytes(),
            handle: Vec::new(),
        }
    }

    /// An assertion for `challenge` with the user verified and the stored user handle.
    fn assert(&self, challenge: &[u8], count: u32) -> Assertion {
        self.flagged(challenge, count, VERIFIED)
    }

    fn flagged(&self, challenge: &[u8], count: u32, flags: u8) -> Assertion {
        let mut assertion = FakeKeys::flagged(
            &self.id,
            &self.public,
            &bind_challenge(SERVER, challenge),
            count,
            flags,
        );
        assertion.user_handle = Some(self.handle.clone());
        assertion
    }
}

/// Registers `key` for the caller as a sign-in passkey and records the user handle the options
/// gave it.
async fn enroll(mfa: &MfaService, principal: &Principal, key: &mut SoftKey) -> Passkey {
    let options = mfa
        .register_options(principal, true)
        .await
        .expect("registration starts");
    key.handle.clone_from(&options.user_handle);
    let attestation = FakeKeys::attestation(
        &key.id,
        &key.public,
        &bind_challenge(SERVER, &options.challenge),
    );
    mfa.register(principal, &attestation, None, true, None)
        .await
        .expect("registers")
}

/// A whole passkey sign-in with `key` and signature counter `count`.
async fn sign_in(passkey: &PasskeyService, key: &SoftKey, count: u32) -> AuthResult<SignedIn> {
    sign_in_from(passkey, key, count, &client()).await
}

async fn sign_in_from(
    passkey: &PasskeyService,
    key: &SoftKey,
    count: u32,
    client: &ClientInfo,
) -> AuthResult<SignedIn> {
    let start = passkey.begin(client).await?;
    let assertion = key.assert(&start.options.challenge, count);
    passkey
        .finish(start.token.expose(), &assertion, client)
        .await
}

/// The root account with a fresh session.
async fn root(harness: &Harness) -> Principal {
    harness.root().await
}

#[tokio::test]
async fn a_passkey_signs_in_without_a_username_at_aal2() {
    let (harness, passkey, mfa) = on().await;
    assert!(mfa.passkeys_sign_in());
    let signed_root = harness.register("root").await.expect("registers");
    let root = harness.principal(&signed_root).await;
    let options = mfa.register_options(&root, true).await.expect("starts");
    assert!(options.resident_key);
    assert!(options.user_verification);
    assert_eq!(options.resident(), "required");
    assert_eq!(options.verification(), "required");
    assert_ne!(options.user_handle, root.user_id.as_uuid().as_bytes());
    let mut blue = SoftKey::new("blue");
    let key = enroll(&mfa, &root, &mut blue).await;
    assert!(key.sign_in);
    assert_eq!(key.label, "Passkey");
    assert_eq!(key.user_handle, blue.handle);
    // A second key of the account gets the same handle.
    let root = harness.principal(&signed_root).await;
    let options = mfa.register_options(&root, true).await.expect("starts");
    assert_eq!(options.user_handle, blue.handle);
    assert_eq!(options.exclude.len(), 1);

    let start = passkey.begin(&client()).await.expect("begins");
    assert!(start.options.allow.is_empty(), "usernameless");
    assert!(start.options.user_verification);
    assert_eq!(start.options.rp_id, "example.com");
    assert_eq!(start.options.challenge.len(), 32);
    assert_eq!(start.options.timeout_ms, 300_000);
    let assertion = blue.assert(&start.options.challenge, 1);
    let signed = passkey
        .finish(start.token.expose(), &assertion, &client())
        .await
        .expect("signs in");
    assert_eq!(signed.session.methods, [AuthMethod::Passkey]);
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    assert_eq!(signed.user.username.as_str(), "root");
    let principal = harness.principal(&signed).await;
    assert_eq!(principal.method, AuthMethod::Passkey);
    assert_eq!(principal.assurance, Assurance::Aal2);
    // Two-factor authentication covers the session: it manages keys and steps up.
    assert_eq!(mfa.passkeys(&principal).await.expect("lists").len(), 1);
    mfa.step_up_options(&principal).await.expect("steps up");
    let summary = mfa
        .summary(&signed.user, AuthMethod::Passkey)
        .await
        .expect("summary");
    assert_eq!(summary.factors, [FactorKind::WebAuthn]);
    // The counter and the last use are recorded.
    let stored = harness.fakes.store.all_passkeys();
    assert_eq!(stored[0].sign_count, 1);
    assert!(stored[0].last_used_at.is_some());
}

#[tokio::test]
async fn a_password_sign_in_of_an_account_with_a_passkey_needs_the_second_step() {
    let (harness, _passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    let outcome = harness.sign_in("root", PASSWORD).await.expect("first step");
    assert!(matches!(outcome, SignIn::MfaRequired(_)));
}

#[tokio::test]
async fn registration_of_a_passkey_requires_verification_and_a_resident_key() {
    let (harness, _passkey, mfa) = on().await;
    let root = root(&harness).await;
    let options = mfa.register_options(&root, true).await.expect("starts");
    let unverified = FakeKeys::unverified(
        b"id-blue",
        b"public-blue",
        &bind_challenge(SERVER, &options.challenge),
    );
    let error = mfa
        .register(&root, &unverified, None, true, None)
        .await
        .expect_err("user not verified");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let options = mfa.register_options(&root, true).await.expect("starts");
    let mut local = FakeKeys::attestation(
        b"id-blue",
        b"public-blue",
        &bind_challenge(SERVER, &options.challenge),
    );
    local.discoverable = Some(false);
    let error = mfa
        .register(&root, &local, None, true, None)
        .await
        .expect_err("not discoverable");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    assert!(harness.fakes.store.all_passkeys().is_empty());
    // As a second factor the same response is fine, and it is not a sign-in passkey.
    let options = mfa.register_options(&root, false).await.expect("starts");
    let unverified = FakeKeys::unverified(
        b"id-blue",
        b"public-blue",
        &bind_challenge(SERVER, &options.challenge),
    );
    let key = mfa
        .register(&root, &unverified, None, false, None)
        .await
        .expect("a second factor");
    assert!(!key.sign_in);
    assert_eq!(key.label, "Security key");
}

#[tokio::test]
async fn a_second_factor_key_does_not_sign_in() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let options = mfa.register_options(&root, false).await.expect("starts");
    let mut blue = SoftKey::new("blue");
    blue.handle.clone_from(&options.user_handle);
    let attestation = FakeKeys::attestation(
        &blue.id,
        &blue.public,
        &bind_challenge(SERVER, &options.challenge),
    );
    mfa.register(&root, &attestation, None, false, None)
        .await
        .expect("registers");
    let error = sign_in(&passkey, &blue, 1)
        .await
        .expect_err("not for sign-in");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
}

#[tokio::test]
async fn unknown_credentials_and_ceremonies_are_refused_and_counted_per_ip() {
    let harness = Harness::with(settings(false).ip_failure_limit(3)).await;
    let (harness, passkey, _mfa) = started(harness);
    let _root = root(&harness).await;
    let stranger = SoftKey::new("stranger");
    for _ in 0..3 {
        let error = sign_in(&passkey, &stranger, 1).await.expect_err("unknown");
        assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    }
    let error = passkey.begin(&client()).await.expect_err("over the limit");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
    // Another client is not limited; a token that names no ceremony is refused.
    let other = client_at("192.0.2.20");
    let start = passkey.begin(&other).await.expect("begins");
    let assertion = stranger.assert(&start.options.challenge, 1);
    for token in ["", "not-a-token", &"x".repeat(200)] {
        let error = passkey
            .finish(token, &assertion, &other)
            .await
            .expect_err("no ceremony");
        assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    }
}

#[tokio::test]
async fn a_ceremony_works_once_and_expires() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    let start = passkey.begin(&client()).await.expect("begins");
    let first = blue.assert(&start.options.challenge, 1);
    passkey
        .finish(start.token.expose(), &first, &client())
        .await
        .expect("signs in");
    // Replayed: the ceremony is spent.
    let replay = blue.assert(&start.options.challenge, 2);
    let error = passkey
        .finish(start.token.expose(), &replay, &client())
        .await
        .expect_err("spent");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    // Expired after five minutes, and purged.
    let start = passkey.begin(&client()).await.expect("begins");
    harness.fakes.clock.advance(SignedDuration::from_mins(5));
    let late = blue.assert(&start.options.challenge, 3);
    let error = passkey
        .finish(start.token.expose(), &late, &client())
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    passkey.begin(&client()).await.expect("begins");
    harness.fakes.clock.advance(SignedDuration::from_mins(6));
    assert_eq!(passkey.purge().await.expect("purges"), 1);
    // An assertion of another ceremony's challenge does not answer this one.
    let start = passkey.begin(&client()).await.expect("begins");
    let other = passkey.begin(&client()).await.expect("begins");
    let crossed = blue.assert(&other.options.challenge, 4);
    let error = passkey
        .finish(start.token.expose(), &crossed, &client())
        .await
        .expect_err("another challenge");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
}

#[tokio::test]
async fn user_verification_and_the_user_handle_are_required() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    let start = passkey.begin(&client()).await.expect("begins");
    let present = blue.flagged(&start.options.challenge, 1, FAKE_PRESENT);
    let error = passkey
        .finish(start.token.expose(), &present, &client())
        .await
        .expect_err("user not verified");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    let start = passkey.begin(&client()).await.expect("begins");
    let mut anonymous = blue.assert(&start.options.challenge, 1);
    anonymous.user_handle = None;
    let error = passkey
        .finish(start.token.expose(), &anonymous, &client())
        .await
        .expect_err("no user handle");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    let start = passkey.begin(&client()).await.expect("begins");
    let mut other = blue.assert(&start.options.challenge, 1);
    other.user_handle = Some(root.user_id.as_uuid().as_bytes().to_vec());
    let error = passkey
        .finish(start.token.expose(), &other, &client())
        .await
        .expect_err("another user handle");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    // A wrong signature (another key's) is refused too.
    let start = passkey.begin(&client()).await.expect("begins");
    let mut forged = blue.assert(&start.options.challenge, 1);
    forged.signature = b"public-red".to_vec();
    let error = passkey
        .finish(start.token.expose(), &forged, &client())
        .await
        .expect_err("bad signature");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    sign_in(&passkey, &blue, 1)
        .await
        .expect("the right one passes");
}

#[tokio::test]
async fn a_signature_counter_that_does_not_rise_is_refused() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    sign_in(&passkey, &blue, 5).await.expect("signs in");
    for count in [5, 4, 0] {
        let error = sign_in(&passkey, &blue, count).await.expect_err("cloned?");
        assert!(
            matches!(error, AuthError::PasskeyRejected),
            "{count}: {error:?}"
        );
    }
    assert_eq!(harness.fakes.store.all_passkeys()[0].sign_count, 5);
    sign_in(&passkey, &blue, 6).await.expect("rises");
}

#[tokio::test]
async fn a_forged_assertion_of_a_known_key_leaves_the_account_alone() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    // Anyone who learned the credential id (a password sign-in's `allowCredentials` lists it)
    // can send assertions without the key: refused, and counted against the client only.
    for flags in [VERIFIED, FAKE_PRESENT] {
        for _ in 0..6 {
            let start = passkey.begin(&client()).await.expect("begins");
            let mut forged = blue.flagged(&start.options.challenge, 1, flags);
            forged.signature = b"forged".to_vec();
            let error = passkey
                .finish(start.token.expose(), &forged, &client())
                .await
                .expect_err("forged");
            assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
        }
    }
    assert_eq!(
        harness.fakes.store.mfa_failures(root.user_id),
        Lockout::default()
    );
    sign_in(&passkey, &blue, 1)
        .await
        .expect("the owner signs in");
}

#[tokio::test]
async fn a_verified_assertion_that_breaks_a_rule_counts_toward_the_account() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    sign_in(&passkey, &blue, 5).await.expect("signs in");
    // A counter that does not rise (a clone?) and an unverified user, both signed.
    for _ in 0..4 {
        let error = sign_in(&passkey, &blue, 5).await.expect_err("cloned?");
        assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    }
    let start = passkey.begin(&client()).await.expect("begins");
    let present = blue.flagged(&start.options.challenge, 6, FAKE_PRESENT);
    let error = passkey
        .finish(start.token.expose(), &present, &client())
        .await
        .expect_err("not verified");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    // The fifth failure locked the second step; this route still answers `PasskeyRejected`.
    let failures = harness.fakes.store.mfa_failures(root.user_id);
    assert!(failures.locked(harness.fakes.clock.now()).is_some());
    let error = sign_in(&passkey, &blue, 5).await.expect_err("cloned?");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    // The lock refuses the password second step, never a passing assertion.
    let SignIn::MfaRequired(step) = harness.sign_in("root", PASSWORD).await.expect("first step")
    else {
        panic!("second step expected");
    };
    let error = mfa
        .verify(step.challenge.expose(), "000000", &client())
        .await
        .expect_err("locked");
    assert!(matches!(error, AuthError::MfaLocked { .. }), "{error:?}");
    sign_in(&passkey, &blue, 7).await.expect("the key signs in");
}

#[tokio::test]
async fn a_passkey_signs_in_while_the_second_step_is_locked() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    // Someone with the password locks the second step with wrong codes.
    let SignIn::MfaRequired(step) = harness.sign_in("root", PASSWORD).await.expect("first step")
    else {
        panic!("second step expected");
    };
    let mut last = None;
    for _ in 0..5 {
        last = mfa
            .verify(step.challenge.expose(), "000000", &client())
            .await
            .err();
    }
    assert!(
        matches!(last, Some(AuthError::MfaLocked { .. })),
        "{last:?}"
    );
    let signed = sign_in(&passkey, &blue, 1).await.expect("the key signs in");
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    // The lock still holds for the password second step.
    let failures = harness.fakes.store.mfa_failures(root.user_id);
    assert!(failures.locked(harness.fakes.clock.now()).is_some());
}

#[tokio::test]
async fn a_disabled_account_does_not_sign_in_and_a_pending_one_is_marked() {
    let (harness, passkey, mfa) =
        started(Harness::with(settings(false).registration(Signups::Pending)).await);
    let root = root(&harness).await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let signed = harness.login("alice", PASSWORD).await.expect("signs in");
    let principal = harness.principal(&signed).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &principal, &mut blue).await;
    harness
        .admin
        .update(&root, alice.id, UserChanges::new().disabled(true))
        .await
        .expect("disables");
    let error = sign_in(&passkey, &blue, 1).await.expect_err("disabled");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    assert!(
        harness
            .fakes
            .store
            .all_sessions()
            .iter()
            .all(|session| session.user_id != alice.id)
    );

    // A pending account cannot register a passkey, and one planted for it signs in pending.
    let jane = harness.register("jane").await.expect("registers pending");
    let pending = harness
        .auth
        .identify(jane.token.expose())
        .await
        .expect("identifies");
    assert!(pending.pending);
    let error = mfa
        .register_options(&pending, true)
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
    let mut red = SoftKey::new("red");
    red.handle = b"handle-jane".to_vec();
    plant(&harness.fakes.store, jane.user.id, &red).await;
    let signed = sign_in(&passkey, &red, 1).await.expect("signs in");
    let error = harness
        .auth
        .verify(signed.token.expose())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
}

/// Stores a sign-in passkey for `user` directly.
async fn plant(store: &MemoryStore, user: UserId, key: &SoftKey) {
    let planted = Passkey {
        id: PasskeyId::generate(),
        user_id: user,
        credential_id: key.id.clone(),
        public_key: key.public.clone(),
        sign_count: 0,
        transports: Vec::new(),
        aaguid: vec![0; 16],
        label: "Passkey".to_owned(),
        backup_eligible: false,
        backup_state: false,
        discoverable: Some(true),
        user_handle: key.handle.clone(),
        sign_in: true,
        created_at: Timestamp::now(),
        last_used_at: None,
    };
    let enrolling = Enrolling {
        caller: None,
        challenge: None,
        tokens: AccessTokenChoice::End,
    };
    let added = PasskeyRepository::add(store, &planted, MAX_PASSKEYS, &enrolling)
        .await
        .expect("adds");
    assert!(matches!(added, Added::Added { .. }));
}

/// A verifier that refuses every assertion for one reason, as the real one does for a wrong
/// origin or relying party id.
struct Refusing(Rejection);

impl PasskeyVerifier for Refusing {
    fn register(
        &self,
        expected: &Expectation<'_>,
        response: &Attestation,
    ) -> Result<NewCredential, Rejection> {
        FakeKeys.register(expected, response)
    }

    fn authenticate(
        &self,
        _: &Expectation<'_>,
        _: &Assertion,
        _: &[u8],
    ) -> Result<Verified, Rejection> {
        Err(self.0)
    }
}

#[tokio::test]
async fn what_the_verifier_refuses_does_not_sign_in() {
    for reason in [Rejection::Origin, Rejection::RpId, Rejection::Verification] {
        let fakes = Fakes::new();
        let config = settings(false)
            .setup_token(crate::services::fixture::SETUP)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("valid");
        let ports = fakes.ports().webauthn(Arc::new(Refusing(reason)));
        let auth = AuthService::new(ports, config).await.expect("starts");
        let opaque = auth.opaque().expect("password").clone();
        let signed = crate::services::fixture::register(&opaque, "root", PASSWORD)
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
        let mut blue = SoftKey::new("blue");
        enroll(&mfa, &root, &mut blue).await;
        let passkey = auth.passkey().expect("on").clone();
        let error = sign_in(&passkey, &blue, 1).await.expect_err("refused");
        assert!(
            matches!(error, AuthError::PasskeyRejected),
            "{reason}: {error:?}"
        );
    }
}

/// The store, with the calls of passkey sign-in sealed: security keys stay usable as a second
/// factor, and nothing of passkey sign-in may run.
struct SealedSignIn(Arc<MemoryStore>);

const SEALED: &str = "a passkey sign-in port was called while passkey is not in AUTH_METHODS";

#[async_trait]
impl PasskeyRepository for SealedSignIn {
    async fn list(&self, user: UserId) -> AuthResult<Vec<Passkey>> {
        PasskeyRepository::list(self.0.as_ref(), user).await
    }
    async fn add(&self, key: &Passkey, max: usize, enrolling: &Enrolling<'_>) -> AuthResult<Added> {
        PasskeyRepository::add(self.0.as_ref(), key, max, enrolling).await
    }
    async fn rename(&self, user: UserId, id: PasskeyId, label: &str) -> AuthResult<bool> {
        PasskeyRepository::rename(self.0.as_ref(), user, id, label).await
    }
    async fn remove(
        &self,
        caller: &Caller,
        id: PasskeyId,
        keep: bool,
        tokens: AccessTokenChoice,
        accepted: &AcceptedWays,
    ) -> AuthResult<Removal> {
        PasskeyRepository::remove(self.0.as_ref(), caller, id, keep, tokens, accepted).await
    }
    async fn used(
        &self,
        seen: &Passkey,
        sign_count: u32,
        backup_state: bool,
        at: Timestamp,
    ) -> AuthResult<bool> {
        PasskeyRepository::used(self.0.as_ref(), seen, sign_count, backup_state, at).await
    }
    async fn start(&self, ceremony: &Ceremony) -> AuthResult<()> {
        PasskeyRepository::start(self.0.as_ref(), ceremony).await
    }
    async fn take(
        &self,
        user: UserId,
        purpose: CeremonyPurpose,
        binding: &[u8],
        at: Timestamp,
    ) -> AuthResult<Option<Ceremony>> {
        PasskeyRepository::take(self.0.as_ref(), user, purpose, binding, at).await
    }
    async fn find(&self, _: &[u8]) -> AuthResult<Option<Passkey>> {
        panic!("{SEALED}")
    }
    async fn issue(&self, _: &PasskeyChallenge) -> AuthResult<()> {
        panic!("{SEALED}")
    }
    async fn redeem(&self, _: &TokenHash, _: Timestamp) -> AuthResult<Option<PasskeyChallenge>> {
        panic!("{SEALED}")
    }
    async fn purge(&self, _: Timestamp) -> AuthResult<u64> {
        panic!("{SEALED}")
    }
}

#[tokio::test]
async fn while_passkey_is_off_there_is_no_service_and_no_port_is_touched() {
    // A passkey session from while the method was on.
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    let signed = sign_in(&passkey, &blue, 1).await.expect("signs in");
    assert!(harness.verifies(&signed).await);

    let fakes = harness.fakes.clone();
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .mfa(mfa_settings(false))
        .setup_token(crate::services::fixture::SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let ports = fakes
        .ports()
        .passkeys(Arc::new(SealedSignIn(fakes.store.clone())));
    let auth = AuthService::new(ports, config).await.expect("starts");
    assert!(auth.passkey().is_none());
    assert!(!auth.config().methods().contains(&AuthMethod::Passkey));
    // Its sessions no longer verify.
    let error = auth
        .verify(signed.token.expose())
        .await
        .expect_err("method off");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    // Security keys still work as a second factor; a sign-in passkey cannot be registered.
    let mfa = auth.mfa().expect("on").clone();
    assert!(mfa.webauthn());
    assert!(!mfa.passkeys_sign_in());
    let opaque = auth.opaque().expect("password").clone();
    let outcome = crate::services::fixture::sign_in(&opaque, "root", PASSWORD, &client())
        .await
        .expect("password");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("expected a second step");
    };
    let options = mfa
        .sign_in_options(step.challenge.expose(), &client())
        .await
        .expect("options");
    let signed = mfa
        .verify(
            step.challenge.expose(),
            &blue.assert(&options.challenge, 2),
            &client(),
        )
        .await
        .expect("second step");
    let principal = auth.verify(signed.token.expose()).await.expect("verifies");
    if let Some(mfa) = auth.mfa() {
        mfa.sessions_service()
            .vouch(&principal)
            .await
            .expect("confirmed");
    }
    let error = mfa
        .register_options(&principal, true)
        .await
        .expect_err("passkey off");
    assert!(matches!(
        error,
        AuthError::MethodDisabled { method: "passkey" }
    ));
    let attestation = FakeKeys::attestation(b"id-red", b"public-red", b"challenge");
    let error = mfa
        .register(&principal, &attestation, None, true, None)
        .await
        .expect_err("passkey off");
    assert!(matches!(
        error,
        AuthError::MethodDisabled { method: "passkey" }
    ));
    auth.purge()
        .await
        .expect("purges without the sign-in ports");
}

#[tokio::test]
async fn an_administrator_resets_another_accounts_factors() {
    let (harness, passkey, mfa) = started(Harness::with(settings(true).access_tokens(true)).await);
    let root = root(&harness).await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let other = harness.login("alice", PASSWORD).await.expect("signs in");
    let principal = harness.principal(&other).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &principal, &mut blue).await;
    let tokens = harness.auth.access_tokens().expect("on").clone();
    let token = tokens
        .create(
            &harness.principal(&other).await,
            NewAccessToken::new("script", vec![Scope::Read], 30),
        )
        .await
        .expect("created");
    let codes = mfa
        .generate(
            &harness.principal(&other).await,
            &blue.assert(
                &mfa.step_up_options(&principal)
                    .await
                    .expect("options")
                    .challenge,
                1,
            ),
            &client(),
        )
        .await
        .expect("codes");
    assert_eq!(codes.len(), 10);
    let signed = sign_in(&passkey, &blue, 2).await.expect("signs in");

    // Only an administrator, never for their own account.
    let error = mfa.reset(&principal, root.user_id).await.expect_err("user");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let error = mfa.reset(&root, root.user_id).await.expect_err("own");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let error = mfa
        .reset(&root, UserId::generate())
        .await
        .expect_err("unknown");
    assert!(matches!(error, AuthError::NotFound { .. }), "{error:?}");

    let removed = mfa.reset(&root, alice.id).await.expect("resets");
    assert_eq!(removed, 1);
    assert!(harness.fakes.store.all_passkeys().is_empty());
    let factors = mfa
        .summary(&alice, AuthMethod::Password)
        .await
        .expect("summary");
    assert!(factors.factors.is_empty());
    assert_eq!(factors.recovery_codes, 0);
    assert!(!harness.verifies(&signed).await, "sessions revoked");
    assert!(!harness.verifies(&other).await, "sessions revoked");
    assert!(
        tokens
            .verify(token.token.expose(), Scope::Read)
            .await
            .is_err(),
        "access tokens revoked"
    );
    let error = sign_in(&passkey, &blue, 3).await.expect_err("key gone");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    // The password signs in on its own again.
    harness.login("alice", PASSWORD).await.expect("one factor");
}

#[tokio::test]
async fn the_reset_needs_the_setting_and_a_step_up() {
    let (harness, _passkey, mfa) = on().await;
    let root = root(&harness).await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let error = mfa.reset(&root, alice.id).await.expect_err("off");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");

    let (harness, _passkey, mfa) = started(Harness::with(settings(true)).await);
    let signed = harness.register("root").await.expect("registers");
    let root = harness.principal(&signed).await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    // The registration stepped the session up; once that is not recent, the reset needs a
    // step-up.
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let root = harness.principal(&signed).await;
    let error = mfa.reset(&root, alice.id).await.expect_err("stale");
    assert!(matches!(error, AuthError::StepUpRequired), "{error:?}");
    let options = mfa.step_up_options(&root).await.expect("options");
    mfa.step_up(&root, &blue.assert(&options.challenge, 1), &client())
        .await
        .expect("steps up");
    let root = harness.principal(&signed).await;
    mfa.reset(&root, alice.id).await.expect("resets");
}

/// The fake session store, but the next insert of an armed account's session first applies an
/// administrator's reset of its second factors, with the revocation the real reset makes.
struct Resetting {
    store: Arc<MemoryStore>,
    armed: std::sync::Mutex<Option<UserId>>,
}

#[async_trait]
impl SessionRepository for Resetting {
    async fn insert(&self, session: &Session) -> AuthResult<()> {
        let armed = self
            .armed
            .lock()
            .expect("unpoisoned")
            .take_if(|user| *user == session.user_id);
        if let Some(user) = armed {
            let admin = self
                .store
                .all_users()
                .into_iter()
                .find(|account| account.role == Role::Administrator)
                .expect("an administrator");
            let caller = Caller {
                user_id: admin.id,
                session_id: None,
                role: Role::Administrator,
            };
            MfaRepository::reset(self.store.as_ref(), &caller, user, Timestamp::now())
                .await
                .expect("resets");
            SessionRepository::delete_all(self.store.as_ref(), user, None)
                .await
                .expect("revokes");
        }
        self.store.insert(session).await
    }
    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        SessionRepository::find(self.store.as_ref(), hash).await
    }
    async fn touch(
        &self,
        id: SessionId,
        last_used_at: Timestamp,
        expires_at: Timestamp,
    ) -> AuthResult<()> {
        self.store.touch(id, last_used_at, expires_at).await
    }
    async fn list(&self, user: UserId) -> AuthResult<Vec<Session>> {
        SessionRepository::list(self.store.as_ref(), user).await
    }
    async fn delete(&self, user: UserId, id: SessionId) -> AuthResult<bool> {
        SessionRepository::delete(self.store.as_ref(), user, id).await
    }
    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> AuthResult<u64> {
        SessionRepository::delete_all(self.store.as_ref(), user, except).await
    }
    async fn purge_expired(&self, before: Timestamp) -> AuthResult<u64> {
        self.store.purge_expired(before).await
    }

    async fn prove(&self, user: UserId, session: SessionId, at: Timestamp) -> AuthResult<bool> {
        SessionRepository::prove(self.store.as_ref(), user, session, at).await
    }

    async fn proven(&self, session: SessionId, since: Timestamp) -> AuthResult<bool> {
        SessionRepository::proven(self.store.as_ref(), session, since).await
    }
}

#[tokio::test]
async fn a_reset_that_lands_during_a_sign_in_withdraws_its_session() {
    let fakes = Fakes::new();
    let resetting = Arc::new(Resetting {
        store: fakes.store.clone(),
        armed: std::sync::Mutex::new(None),
    });
    let ports = Ports {
        sessions: resetting.clone(),
        ..fakes.ports()
    };
    let config = settings(true)
        .setup_token(crate::services::fixture::SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(ports, config).await.expect("starts");
    let opaque = auth.opaque().expect("password").clone();
    let signed = crate::services::fixture::register(&opaque, "root", PASSWORD)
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
    let passkey = auth.passkey().expect("on").clone();
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    // The reset lands after the assertion passed, before the session is stored.
    *resetting.armed.lock().expect("unpoisoned") = Some(root.user_id);
    let error = sign_in(&passkey, &blue, 1).await.expect_err("key gone");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    assert!(resetting.armed.lock().expect("unpoisoned").is_none());
    assert!(fakes.store.all_passkeys().is_empty());
    assert!(fakes.store.all_sessions().is_empty());
}

/// Password, email, and passkey sign-in, security keys and password recovery on.
#[cfg(all(feature = "email", feature = "password"))]
fn with_email() -> AuthConfigBuilder {
    let email = EmailConfig::builder(
        "https://app.example/auth/email",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .captcha(false)
    .recovery("https://app.example/auth/reset")
    .new_accounts(Signups::Open)
    .build()
    .expect("valid");
    settings(false)
        .methods(vec![
            AuthMethod::Password,
            AuthMethod::Email,
            AuthMethod::Passkey,
        ])
        .email(email)
}

/// Mails a code to `address` for the caller and confirms it.
#[cfg(all(feature = "email", feature = "password"))]
async fn confirm_address(harness: &Harness, principal: &Principal, address: &str) {
    let email = harness.auth.email().expect("email on");
    email
        .change(principal, address, &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("sent");
    let mail = harness.fakes.mailer.last(address).expect("mail");
    let code = read_code(&mail.code()[..9]).expect("code");
    email
        .confirm(principal, &code, &client())
        .await
        .expect("confirmed");
}

/// The session alone, without a confirmed password.
async fn unconfirmed(harness: &Harness, signed: &SignedIn) -> Principal {
    harness
        .auth
        .verify(signed.token.expose())
        .await
        .expect("verifies")
}

#[tokio::test]
async fn a_session_alone_adds_no_first_factor_and_no_passkey() {
    let (harness, _, mfa) = on().await;
    let signed = harness.register("root").await.expect("registers");
    let stolen = unconfirmed(&harness, &signed).await;
    let refused = mfa.begin(&stolen).await;
    assert!(matches!(refused, Err(AuthError::ReauthRequired)));
    for passkey in [false, true] {
        let refused = mfa.register_options(&stolen, passkey).await;
        assert!(matches!(refused, Err(AuthError::ReauthRequired)));
    }
    // A wrong password confirms nothing.
    let start = harness
        .opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("started");
    let wrong = harness
        .opaque
        .confirm_finish(
            &stolen,
            start.token.expose(),
            &FakeOpaque::finalization("not the password"),
            &FakeOpaque::proof(SERVER, "not the password"),
            &client(),
        )
        .await;
    assert!(matches!(wrong, Err(AuthError::Validation { .. })));
    let refused = mfa.begin(&stolen).await;
    assert!(matches!(refused, Err(AuthError::ReauthRequired)));

    let owner = harness.principal(&signed).await;
    mfa.begin(&owner).await.expect("begins");
    // The confirmation ends with the window, also between `begin` and `confirm`.
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let late = unconfirmed(&harness, &signed).await;
    let refused = mfa.confirm(&late, "000000", &client(), None).await;
    assert!(matches!(refused, Err(AuthError::ReauthRequired)));

    // With a factor, a further passkey still asks for the password.
    let owner = harness.principal(&signed).await;
    enroll(&mfa, &owner, &mut SoftKey::new("blue")).await;
    harness.fakes.clock.advance(SignedDuration::from_mins(11));
    let refused = mfa.register_options(&stolen, true).await;
    assert!(matches!(
        refused,
        Err(AuthError::StepUpRequired | AuthError::ReauthRequired)
    ));
}

#[cfg(all(feature = "email", feature = "password"))]
#[tokio::test]
async fn enrollment_cannot_remove_the_last_second_factor() {
    let (harness, passkey, mfa) = started(Harness::with(with_email()).await);
    let admin = harness.root().await;
    let user = harness.create(&admin, "alice", Role::User).await;
    let signed = harness.login("alice", PASSWORD).await.expect("signs in");
    let alice = harness.principal(&signed).await;
    confirm_address(&harness, &alice, "alice@example.com").await;
    let mail = |harness: &Harness| {
        harness
            .fakes
            .mailer
            .last("alice@example.com")
            .expect("mail")
    };

    for (way, name) in ["change", "enrollment"].into_iter().enumerate() {
        let signed = harness.login("alice", PASSWORD).await.expect("signs in");
        let alice = harness.principal(&signed).await;
        let mut key = SoftKey::new(name);
        enroll(&mfa, &alice, &mut key).await;
        assert_eq!(mail(&harness).purpose(), Purpose::Security);
        sign_in(&passkey, &key, 1)
            .await
            .expect("the passkey signs in");
        // Registering stepped the session up.
        let alice = unconfirmed(&harness, &signed).await;
        if way == 1 {
            // An administrator's reset, and the enrollment that follows it.
            let admin = harness.login("root", PASSWORD).await.expect("signs in");
            let admin = harness.principal(&admin).await;
            let refused = harness.admin.enroll(&admin, user.id).await;
            assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
            sign_in(&passkey, &key, 2).await.expect("key stays");
            assert!(mfa_factors(&harness, user.id).await, "{name}");
            let recovery = harness.auth.recovery().expect("recovery on");
            let delivery = recovery
                .forgot("alice@example.com", None, &client())
                .await
                .expect("starts");
            let request = delivery.request().expose().to_owned();
            delivery.send().await.expect("sent");
            let code = read_code(&mail(&harness).code()[..9]).expect("code");
            let refused = recovery
                .reset_code("alice@example.com", &code, &request, &client())
                .await;
            assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
            sign_in(&passkey, &key, 3).await.expect("key stays");
            break;
        }
        let step = harness
            .opaque
            .change_start(
                &alice,
                &FakeOpaque::request(),
                &FakeOpaque::request(),
                &client(),
            )
            .await
            .expect("starts");
        let access = harness
            .opaque
            .change_finish(
                &alice,
                step.token.expose(),
                &FakeOpaque::finalization(PASSWORD),
                &FakeOpaque::proof(SERVER, PASSWORD),
                &FakeOpaque::upload(PASSWORD),
                &client(),
            )
            .await
            .expect("changed");
        let ended = access.passkeys_ended;
        assert_eq!(ended, 1, "{name}");
        assert_eq!(mail(&harness).purpose(), Purpose::Security);
        let refused = sign_in(&passkey, &key, 2).await;
        assert!(matches!(refused, Err(AuthError::PasskeyRejected)), "{name}");
        assert!(!mfa_factors(&harness, user.id).await, "{name}");
    }
}

/// Whether the account has any second factor left.
#[cfg(all(feature = "email", feature = "password"))]
async fn mfa_factors(harness: &Harness, user: UserId) -> bool {
    MfaRepository::factors(harness.fakes.store.as_ref(), user)
        .await
        .expect("reads")
        .any()
}

/// Signs jane in by a mailed code, which makes the account without a password.
#[cfg(all(feature = "email", feature = "password"))]
async fn by_mail(harness: &Harness) -> SignedIn {
    harness.root().await;
    let email = harness.auth.email().expect("email on");
    let request = start_mail(email, "jane@example.com").await;
    let code = read_code(
        &harness
            .fakes
            .mailer
            .last("jane@example.com")
            .expect("mail")
            .code()[..9],
    )
    .expect("code");
    by_code(email, "jane@example.com", &code, &request, &client())
        .await
        .expect("signs in")
}

#[cfg(all(feature = "email", feature = "password"))]
#[tokio::test]
async fn an_account_without_a_password_confirms_with_a_mailed_code() {
    let (harness, _, mfa) = started(Harness::with(with_email()).await);
    let signed = by_mail(&harness).await;
    let principal = unconfirmed(&harness, &signed).await;
    let refused = mfa.begin(&principal).await;
    assert!(matches!(refused, Err(AuthError::ReauthRequired)));
    confirm_address(&harness, &principal, "jane@example.com").await;
    mfa.begin(&principal).await.expect("confirmed by mail");
}

#[cfg(all(feature = "email", feature = "password"))]
#[tokio::test]
async fn an_account_keeps_its_last_way_in() {
    for passkey_first in [true, false] {
        let (harness, passkey, mfa) = started(Harness::with(with_email()).await);
        let signed = by_mail(&harness).await;
        let jane = harness.principal(&signed).await;
        confirm_address(&harness, &jane, "jane@example.com").await;
        let mut blue = SoftKey::new("blue");
        let key = enroll(&mfa, &jane, &mut blue).await;
        let jane = harness.principal(&signed).await;
        let email = harness.auth.email().expect("email on");
        let proof = async || {
            let options = mfa.step_up_options(&jane).await.expect("options");
            blue.assert(&options.challenge, 1)
        };
        let refused = if passkey_first {
            mfa.remove_key(&jane, key.id, &proof().await, &client(), None)
                .await
                .expect("the address is left");
            email.remove(&jane).await.map(drop)
        } else {
            email.remove(&jane).await.expect("the passkey is left");
            mfa.remove_key(&jane, key.id, &proof().await, &client(), None)
                .await
        };
        let error = refused.expect_err("the last way in");
        assert!(matches!(error, AuthError::LastSignIn { .. }), "{error:?}");
        if !passkey_first {
            assert_eq!(
                error.to_string(),
                "This is the only way left to sign in to your account. \
                 First add an email address or ask an administrator for a password."
            );
            sign_in(&passkey, &blue, 2).await.expect("still signs in");
        }
    }
}

/// A server that passes this server's options on: the client is connected to it, so what the
/// browser signs is made for its address.
#[tokio::test]
async fn refuses_a_passkey_sign_in_made_for_another_server() {
    let (harness, passkey, mfa) = on().await;
    let root = root(&harness).await;
    let mut blue = SoftKey::new("blue");
    enroll(&mfa, &root, &mut blue).await;
    let start = passkey.begin(&client()).await.expect("begins");
    let challenge = bind_challenge("https://other.example", &start.options.challenge);
    let mut relayed = FakeKeys::flagged(&blue.id, &blue.public, &challenge, 1, VERIFIED);
    relayed.user_handle = Some(blue.handle.clone());
    let error = passkey
        .finish(start.token.expose(), &relayed, &client())
        .await
        .expect_err("relayed");
    assert!(matches!(error, AuthError::PasskeyRejected), "{error:?}");
    // The same key signs in for this server.
    sign_in(&passkey, &blue, 2).await.expect("signs in");
}
