use crate::testing::SERVER;
use jiff::SignedDuration;

use super::*;
use crate::config::AuthConfig;
use crate::ports::UserRepository;
use crate::services::fixture::{Harness, PASSWORD};
use crate::services::fixture::{change, client, enroll};
use crate::services::{Invitee, UserChanges};
use crate::testing::FakeOpaque;
use crate::values::Page;
use crate::values::{AuthMethod, Role};

struct Setup {
    harness: Harness,
    tokens: Arc<AccessTokenService>,
    root: Principal,
}

async fn setup() -> Setup {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER).access_tokens(true)).await;
    let tokens = harness
        .auth
        .access_tokens()
        .expect("access tokens on")
        .clone();
    let root = harness.root().await;
    Setup {
        harness,
        tokens,
        root,
    }
}

fn read(days: u32) -> NewAccessToken {
    NewAccessToken::new("MCP client", vec![Scope::Read], days)
}

#[tokio::test]
async fn off_by_default() {
    let harness = Harness::start().await;
    assert!(harness.auth.access_tokens().is_none());
}

#[tokio::test]
async fn a_token_verifies_only_for_its_scopes() {
    let setup = setup().await;
    let created = setup
        .tokens
        .create(
            &setup.root,
            NewAccessToken::new(" MCP client ", vec![Scope::Read, Scope::Read], 30),
        )
        .await
        .expect("created");
    let secret = created.token.expose();
    assert!(secret.starts_with(ACCESS_TOKEN_PREFIX));
    assert_eq!(created.access_token.name, "MCP client");
    assert_eq!(created.access_token.scopes, vec![Scope::Read]);
    assert_ne!(
        created.access_token.token_hash,
        setup
            .harness
            .fakes
            .tokens
            .hash(secret.trim_start_matches(ACCESS_TOKEN_PREFIX)),
        "the whole token is hashed"
    );

    let caller = setup
        .tokens
        .verify(secret, Scope::Read)
        .await
        .expect("read");
    assert_eq!(caller.user_id, setup.root.user_id);
    assert_eq!(caller.role, Role::Administrator);
    assert_eq!(caller.method, AuthMethod::AccessToken);
    assert_eq!(caller.session_id, None);
    assert_eq!(
        caller.access.as_ref().map(|access| access.token_id),
        Some(created.access_token.id)
    );
    let error = setup
        .tokens
        .verify(secret, Scope::Write)
        .await
        .expect_err("no write scope");
    assert_eq!(error.code(), "FORBIDDEN");

    let listed = setup.tokens.list(&setup.root).await.expect("listed");
    assert!(listed[0].last_used_at.is_some(), "use is recorded");
}

#[tokio::test]
async fn sessions_and_tokens_stay_apart() {
    let setup = setup().await;
    let created = setup
        .tokens
        .create(&setup.root, read(30))
        .await
        .expect("created");
    let secret = created.token.expose();
    // A token never reaches the session lookup, so it signs in nowhere else.
    assert!(matches!(
        setup.harness.auth.verify(secret).await,
        Err(AuthError::Unauthorized)
    ));
    // A session never satisfies a scoped route.
    let signed = setup
        .harness
        .login("root", PASSWORD)
        .await
        .expect("signed in");
    assert!(matches!(
        setup
            .tokens
            .verify(signed.token.expose(), Scope::Read)
            .await,
        Err(AuthError::Unauthorized)
    ));
    // A token manages no tokens.
    let caller = setup
        .tokens
        .verify(secret, Scope::Read)
        .await
        .expect("read");
    assert_eq!(
        setup
            .tokens
            .create(&caller, read(30))
            .await
            .err()
            .map(|error| error.code()),
        Some("FORBIDDEN")
    );
    assert!(setup.tokens.list(&caller).await.is_err());
    assert!(
        setup
            .tokens
            .revoke(&caller, created.access_token.id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn creation_needs_a_recent_sign_in_and_valid_input() {
    let setup = setup().await;
    let bad = [
        NewAccessToken::new("", vec![Scope::Read], 30),
        NewAccessToken::new("x".repeat(65), vec![Scope::Read], 30),
        NewAccessToken::new("tab\there", vec![Scope::Read], 30),
        NewAccessToken::new("none", Vec::new(), 30),
        NewAccessToken::new("zero", vec![Scope::Read], 0),
        NewAccessToken::new("long", vec![Scope::Read], 366),
    ];
    for input in bad {
        let error = setup
            .tokens
            .create(&setup.root, input.clone())
            .await
            .expect_err("invalid");
        assert_eq!(error.code(), "VALIDATION_ERROR", "{input:?}");
    }
    setup
        .tokens
        .create(&setup.root, read(365))
        .await
        .expect("the longest allowed");

    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_mins(11));
    assert!(matches!(
        setup.tokens.create(&setup.root, read(30)).await,
        Err(AuthError::ReauthRequired)
    ));
}

#[tokio::test]
async fn an_account_holds_at_most_fifty_tokens() {
    let setup = setup().await;
    for _ in 0..MAX_ACCESS_TOKENS {
        setup
            .tokens
            .create(&setup.root, read(30))
            .await
            .expect("created");
    }
    let error = setup
        .tokens
        .create(&setup.root, read(30))
        .await
        .expect_err("too many");
    assert_eq!(error.code(), "VALIDATION_ERROR");
}

#[tokio::test]
async fn expired_tokens_do_not_count_against_the_limit() {
    let setup = setup().await;
    for _ in 0..MAX_ACCESS_TOKENS {
        setup
            .tokens
            .create(&setup.root, read(1))
            .await
            .expect("created");
    }
    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_hours(24));
    let signed = setup
        .harness
        .login("root", PASSWORD)
        .await
        .expect("signed in");
    let root = setup.harness.principal(&signed).await;
    setup
        .tokens
        .create(&root, read(30))
        .await
        .expect("expired tokens are not held");
}

#[tokio::test]
async fn expiry_revocation_and_account_state_end_a_token() {
    let setup = setup().await;
    let user = setup.harness.create(&setup.root, "jane", Role::User).await;
    let signed = setup
        .harness
        .login("jane", PASSWORD)
        .await
        .expect("signed in");
    let jane = setup.harness.principal(&signed).await;
    let first = setup.tokens.create(&jane, read(1)).await.expect("created");
    let second = setup.tokens.create(&jane, read(30)).await.expect("created");

    // Someone else cannot revoke it.
    assert_eq!(
        setup
            .tokens
            .revoke(&setup.root, first.access_token.id)
            .await
            .err()
            .map(|error| error.code()),
        Some("ENTITY_NOT_FOUND")
    );

    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_hours(24));
    assert!(matches!(
        setup.tokens.verify(first.token.expose(), Scope::Read).await,
        Err(AuthError::Unauthorized)
    ));
    assert_eq!(setup.tokens.list(&jane).await.expect("listed").len(), 1);
    assert_eq!(setup.tokens.purge().await.expect("purged"), 1);

    setup
        .harness
        .admin
        .update(&setup.root, user.id, UserChanges::new().disabled(true))
        .await
        .expect("disabled");
    assert!(matches!(
        setup
            .tokens
            .verify(second.token.expose(), Scope::Read)
            .await,
        Err(AuthError::Unauthorized)
    ));
    setup
        .harness
        .admin
        .update(&setup.root, user.id, UserChanges::new().disabled(false))
        .await
        .expect("enabled");
    // An administrator's change ends the tokens with the sessions: enabling the account again
    // does not bring them back.
    assert!(matches!(
        setup
            .tokens
            .verify(second.token.expose(), Scope::Read)
            .await,
        Err(AuthError::Unauthorized)
    ));
    let signed = setup
        .harness
        .login("jane", PASSWORD)
        .await
        .expect("signed in");
    let jane = setup.harness.principal(&signed).await;
    let second = setup.tokens.create(&jane, read(30)).await.expect("created");

    // The owner revokes it from a session.
    setup
        .tokens
        .revoke(&jane, second.access_token.id)
        .await
        .expect("revoked");
    assert!(matches!(
        setup
            .tokens
            .verify(second.token.expose(), Scope::Read)
            .await,
        Err(AuthError::Unauthorized)
    ));

    let third = setup.tokens.create(&jane, read(30)).await.expect("created");
    setup
        .harness
        .admin
        .delete(&setup.root, user.id)
        .await
        .expect("deleted");
    assert!(matches!(
        setup.tokens.verify(third.token.expose(), Scope::Read).await,
        Err(AuthError::Unauthorized)
    ));
}

/// An application that verifies a token for its own route and hands the caller on to an RSAuth
/// service gets `Unauthorized` everywhere: a token of an administrator neither administers nor
/// manages its own account, with or without two-factor authentication (whose step-up does not
/// cover tokens).
#[tokio::test]
async fn a_token_caller_reaches_no_rsauth_operation() {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER).access_tokens(true)).await;
    let tokens = harness.auth.access_tokens().expect("on").clone();
    let root = harness.root().await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let created = tokens.create(&root, read(30)).await.expect("created");
    let caller = tokens
        .verify(created.token.expose(), Scope::Read)
        .await
        .expect("verified");
    assert_eq!(caller.role, Role::Administrator);
    let refused = |result: AuthResult<()>| matches!(result, Err(AuthError::Unauthorized));

    let admin = &harness.admin;
    assert!(refused(
        admin.list(&caller, Page::default()).await.map(drop)
    ));
    assert!(refused(admin.get(&caller, alice.id).await.map(drop)));
    assert!(refused(
        admin
            .update(
                &caller,
                alice.id,
                UserChanges::new().role(Role::Administrator)
            )
            .await
            .map(drop)
    ));
    let invitee = Invitee::new("mallory", "Mallory", Role::Administrator).expect("valid");
    assert!(refused(admin.invite(&caller, invitee).await.map(drop)));
    assert!(refused(admin.enroll(&caller, alice.id).await.map(drop)));
    assert!(refused(admin.unlock(&caller, alice.id).await));
    assert!(refused(admin.delete(&caller, alice.id).await));

    assert!(refused(harness.auth.me(&caller).await.map(drop)));
    let sessions = harness.auth.session_service().expect("sessions");
    assert!(refused(sessions.list(&caller).await.map(drop)));
    assert!(refused(sessions.revoke_others(&caller).await.map(drop)));
    assert!(refused(sessions.logout(&caller).await));
    let vault = harness.auth.vault();
    assert!(refused(vault.get(&caller).await.map(drop)));
    assert!(refused(vault.next(&caller).await.map(drop)));
    assert!(refused(vault.open(&caller, "device").await.map(drop)));
    assert!(refused(vault.start_over(&caller, "kid").await));
    assert!(refused(vault.restore(&caller, "proof", "key").await));
    assert!(refused(
        harness
            .opaque
            .change_start(
                &caller,
                &FakeOpaque::request(),
                &FakeOpaque::request(),
                &client(),
            )
            .await
            .map(drop)
    ));
    let alice = harness
        .auth
        .user(alice.id)
        .await
        .expect("read")
        .expect("kept");
    assert_eq!(alice.role, Role::User, "nothing changed");
}

/// A reset of the account's credentials ends its tokens: a token someone made while holding
/// the old password must not outlive the reset. Revoking other sessions does not.
#[tokio::test]
async fn credential_resets_end_the_tokens() {
    let setup = setup().await;
    let user = setup.harness.create(&setup.root, "jane", Role::User).await;
    let live = |token: &CreatedAccessToken| {
        let tokens = setup.tokens.clone();
        let secret = token.token.expose().to_owned();
        async move { tokens.verify(&secret, Scope::Read).await.is_ok() }
    };
    let jane = async || {
        let signed = setup
            .harness
            .login("jane", PASSWORD)
            .await
            .expect("signed in");
        setup.harness.principal(&signed).await
    };

    let caller = jane().await;
    // Later than the enrollment that ended the account's access ([`crate::User::admits`]).
    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_secs(1));
    let token = setup
        .tokens
        .create(&caller, read(30))
        .await
        .expect("created");
    let sessions = setup.harness.auth.session_service().expect("sessions");
    sessions.revoke_others(&caller).await.expect("revoked");
    assert!(live(&token).await, "session management keeps tokens");

    change(
        &setup.harness.opaque,
        &caller,
        PASSWORD,
        "another horse battery",
        &client(),
    )
    .await
    .expect("changed");
    assert!(!live(&token).await, "a password change ends tokens");
    change(
        &setup.harness.opaque,
        &caller,
        "another horse battery",
        PASSWORD,
        &client(),
    )
    .await
    .expect("changed back");

    let caller = jane().await;
    let token = setup
        .tokens
        .create(&caller, read(30))
        .await
        .expect("created");
    setup
        .harness
        .admin
        .update(&setup.root, user.id, UserChanges::new().role(Role::Manager))
        .await
        .expect("promoted");
    assert!(!live(&token).await, "an administrator's change ends tokens");

    let caller = jane().await;
    let token = setup
        .tokens
        .create(&caller, read(30))
        .await
        .expect("created");
    let enrollment = setup
        .harness
        .admin
        .enroll(&setup.root, user.id)
        .await
        .expect("reset");
    assert!(
        !live(&token).await,
        "an administrator's password reset ends tokens"
    );
    assert!(
        setup
            .tokens
            .list(&setup.root)
            .await
            .expect("listed")
            .is_empty()
    );
    enroll(&setup.harness.opaque, enrollment.token.expose(), PASSWORD)
        .await
        .expect("enrolled");
}

#[tokio::test]
async fn a_token_from_before_the_access_ended_is_refused() {
    let setup = setup().await;
    let created = setup
        .tokens
        .create(&setup.root, read(30))
        .await
        .expect("created");
    // Only the time is set: the token itself stays stored.
    setup
        .harness
        .fakes
        .store
        .end_access(setup.root.user_id, created.access_token.created_at)
        .await
        .expect("set");
    assert!(matches!(
        setup
            .tokens
            .verify(created.token.expose(), Scope::Read)
            .await,
        Err(AuthError::Unauthorized)
    ));
}

#[tokio::test]
async fn a_pending_account_makes_no_token() {
    let setup = setup().await;
    let pending = setup.root.clone().pending(true);
    let error = setup
        .tokens
        .create(&pending, read(30))
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
}
