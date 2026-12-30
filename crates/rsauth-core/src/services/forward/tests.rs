//! `ForwardService` rules: only a trusted proxy peer may assert an identity, and only one
//! unambiguous user value; accounts are linked by provider name and user, created pending (or
//! active) on the first sign-in; disabled accounts are refused; first-run setup works with the
//! setup token; and with `forward` off there is no service at all.

use crate::testing::SERVER;
use std::net::IpAddr;

use crate::config::{AuthConfig, ForwardConfig, NewAccounts};
use crate::entities::{AcceptedWays, Principal, UserPatch};
use crate::error::AuthError;
use crate::ports::UserRepository;
use crate::services::AuthService;
use crate::services::fixture::{SETUP, client};
use crate::testing::Fakes;
use crate::values::{AuthMethod, IpRange, Role, SessionId, Username};

const PROXY: &str = "172.18.0.2";

/// A peer with its user and name header values.
type Case = (
    Option<IpAddr>,
    &'static [&'static [u8]],
    &'static [&'static [u8]],
);

fn ip(value: &str) -> Option<IpAddr> {
    Some(value.parse().expect("valid address"))
}

async fn start(fakes: &Fakes, provider: &str, new_accounts: NewAccounts) -> AuthService {
    let proxies: Vec<IpRange> = vec![PROXY.parse().expect("valid range")];
    let forward = ForwardConfig::builder(provider, proxies)
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Forward])
        .forward(forward)
        .setup_token(SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

#[tokio::test]
async fn exchanges_the_asserted_user_for_a_session() {
    let fakes = Fakes::new();
    let auth = start(&fakes, "authelia", NewAccounts::Pending).await;
    let forward = auth.forward().expect("enabled");
    let signed = forward
        .sign_in(ip(PROXY), &[b"Jane.Doe"], &[b"Jane Doe"], &client())
        .await
        .expect("signed in");
    assert_eq!(
        signed.user.username,
        Username::new("jane_doe").expect("valid")
    );
    assert_eq!(signed.user.display_name.as_str(), "Jane Doe");
    assert!(signed.user.is_pending());
    assert_eq!(signed.session.methods, [AuthMethod::Forward]);
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Forward);
    assert!(principal.pending);
    // IPv4-mapped IPv6 peers are the same proxy; the same user signs in to the same account.
    let again = forward
        .sign_in(ip("::ffff:172.18.0.2"), &[b"Jane.Doe"], &[], &client())
        .await
        .expect("again");
    assert_eq!(again.user.id, signed.user.id);
    assert_eq!(fakes.store.all_users().len(), 1);
    // Another user is another account.
    let bob = forward
        .sign_in(ip(PROXY), &[b"bob"], &[], &client())
        .await
        .expect("bob");
    assert_ne!(bob.user.id, signed.user.id);
    let sessions = auth.session_service().expect("sessions");
    assert_eq!(sessions.list(&principal).await.expect("listed").len(), 2);
}

#[tokio::test]
async fn refuses_untrusted_peers_and_missing_or_ambiguous_users() {
    let fakes = Fakes::new();
    let auth = start(&fakes, "authelia", NewAccounts::Active).await;
    let forward = auth.forward().expect("enabled");
    let cases: [Case; 12] = [
        (None, &[b"jane"], &[]),
        (ip("172.18.0.3"), &[b"jane"], &[]),
        (ip("203.0.113.7"), &[b"jane"], &[]),
        (ip(PROXY), &[], &[]),
        (ip(PROXY), &[b""], &[]),
        (ip(PROXY), &[b"jane", b"jane"], &[]),
        (ip(PROXY), &[b"jane,bob"], &[]),
        (ip(PROXY), &[b" jane"], &[]),
        (ip(PROXY), &[b"ja\x01ne"], &[]),
        (ip(PROXY), &[b"\xff\xfe"], &[]),
        (ip(PROXY), &[b"jane"], &[b"Jane", b"Bob"]),
        (ip(PROXY), &[b"jane"], &[b"Ja\nne"]),
    ];
    for (peer, users, names) in cases {
        let error = forward
            .sign_in(peer, users, names, &client())
            .await
            .expect_err("refused");
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{peer:?} {users:?} {names:?}: {error:?}"
        );
    }
    let long = "j".repeat(256);
    let error = forward
        .sign_in(ip(PROXY), &[long.as_bytes()], &[], &client())
        .await
        .expect_err("too long");
    assert!(matches!(error, AuthError::Unauthorized));
    assert_eq!(fakes.store.all_users().len(), 0);
    assert!(fakes.store.all_sessions().is_empty());
}

#[tokio::test]
async fn accounts_are_scoped_to_the_provider_name() {
    let fakes = Fakes::new();
    let first = start(&fakes, "authelia", NewAccounts::Active).await;
    let jane = first
        .forward()
        .expect("enabled")
        .sign_in(ip(PROXY), &[b"jane"], &[], &client())
        .await
        .expect("signed in");
    // Another provider name over the same storage links the same user to a new account.
    let second = start(&fakes, "sso", NewAccounts::Active).await;
    let other = second
        .forward()
        .expect("enabled")
        .sign_in(ip(PROXY), &[b"jane"], &[], &client())
        .await
        .expect("signed in");
    assert_ne!(other.user.id, jane.user.id);
    assert!(!jane.user.is_pending());
}

#[tokio::test]
async fn disabled_accounts_get_no_session() {
    let fakes = Fakes::new();
    let auth = start(&fakes, "authelia", NewAccounts::Active).await;
    let forward = auth.forward().expect("enabled");
    let signed = forward
        .sign_in(ip(PROXY), &[b"jane"], &[], &client())
        .await
        .expect("signed in");
    let patch = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    fakes
        .store
        .update(
            None,
            signed.user.id,
            &patch,
            jiff::Timestamp::UNIX_EPOCH,
            &AcceptedWays::default(),
        )
        .await
        .expect("disabled");
    let error = forward
        .sign_in(ip(PROXY), &[b"jane"], &[], &client())
        .await
        .expect_err("disabled");
    assert_eq!(error.code(), "FORBIDDEN");
}

#[tokio::test]
async fn the_first_administrator_claims_setup_with_the_token() {
    let fakes = Fakes::new();
    let auth = start(&fakes, "authelia", NewAccounts::Pending).await;
    let forward = auth.forward().expect("enabled");
    let jane = forward
        .sign_in(ip(PROXY), &[b"jane"], &[], &client())
        .await
        .expect("signed in");
    let principal = auth.identify(jane.token.expose()).await.expect("session");
    let error = forward
        .setup(&principal, Some("wrong-setup-token"))
        .await
        .expect_err("wrong");
    assert!(matches!(error, AuthError::SetupRequired));
    let other = Principal::new(
        principal.user_id,
        principal.username.clone(),
        Role::User,
        SessionId::generate(),
    );
    let error = forward
        .setup(&other, Some(SETUP))
        .await
        .expect_err("not forward");
    assert_eq!(error.code(), "FORBIDDEN");
    let root = forward
        .setup(&principal, Some(SETUP))
        .await
        .expect("claimed");
    assert_eq!(root.role, Role::Administrator);
    assert!(!root.is_pending());
    assert!(!auth.setup_status().await.expect("status").needs_setup);
}

#[tokio::test]
async fn sessions_end_when_the_method_is_turned_off() {
    let fakes = Fakes::new();
    let auth = start(&fakes, "authelia", NewAccounts::Active).await;
    let signed = auth
        .forward()
        .expect("enabled")
        .sign_in(ip(PROXY), &[b"jane"], &[], &client())
        .await
        .expect("signed in");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password])
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    let restarted = AuthService::new(fakes.ports(), config)
        .await
        .expect("starts");
    assert!(restarted.forward().is_none());
    assert!(restarted.identify(signed.token.expose()).await.is_err());
}
