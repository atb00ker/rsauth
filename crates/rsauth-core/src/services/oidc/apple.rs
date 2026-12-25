//! Sign in with Apple on `OidcService`: its own verifier port and identities, sessions of the
//! `apple` method, its own setup route, and accounts apart from Google and OpenID Connect ones.

use crate::config::{APPLE_ISSUER, AuthConfig, OidcConfig, Signups};
use crate::error::AuthError;
use crate::ports::UserRepository;
use crate::services::AuthService;
use crate::services::fixture::{SETUP, client};
use crate::testing::SERVER;
use crate::testing::bind;
use crate::testing::{FakeVerifier, Fakes};
use crate::values::AuthMethod;

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "com.example.web";

async fn start(fakes: &Fakes, methods: &[AuthMethod]) -> AuthService {
    let apple = OidcConfig::apple(CLIENT)
        .clients(vec!["com.example.app".to_owned()])
        .build()
        .expect("valid");
    let google = OidcConfig::google("web.apps.googleusercontent.com")
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(methods.to_vec())
        .apple(apple)
        .google(google)
        .registration(Signups::Open)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

#[tokio::test]
async fn exchanges_an_apple_identity_token_for_a_session() {
    let fakes = Fakes::new();
    fakes.apple.accept(
        "id.jane",
        FakeVerifier::apple(
            "001234.abcd.0042",
            Some("x7k2p9@privaterelay.appleid.com"),
            &bind(SERVER, NONCE),
        ),
    );
    let auth = start(&fakes, &[AuthMethod::Apple]).await;
    assert!(auth.google().is_none());
    let apple = auth.apple().expect("enabled");
    assert_eq!(apple.method(), AuthMethod::Apple);
    let signed = apple
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    assert_eq!(signed.session.methods, [AuthMethod::Apple]);
    assert_eq!(signed.user.username.as_str(), "x7k2p9");
    assert!(signed.user.is_pending());
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Apple);
    let root = apple.setup(&principal, Some(SETUP)).await.expect("claimed");
    assert!(!root.is_pending());
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.methods, [AuthMethod::Apple]);
    let provider = status.apple.expect("apple");
    assert_eq!(provider.name, "Apple");
    assert_eq!(provider.issuer, APPLE_ISSUER);
    assert_eq!(provider.client_id, CLIENT);
}

#[tokio::test]
async fn apple_and_google_stay_apart() {
    let fakes = Fakes::new();
    fakes.apple.accept(
        "id.apple",
        FakeVerifier::apple("sub-jane", None, &bind(SERVER, NONCE)),
    );
    fakes.google.accept(
        "id.google",
        FakeVerifier::google("sub-jane", None, &bind(SERVER, NONCE)),
    );
    // A Google identity from the Apple verifier is refused.
    fakes.apple.accept(
        "id.forged",
        FakeVerifier::google("sub-bob", None, &bind(SERVER, NONCE)),
    );
    let auth = start(&fakes, &[AuthMethod::Apple, AuthMethod::Google]).await;
    let apple = auth.apple().expect("apple");
    let google = auth.google().expect("google");
    let first = apple
        .sign_in("id.apple", NONCE, &client())
        .await
        .expect("apple");
    let second = google
        .sign_in("id.google", NONCE, &client())
        .await
        .expect("google");
    assert_ne!(first.user.id, second.user.id);
    for (service, token) in [(apple, "id.google"), (apple, "id.forged")] {
        let error = service
            .sign_in(token, NONCE, &client())
            .await
            .expect_err("refused");
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{token}: {error:?}"
        );
    }
    let principal = auth.identify(second.token.expose()).await.expect("session");
    let error = apple
        .setup(&principal, Some(SETUP))
        .await
        .expect_err("not apple");
    assert_eq!(error.code(), "FORBIDDEN");
    // Without `apple` the sessions it issued no longer verify.
    let without = start(&fakes, &[AuthMethod::Google]).await;
    assert!(without.apple().is_none());
    let error = without
        .identify(first.token.expose())
        .await
        .expect_err("method off");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}

/// A server that passes a sign-in on: the client is connected to it, so the nonce it asks the
/// provider for is made for its address.
#[tokio::test]
async fn refuses_an_apple_sign_in_made_for_another_server() {
    let fakes = Fakes::new();
    let nonce = bind("https://other.example", NONCE);
    fakes
        .apple
        .accept("id.relayed", FakeVerifier::apple("001234", None, &nonce));
    let auth = start(&fakes, &[AuthMethod::Apple]).await;
    let service = auth.apple().expect("enabled");
    for sent in [NONCE, &nonce] {
        let error = service
            .sign_in("id.relayed", sent, &client())
            .await
            .expect_err("relayed");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    assert_eq!(fakes.store.count().await.expect("counted"), 0);
}
