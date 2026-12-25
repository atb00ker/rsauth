//! Auth0 sign-in on `OidcService`: its own verifier port and identities, sessions of the `auth0`
//! method, its own setup route, and accounts apart from those of another provider.

use crate::config::{AuthConfig, OidcConfig, Signups};
use crate::entities::Provider;
use crate::error::AuthError;
use crate::ports::UserRepository;
use crate::services::AuthService;
use crate::services::fixture::{SETUP, client};
use crate::testing::SERVER;
use crate::testing::bind;
use crate::testing::{FAKE_AUTH0_DOMAIN, FAKE_ISSUER, FakeVerifier, Fakes};
use crate::values::AuthMethod;

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "web";

async fn start(fakes: &Fakes, methods: &[AuthMethod]) -> AuthService {
    let auth0 = OidcConfig::auth0(FAKE_AUTH0_DOMAIN, CLIENT)
        .build()
        .expect("valid");
    let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(methods.to_vec())
        .auth0(auth0)
        .oidc(oidc)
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
async fn exchanges_an_auth0_id_token_for_a_session() {
    let fakes = Fakes::new();
    fakes.auth0.accept(
        "id.jane",
        FakeVerifier::auth0(
            "auth0|5f7c8ec7",
            Some("Jane.Doe@example.com"),
            &bind(SERVER, NONCE),
        ),
    );
    let auth = start(&fakes, &[AuthMethod::Auth0]).await;
    assert!(auth.oidc().is_none());
    let auth0 = auth.auth0().expect("enabled");
    assert_eq!(auth0.method(), AuthMethod::Auth0);
    let signed = auth0
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    assert_eq!(signed.session.methods, [AuthMethod::Auth0]);
    assert_eq!(signed.user.username.as_str(), "jane_doe");
    assert!(signed.user.is_pending());
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Auth0);
    let root = auth0.setup(&principal, Some(SETUP)).await.expect("claimed");
    assert!(!root.is_pending());
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.methods, [AuthMethod::Auth0]);
    assert!(status.oidc.is_none());
    let provider = status.auth0.expect("auth0");
    assert_eq!(provider.name, "Auth0");
    assert_eq!(provider.issuer, format!("https://{FAKE_AUTH0_DOMAIN}/"));
    assert_eq!(provider.client_id, CLIENT);
}

#[tokio::test]
async fn auth0_and_openid_connect_stay_apart() {
    let fakes = Fakes::new();
    // The same subject at both providers is two people.
    fakes.auth0.accept(
        "id.auth0",
        FakeVerifier::auth0("sub-jane", None, &bind(SERVER, NONCE)),
    );
    fakes.oidc.accept(
        "id.oidc",
        FakeVerifier::openid("sub-jane", Some("jane"), None, &bind(SERVER, NONCE)),
    );
    // An identity of another provider, or of another issuer, is refused.
    fakes.auth0.accept(
        "id.provider",
        FakeVerifier::openid("sub-bob", Some("bob"), None, &bind(SERVER, NONCE)),
    );
    let mut elsewhere = FakeVerifier::auth0("sub-jane", None, &bind(SERVER, NONCE));
    elsewhere.key.tenant = "https://other.example.com".to_owned();
    fakes.auth0.accept("id.issuer", elsewhere);
    let auth = start(&fakes, &[AuthMethod::Auth0, AuthMethod::Oidc]).await;
    let auth0 = auth.auth0().expect("auth0");
    let first = auth0
        .sign_in("id.auth0", NONCE, &client())
        .await
        .expect("auth0");
    let second = auth
        .oidc()
        .expect("oidc")
        .sign_in("id.oidc", NONCE, &client())
        .await
        .expect("oidc");
    assert_ne!(first.user.id, second.user.id);
    for token in ["id.oidc", "id.provider", "id.issuer"] {
        let error = auth0
            .sign_in(token, NONCE, &client())
            .await
            .expect_err("refused");
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{token}: {error:?}"
        );
    }
    let principal = auth.identify(second.token.expose()).await.expect("session");
    let error = auth0
        .setup(&principal, Some(SETUP))
        .await
        .expect_err("not auth0");
    assert_eq!(error.code(), "FORBIDDEN");
    assert_eq!(Provider::Auth0.as_str(), "auth0");
    // Without `auth0` the sessions it issued no longer verify.
    let without = start(&fakes, &[AuthMethod::Oidc]).await;
    assert!(without.auth0().is_none());
    let error = without
        .identify(first.token.expose())
        .await
        .expect_err("method off");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}

/// A server that passes a sign-in on: the client is connected to it, so the nonce it asks the
/// provider for is made for its address.
#[tokio::test]
async fn refuses_an_auth0_sign_in_made_for_another_server() {
    let fakes = Fakes::new();
    let nonce = bind("https://other.example", NONCE);
    fakes
        .auth0
        .accept("id.relayed", FakeVerifier::auth0("auth0|1", None, &nonce));
    let auth = start(&fakes, &[AuthMethod::Auth0]).await;
    let service = auth.auth0().expect("enabled");
    for sent in [NONCE, &nonce] {
        let error = service
            .sign_in("id.relayed", sent, &client())
            .await
            .expect_err("relayed");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    assert_eq!(fakes.store.count().await.expect("counted"), 0);
}
