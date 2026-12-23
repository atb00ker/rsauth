//! Okta sign-in on `OidcService`: its own verifier port and identities, sessions of the `okta`
//! method, its own setup route, and accounts apart from those of another provider.

use crate::config::{AuthConfig, OidcConfig, Signups};
use crate::entities::Provider;
use crate::error::AuthError;
use crate::services::AuthService;
use crate::services::fixture::{SETUP, client};
use crate::testing::{FAKE_ISSUER, FAKE_OKTA_ISSUER, FakeVerifier, Fakes};
use crate::values::AuthMethod;

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "web";

async fn start(fakes: &Fakes, methods: &[AuthMethod]) -> AuthService {
    let okta = OidcConfig::okta(FAKE_OKTA_ISSUER, CLIENT)
        .build()
        .expect("valid");
    let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .methods(methods.to_vec())
        .okta(okta)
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
async fn exchanges_an_okta_id_token_for_a_session() {
    let fakes = Fakes::new();
    fakes.okta.accept(
        "id.jane",
        FakeVerifier::okta("00u1a2b3", Some("Jane.Doe@example.com"), NONCE),
    );
    let auth = start(&fakes, &[AuthMethod::Okta]).await;
    assert!(auth.oidc().is_none());
    let okta = auth.okta().expect("enabled");
    assert_eq!(okta.method(), AuthMethod::Okta);
    let signed = okta
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    assert_eq!(signed.session.methods, [AuthMethod::Okta]);
    assert_eq!(signed.user.username.as_str(), "jane_doe");
    assert!(signed.user.is_pending());
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Okta);
    let root = okta.setup(&principal, Some(SETUP)).await.expect("claimed");
    assert!(!root.is_pending());
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.methods, [AuthMethod::Okta]);
    assert!(status.oidc.is_none());
    let provider = status.okta.expect("okta");
    assert_eq!(provider.name, "Okta");
    assert_eq!(provider.issuer, FAKE_OKTA_ISSUER);
    assert_eq!(provider.client_id, CLIENT);
}

#[tokio::test]
async fn okta_and_openid_connect_stay_apart() {
    let fakes = Fakes::new();
    // The same subject at both providers is two people.
    fakes
        .okta
        .accept("id.okta", FakeVerifier::okta("sub-jane", None, NONCE));
    fakes.oidc.accept(
        "id.oidc",
        FakeVerifier::openid("sub-jane", Some("jane"), None, NONCE),
    );
    // An identity of another provider, or of another issuer, is refused.
    fakes.okta.accept(
        "id.provider",
        FakeVerifier::openid("sub-bob", Some("bob"), None, NONCE),
    );
    let mut elsewhere = FakeVerifier::okta("sub-jane", None, NONCE);
    elsewhere.key.tenant = "https://other.example.com".to_owned();
    fakes.okta.accept("id.issuer", elsewhere);
    let auth = start(&fakes, &[AuthMethod::Okta, AuthMethod::Oidc]).await;
    let okta = auth.okta().expect("okta");
    let first = okta
        .sign_in("id.okta", NONCE, &client())
        .await
        .expect("okta");
    let second = auth
        .oidc()
        .expect("oidc")
        .sign_in("id.oidc", NONCE, &client())
        .await
        .expect("oidc");
    assert_ne!(first.user.id, second.user.id);
    for token in ["id.oidc", "id.provider", "id.issuer"] {
        let error = okta
            .sign_in(token, NONCE, &client())
            .await
            .expect_err("refused");
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{token}: {error:?}"
        );
    }
    let principal = auth.identify(second.token.expose()).await.expect("session");
    let error = okta
        .setup(&principal, Some(SETUP))
        .await
        .expect_err("not okta");
    assert_eq!(error.code(), "FORBIDDEN");
    assert_eq!(Provider::Okta.as_str(), "okta");
    // Without `okta` the sessions it issued no longer verify.
    let without = start(&fakes, &[AuthMethod::Oidc]).await;
    assert!(without.okta().is_none());
    let error = without
        .identify(first.token.expose())
        .await
        .expect_err("method off");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}
