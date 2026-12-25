//! Google sign-in on `OidcService`: its own verifier port and identities, sessions of the
//! `google` method, its own setup route, and nothing shared with OpenID Connect sign-in but the
//! record of exchanged tokens.

use crate::config::{AuthConfig, GOOGLE_ISSUER, NewAccounts, OidcConfig, Signups};
use crate::entities::Provider;
use crate::error::AuthError;
use crate::ports::UserRepository;
use crate::services::AuthService;
use crate::services::fixture::{SETUP, client};
use crate::testing::SERVER;
use crate::testing::bind;
use crate::testing::{FAKE_ISSUER, FakeVerifier, Fakes};
use crate::values::AuthMethod;

const NONCE: &str = "n-0S6_WzA2Mj";
const CLIENT: &str = "web.apps.googleusercontent.com";

async fn start(fakes: &Fakes, methods: &[AuthMethod]) -> AuthService {
    let google = OidcConfig::google(CLIENT)
        .new_accounts(NewAccounts::Active)
        .build()
        .expect("valid");
    let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
        .new_accounts(NewAccounts::Active)
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(methods.to_vec())
        .google(google)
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
async fn exchanges_a_google_id_token_for_a_session() {
    let fakes = Fakes::new();
    fakes.google.accept(
        "id.jane",
        FakeVerifier::google("1045", Some("Jane.Doe@example.com"), &bind(SERVER, NONCE)),
    );
    let auth = start(&fakes, &[AuthMethod::Google]).await;
    assert!(auth.oidc().is_none());
    let google = auth.google().expect("enabled");
    assert_eq!(google.method(), AuthMethod::Google);
    let signed = google
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    assert_eq!(signed.session.methods, [AuthMethod::Google]);
    assert_eq!(signed.user.username.as_str(), "jane_doe");
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Google);
    let root = google
        .setup(&principal, Some(SETUP))
        .await
        .expect("claimed");
    assert!(!root.is_pending());
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.methods, [AuthMethod::Google]);
    assert!(status.oidc.is_none());
    let provider = status.google.expect("google");
    assert_eq!(provider.name, "Google");
    assert_eq!(provider.issuer, GOOGLE_ISSUER);
    assert_eq!(provider.client_id, CLIENT);
}

#[tokio::test]
async fn google_and_openid_connect_stay_apart() {
    let fakes = Fakes::new();
    // The same subject at both providers is two people.
    fakes.google.accept(
        "id.google",
        FakeVerifier::google("sub-jane", None, &bind(SERVER, NONCE)),
    );
    fakes.oidc.accept(
        "id.oidc",
        FakeVerifier::openid("sub-jane", Some("jane"), None, &bind(SERVER, NONCE)),
    );
    // A token the OpenID Connect verifier names as Google's is refused there, and the reverse.
    fakes.oidc.accept(
        "id.forged",
        FakeVerifier::google("sub-bob", None, &bind(SERVER, NONCE)),
    );
    let mut forged = FakeVerifier::openid("sub-bob", Some("bob"), None, &bind(SERVER, NONCE));
    forged.key.tenant = GOOGLE_ISSUER.to_owned();
    fakes.google.accept("id.forged-oidc", forged);
    let auth = start(&fakes, &[AuthMethod::Google, AuthMethod::Oidc]).await;
    let google = auth.google().expect("google");
    let oidc = auth.oidc().expect("oidc");
    let first = google
        .sign_in("id.google", NONCE, &client())
        .await
        .expect("google");
    let second = oidc
        .sign_in("id.oidc", NONCE, &client())
        .await
        .expect("oidc");
    assert_ne!(first.user.id, second.user.id);
    // Each method reads only its own port: the OpenID Connect token is unknown to Google.
    for (service, token) in [
        (google, "id.oidc"),
        (oidc, "id.forged"),
        (google, "id.forged-oidc"),
    ] {
        let error = service
            .sign_in(token, NONCE, &client())
            .await
            .expect_err("refused");
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{token}: {error:?}"
        );
    }
    // Setup on the Google route needs a Google sign-in.
    let principal = auth.identify(second.token.expose()).await.expect("session");
    let error = google
        .setup(&principal, Some(SETUP))
        .await
        .expect_err("not google");
    assert_eq!(error.code(), "FORBIDDEN");
    assert_eq!(Provider::Google.as_str(), "google");
}

#[tokio::test]
async fn sessions_of_google_sign_in_end_with_the_method() {
    let fakes = Fakes::new();
    fakes.google.accept(
        "id.jane",
        FakeVerifier::google("sub-jane", None, &bind(SERVER, NONCE)),
    );
    let auth = start(&fakes, &[AuthMethod::Google, AuthMethod::Oidc]).await;
    let signed = auth
        .google()
        .expect("google")
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    let without = start(&fakes, &[AuthMethod::Oidc]).await;
    assert!(without.google().is_none());
    let error = without
        .identify(signed.token.expose())
        .await
        .expect_err("method off");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}

/// A server that passes a sign-in on: the client is connected to it, so the nonce it asks the
/// provider for is made for its address.
#[tokio::test]
async fn refuses_a_google_sign_in_made_for_another_server() {
    let fakes = Fakes::new();
    let nonce = bind("https://other.example", NONCE);
    fakes
        .google
        .accept("id.relayed", FakeVerifier::google("1045", None, &nonce));
    let auth = start(&fakes, &[AuthMethod::Google]).await;
    let service = auth.google().expect("enabled");
    for sent in [NONCE, &nonce] {
        let error = service
            .sign_in("id.relayed", sent, &client())
            .await
            .expect_err("relayed");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    assert_eq!(fakes.store.count().await.expect("counted"), 0);
}
