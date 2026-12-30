//! The functions-first flow without any HTTP framework, over core's in-memory fakes: what an
//! application on another framework does by hand. These tests build without the `axum` feature.

use rsauth_core::testing::SERVER;
use rsauth_core::testing::bind_challenge;
use std::net::IpAddr;

use rsauth_core::testing::Fakes;

#[cfg(feature = "password")]
use crate::fixture::capture_logs;
use crate::fixture::{PASSWORD, SETUP, confirm, login, register, sign_in};
use rsauth::{AuthConfig, AuthError, ClientInfo, IpRange, Role, RsAuth, bearer, client_ip};
#[cfg(feature = "password")]
use rsauth::{Email, SignupConfig};

#[cfg(feature = "email")]
use {
    async_trait::async_trait,
    rsauth::{AuthResult, EmailConfig, Mail, Mailer, NewAccessToken, Purpose, Scope},
    rsauth_core::testing::FakeMailer,
    std::time::Duration,
    tokio::sync::Notify,
};

const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn build() -> RsAuth {
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .rate_limit_per_minute(1)
        .trusted_proxies(vec!["10.0.0.0/8".parse::<IpRange>().expect("valid range")])
        .build()
        .expect("valid config");
    RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built")
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("valid address")
}

#[tokio::test]
async fn registers_signs_in_verifies_and_signs_out_without_a_framework() {
    let auth = build().await;
    // A request through a trusted proxy: the client is the nearest untrusted hop.
    let address = client_ip(
        Some(ip("10.0.0.1")),
        ["198.51.100.7"],
        auth.config().trusted_proxies(),
    );
    assert_eq!(address, Some(ip("198.51.100.7")));
    let client = ClientInfo::new(address, "example-agent/1.0");

    auth.opaque().expect("password sign-in is on by default");
    register(&auth, "root", &client).await;
    let signed = login(&auth, "root", &client).await;

    let header = format!("Bearer {}", signed.token.expose());
    let token = bearer(&header).expect("a bearer token");
    let principal = auth.service().verify(token).await.expect("verified");
    assert_eq!(principal.username.as_str(), "root");
    principal
        .require(Role::Administrator)
        .expect("the first account administers");

    auth.sessions()
        .expect("sessions")
        .logout(&principal)
        .await
        .expect("signed out");
    let error = auth.service().verify(token).await.expect_err("revoked");
    assert!(matches!(error, AuthError::Unauthorized));
    assert_eq!(error.status(), 401);
    assert_eq!(error.code(), "UNAUTHORIZED");
}

#[tokio::test]
async fn the_limiter_answers_429_with_a_wait() {
    let auth = build().await;
    let client = Some(ip("203.0.113.9"));
    auth.limiter().check(client).expect("first request");
    let error = auth.limiter().check(client).expect_err("over the limit");
    assert_eq!(error.status(), 429);
    assert!(error.retry_after_secs().is_some_and(|secs| secs > 0));
    assert_eq!(error.public_message(), error.to_string());
}

/// OpenID Connect sign-in without a framework: the ID token for a session, then the session
/// token on every request. The ports bring a fake verifier, so the test needs the `oidc` method
/// feature but no provider.
#[cfg(feature = "oidc")]
#[tokio::test]
async fn exchanges_an_oidc_id_token_without_a_framework() {
    use rsauth_core::testing::{FAKE_ISSUER, FakeVerifier, bind};

    use rsauth::ports::Ports;
    use rsauth::{AuthMethod, BuildError, OidcConfig};

    let config = || {
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Oidc])
            .oidc(
                OidcConfig::builder(FAKE_ISSUER, "my-app")
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.jane",
        FakeVerifier::openid("sub-jane", Some("jane"), None, &bind(SERVER, "nonce-1")),
    );
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config())
        .build()
        .await
        .expect("built");
    assert!(auth.opaque().is_none());
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let signed = auth
        .oidc()
        .expect("oidc sign-in")
        .sign_in("id.jane", "nonce-1", &client)
        .await
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .identify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert!(principal.pending);
    auth.sessions()
        .expect("sessions")
        .logout(&principal)
        .await
        .expect("signed out");

    // Ports without a verifier: the feature builds the HTTPS one, or the build fails.
    let bare = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
        fakes.vault_ports(),
    )
    .identities(fakes.store.clone());
    // Without a shared record of exchanged ID tokens, the method cannot run.
    let unrecorded = RsAuth::builder()
        .ports(bare.clone())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        unrecorded.err(),
        Some(BuildError::MethodUnavailable { method: "oidc", .. })
    ));
    let bare = bare.replays(fakes.store.clone());
    let built = RsAuth::builder().ports(bare).config(config()).build().await;
    if cfg!(feature = "oidc") {
        assert!(built.expect("built").oidc().is_some());
    } else {
        assert!(matches!(
            built.err(),
            Some(BuildError::MethodUnavailable { method: "oidc", .. })
        ));
    }
}

/// Forward-auth sign-in without a framework (ADR-021): the application passes the connection's
/// peer and the identity header's values, and gets a session; custom ports without identity
/// storage cannot run the method.
#[cfg(feature = "forward")]
#[tokio::test]
async fn exchanges_a_forward_identity_without_a_framework() {
    use rsauth::ports::Ports;
    use rsauth::{AuthMethod, BuildError, ForwardConfig};

    let config = || {
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Forward])
            .forward(
                ForwardConfig::builder("authelia", vec!["172.18.0.2".parse().expect("range")])
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config())
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let forward = auth.forward().expect("forward sign-in");
    let signed = forward
        .sign_in(Some(ip("172.18.0.2")), &[b"jane"], &[], &client)
        .await
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .identify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert_eq!(principal.method, AuthMethod::Forward);
    let error = forward
        .sign_in(Some(ip("203.0.113.9")), &[b"jane"], &[], &client)
        .await
        .expect_err("not from the proxy");
    assert_eq!(error.status(), 401);

    let bare = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
        fakes.vault_ports(),
    );
    let built = RsAuth::builder().ports(bare).config(config()).build().await;
    assert!(matches!(
        built.err(),
        Some(BuildError::MethodUnavailable {
            method: "forward",
            ..
        })
    ));
}

/// The provider of `method` is contacted only once the method is enabled and an ID token arrives:
/// building with the method compiled in but not in `AUTH_METHODS` builds no verifier, and building
/// with it enabled fetches nothing until the first token. `set` configures the method and
/// `service` reads its service.
#[cfg(any(
    feature = "apple",
    feature = "auth0",
    feature = "google",
    feature = "okta"
))]
async fn fetches_nothing_until_enabled_and_used(
    method: rsauth::AuthMethod,
    set: fn(rsauth::AuthConfigBuilder) -> rsauth::AuthConfigBuilder,
    service: fn(&RsAuth) -> Option<&std::sync::Arc<rsauth::OidcService>>,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rsauth_core::BoxError;

    use rsauth::AuthMethod;
    use rsauth::ports::Ports;

    #[derive(Default)]
    struct Counting(AtomicUsize);

    #[async_trait::async_trait]
    impl rsauth::oidc::DocumentSource for Counting {
        async fn fetch(&self, _url: &str) -> Result<Vec<u8>, BoxError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err("offline".into())
        }
    }

    let fakes = Fakes::new();
    let bare = || {
        Ports::new(
            fakes.store.clone(),
            fakes.store.clone(),
            fakes.tokens.clone(),
            fakes.clock.clone(),
            fakes.vault_ports(),
        )
        .identities(fakes.store.clone())
        .replays(fakes.store.clone())
    };
    let source = Arc::new(Counting::default());
    let off = RsAuth::builder()
        .ports(
            bare()
                .opaque_records(fakes.store.clone())
                .opaque(fakes.opaque.clone()),
        )
        .config(
            set(AuthConfig::builder().public_url(SERVER))
                .methods(vec![AuthMethod::Password])
                .opaque_setup(Fakes::SETUP)
                .build()
                .expect("valid"),
        )
        .oidc_documents(source.clone())
        .build()
        .await
        .expect("built");
    assert!(service(&off).is_none());
    let enabled = RsAuth::builder()
        .ports(bare())
        .config(
            set(AuthConfig::builder().public_url(SERVER))
                .methods(vec![method])
                .build()
                .expect("valid"),
        )
        .oidc_documents(source.clone())
        .build()
        .await
        .expect("built");
    assert_eq!(source.0.load(Ordering::SeqCst), 0, "nothing fetched yet");
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.e30.c2ln";
    let error = service(&enabled)
        .expect("enabled")
        .sign_in(token, "nonce-1", &client)
        .await
        .expect_err("offline");
    assert!(matches!(error, AuthError::Internal { .. }), "{error:?}");
    assert!(
        source.0.load(Ordering::SeqCst) > 0,
        "the first token fetches"
    );
}

#[cfg(feature = "google")]
#[tokio::test]
async fn google_fetches_nothing_until_enabled_and_used() {
    fetches_nothing_until_enabled_and_used(
        rsauth::AuthMethod::Google,
        |builder| {
            builder.google(
                rsauth::OidcConfig::google("web.apps.googleusercontent.com")
                    .build()
                    .expect("valid"),
            )
        },
        RsAuth::google,
    )
    .await;
}

#[cfg(feature = "apple")]
#[tokio::test]
async fn apple_fetches_nothing_until_enabled_and_used() {
    fetches_nothing_until_enabled_and_used(
        rsauth::AuthMethod::Apple,
        |builder| {
            builder.apple(
                rsauth::OidcConfig::apple("com.example.web")
                    .build()
                    .expect("valid"),
            )
        },
        RsAuth::apple,
    )
    .await;
}

#[cfg(feature = "okta")]
#[tokio::test]
async fn okta_fetches_nothing_until_enabled_and_used() {
    fetches_nothing_until_enabled_and_used(
        rsauth::AuthMethod::Okta,
        |builder| {
            builder.okta(
                rsauth::OidcConfig::okta("https://example.okta.com", "web")
                    .build()
                    .expect("valid"),
            )
        },
        RsAuth::okta,
    )
    .await;
}

#[cfg(feature = "auth0")]
#[tokio::test]
async fn auth0_fetches_nothing_until_enabled_and_used() {
    fetches_nothing_until_enabled_and_used(
        rsauth::AuthMethod::Auth0,
        |builder| {
            builder.auth0(
                rsauth::OidcConfig::auth0("example.auth0.com", "web")
                    .build()
                    .expect("valid"),
            )
        },
        RsAuth::auth0,
    )
    .await;
}

/// Email sign-in without a framework: start, answer, deliver, then redeem the mailed code for
/// a session. The builder refuses the method without a mailer.
#[cfg(feature = "email")]
#[tokio::test]
async fn signs_in_by_email_without_a_framework() {
    use std::sync::Arc;

    use rsauth::ports::Ports;
    use rsauth::{AuthMethod, BuildError, EmailConfig, Signups};
    use rsauth_core::testing::{FakeMailer, solve_captcha};

    let config = || {
        AuthConfig::builder()
            .public_url(SERVER)
            .methods(vec![AuthMethod::Email])
            .email(
                EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
                    .new_accounts(Signups::Open)
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    let bare = || {
        Ports::new(
            fakes.store.clone(),
            fakes.store.clone(),
            fakes.tokens.clone(),
            fakes.clock.clone(),
            fakes.vault_ports(),
        )
        .emails(fakes.store.clone())
    };
    let built = RsAuth::builder()
        .ports(bare())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        built.err(),
        Some(BuildError::MethodUnavailable {
            method: "email",
            ..
        })
    ));
    let mailer = Arc::new(FakeMailer::new());
    // Without a shared record of used captcha answers, the captcha cannot run.
    let unrecorded = RsAuth::builder()
        .ports(bare())
        .mailer(mailer.clone())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        unrecorded.err(),
        Some(BuildError::MethodUnavailable {
            method: "email",
            ..
        })
    ));
    let auth = RsAuth::builder()
        .ports(
            bare()
                .replays(fakes.store.clone())
                .keyed(fakes.tokens.clone()),
        )
        .mailer(mailer.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let email = auth.email().expect("email sign-in");
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    // The client's widget solves the challenge; its payload comes with the request.
    let challenge = email.captcha().expect("made").expect("on");
    let answer = solve_captcha(fakes.tokens.as_ref(), &challenge);
    let started = email
        .start("jane@example.com", Some(&answer), &client)
        .await;
    let delivery = started.expect("started");
    let request = delivery.request().expose().to_owned();
    // Answer the client with the handle here, then deliver (in a server: `tokio::spawn(delivery.send())`).
    delivery.send().await.expect("delivered");
    let mail = mailer.last("jane@example.com").expect("mailed");
    let signed = email
        .redeem_code("jane@example.com", &mail.code()[..9], &request, &client)
        .await
        .expect("redeemed")
        .session()
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .verify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
}

#[tokio::test]
async fn every_account_has_a_vault() {
    let auth = build().await;
    let vault = auth.vault();
    assert_eq!(
        vault
            .status(rsauth::UserId::generate())
            .await
            .expect("read"),
        None
    );
}

/// `AUTH_END_TO_END_BY_DEFAULT` starts only in an application whose clients show the recovery
/// key at sign-up, and `GET /auth/setup` tells them.
#[tokio::test]
async fn end_to_end_by_default_needs_the_clients_step() {
    let env: std::collections::HashMap<&str, &str> = [
        ("AUTH_PUBLIC_URL", SERVER),
        ("AUTH_OPAQUE_KEY", Fakes::SETUP),
        ("AUTH_END_TO_END_BY_DEFAULT", "true"),
    ]
    .into();
    let config = AuthConfig::parse(&env).expect("valid config");
    assert!(config.end_to_end_by_default());
    let error = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config.clone())
        .build()
        .await
        .expect_err("no step declared");
    assert!(
        matches!(error, rsauth::BuildError::EndToEndUnsupported),
        "{error:?}"
    );
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .clients_show_recovery_key()
        .build()
        .await
        .expect("declared");
    let setup = auth.service().setup_status().await.expect("read");
    assert!(setup.end_to_end_by_default);
    let off = build().await.service().setup_status().await.expect("read");
    assert!(!off.end_to_end_by_default, "off by default");
}

#[tokio::test]
async fn access_tokens_run_only_while_they_are_on() {
    let auth = build().await;
    assert!(auth.access_tokens().is_none(), "off by default");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .access_tokens(true)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    assert!(auth.access_tokens().is_some());
    let mut ports = Fakes::new().ports();
    ports.access_tokens = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, rsauth::BuildError::AccessTokensUnavailable));
}

/// Two-factor sign-in by hand: the outcome of the first factor tells the application what to
/// answer, and the second step finishes it.
#[tokio::test]
async fn two_factor_sign_in_runs_without_a_framework() {
    use rsauth::{MfaConfig, SignIn};
    use rsauth_core::{Clock, totp};

    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let fakes = Fakes::new();
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let mfa = auth.mfa().expect("two-factor on");
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    confirm(&auth, &root, &client).await;
    let setup = mfa.begin(&root).await.expect("begins");
    let secret: Vec<u8> = {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
        for char in setup.secret.bytes() {
            let value = ALPHABET
                .iter()
                .position(|symbol| *symbol == char)
                .expect("base32");
            bits = (bits << 5) | u32::try_from(value).expect("small");
            count += 5;
            if count >= 8 {
                count -= 8;
                bytes.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
            }
        }
        bytes
    };
    let code = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &code(0), &client, None)
        .await
        .expect("confirms");
    let outcome = sign_in(&auth, "root", PASSWORD, &client)
        .await
        .expect("correct password");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("a second step");
    };
    let signed = mfa
        .verify(step.challenge.expose(), &code(1), &client)
        .await
        .expect("second factor");
    assert_eq!(signed.session.assurance, rsauth::Assurance::Aal2);
    // Without storage for it, the builder refuses to start.
    let mut ports = Fakes::new().ports();
    ports.mfa = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, rsauth::BuildError::MfaUnavailable { .. }));
}

/// Security keys by hand: options for the browser, its JSON fields decoded with
/// `Attestation::decode` and `Assertion::decode`, and the key as the second step of sign-in.
/// The verifier is core's `FakeKeys`.
#[tokio::test]
async fn security_keys_run_without_a_framework() {
    use rsauth::base64url as base64;
    use rsauth::{
        Assertion, Attestation, MfaConfig, SignIn, WebAuthnConfig, check_credential, check_prf,
    };
    use rsauth_core::testing::FakeKeys;

    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let mfa = auth.mfa().expect("two-factor on");
    assert!(mfa.webauthn());
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    confirm(&auth, &root, &client).await;
    // What the browser sends back, as base64url text in `credential.toJSON()`.
    let options = mfa.register_options(&root, false).await.expect("options");
    let made = FakeKeys::attestation(
        b"key-1",
        b"public-1",
        &bind_challenge(SERVER, &options.challenge),
    );
    let response = Attestation::decode(
        &base64::encode(&made.credential_id),
        &base64::encode(&made.client_data),
        &base64::encode(&made.attestation_object),
        vec!["usb".to_owned()],
        Some(true),
    )
    .expect("valid fields");
    let key = mfa
        .register(&root, &response, Some("Desk key"), false, None)
        .await
        .expect("registers");
    assert_eq!(key.label, "Desk key");
    let outcome = sign_in(&auth, "root", PASSWORD, &client)
        .await
        .expect("correct password");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("a second step");
    };
    let options = mfa
        .sign_in_options(step.challenge.expose(), &client)
        .await
        .expect("options");
    assert_eq!(options.allow.len(), 1);
    let asserted = FakeKeys::assertion(
        b"key-1",
        b"public-1",
        &bind_challenge(SERVER, &options.challenge),
        1,
    );
    let assertion = Assertion::decode(
        &base64::encode(&asserted.credential_id),
        &base64::encode(&asserted.client_data),
        &base64::encode(&asserted.authenticator_data),
        &base64::encode(&asserted.signature),
        None,
    )
    .expect("valid fields");
    let signed = mfa
        .verify(step.challenge.expose(), &assertion, &client)
        .await
        .expect("second factor");
    assert_eq!(signed.session.assurance, rsauth::Assurance::Aal2);
    let error = Assertion::decode("not base64!", "e30", "AAAA", "AAAA", None).expect_err("bad id");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    let error = check_credential("public-key", "AQID", "AQIE").expect_err("id is not rawId");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    // A body carrying PRF results (a vault secret) is refused by any framework.
    check_prf(false).expect("no PRF results");
    let error = check_prf(true).expect_err("PRF results");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    // Without key storage the builder refuses to start; without a verifier only when the
    // `webauthn` feature cannot supply one.
    let mut ports = Fakes::new().ports();
    ports.passkeys = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config.clone())
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, rsauth::BuildError::MfaUnavailable { .. }));
    let mut ports = Fakes::new().ports();
    ports.webauthn = None;
    let built = RsAuth::builder().ports(ports).config(config).build().await;
    if cfg!(feature = "webauthn") {
        let auth = built.expect("the built-in verifier");
        assert!(auth.mfa().expect("two-factor on").webauthn());
    } else {
        let error = built.expect_err("no verifier");
        assert!(matches!(error, rsauth::BuildError::MfaUnavailable { .. }));
    }
}

/// Security keys through the JSON of the contracts, as an application on another framework
/// sends and reads it: the options with the core's policy, and the browser's credential with
/// the shape checks.
#[cfg(feature = "contracts")]
#[tokio::test]
async fn security_key_json_runs_without_a_framework() {
    use rsauth::base64url;
    use rsauth::contracts::{
        WebAuthnCreationOptions, WebAuthnRegistration, WebAuthnRequestOptions,
    };
    use rsauth::{Attestation, MfaConfig, WebAuthnConfig};
    use rsauth_core::testing::FakeKeys;

    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    confirm(&auth, &root, &client).await;
    let mfa = auth.mfa().expect("two-factor on");
    let options = mfa.register_options(&root, false).await.expect("options");
    let json = serde_json::to_value(WebAuthnCreationOptions::from(&options)).expect("json");
    assert_eq!(json["attestation"], "none");
    assert_eq!(json["authenticatorSelection"]["residentKey"], "preferred");
    assert_eq!(
        json["authenticatorSelection"]["userVerification"],
        "preferred"
    );
    assert_eq!(json["extensions"]["credProps"], true);
    assert_eq!(json["challenge"], base64url::encode(&options.challenge));
    let made = FakeKeys::attestation(
        b"key-1",
        b"public-1",
        &bind_challenge(SERVER, &options.challenge),
    );
    let raw_id = base64url::encode(&made.credential_id);
    let browser = |id: &str, kind: &str| {
        serde_json::from_value::<WebAuthnRegistration>(serde_json::json!({
            "id": id,
            "rawId": raw_id,
            "type": kind,
            "response": {
                "clientDataJSON": base64url::encode(&made.client_data),
                "attestationObject": base64url::encode(&made.attestation_object),
                "transports": ["usb"],
            },
            "clientExtensionResults": { "credProps": { "rk": true } },
        }))
        .expect("valid json")
    };
    for (id, kind) in [("AQID", "public-key"), (raw_id.as_str(), "password")] {
        let error = Attestation::try_from(&browser(id, kind)).expect_err("refused");
        assert_eq!(error.code(), "VALIDATION_ERROR");
    }
    let mut leaked = browser(&raw_id, "public-key");
    leaked.client_extension_results.prf = Some(rsauth::contracts::WebAuthnPrfOutputs {
        enabled: Some(true),
        results: true,
    });
    let error = Attestation::try_from(&leaked).expect_err("PRF results");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    let response = Attestation::try_from(&browser(&raw_id, "public-key")).expect("valid");
    assert_eq!(response.discoverable, Some(true));
    let key = mfa
        .register(&root, &response, None, false, None)
        .await
        .expect("registers");
    let options = mfa.step_up_options(&root).await.expect("options");
    let json = serde_json::to_value(WebAuthnRequestOptions::from(&options)).expect("json");
    assert_eq!(
        json["allowCredentials"][0]["id"],
        base64url::encode(&key.credential_id)
    );
    assert_eq!(json["allowCredentials"][0]["type"], "public-key");
    assert_eq!(json["userVerification"], "preferred");
}

/// The client and the server accept the same Argon2id parameters at every edge, so a slot one
/// side makes the other never refuses.
#[cfg(feature = "vault")]
#[test]
fn the_client_and_the_server_agree_on_kdf_bounds() {
    use rsauth_core::values::{MAX_LANES, MAX_MEMORY, MAX_PASSES, MIN_MEMORY, STRONG_MEMORY};

    let salt = rsauth_core::values::base64::encode(&[1; 16]);
    let memories = [
        MIN_MEMORY - 1,
        MIN_MEMORY,
        STRONG_MEMORY - 1,
        STRONG_MEMORY,
        65536,
        MAX_MEMORY,
        MAX_MEMORY + 1,
    ];
    let passes = [0, 1, 2, MAX_PASSES, MAX_PASSES + 1];
    let lanes = [0, 1, MAX_LANES, MAX_LANES + 1];
    for &m in &memories {
        for &t in &passes {
            for &p in &lanes {
                let client = rsauth::vault::KdfParams {
                    alg: "argon2id".to_owned(),
                    m,
                    t,
                    p,
                    salt: salt.clone(),
                }
                .check()
                .is_ok();
                let server =
                    rsauth_core::KdfParams::parse("argon2id", m, t, p, &salt, "kdf").is_ok();
                assert_eq!(client, server, "m {m}, t {t}, p {p}");
            }
        }
    }
    assert_eq!(rsauth_vault::kdf::MIN_MEMORY, MIN_MEMORY);
    assert_eq!(rsauth_vault::kdf::MAX_MEMORY, MAX_MEMORY);
    assert_eq!(rsauth_vault::kdf::STRONG_MEMORY, STRONG_MEMORY);
    assert_eq!(rsauth_vault::kdf::MAX_PASSES, MAX_PASSES);
    assert_eq!(rsauth_vault::kdf::MAX_LANES, MAX_LANES);
}

/// The client, the server and the Zod schemas state the same limits.
#[cfg(feature = "vault")]
#[test]
fn the_client_server_and_schemas_agree_on_limits() {
    use rsauth_core::{MAX_CHANGES, MAX_MEMBERS, MAX_NOTE_CHARS, MAX_PRIVATE_GROUPS, MAX_SLOTS};

    assert_eq!(rsauth_vault::MAX_SLOTS, MAX_SLOTS);
    assert_eq!(rsauth_vault::MAX_MEMBERS, MAX_MEMBERS);
    assert_eq!(rsauth_vault::MAX_CHANGES, MAX_CHANGES);
    // Without the digit separators, which TypeScript may write or leave out.
    let schema = include_str!("../../../../packages/contracts/ts/index.ts").replace('_', "");
    let limits = [
        (
            format!("slots: z.array(vaultSlotRequestSchema).min(1).max({MAX_SLOTS}),"),
            2,
        ),
        (
            format!("accounts: z.array(z.uuid()).min(1).max({MAX_MEMBERS}),"),
            1,
        ),
        (
            format!("grants: z.array(sharingGrantSchema).max({MAX_MEMBERS}).optional(),"),
            1,
        ),
        (
            format!("groups: z.array(sharingGroupChangeSchema).max({MAX_CHANGES}).optional(),"),
            1,
        ),
        (
            format!("delete: z.array(chosenId).max({MAX_CHANGES}).optional(),"),
            1,
        ),
        (format!("count >= 1 && count <= {MAX_CHANGES};"), 1),
        (
            format!("own: z.array(vaultOwnSlotSchema).max({MAX_PRIVATE_GROUPS}).optional(),"),
            1,
        ),
        (
            format!("note: z.string().trim().max({MAX_NOTE_CHARS}).optional(),"),
            1,
        ),
    ];
    for (limit, times) in limits {
        let limit = limit.replace('_', "");
        assert_eq!(schema.matches(&limit).count(), times, "{limit}");
    }
}

/// The client and the server write the same base64url and refuse the same non-canonical text
/// (padding, standard alphabet, stray bits, whitespace).
#[cfg(feature = "vault")]
#[test]
fn the_client_and_the_server_agree_on_base64() {
    use rsauth_core::values::base64;

    for length in 0..70usize {
        let bytes: Vec<u8> = (0..length)
            .map(|index| (index * 37 + length) as u8)
            .collect();
        let text = rsauth::vault::encoding::encode(&bytes);
        assert_eq!(text, base64::encode(&bytes));
        assert_eq!(base64::decode(&text).as_deref(), Some(bytes.as_slice()));
        assert_eq!(
            rsauth::vault::encoding::decode(&text, "x").ok().as_deref(),
            Some(bytes.as_slice())
        );
    }
    for text in [
        "AQ==", "AQ=", "a+b/", "AR", "AB", "A", " AQ", "AQ\n", "A Q", "AQ.", "\u{e9}",
    ] {
        let client = rsauth::vault::encoding::decode(text, "x").ok();
        let server = base64::decode(text);
        assert_eq!(client, server, "{text:?}");
    }
}

/// What the client library makes, the service accepts, and what the service stores, the client
/// checks: the two halves agree on the formats, the sort order, the proof, and the server slot of
/// ADR-029, with the real boxes of `rsauth-crypto` on core's in-memory store.
#[cfg(all(feature = "vault", feature = "crypto"))]
pub(crate) mod agreement {
    use std::sync::Arc;

    use rsauth::ports::{MfaCipher, ShaDigest, VaultBoxes, VaultKeys};
    use rsauth::vault::{
        Access, Current, DeviceKey, Header, Identity, Keys, Memory, RecoveryKey, SaveSharing,
        Secret, Standing, State, VaultError, new_id, prf, standing, unlock,
    };
    use rsauth::{
        AuthConfig, ClientInfo, EncryptionConfig, NewVault, OwnSlotInput, Principal,
        PublicKeyInput, RekeyedSlot, RsAuth, SharingInput, SlotInput, VaultChange,
    };
    use rsauth_core::testing::{Fakes, SERVER};

    use crate::fixture::{SETUP, register};

    const OTHER_KEY: &str = "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg";

    fn input(slot: &rsauth::vault::Slot) -> SlotInput {
        let kind = serde_json::to_value(slot.kind).expect("kind");
        let input = SlotInput::new(
            slot.id.clone(),
            kind.as_str().expect("text"),
            slot.scheme.clone(),
            slot.label.clone(),
            slot.wrap.clone(),
        );
        let input = match (&slot.prf_salt, &slot.credential_id) {
            (Some(salt), Some(id)) => input.security_key(salt.clone(), id.clone()),
            _ => input,
        };
        let input = match &slot.salt {
            Some(salt) => input.password(salt.clone()),
            None => input,
        };
        match &slot.rp_id {
            Some(rp_id) => input.rp_id(rp_id.clone()),
            None => input,
        }
    }

    fn sharing(save: &SaveSharing) -> SharingInput {
        SharingInput::new(
            save.revision,
            save.proof.as_str(),
            save.kid.clone(),
            PublicKeyInput {
                scheme: save.public_key.scheme.clone(),
                encryption: save.public_key.encryption.clone(),
                signing: save.public_key.signing.clone(),
                vouch: save.public_key.vouch.clone(),
            },
            save.sealed.clone(),
            save.trust.clone(),
        )
    }

    fn new_vault(
        request: &rsauth::vault::NewVault,
        slots: &[rsauth::vault::Slot],
        save: &SaveSharing,
        server: Option<&String>,
    ) -> NewVault {
        let vault = NewVault::new(
            request.scheme.clone(),
            request.kid.clone(),
            request.verifier.clone(),
            request.seal.clone(),
            slots.iter().map(input).collect(),
            sharing(save),
        )
        .epoch(request.epoch);
        match server {
            Some(sealed) => vault.server_key(sealed.clone()),
            None => vault,
        }
    }

    pub(crate) fn rotation(rotation: &rsauth::vault::Rotation) -> rsauth::Rotation {
        let vault = NewVault::new(
            rotation.scheme.clone(),
            rotation.kid.clone(),
            rotation.verifier.clone(),
            rotation.seal.clone(),
            rotation.slots.iter().map(input).collect(),
            sharing(&rotation.sharing),
        );
        let vault = match &rotation.server_key {
            Some(sealed) => vault.server_key(sealed.clone()),
            None => vault,
        };
        rsauth::Rotation::new(
            rotation.epoch,
            rotation.proof.as_str(),
            vault,
            rotation.retired_seal.clone(),
            rotation.retired_wrap.clone(),
            rotation
                .own
                .iter()
                .map(|slot| RekeyedSlot {
                    group: slot.id.clone(),
                    slot: OwnSlotInput {
                        kid: slot.kid.clone(),
                        sealed: slot.sealed.clone(),
                        parent: slot.parent.clone(),
                    },
                })
                .collect(),
        )
    }

    pub(crate) fn change(change: &rsauth::vault::Change) -> VaultChange {
        let mut core = VaultChange::new(change.epoch, change.proof.as_str(), change.seal.clone());
        core.add = change.add.iter().map(input).collect();
        core.replace = change.replace.iter().map(input).collect();
        core.remove.clone_from(&change.remove);
        core.server_key.clone_from(&change.server_key);
        core
    }

    /// The stored vault as the server's response carries it.
    pub(crate) fn header(vault: &rsauth::Vault) -> Header {
        Header {
            scheme: vault.scheme.as_str().to_owned(),
            kid: vault.kid.as_str().to_owned(),
            epoch: vault.epoch,
            verifier: vault.verifier.as_str().to_owned(),
            seal: vault.seal.as_str().to_owned(),
            slots: vault
                .slots
                .iter()
                .map(|slot| rsauth::vault::Slot {
                    id: slot.id.to_string(),
                    kind: serde_json::from_value(serde_json::json!(slot.kind.as_str()))
                        .expect("kind"),
                    scheme: slot.scheme.as_str().to_owned(),
                    label: slot.label.as_str().to_owned(),
                    wrap: slot
                        .wrap
                        .as_ref()
                        .map_or_else(String::new, |wrap| wrap.as_str().to_owned()),
                    kdf: None,
                    prf_salt: slot.prf_salt.as_ref().map(|salt| salt.as_str().to_owned()),
                    credential_id: slot.credential_id.as_ref().map(|id| id.as_str().to_owned()),
                    rp_id: slot.rp_id.as_ref().map(|id| id.as_str().to_owned()),
                    salt: slot.salt.as_ref().map(|salt| salt.as_str().to_owned()),
                    stale: slot.stale,
                })
                .collect(),
        }
    }

    fn retired(keys: &[rsauth::RetiredKey]) -> Vec<rsauth::vault::RetiredKey> {
        keys.iter()
            .map(|key| rsauth::vault::RetiredKey {
                kid: key.kid.as_str().to_owned(),
                epoch: key.epoch,
                next_kid: key.next.as_ref().map(|next| next.kid.as_str().to_owned()),
                seal: key.next.as_ref().map(|next| next.seal.as_str().to_owned()),
                wrap: key.next.as_ref().map(|next| next.wrap.as_str().to_owned()),
            })
            .collect()
    }

    fn random() -> impl FnMut(&mut [u8]) {
        let mut counter = 0u8;
        move |bytes: &mut [u8]| {
            for byte in bytes {
                counter = counter.wrapping_add(13);
                *byte = counter;
            }
        }
    }

    /// A service on `fakes` with the real boxes under `key` (and `previous` while it is replaced).
    async fn build(fakes: &Fakes, key: &str, previous: Option<&str>) -> RsAuth {
        let encryption = EncryptionConfig::new(key).expect("a valid key");
        let encryption = match previous {
            Some(previous) => encryption.previous(previous).expect("a valid key"),
            None => encryption,
        };
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("valid config");
        let mut ports = fakes.ports();
        ports.vault.digest = Arc::new(ShaDigest);
        ports.vault.keys = VaultKeys::new(Arc::new(MfaCipher), Arc::new(VaultBoxes), &encryption);
        RsAuth::builder()
            .ports(ports)
            .config(config)
            .build()
            .await
            .expect("built")
    }

    async fn root(auth: &RsAuth) -> Principal {
        let client = ClientInfo::new(None, "example-agent/1.0");
        let signed = register(auth, "root", &client).await;
        auth.service()
            .verify(signed.token.expose())
            .await
            .expect("verified")
    }

    #[tokio::test]
    async fn slots_and_changes_check_on_both_sides() {
        let fakes = Fakes::new();
        let auth = build(&fakes, Fakes::ENCRYPTION_KEY, None).await;
        let caller = root(&auth).await;
        let account = caller.user_id.to_string();
        let mut random = random();
        let keys = Keys::generate(&mut random);
        let identity = Identity::generate(&mut random, &account).expect("identity");
        let recovery = RecoveryKey::generate(&mut random);
        let (first, second) = (new_id(&mut random), new_id(&mut random));
        let slots = vec![
            keys.recovery(&mut random, &first, " Paper ", &recovery)
                .expect("slot"),
            keys.recovery(&mut random, &second, "Safe", &recovery)
                .expect("slot"),
        ];
        let start = auth.vault().next(&caller).await.expect("start epoch");
        let request = keys
            .create(&mut random, &identity, slots, None, start)
            .expect("request");
        let vault = auth
            .vault()
            .create(
                &caller,
                new_vault(&request, &request.slots, &request.sharing, None),
            )
            .await
            .expect("stored");
        let stored = header(&vault);
        keys.check(&stored).expect("the stored header checks");
        let id = stored.slots[0].id.clone();
        let opened = unlock(&stored, &id, &Secret::RecoveryKey(&recovery), None).expect("unlocks");
        assert_eq!(opened.export(), keys.export());

        // A change made by the client is accepted with its proof and checks afterwards.
        let third = new_id(&mut random);
        let added = keys
            .security_key(
                &mut random,
                &third,
                "Key",
                &prf::Target::new(&[4; 32], &[5; 32]).expect("target"),
                &[6; 32],
                "vault.example.com",
            )
            .expect("slot");
        let (sent, expected) = keys
            .change(&stored, Some(stored.epoch))
            .remove(id)
            .insert(added)
            .finish()
            .expect("change");
        let vault = auth
            .vault()
            .change(&caller, change(&sent))
            .await
            .expect("accepted");
        let stored = header(&vault);
        assert_eq!(stored, expected);
        keys.check(&stored).expect("checks");
        assert!(
            stored
                .slots
                .iter()
                .any(|slot| slot.rp_id.as_deref() == Some("vault.example.com"))
        );
    }

    /// The whole life of an account under ADR-029: the server opens it without a question, a new
    /// device gets the key from the server, replacing the server's secret changes nothing anyone
    /// sees, turning on end-to-end encryption shuts the server out, a device that saw the switch
    /// refuses the old header, the switch back needs no new encryption, and starting over ends.
    #[tokio::test]
    async fn an_account_lives_through_every_setting() {
        let fakes = Fakes::new();
        let auth = build(&fakes, Fakes::ENCRYPTION_KEY, None).await;
        let caller = root(&auth).await;
        let user = caller.user_id;
        let account = user.to_string();
        let mut random = random();

        // First sign-in: a vault with only the server slot, and nothing to ask.
        let keys = Keys::generate(&mut random);
        let identity = Identity::generate(&mut random, &account).expect("identity");
        let server = auth.vault().server_key().to_owned();
        let request = keys
            .create(&mut random, &identity, Vec::new(), Some(&server), 1)
            .expect("request");
        let vault = auth
            .vault()
            .create(
                &caller,
                new_vault(
                    &request,
                    &request.slots,
                    &request.sharing,
                    request.server_key.as_ref(),
                ),
            )
            .await
            .expect("stored");
        let first = header(&vault);
        assert!(auth.vault().server_can_open(user).await.expect("read"));
        let Standing::Ready(memory) =
            standing(Some(&keys), &Memory::new(), Some(&first), &[]).expect("standing")
        else {
            panic!("the device holds the key");
        };
        assert_eq!(memory.access(), Some(Access::Server));

        // A job of the application's server opens it, and drops the key.
        let opened = auth
            .vault()
            .open_for(user, "test job", |key| async move {
                Ok::<_, rsauth::AuthError>(rsauth::vault::to_keys(&key).expect("keys").export())
            })
            .await
            .expect("opened");
        assert_eq!(opened, keys.export());

        // A second device asks the server and checks the answer against the header.
        let device = DeviceKey::generate(&mut random);
        let (kid, sealed) = auth
            .vault()
            .open(&caller, device.public())
            .await
            .expect("handed over");
        assert_eq!(kid.as_str(), first.kid);
        let second = device
            .open(&Memory::new(), &first, &account, &sealed)
            .expect("the device opens it");
        assert_eq!(second.export(), keys.export());

        // The operator replaces the server's secret: the copies are sealed again, the server
        // still opens the account, and the header no device checks changed at all.
        let replaced = build(&fakes, OTHER_KEY, Some(Fakes::ENCRYPTION_KEY)).await;
        assert_ne!(replaced.vault().server_key(), server);
        let opened = replaced
            .vault()
            .open_for(user, "test job", |key| async move {
                Ok::<_, rsauth::AuthError>(rsauth::vault::to_keys(&key).expect("keys").export())
            })
            .await
            .expect("opened under the previous key");
        assert_eq!(opened, keys.export());
        let unchanged = replaced.vault().get(&caller).await.expect("read");
        assert_eq!(header(&unchanged), first);
        let auth = replaced;
        let server = auth.vault().server_key().to_owned();

        // Turning on end-to-end encryption: new data key and sharing key, the slot goes.
        let next = Keys::generate(&mut random);
        let recovery = RecoveryKey::generate(&mut random);
        let id = new_id(&mut random);
        let slot = next
            .recovery(&mut random, &id, "Paper", &recovery)
            .expect("slot");
        let state = auth.sharing().get(&caller).await.expect("read");
        let (_, trust) = rsauth::vault::Sharing {
            revision: state.revision,
            kid: state.kid.as_str().to_owned(),
            public_key: rsauth::vault::PublicKey {
                scheme: state.public_key.scheme.as_str().to_owned(),
                encryption: state.public_key.encryption.as_str().to_owned(),
                signing: state.public_key.signing.as_str().to_owned(),
                vouch: None,
            },
            sealed: state.sealed.as_str().to_owned(),
            trust: state.trust.as_str().to_owned(),
        }
        .open(&keys, &account, 0, Access::Server)
        .expect("sharing opens");
        let closing = next
            .enable_end_to_end(
                &mut random,
                Current {
                    keys: &keys,
                    header: &first,
                    seen: Some(memory.epoch()),
                },
                vec![slot],
                State {
                    identity: &identity,
                    trust: &trust,
                    revision: state.revision,
                },
                &rsauth::vault::KeyRing::new(),
            )
            .expect("closing");
        assert!(closing.rotation.server_key.is_none());
        let vault = auth
            .vault()
            .rotate(&caller, rotation(&closing.rotation))
            .await
            .expect("rotated");
        let closed = header(&vault);
        assert_eq!(closed, closing.header);
        assert!(!auth.vault().server_can_open(user).await.expect("read"));
        let error = auth
            .vault()
            .open(&caller, device.public())
            .await
            .expect_err("closed");
        assert!(matches!(error, rsauth::AuthError::VaultClosed), "{error:?}");
        let error = auth
            .vault()
            .open_for(user, "test job", |_| async {
                Ok::<_, rsauth::AuthError>(())
            })
            .await
            .expect_err("closed");
        assert!(matches!(error, rsauth::AuthError::VaultClosed), "{error:?}");
        let gone = retired(&auth.vault().retired(&caller, None).await.expect("retired"));
        let Standing::Ready(memory) =
            standing(Some(&next), &memory, Some(&closed), &gone).expect("standing")
        else {
            panic!("the device holds the new key");
        };
        assert_eq!(memory.access(), Some(Access::EndToEnd));

        // A server that lies: the old header with its server slot, a server slot handed to the
        // device, no vault at all.
        let refused = standing(Some(&keys), &memory, Some(&first), &[]).expect_err("rollback");
        assert!(matches!(refused, VaultError::Rollback), "{refused:?}");
        let refused = device
            .open(&memory, &first, &account, &sealed)
            .expect_err("never from the server again");
        assert!(matches!(refused, VaultError::EndToEnd), "{refused:?}");
        let refused = standing(Some(&next), &memory, None, &gone).expect_err("no vault");
        assert!(!matches!(refused, VaultError::StartedOver), "{refused:?}");

        // Switching back: a slot for the server with the proof, nothing encrypted again.
        let (sent, expected) = next
            .change(&closed, Some(memory.epoch()))
            .open_to_server(&mut random, &server, &account)
            .expect("slot")
            .finish()
            .expect("change");
        let vault = auth
            .vault()
            .change(&caller, change(&sent))
            .await
            .expect("accepted");
        let open = header(&vault);
        assert_eq!(open, expected);
        assert_eq!(open.kid, closed.kid);
        let (_, sealed) = auth
            .vault()
            .open(&caller, device.public())
            .await
            .expect("handed over again");
        let Standing::Ready(memory) =
            standing(Some(&next), &memory, Some(&open), &gone).expect("standing")
        else {
            panic!("the device holds the key");
        };
        assert_eq!(memory.access(), Some(Access::Server));
        let again = device
            .open(&memory, &open, &account, &sealed)
            .expect("the server may hand it over again");
        assert_eq!(again.export(), next.export());

        // Starting over: everything under the key goes, and the device stops and says why.
        auth.vault()
            .start_over(&caller, &open.kid)
            .await
            .expect("started over");
        let gone = retired(&auth.vault().retired(&caller, None).await.expect("retired"));
        let ended = standing(Some(&next), &memory, None, &gone).expect_err("ended");
        assert!(matches!(ended, VaultError::StartedOver), "{ended:?}");
        assert!(auth.sharing().get(&caller).await.is_err());
    }
}

/// Passkey sign-in by hand (ADR-015): a sign-in passkey registered through two-factor
/// authentication, then a usernameless ceremony whose JSON fields are decoded with
/// `Assertion::decode`, for an `aal2` session without a second step. The verifier is core's
/// `FakeKeys`.
#[cfg(feature = "passkey")]
#[tokio::test]
async fn passkey_sign_in_runs_without_a_framework() {
    use rsauth::base64url as base64;
    use rsauth::{Assertion, AuthMethod, MfaConfig, WebAuthnConfig, check_credential, check_prf};
    use rsauth_core::testing::{FAKE_PRESENT, FakeKeys};

    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Password, AuthMethod::Passkey])
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let mfa = auth.mfa().expect("two-factor on");
    let passkey = auth.passkey().expect("passkey sign-in on");
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    confirm(&auth, &root, &client).await;
    let options = mfa.register_options(&root, true).await.expect("options");
    assert_eq!(options.resident(), "required");
    let made = FakeKeys::attestation(
        b"key-1",
        b"public-1",
        &bind_challenge(SERVER, &options.challenge),
    );
    let key = mfa
        .register(&root, &made, None, true, None)
        .await
        .expect("registers");
    assert!(key.sign_in);

    // The sign-in page: begin, then `navigator.credentials.get` with the options, then finish.
    let start = passkey.begin(&client).await.expect("begins");
    assert!(start.options.allow.is_empty());
    let asserted = FakeKeys::flagged(
        b"key-1",
        b"public-1",
        &bind_challenge(SERVER, &start.options.challenge),
        1,
        FAKE_PRESENT | 4,
    );
    check_credential("public-key", "a2V5LTE", "a2V5LTE").expect("shape");
    check_prf(false).expect("no PRF results");
    let assertion = Assertion::decode(
        &base64::encode(&asserted.credential_id),
        &base64::encode(&asserted.client_data),
        &base64::encode(&asserted.authenticator_data),
        &base64::encode(&asserted.signature),
        Some(&base64::encode(&options.user_handle)),
    )
    .expect("valid fields");
    let signed = passkey
        .finish(start.token.expose(), &assertion, &client)
        .await
        .expect("signs in");
    let caller = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    assert_eq!(caller.method, AuthMethod::Passkey);
    assert_eq!(caller.assurance, rsauth::Assurance::Aal2);
}

/// Keeps every mail in [`Fakes`], but holds the notice of a changed address until the test
/// releases it: a mail server that takes its time.
#[cfg(feature = "email")]
struct Slow {
    mailer: std::sync::Arc<FakeMailer>,
    started: Notify,
    release: Notify,
}

#[cfg(feature = "email")]
#[async_trait]
impl Mailer for Slow {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        if mail.purpose() != Purpose::Changed {
            return self.mailer.send(mail).await;
        }
        self.started.notify_one();
        self.release.notified().await;
        self.mailer.send(mail).await
    }
}

/// A change of the address: the old one hears of it even when the client hangs up while the mail
/// server is busy, and the account's other sessions and access tokens end.
#[cfg(feature = "email")]
#[tokio::test]
async fn a_changed_address_is_told_and_ends_the_other_access() {
    const OLD: &str = "old@example.com";
    let fakes = Fakes::new();
    let slow = std::sync::Arc::new(Slow {
        mailer: fakes.mailer.clone(),
        started: Notify::new(),
        release: Notify::new(),
    });
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![
            rsauth::AuthMethod::Password,
            rsauth::AuthMethod::Email,
        ])
        .email(
            EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
                .build()
                .expect("valid"),
        )
        .access_tokens(true)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .mailer(slow.clone())
        .config(config)
        .build()
        .await
        .expect("built");
    let client = ClientInfo::default();
    register(&auth, "root", &client).await;
    let signed = login(&auth, "root", &client).await;
    let caller = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verified");
    confirm(&auth, &caller, &client).await;
    let email = auth.email().expect("email on").clone();
    let change = async |address: &str| {
        email
            .change(&caller, address, &client)
            .await
            .expect("started")
            .send()
            .await
            .expect("sent");
        let mail = fakes.mailer.last(address).expect("mail");
        mail.code()[..9].to_owned()
    };
    let code = change(OLD).await;
    email
        .confirm(&caller, &code, &client)
        .await
        .expect("first address");

    let other = login(&auth, "root", &client).await;
    let script = auth
        .access_tokens()
        .expect("on")
        .create(
            &caller,
            NewAccessToken::new("script", vec![Scope::Read], 30),
        )
        .await
        .expect("created");

    let code = change("new@example.com").await;
    let request = tokio::spawn({
        let (email, caller, client) = (email.clone(), caller.clone(), client.clone());
        async move { email.confirm(&caller, &code, &client).await }
    });
    slow.started.notified().await;
    // The client hangs up while the notice is on its way.
    request.abort();
    let _ = request.await;
    assert!(
        !auth.drain(Duration::from_millis(20)).await,
        "still sending"
    );
    slow.release.notify_one();
    assert!(
        auth.drain(Duration::from_secs(5)).await,
        "the notice goes out"
    );
    let notice = fakes.mailer.last(OLD).expect("told");
    assert_eq!(notice.purpose(), Purpose::Changed);

    for token in [other.token.expose(), script.token.expose()] {
        let error = auth.service().verify(token).await.expect_err("ended");
        assert_eq!(error.status(), 401);
    }
    auth.service()
        .verify(signed.token.expose())
        .await
        .expect("the caller stays signed in");

    // A notice the mail server refuses is tried once, and the log says that it failed.
    let code = change("third@example.com").await;
    fakes.mailer.set_failing(true);
    slow.release.notify_one();
    let ((), logs) = capture_logs(async {
        email
            .confirm(&caller, &code, &client)
            .await
            .expect("changed");
        assert!(auth.drain(Duration::from_secs(5)).await);
    })
    .await;
    assert!(!logs.contains("rsauth.notice.sent"), "{logs}");
    let failed = logs
        .lines()
        .find(|line| line.contains("rsauth.notice.failed"))
        .expect("logged");
    let user = format!("user_id={}", caller.user_id);
    assert!(failed.contains(&user), "{failed}");
}

#[cfg(feature = "password")]
#[tokio::test]
async fn a_start_that_could_mail_no_administrator_warns() {
    let build = |notify: Vec<Email>| async {
        let signup = SignupConfig::builder("https://app.example/admin/signup")
            .notify(notify)
            .build()
            .expect("valid");
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .signup(signup)
            .build()
            .expect("valid config");
        let builder = RsAuth::builder()
            .ports(Fakes::new().ports())
            .mailer(std::sync::Arc::new(FakeMailer::new()))
            .config(config);
        capture_logs(async { builder.build().await.expect("built") })
            .await
            .1
    };
    assert!(
        build(Vec::new())
            .await
            .contains("rsauth.signup.nobody-to-notify")
    );
    let admin = Email::new("admin@example.com").expect("valid");
    assert!(!build(vec![admin]).await.contains("nobody-to-notify"));
}

#[cfg(feature = "password")]
#[tokio::test]
async fn a_short_session_of_an_active_person_slides_forward() {
    let fakes = Fakes::new();
    let lifetime = jiff::SignedDuration::from_mins(40);
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .session_ttl(lifetime)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config)
        .build()
        .await
        .expect("built");
    let signed = register(&auth, "ann", &ClientInfo::default()).await;
    // Twice three quarters of the lifetime, with a request in between.
    for _ in 0..2 {
        fakes.clock.advance(lifetime / 4 * 3);
        auth.service()
            .verify(signed.token.expose())
            .await
            .expect("still signed in");
    }
}
