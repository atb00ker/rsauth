//! `OidcVerifier` against tokens signed with the test keys and a local provider that serves the
//! discovery document and key set: every claim rule, the pinned algorithms, the signature, and
//! the fetch rules (refresh on an unknown key id, size limit, issuer and origin checks).

use std::io;
use std::sync::Mutex;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{SignedDuration, Timestamp};
use rsauth_core::{AuthError, IdentityVerifier, OidcConfig, Provider};
use serde_json::{Value, json};

use super::*;
use crate::fixture::{
    CLIENT, LocalProvider, NONCE, SUBJECT, claims, discovery, ec_jwk, es256, jwks, ml_dsa_jwk,
    ml_dsa_token, rs256, rsa_jwk, rsa_public_der, signed,
};

fn config(issuer: &str) -> OidcConfig {
    OidcConfig::builder(issuer, CLIENT).build().expect("valid")
}

fn verifier(provider: &LocalProvider) -> OidcVerifier {
    let source = Arc::new(HttpsDocuments::new(false).expect("client"));
    OidcVerifier::with_source(&config(&provider.issuer), source)
}

fn now() -> i64 {
    Timestamp::now().as_second()
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).expect("valid time")
}

async fn provider() -> LocalProvider {
    LocalProvider::start(jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")])).await
}

/// Valid claims of `provider` with `change` applied.
fn changed(provider: &LocalProvider, now: i64, change: impl FnOnce(&mut Value)) -> Value {
    let mut claims = claims(&provider.issuer, now);
    change(&mut claims);
    claims
}

/// A change to the claims of a token.
type Change = Box<dyn Fn(&mut Value)>;

async fn refused(verifier: &OidcVerifier, token: &str, now: i64) {
    let error = verifier.verify(token, at(now)).await.expect_err("refused");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}

#[tokio::test]
async fn accepts_rs256_and_es256_tokens() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    for token in [
        rs256("rsa-1", &claims(&provider.issuer, now)),
        es256("ec-1", &claims(&provider.issuer, now)),
    ] {
        let identity = verifier.verify(&token, at(now)).await.expect("valid");
        assert_eq!(identity.key.provider, Provider::Oidc);
        assert_eq!(identity.key.tenant, provider.issuer);
        assert_eq!(identity.key.subject, SUBJECT);
        assert_eq!(identity.nonce.as_deref(), Some(NONCE));
        assert_eq!(identity.preferred_username.as_deref(), Some("jane"));
        assert_eq!(identity.name.as_deref(), Some("Jane Doe"));
        assert_eq!(identity.email.as_deref(), Some("Jane.Doe@example.com"));
    }
    assert_eq!(provider.discovery_hits(), 1, "keys are cached");
    assert_eq!(provider.keys_hits(), 1);
}

#[tokio::test]
async fn refuses_tokens_whose_claims_do_not_qualify() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let cases: Vec<(&str, Change)> = vec![
        (
            "wrong issuer",
            Box::new(|claims| claims["iss"] = "https://evil.example.com".into()),
        ),
        (
            "issuer with a slash",
            Box::new(|claims| {
                let issuer = format!("{}/", claims["iss"].as_str().expect("set"));
                claims["iss"] = issuer.into();
            }),
        ),
        (
            "wrong audience",
            Box::new(|claims| claims["aud"] = "another-app".into()),
        ),
        (
            "no audience",
            Box::new(|claims| claims["aud"] = Value::Null),
        ),
        (
            "several audiences, no azp",
            Box::new(|claims| claims["aud"] = json!([CLIENT, "another-app"])),
        ),
        (
            "wrong azp",
            Box::new(|claims| claims["azp"] = "another-app".into()),
        ),
        (
            "expired",
            Box::new(move |claims| claims["exp"] = (now - 61).into()),
        ),
        ("no expiry", Box::new(|claims| claims["exp"] = Value::Null)),
        (
            "not yet valid",
            Box::new(move |claims| claims["nbf"] = (now + 120).into()),
        ),
        (
            "issued in the future",
            Box::new(move |claims| claims["iat"] = (now + 120).into()),
        ),
        (
            "issued too long ago",
            Box::new(move |claims| claims["iat"] = (now - 11 * 60 - 61).into()),
        ),
        (
            "no issue time",
            Box::new(|claims| claims["iat"] = Value::Null),
        ),
        ("no subject", Box::new(|claims| claims["sub"] = Value::Null)),
        (
            "empty subject",
            Box::new(|claims| claims["sub"] = "".into()),
        ),
        (
            "long subject",
            Box::new(|claims| claims["sub"] = "s".repeat(256).into()),
        ),
        (
            "subject of the wrong type",
            Box::new(|claims| claims["sub"] = 42.into()),
        ),
    ];
    for (case, change) in cases {
        let claims = changed(&provider, now, change);
        let error = verifier
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect_err(case);
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{case}: {error:?}"
        );
    }
}

#[tokio::test]
async fn accepts_issuer_aliases_and_links_under_the_issuer() {
    let provider = provider().await;
    let alias = provider.issuer.trim_start_matches("http://").to_owned();
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .aliases(vec![alias.clone()])
        .build()
        .expect("valid");
    let source = Arc::new(HttpsDocuments::new(false).expect("client"));
    let verifier = OidcVerifier::with_source(&config, source);
    let now = now();
    for issuer in [provider.issuer.clone(), alias] {
        let claims = changed(&provider, now, |claims| {
            claims["iss"] = issuer.clone().into();
        });
        let identity = verifier
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect(&issuer);
        assert_eq!(identity.key.tenant, provider.issuer);
    }
    let other = changed(&provider, now, |claims| {
        claims["iss"] = "https://evil.example.com".into();
    });
    refused(&verifier, &rs256("rsa-1", &other), now).await;
    let none = changed(&provider, now, |claims| claims["iss"] = Value::Null);
    refused(&verifier, &rs256("rsa-1", &none), now).await;
}

#[tokio::test]
async fn hosted_domains_require_a_matching_hd_claim() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .domains(vec!["example.com".to_owned()])
        .build()
        .expect("valid");
    let source = Arc::new(HttpsDocuments::new(false).expect("client"));
    let checked = OidcVerifier::with_source(&config, source);
    let now = now();
    for domain in ["example.com", "Example.COM"] {
        let claims = changed(&provider, now, |claims| claims["hd"] = domain.into());
        checked
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect(domain);
    }
    let cases: Vec<(&str, Change)> = vec![
        ("no hd", Box::new(|_| {})),
        (
            "other domain",
            Box::new(|claims| claims["hd"] = "example.org".into()),
        ),
        (
            "subdomain",
            Box::new(|claims| claims["hd"] = "mail.example.com".into()),
        ),
        (
            "hd of the wrong type",
            Box::new(|claims| claims["hd"] = 1.into()),
        ),
    ];
    for (case, change) in cases {
        let claims = changed(&provider, now, change);
        let error = checked
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect_err(case);
        assert!(matches!(error, AuthError::Unauthorized), "{case}");
    }
    // Without hosted domains, `hd` is not read.
    let plain = verifier(&provider);
    let claims = changed(&provider, now, |claims| claims["hd"] = "example.org".into());
    plain
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("hd ignored");
}

#[tokio::test]
async fn tolerates_the_configured_clock_skew() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let claims = changed(&provider, now, |claims| {
        claims["exp"] = (now - 30).into();
        claims["nbf"] = (now + 30).into();
        claims["iat"] = (now + 30).into();
    });
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("within skew");
    let several = changed(&provider, now, |claims| {
        claims["aud"] = json!([CLIENT, "another-app"]);
        claims["azp"] = CLIENT.into();
    });
    verifier
        .verify(&rs256("rsa-1", &several), at(now))
        .await
        .expect("azp names the client");
}

#[tokio::test]
async fn refuses_unsigned_and_confused_tokens() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let claims = claims(&provider.issuer, now);
    // `alg: none` with an empty or made-up signature.
    let none = signed(&json!({ "alg": "none", "kid": "rsa-1" }), &claims);
    refused(&verifier, &none, now).await;
    let (unsigned, _) = none.rsplit_once('.').expect("three parts");
    refused(&verifier, &format!("{unsigned}."), now).await;
    // HS256 with the RSA public key as the HMAC secret.
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","kid":"rsa-1","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("json"));
    let message = format!("{header}.{payload}");
    for secret in [
        rsa_public_der(),
        serde_json::to_vec(&rsa_jwk("rsa-1")).expect("json"),
    ] {
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &secret);
        let tag = aws_lc_rs::hmac::sign(&key, message.as_bytes());
        let token = format!("{message}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()));
        refused(&verifier, &token, now).await;
    }
    // A valid signature by one key, presented under the other key's id or algorithm.
    refused(&verifier, &rs256("ec-1", &claims), now).await;
    refused(&verifier, &es256("rsa-1", &claims), now).await;
    // Tampered claims.
    let token = rs256("rsa-1", &claims);
    let mut parts: Vec<&str> = token.split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&changed(&provider, now, |claims| {
            claims["sub"] = "admin".into();
        }))
        .expect("json"),
    );
    parts[1] = &forged;
    refused(&verifier, &parts.join("."), now).await;
}

#[tokio::test]
async fn accepts_ml_dsa_tokens_when_configured_beside_classical_ones() {
    let algorithms = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
    let mut keys = vec![rsa_jwk("rsa-1")];
    keys.extend(algorithms.map(|alg| ml_dsa_jwk(alg, alg)));
    let provider = LocalProvider::start(jwks(&keys)).await;
    let now = now();
    let claims = claims(&provider.issuer, now);
    // Not accepted by default.
    refused(
        &verifier(&provider),
        &ml_dsa_token("ML-DSA-44", "ML-DSA-44", &claims),
        now,
    )
    .await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .algorithms(
            ["RS256"]
                .iter()
                .chain(&algorithms)
                .map(|&a| a.to_owned())
                .collect(),
        )
        .build()
        .expect("valid");
    let verifier = OidcVerifier::with_source(
        &config,
        Arc::new(HttpsDocuments::new(false).expect("client")),
    );
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("RS256");
    for alg in algorithms {
        let token = ml_dsa_token(alg, alg, &claims);
        let identity = verifier.verify(&token, at(now)).await.expect(alg);
        assert_eq!(identity.key.subject, SUBJECT);
        // Changed claims under the same signature.
        let parts: Vec<&str> = token.split('.').collect();
        let mut other = claims.clone();
        other["sub"] = "someone-else".into();
        let forged = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&other).expect("json"));
        refused(&verifier, &[parts[0], &forged, parts[2]].join("."), now).await;
    }
    // A key of one parameter set does not verify under another's name.
    refused(
        &verifier,
        &ml_dsa_token("ML-DSA-65", "ML-DSA-44", &claims),
        now,
    )
    .await;
}

#[tokio::test]
async fn only_the_configured_algorithms_are_accepted() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .algorithms(vec!["RS256".to_owned()])
        .build()
        .expect("valid");
    let verifier = OidcVerifier::with_source(
        &config,
        Arc::new(HttpsDocuments::new(false).expect("client")),
    );
    let now = now();
    let claims = claims(&provider.issuer, now);
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("RS256");
    refused(&verifier, &es256("ec-1", &claims), now).await;
}

#[tokio::test]
async fn an_unknown_key_id_refreshes_once_per_cooldown() {
    let provider = LocalProvider::start(jwks(&[rsa_jwk("rsa-1")])).await;
    let timing = Timing {
        cooldown: Duration::from_millis(200),
        ..Timing::default()
    };
    let source = Arc::new(HttpsDocuments::new(false).expect("client"));
    let verifier = Arc::new(OidcVerifier::with_timing(
        &config(&provider.issuer),
        source,
        timing,
    ));
    let now = now();
    let claims = claims(&provider.issuer, now);
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("valid");
    assert_eq!(provider.keys_hits(), 1);
    // The provider rotates to the EC key; within the cooldown its id is unknown.
    provider.set_keys(jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")]));
    refused(&verifier, &es256("ec-1", &claims), now).await;
    assert_eq!(provider.keys_hits(), 1, "no refresh within the cooldown");
    tokio::time::sleep(Duration::from_millis(250)).await;
    // Many concurrent tokens with new key ids share one refresh.
    let mut running = tokio::task::JoinSet::new();
    for index in 0..8 {
        let verifier = verifier.clone();
        let token = if index == 0 {
            es256("ec-1", &claims)
        } else {
            es256(&format!("made-up-{index}"), &claims)
        };
        running.spawn(async move { verifier.verify(&token, at(now)).await.is_ok() });
    }
    let mut accepted = 0;
    while let Some(result) = running.join_next().await {
        accepted += usize::from(result.expect("no panic"));
    }
    assert_eq!(accepted, 1, "only the rotated key verifies");
    assert_eq!(provider.keys_hits(), 2, "one refresh for every unknown id");
    assert_eq!(
        provider.discovery_hits(),
        2,
        "each refresh reads the discovery document"
    );
    refused(&verifier, &es256("made-up-again", &claims), now).await;
    assert_eq!(provider.keys_hits(), 2);
}

#[tokio::test]
async fn an_oversized_key_set_is_not_read() {
    let padding: Vec<Value> = (0..4000)
        .map(|index| json!({ "kty": "oct", "kid": format!("pad-{index}"), "k": "x".repeat(64) }))
        .collect();
    let mut entries = vec![rsa_jwk("rsa-1")];
    entries.extend(padding);
    let body = jwks(&entries);
    assert!(body.len() > crate::fetch::MAX_BODY_BYTES);
    let provider = LocalProvider::start(body).await;
    let verifier = verifier(&provider);
    let now = now();
    let error = verifier
        .verify(&rs256("rsa-1", &claims(&provider.issuer, now)), at(now))
        .await
        .expect_err("unavailable");
    assert_eq!(error.to_string(), "rsauth.oidc.keys.unavailable");
}

#[tokio::test]
async fn the_discovery_document_must_name_the_issuer_and_its_origin() {
    let provider = provider().await;
    let now = now();
    let token = rs256("rsa-1", &claims(&provider.issuer, now));
    let cases = [
        discovery(
            "https://evil.example.com",
            &format!("{}/jwks", provider.issuer),
        ),
        discovery(&provider.issuer, "https://evil.example.com/jwks"),
        discovery(&provider.issuer, "http://127.0.0.2:1/jwks"),
        b"not json".to_vec(),
    ];
    for document in cases {
        provider.set_discovery(document);
        let verifier = verifier(&provider);
        let error = verifier
            .verify(&token, at(now))
            .await
            .expect_err("unavailable");
        assert_eq!(error.code(), "INTERNAL_ERROR");
    }
    assert_eq!(
        provider.keys_hits(),
        0,
        "no key set fetched from an untrusted document"
    );
}

#[tokio::test]
async fn the_age_limit_follows_the_configuration() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .max_age(SignedDuration::from_mins(1))
        .clock_skew(SignedDuration::ZERO)
        .build()
        .expect("valid");
    let verifier = OidcVerifier::with_source(
        &config,
        Arc::new(HttpsDocuments::new(false).expect("client")),
    );
    let now = now();
    let fresh = changed(&provider, now, |claims| claims["iat"] = (now - 60).into());
    verifier
        .verify(&rs256("rsa-1", &fresh), at(now))
        .await
        .expect("one minute old");
    let old = changed(&provider, now, |claims| claims["iat"] = (now - 61).into());
    refused(&verifier, &rs256("rsa-1", &old), now).await;
}

#[tokio::test]
async fn more_clients_are_accepted_in_aud_and_azp() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .clients(vec!["my-app-android".to_owned()])
        .build()
        .expect("valid");
    let source = Arc::new(HttpsDocuments::new(false).expect("client"));
    let verifier = OidcVerifier::with_source(&config, source);
    let now = now();
    // A mobile token: the main client in `aud`, the mobile client in `azp`.
    let mobile = changed(&provider, now, |claims| {
        claims["azp"] = "my-app-android".into();
    });
    verifier
        .verify(&rs256("rsa-1", &mobile), at(now))
        .await
        .expect("mobile");
    let only = changed(&provider, now, |claims| {
        claims["aud"] = "my-app-android".into();
    });
    verifier
        .verify(&rs256("rsa-1", &only), at(now))
        .await
        .expect("other client as audience");
    for change in [
        Box::new(|claims: &mut Value| claims["azp"] = "someone-else".into()) as Change,
        Box::new(|claims: &mut Value| claims["aud"] = "someone-else".into()),
        Box::new(|claims: &mut Value| claims["aud"] = json!([CLIENT, "my-app-android"])),
    ] {
        let claims = changed(&provider, now, change);
        refused(&verifier, &rs256("rsa-1", &claims), now).await;
    }
}

/// Serves fixed documents by URL, the way an application's own client could.
struct Fixed(Vec<(String, Vec<u8>)>);

#[async_trait::async_trait]
impl DocumentSource for Fixed {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, rsauth_core::BoxError> {
        self.0
            .iter()
            .find(|(known, _)| known == url)
            .map(|(_, body)| body.clone())
            .ok_or_else(|| format!("unexpected fetch of {url}").into())
    }
}

#[tokio::test]
async fn google_tokens_link_under_google() {
    use rsauth_core::{GOOGLE_ISSUER, GOOGLE_KEYS_URL};

    let config = OidcConfig::google(CLIENT).build().expect("valid");
    let source = Arc::new(Fixed(vec![
        (
            config.discovery_url(),
            discovery(GOOGLE_ISSUER, GOOGLE_KEYS_URL),
        ),
        (
            GOOGLE_KEYS_URL.to_owned(),
            jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")]),
        ),
    ]));
    let verifier = OidcVerifier::with_source(&config, source);
    let now = now();
    for issuer in [GOOGLE_ISSUER, "accounts.google.com"] {
        let mut claims = claims(GOOGLE_ISSUER, now);
        claims["iss"] = issuer.into();
        let identity = verifier
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect(issuer);
        assert_eq!(identity.key.provider, Provider::Google);
        assert_eq!(identity.key.tenant, GOOGLE_ISSUER);
        assert_eq!(identity.key.subject, SUBJECT);
    }
    // Google signs with RS256 only.
    refused(&verifier, &es256("ec-1", &claims(GOOGLE_ISSUER, now)), now).await;
}

#[tokio::test]
async fn apple_tokens_link_under_apple() {
    use rsauth_core::APPLE_ISSUER;

    let keys = format!("{APPLE_ISSUER}/auth/keys");
    let config = OidcConfig::apple(CLIENT).build().expect("valid");
    let source = Arc::new(Fixed(vec![
        (config.discovery_url(), discovery(APPLE_ISSUER, &keys)),
        (keys.clone(), jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")])),
    ]));
    let verifier = OidcVerifier::with_source(&config, source);
    let now = now();
    let mut claims = claims(APPLE_ISSUER, now);
    // Apple writes `email_verified` and `is_private_email` as strings; they are not read.
    claims["email_verified"] = "true".into();
    claims["is_private_email"] = "true".into();
    let identity = verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("valid");
    assert_eq!(identity.key.provider, Provider::Apple);
    assert_eq!(identity.key.tenant, APPLE_ISSUER);
    refused(&verifier, &es256("ec-1", &claims), now).await;
    let mut other = claims.clone();
    other["iss"] = "appleid.apple.com".into();
    refused(&verifier, &rs256("rsa-1", &other), now).await;
}

#[tokio::test]
async fn okta_tokens_link_under_the_issuer() {
    // The organization itself and one of its custom authorization servers.
    for (issuer, keys) in [
        (
            "https://example.okta.com",
            "https://example.okta.com/oauth2/v1/keys",
        ),
        (
            "https://example.okta.com/oauth2/default",
            "https://example.okta.com/oauth2/default/v1/keys",
        ),
    ] {
        let config = OidcConfig::okta(issuer, CLIENT).build().expect("valid");
        let source = Arc::new(Fixed(vec![
            (config.discovery_url(), discovery(issuer, keys)),
            (keys.to_owned(), jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")])),
        ]));
        let verifier = OidcVerifier::with_source(&config, source);
        let now = now();
        let claims = claims(issuer, now);
        let identity = verifier
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect(issuer);
        assert_eq!(identity.key.provider, Provider::Okta);
        assert_eq!(identity.key.tenant, issuer);
        // Okta signs with RS256 only.
        refused(&verifier, &es256("ec-1", &claims), now).await;
        // Another authorization server of the same organization.
        let mut other = claims.clone();
        other["iss"] = "https://example.okta.com/oauth2/other".into();
        refused(&verifier, &rs256("rsa-1", &other), now).await;
    }
}

#[tokio::test]
async fn auth0_tokens_link_under_the_domain() {
    let issuer = "https://example.eu.auth0.com/";
    let keys = "https://example.eu.auth0.com/.well-known/jwks.json";
    let config = OidcConfig::auth0("example.eu.auth0.com", CLIENT)
        .build()
        .expect("valid");
    let source = Arc::new(Fixed(vec![
        (config.discovery_url(), discovery(issuer, keys)),
        (keys.to_owned(), jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")])),
    ]));
    let verifier = OidcVerifier::with_source(&config, source);
    let now = now();
    let mut claims = claims(issuer, now);
    claims["sub"] = "auth0|5f7c8ec7c33c6c004bbafe82".into();
    let identity = verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("valid");
    assert_eq!(identity.key.provider, Provider::Auth0);
    assert_eq!(identity.key.tenant, issuer);
    assert_eq!(identity.key.subject, "auth0|5f7c8ec7c33c6c004bbafe82");
    refused(&verifier, &es256("ec-1", &claims), now).await;
    // The issuer without its trailing slash, and another tenant.
    for other in [
        "https://example.eu.auth0.com",
        "https://other.eu.auth0.com/",
    ] {
        let mut wrong = claims.clone();
        wrong["iss"] = other.into();
        refused(&verifier, &rs256("rsa-1", &wrong), now).await;
    }
}

/// The log of one test's refusals.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_a_forged_token_at_info_and_an_old_one_at_debug() {
    // Without a global subscriber, another test's thread can leave a log call cached as off.
    let silent = tracing_subscriber::fmt().with_writer(io::sink).finish();
    tracing::subscriber::set_global_default(silent).expect("the only global subscriber");
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let mut old = claims(&provider.issuer, now);
    old["exp"] = json!(now - 3600);
    let forged = rs256("rsa-1", &claims(&provider.issuer, now));
    let (signed, _) = forged.rsplit_once('.').expect("three parts");
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    refused(&verifier, &format!("{signed}.AAAA"), now).await;
    refused(&verifier, &rs256("rsa-1", &old), now).await;
    let text = String::from_utf8(log.0.lock().expect("log lock").clone()).expect("utf-8");
    let level = |reason: &str| {
        let line = text.lines().find(|line| line.contains(reason));
        line.and_then(|line| line.split_whitespace().nth(1).map(str::to_owned))
    };
    assert_eq!(level("bad signature").as_deref(), Some("INFO"), "{text}");
    assert_eq!(level("expired").as_deref(), Some("DEBUG"), "{text}");
}
