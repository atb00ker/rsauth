//! The tenant's signing keys: parsed from the JSON Web Key Set Microsoft publishes, and cached
//! in a [`KeyCache`] (fresh for a day, stale keys answer while one refresh runs behind them,
//! unknown key ids refresh at most once per cooldown, stored keys outlive failed refreshes for
//! three days).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsauth_core::{AuthError, AuthResult, BoxError};
use rsauth_https::{KeyCache, KeyLoader};
use serde::Deserialize;

use crate::fetch::KeySource;

pub(crate) use rsauth_https::Timing;

/// Most keys kept from one set; Microsoft publishes a handful.
const MAX_KEYS: usize = 64;

/// One RSA signing key of the tenant (big-endian modulus and exponent).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RsaKey {
    n: Vec<u8>,
    e: Vec<u8>,
}

impl RsaKey {
    /// Whether `signature` is this key's RS256 signature of `message`. Moduli below 2048 bits
    /// are refused.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        RsaPublicKeyComponents {
            n: &self.n,
            e: &self.e,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
        .is_ok()
    }
}

/// One entry of a key set; only the members RSAuth reads.
#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    n: Option<String>,
    e: Option<String>,
    /// The issuer the key signs for; Microsoft writes `{tenantid}` for the tenant id.
    issuer: Option<String>,
}

#[derive(Deserialize)]
struct Set {
    keys: Vec<serde_json::Value>,
}

/// The RSA signing keys of a key set that may sign tokens of `issuer` in `tenant`, by key id.
/// Other entries (encryption keys, other key types or algorithms, keys for another issuer, and
/// malformed ones) are skipped. Fails when none is left.
pub(crate) fn parse(
    body: &[u8],
    issuer: &str,
    tenant: &str,
) -> Result<HashMap<String, RsaKey>, BoxError> {
    let set: Set = serde_json::from_slice(body)?;
    let mut keys = HashMap::new();
    for value in set.keys {
        if keys.len() == MAX_KEYS {
            break;
        }
        let Ok(jwk) = serde_json::from_value::<Jwk>(value) else {
            continue;
        };
        let signs = jwk.kty == "RSA"
            && jwk.usage.as_deref().is_none_or(|usage| usage == "sig")
            && jwk.alg.as_deref().is_none_or(|alg| alg == "RS256")
            && jwk
                .issuer
                .as_deref()
                .is_none_or(|stated| stated.replace("{tenantid}", tenant) == issuer);
        if !signs {
            continue;
        }
        let (Some(kid), Some(n), Some(e)) = (jwk.kid, jwk.n, jwk.e) else {
            continue;
        };
        let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n), URL_SAFE_NO_PAD.decode(e)) else {
            continue;
        };
        if kid.is_empty() || n.is_empty() || e.is_empty() {
            continue;
        }
        keys.insert(kid, RsaKey { n, e });
    }
    if keys.is_empty() {
        return Err("the key set holds no usable RS256 signing key".into());
    }
    Ok(keys)
}

/// Fetches and parses the tenant's key set for the cache.
struct Loader {
    source: Arc<dyn KeySource>,
    issuer: String,
    tenant: String,
}

#[async_trait]
impl KeyLoader<RsaKey> for Loader {
    async fn load(&self) -> Result<HashMap<String, RsaKey>, BoxError> {
        parse(&self.source.fetch().await?, &self.issuer, &self.tenant)
    }
}

/// The cached key set of one tenant.
pub(crate) struct Keys {
    cache: KeyCache<RsaKey>,
}

impl Keys {
    pub(crate) fn new(
        source: Arc<dyn KeySource>,
        issuer: &str,
        tenant: &str,
        timing: Timing,
    ) -> Self {
        let loader = Loader {
            source,
            issuer: issuer.to_owned(),
            tenant: tenant.to_owned(),
        };
        Self {
            cache: KeyCache::new(Arc::new(loader), "microsoft", timing),
        }
    }

    /// The key with id `kid` ([`KeyCache::get`]): `None` for an id the tenant does not use, an
    /// internal error when no usable keys could be fetched.
    pub(crate) async fn get(&self, kid: &str) -> AuthResult<Option<RsaKey>> {
        self.cache.get(kid).await.map_err(|_| {
            AuthError::internal(
                "rsauth.microsoft.keys.unavailable",
                "the tenant's signing keys could not be fetched",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;

    use super::*;
    use crate::fixture::{ISSUER, TENANT, jwks, test_key};

    const MINUTE: Duration = Duration::from_secs(60);
    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// Serves a fixed body (or fails), counting fetches.
    struct Served {
        body: std::sync::Mutex<Result<Vec<u8>, String>>,
        fetches: AtomicUsize,
    }

    impl Served {
        fn new(body: Result<Vec<u8>, String>) -> Arc<Self> {
            Arc::new(Self {
                body: std::sync::Mutex::new(body),
                fetches: AtomicUsize::new(0),
            })
        }

        fn set(&self, body: Result<Vec<u8>, String>) {
            *self.body.lock().expect("unpoisoned") = body;
        }

        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl KeySource for Served {
        async fn fetch(&self) -> Result<Vec<u8>, BoxError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            self.body
                .lock()
                .expect("unpoisoned")
                .clone()
                .map_err(Into::into)
        }
    }

    fn keys(source: Arc<Served>) -> Keys {
        Keys::new(source, ISSUER, TENANT, Timing::default())
    }

    fn set(entries: &[serde_json::Value]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "keys": entries })).expect("json")
    }

    #[test]
    fn keeps_only_rsa_signing_keys_for_the_issuer() {
        let good = jwks("key-1");
        let mut entries = vec![good.clone()];
        let variant = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut entry = good.clone();
            entry["kid"] = "other".into();
            change(&mut entry);
            entry
        };
        entries.push(variant(&|entry| entry["use"] = "enc".into()));
        entries.push(variant(&|entry| entry["kty"] = "EC".into()));
        entries.push(variant(&|entry| entry["alg"] = "RS384".into()));
        entries.push(variant(&|entry| {
            entry["issuer"] = "https://login.microsoftonline.com/another-tenant/v2.0".into();
        }));
        entries.push(variant(&|entry| entry["n"] = "not base64!".into()));
        entries.push(variant(&|entry| entry["kid"] = serde_json::Value::Null));
        entries.push(serde_json::json!("not an object"));
        let parsed = parse(&set(&entries), ISSUER, TENANT).expect("one usable key");
        assert_eq!(parsed.len(), 1);
        assert!(parsed.contains_key("key-1"));
    }

    #[test]
    fn reads_the_tenant_placeholder_in_key_issuers() {
        let mut entry = jwks("key-1");
        entry["issuer"] = "https://login.microsoftonline.com/{tenantid}/v2.0".into();
        assert!(parse(&set(&[entry]), ISSUER, TENANT).is_ok());
    }

    #[test]
    fn a_set_without_usable_keys_fails() {
        assert!(parse(&set(&[]), ISSUER, TENANT).is_err());
        assert!(parse(b"not json", ISSUER, TENANT).is_err());
        assert!(parse(br#"{"keys":"none"}"#, ISSUER, TENANT).is_err());
    }

    #[test]
    fn verifies_signatures_with_the_public_key() {
        let parsed = parse(&set(&[jwks("key-1")]), ISSUER, TENANT).expect("valid");
        let key = &parsed["key-1"];
        let signature = test_key().sign(b"message");
        assert!(key.verify(b"message", &signature));
        assert!(!key.verify(b"other message", &signature));
        assert!(!key.verify(b"message", b"short"));
    }

    /// Lets spawned refresh tasks run (the test runtime has one thread and paused time).
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fetches_once_and_serves_from_the_cache() {
        let source = Served::new(Ok(set(&[jwks("key-1")])));
        let keys = keys(source.clone());
        assert!(keys.get("key-1").await.expect("fetched").is_some());
        assert!(keys.get("key-1").await.expect("cached").is_some());
        assert_eq!(source.fetches(), 1);
        tokio::time::advance(25 * HOUR).await;
        // Stale keys answer at once; the refresh runs behind them.
        assert!(keys.get("key-1").await.expect("stale").is_some());
        settle().await;
        assert_eq!(source.fetches(), 2);
        assert!(keys.get("key-1").await.expect("fresh again").is_some());
        settle().await;
        assert_eq!(source.fetches(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_request_does_not_skip_the_cooldown() {
        let source = Served::new(Ok(set(&[jwks("key-1")])));
        let keys = Arc::new(keys(source.clone()));
        keys.get("key-1").await.expect("fetched");
        tokio::time::advance(6 * MINUTE).await;
        for _ in 0..20 {
            // Each request is dropped as soon as it waits, as when the client disconnects.
            let request = keys.get("made-up");
            let _ = tokio::time::timeout(Duration::ZERO, request).await;
            settle().await;
        }
        assert_eq!(source.fetches(), 2, "one refresh for all the made-up ids");
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_key_ids_refresh_at_most_once_per_cooldown() {
        let source = Served::new(Ok(set(&[jwks("key-1")])));
        let keys = keys(source.clone());
        assert!(keys.get("key-1").await.expect("fetched").is_some());
        tokio::time::advance(6 * MINUTE).await;
        for _ in 0..20 {
            assert_eq!(keys.get("made-up").await.expect("answered"), None);
        }
        assert_eq!(source.fetches(), 2, "one refresh for the unknown id");
        // A rotated key appears; after the cooldown the next unknown id picks it up.
        source.set(Ok(set(&[jwks("key-1"), jwks("key-2")])));
        assert_eq!(keys.get("key-2").await.expect("answered"), None);
        tokio::time::advance(6 * MINUTE).await;
        assert!(keys.get("key-2").await.expect("refreshed").is_some());
        assert_eq!(source.fetches(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_requests_share_one_fetch() {
        let source = Served::new(Ok(set(&[jwks("key-1")])));
        let keys = Arc::new(keys(source.clone()));
        let mut running = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let keys = keys.clone();
            running.spawn(async move { keys.get("key-1").await });
        }
        while let Some(result) = running.join_next().await {
            assert!(result.expect("no panic").expect("found").is_some());
        }
        assert_eq!(source.fetches(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn stored_keys_outlive_failed_refreshes_for_a_while() {
        let source = Served::new(Ok(set(&[jwks("key-1")])));
        let keys = keys(source.clone());
        keys.get("key-1").await.expect("fetched");
        source.set(Err("Microsoft is down".to_owned()));
        tokio::time::advance(25 * HOUR).await;
        assert!(keys.get("key-1").await.expect("stale but usable").is_some());
        settle().await;
        assert_eq!(source.fetches(), 2);
        // Within the cooldown, no new attempt.
        assert!(keys.get("key-1").await.expect("stale but usable").is_some());
        assert_eq!(source.fetches(), 2);
        tokio::time::advance(48 * HOUR).await;
        let error = keys.get("key-1").await.expect_err("too old");
        assert_eq!(error.to_string(), "rsauth.microsoft.keys.unavailable");
        // Until the cooldown passes, the failure is answered without fetching.
        let fetches = source.fetches();
        assert!(keys.get("key-1").await.is_err());
        assert_eq!(source.fetches(), fetches);
    }

    #[tokio::test(start_paused = true)]
    async fn no_keys_at_all_is_an_internal_error() {
        let source = Served::new(Err("unreachable".to_owned()));
        let keys = keys(source.clone());
        let error = keys.get("key-1").await.expect_err("unavailable");
        assert_eq!(error.code(), "INTERNAL_ERROR");
        assert!(keys.get("key-1").await.is_err());
        assert_eq!(source.fetches(), 1, "no fetch for every request");
        source.set(Ok(set(&[jwks("key-1")])));
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(keys.get("key-1").await.is_err());
        assert_eq!(source.fetches(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(keys.get("key-1").await.expect("recovered").is_some());
        assert_eq!(source.fetches(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_source_times_out() {
        struct Slow;
        #[async_trait]
        impl KeySource for Slow {
            async fn fetch(&self) -> Result<Vec<u8>, BoxError> {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Vec::new())
            }
        }
        let keys = Arc::new(Keys::new(Arc::new(Slow), ISSUER, TENANT, Timing::default()));
        let started = tokio::time::Instant::now();
        let mut running = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let keys = keys.clone();
            running.spawn(async move { keys.get("key-1").await });
        }
        while let Some(result) = running.join_next().await {
            let error = result.expect("no panic").expect_err("timed out");
            assert_eq!(error.code(), "INTERNAL_ERROR");
        }
        assert_eq!(
            started.elapsed().as_secs(),
            10,
            "one fetch for all who waited"
        );
    }
}
