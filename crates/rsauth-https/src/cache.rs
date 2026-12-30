//! The signing key cache of the identity provider adapters (`rsauth-microsoft` and `rsauth-oidc`).
//!
//! Keys are fresh for a day; after that the stored keys keep answering while one refresh runs in
//! the background. A token signed with a key id the cache does not know (providers rotate keys)
//! refreshes the set, at most once per cooldown, so a flood of tokens with made-up key ids cannot
//! make the library hammer the provider. While no usable keys are stored, the next fetch may start
//! after the much shorter retry wait, so sign-in returns soon after the provider does. A refresh runs in its own task, holding the refresh lock
//! until it ends, so concurrent requests wait for one fetch and a request that is cancelled (the
//! client disconnects) cannot abort the fetch and skip the cooldown. When a refresh fails, the
//! stored keys stay in use for up to three days after their fetch.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use crate::BoxError;

/// Fetches and parses a provider's key set, by key id.
#[async_trait]
pub trait KeyLoader<K>: Send + Sync + 'static {
    /// The usable keys of the set; fails when none is usable or the fetch fails.
    async fn load(&self) -> Result<HashMap<String, K>, BoxError>;
}

/// How long keys stay fresh, how long stored keys are used while refreshes fail, how often a
/// refresh may be tried with and without usable keys, and how long a refresh may take.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub fresh: Duration,
    pub stale: Duration,
    pub cooldown: Duration,
    /// The cooldown while no usable keys are stored.
    pub retry: Duration,
    pub timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            fresh: Duration::from_secs(24 * 60 * 60),
            stale: Duration::from_secs(72 * 60 * 60),
            cooldown: Duration::from_secs(5 * 60),
            retry: Duration::from_secs(10),
            timeout: Duration::from_secs(10),
        }
    }
}

/// No usable keys are stored and none could be fetched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unavailable;

struct State<K> {
    keys: Arc<HashMap<String, K>>,
    /// When the stored keys were fetched.
    fetched: Option<Instant>,
    /// When the last refresh ended, whether it worked or not.
    attempted: Option<Instant>,
}

/// What the stored keys say about a key id.
#[derive(Debug, Eq, PartialEq)]
enum Lookup<K> {
    Found(K),
    /// Usable but no longer fresh, and a refresh may start: answer with it, refresh behind.
    Stale(K),
    /// The stored keys are usable but do not hold the id.
    Unknown,
    /// No usable keys are stored and no refresh may be tried yet.
    Unavailable,
    /// Wait for a refresh: the id is unknown, or no usable keys are stored.
    Refresh,
}

impl<K: Clone> State<K> {
    fn lookup(&self, kid: &str, now: Instant, timing: &Timing, may_refresh: bool) -> Lookup<K> {
        let age = self.fetched.map(|fetched| now.duration_since(fetched));
        let fresh = age.is_some_and(|age| age < timing.fresh);
        let usable = age.is_some_and(|age| age < timing.stale);
        let wait = if usable {
            timing.cooldown
        } else {
            timing.retry
        };
        let cooled = may_refresh
            && self
                .attempted
                .is_none_or(|attempted| now.duration_since(attempted) >= wait);
        let key = if usable { self.keys.get(kid) } else { None };
        match key {
            Some(key) if fresh || !cooled => Lookup::Found(key.clone()),
            Some(key) => Lookup::Stale(key.clone()),
            None if cooled => Lookup::Refresh,
            None if usable => Lookup::Unknown,
            None => Lookup::Unavailable,
        }
    }
}

/// What a refresh task needs, shared with the cache.
struct Inner<K> {
    loader: Arc<dyn KeyLoader<K>>,
    /// Names the provider in logs (`microsoft`, `oidc`).
    provider: &'static str,
    timing: Timing,
    state: RwLock<State<K>>,
    /// Held by the refresh task until it ends, so concurrent requests wait for one fetch.
    refreshing: Arc<tokio::sync::Mutex<()>>,
}

impl<K: Clone + Send + Sync + 'static> Inner<K> {
    fn read(&self) -> RwLockReadGuard<'_, State<K>> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn lookup(&self, kid: &str, may_refresh: bool) -> Lookup<K> {
        self.read()
            .lookup(kid, Instant::now(), &self.timing, may_refresh)
    }

    /// Fetches and stores the key set (the caller holds the refresh lock).
    async fn fetch(&self) {
        let started = Instant::now();
        let fetched = match tokio::time::timeout(self.timing.timeout, self.loader.load()).await {
            Ok(result) => result,
            Err(_) => Err("the key fetch timed out".into()),
        };
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        // From the end of the fetch: a slow failure must not leave the requests that waited for it
        // due for a fetch of their own, one after the other.
        state.attempted = Some(Instant::now());
        match fetched {
            Ok(keys) => {
                tracing::info!(
                    provider = self.provider,
                    keys = keys.len(),
                    "rsauth.https.keys.fetched"
                );
                state.keys = Arc::new(keys);
                state.fetched = Some(started);
            }
            Err(error) => tracing::warn!(
                provider = self.provider,
                error = %causes(error.as_ref()),
                "rsauth.https.keys.fetch-failed"
            ),
        }
    }
}

/// `error` with everything that caused it: an HTTP client names only its own step, and the cause,
/// such as a wrong certificate, is what an operator needs.
pub(crate) fn causes(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// The cached key set of one provider.
pub struct KeyCache<K> {
    inner: Arc<Inner<K>>,
}

impl<K> fmt::Debug for KeyCache<K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("KeyCache").finish_non_exhaustive()
    }
}

impl<K: Clone + Send + Sync + 'static> KeyCache<K> {
    /// A cache that fetches with `loader`; `provider` names it in logs.
    pub fn new(loader: Arc<dyn KeyLoader<K>>, provider: &'static str, timing: Timing) -> Self {
        Self {
            inner: Arc::new(Inner {
                loader,
                provider,
                timing,
                state: RwLock::new(State {
                    keys: Arc::default(),
                    fetched: None,
                    attempted: None,
                }),
                refreshing: Arc::new(tokio::sync::Mutex::new(())),
            }),
        }
    }

    /// The key with id `kid`. Stale keys answer at once while a refresh runs behind them; an
    /// unknown id waits for a refresh (at most one per cooldown). `None` for an id the provider
    /// does not use; [`Unavailable`] when no usable keys could be fetched.
    pub async fn get(&self, kid: &str) -> Result<Option<K>, Unavailable> {
        match self.inner.lookup(kid, true) {
            Lookup::Found(key) => return Ok(Some(key)),
            Lookup::Stale(key) => {
                // One background refresh is enough; while it runs, others answer from the cache.
                if self.inner.refreshing.try_lock().is_ok() {
                    drop(self.refresh(kid));
                }
                return Ok(Some(key));
            }
            Lookup::Unknown => return Ok(None),
            Lookup::Unavailable => return Err(Unavailable),
            Lookup::Refresh => {}
        }
        // A failed join means the task panicked; the lookup below then reports what is stored.
        let _ = self.refresh(kid).await;
        match self.inner.lookup(kid, false) {
            Lookup::Found(key) | Lookup::Stale(key) => Ok(Some(key)),
            Lookup::Unknown => Ok(None),
            Lookup::Unavailable | Lookup::Refresh => Err(Unavailable),
        }
    }

    /// Starts a refresh task for `kid`: it waits for the refresh lock, skips the fetch when a
    /// refresh that ran meanwhile settled the lookup, and otherwise fetches while holding the
    /// lock. The task runs to its end even when nobody awaits the returned handle.
    fn refresh(&self, kid: &str) -> tokio::task::JoinHandle<()> {
        let inner = self.inner.clone();
        let kid = kid.to_owned();
        tokio::spawn(async move {
            let _turn = inner.refreshing.clone().lock_owned().await;
            let needed = matches!(inner.lookup(&kid, true), Lookup::Refresh | Lookup::Stale(_));
            if needed {
                inner.fetch().await;
            }
        })
    }
}
