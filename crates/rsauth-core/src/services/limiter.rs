//! `RateLimiter`: in-memory token buckets per client IP for the public auth routes.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};

use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::Clock;
use crate::request::unknown_client;
use crate::services::networks::{NetworkMap, factor, networks};
use crate::services::shared::lock;

/// One network's bucket: `tokens` as of `updated`.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    updated: Timestamp,
}

impl Bucket {
    /// Tokens at `now`, refilled at `rate` per second up to `capacity`.
    fn level(&self, now: Timestamp, rate: f64, capacity: f64) -> f64 {
        let elapsed = now.duration_since(self.updated).as_secs_f64().max(0.0);
        (self.tokens + elapsed * rate).min(capacity)
    }
}

/// Allows `per_minute` requests per client IP per minute, with bursts up to `per_minute`. The
/// HTTP adapter calls [`RateLimiter::check`] on the public routes (the OPAQUE sign-in,
/// registration, and enrollment steps, and `/auth/setup`). An IPv6 client takes from the buckets of
/// its /64, /56, and /48, the larger ones with larger limits.
pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    capacity: f64,
    /// Seconds in which an empty bucket fills up again.
    period: f64,
    buckets: Mutex<NetworkMap<Bucket>>,
}

name_only_debug!(RateLimiter);

impl RateLimiter {
    pub fn new(clock: Arc<dyn Clock>, per_minute: u32) -> Self {
        Self::per(clock, per_minute, SignedDuration::from_mins(1))
    }

    /// Allows `count` requests per client IP per `period` (at least a second), with bursts up
    /// to `count`; for example the starts of email sign-in per hour.
    pub fn per(clock: Arc<dyn Clock>, count: u32, period: SignedDuration) -> Self {
        Self {
            clock,
            capacity: f64::from(count.max(1)),
            period: period.as_secs().max(1) as f64,
            buckets: Mutex::new(NetworkMap::default()),
        }
    }

    /// Takes one token for `ip`, or fails with `RateLimited` and the wait until the next one.
    /// Requests without a known IP are not limited (logged once as `rsauth.client.peer-unknown`).
    pub fn check(&self, ip: Option<IpAddr>) -> AuthResult<()> {
        let Some(ip) = ip else {
            unknown_client();
            return Ok(());
        };
        let now = self.clock.now();
        // The rate and capacity of a network's bucket.
        let scale = |prefix| {
            let capacity = self.capacity * f64::from(factor(prefix));
            (capacity / self.period, capacity)
        };
        let client = networks(ip);
        let mut buckets = lock(&self.buckets);
        let wait = client
            .iter()
            .filter_map(|network| {
                let (rate, capacity) = scale(network.1);
                let tokens = buckets.get(network)?.level(now, rate, capacity);
                (tokens < 1.0).then(|| ((1.0 - tokens) / rate).ceil().max(1.0) as u64)
            })
            .max();
        // A full bucket behaves like a missing one, so idle networks can go. A /48 that holds
        // its share of buckets waits until one of them has filled up.
        let wait = wait.or_else(|| {
            let room = buckets.make_room(&client, |network, bucket| {
                let (rate, capacity) = scale(network.1);
                bucket.level(now, rate, capacity) < capacity
            });
            (!room).then(|| self.period.ceil() as u64)
        });
        if let Some(retry_after_secs) = wait {
            return Err(AuthError::RateLimited { retry_after_secs });
        }
        for network in client {
            let (rate, capacity) = scale(network.1);
            let bucket = buckets.family(network.0).entry(network).or_insert(Bucket {
                tokens: capacity,
                updated: now,
            });
            bucket.tokens = bucket.level(now, rate, capacity) - 1.0;
            bucket.updated = now;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::networks::MAX_ENTRIES;
    use crate::testing::FakeClock;

    fn ip(value: &str) -> Option<IpAddr> {
        Some(value.parse().expect("valid address"))
    }

    fn limiter(per_minute: u32) -> (Arc<FakeClock>, RateLimiter) {
        let clock = Arc::new(FakeClock::default());
        let limiter = RateLimiter::new(clock.clone(), per_minute);
        (clock, limiter)
    }

    #[test]
    fn allows_a_burst_then_refuses_with_retry_after() {
        let (_, limiter) = limiter(60);
        for _ in 0..60 {
            limiter.check(ip("192.0.2.1")).expect("within the limit");
        }
        let error = limiter.check(ip("192.0.2.1")).expect_err("over the limit");
        assert!(matches!(
            error,
            AuthError::RateLimited {
                retry_after_secs: 1
            }
        ));
    }

    #[test]
    fn counts_over_a_longer_period() {
        let clock = Arc::new(FakeClock::default());
        let limiter = RateLimiter::per(clock.clone(), 3, SignedDuration::from_hours(1));
        for _ in 0..3 {
            limiter.check(ip("192.0.2.1")).expect("within the limit");
        }
        let error = limiter.check(ip("192.0.2.1")).expect_err("over the limit");
        assert!(matches!(
            error,
            AuthError::RateLimited {
                retry_after_secs: 1200
            }
        ));
        clock.advance(SignedDuration::from_mins(20));
        limiter.check(ip("192.0.2.1")).expect("one refilled");
    }

    #[test]
    fn refills_over_time() {
        let (clock, limiter) = limiter(6);
        for _ in 0..6 {
            limiter.check(ip("192.0.2.1")).expect("within the limit");
        }
        let error = limiter.check(ip("192.0.2.1")).expect_err("empty");
        assert_eq!(error.retry_after_secs(), Some(10));
        clock.advance(SignedDuration::from_secs(10));
        limiter.check(ip("192.0.2.1")).expect("one token refilled");
        assert!(limiter.check(ip("192.0.2.1")).is_err());
        clock.advance(SignedDuration::from_mins(5));
        for _ in 0..6 {
            limiter
                .check(ip("192.0.2.1"))
                .expect("refilled to capacity, not beyond");
        }
        assert!(limiter.check(ip("192.0.2.1")).is_err());
    }

    #[test]
    fn keeps_clients_apart() {
        let (_, limiter) = limiter(1);
        limiter.check(ip("192.0.2.1")).expect("first client");
        assert!(limiter.check(ip("192.0.2.1")).is_err());
        limiter.check(ip("192.0.2.2")).expect("second client");
        limiter
            .check(None)
            .expect("unknown clients are not limited");
        limiter
            .check(None)
            .expect("unknown clients are not limited");
    }

    #[test]
    fn groups_an_ipv6_64() {
        let (_, limiter) = limiter(1);
        limiter.check(ip("2001:db8::1")).expect("first address");
        assert!(limiter.check(ip("2001:db8::2")).is_err());
        limiter.check(ip("2001:db8:0:1::1")).expect("another /64");
    }

    #[test]
    fn a_56_and_a_48_have_buckets_of_their_own() {
        let (_, limiter) = limiter(1);
        let check = |network: u16| {
            let ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, network, 0, 0, 0, 1);
            limiter.check(Some(ip.into())).is_ok()
        };
        assert_eq!((0..=u16::MAX).filter(|&network| check(network)).count(), 16);
        limiter.check(ip("2001:db8:2::1")).expect("another /48");
        limiter.check(ip("192.0.2.1")).expect("IPv4");
    }

    #[test]
    fn expired_buckets_leave_a_full_table_first() {
        let (clock, limiter) = limiter(60);
        for index in 0..MAX_ENTRIES {
            let index = u32::try_from(index).expect("small");
            limiter
                .check(Some(IpAddr::V4(index.into())))
                .expect("fresh bucket");
        }
        clock.advance(SignedDuration::from_mins(1));
        limiter.check(ip("198.51.100.1")).expect("fresh bucket");
        let mut buckets = lock(&limiter.buckets);
        assert_eq!(buckets.family(IpAddr::from([0; 4])).len(), 1);
    }
}
