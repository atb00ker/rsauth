//! `LoginGuard`: brute-force protection for password checks.
//!
//! Three layers (see "Brute-Force Protection" in the design):
//!
//! 1. Account lockout, persisted through the `UserRepository` lockout steps. Every password check
//!    is reserved before it runs ([`LoginGuard::begin`]): one atomic step counts it as a failure
//!    and refuses it while the account is locked or the failure window already holds the
//!    threshold, so concurrent attempts cannot get around the limit and no hashing work is spent
//!    on a refused one. A correct password then clears the count ([`LoginGuard::succeed`]) unless
//!    a concurrent failure locked the account meanwhile (the lock wins), and a wrong one that
//!    reached the threshold locks it ([`LoginGuard::fail`]). Each consecutive lockout doubles the
//!    duration, up to the maximum.
//!    A device that signed in before counts on its own ([`Subject::Device`]).
//! 2. Usernames without an account take the same steps in the same storage
//!    ([`Subject::Name`]), so lockout does not reveal which accounts exist, on any instance.
//! 3. Failed sign-ins per client IP (IPv6 by /64, /56, and /48), counted in memory per failure window. An attempt counts from
//!    the moment it is admitted ([`LoginGuard::admit`]), so concurrent attempts cannot get around
//!    this limit either; it is given back unless its password check failed.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};

use crate::config::AuthConfig;
use crate::entities::{Lockout, Reservation, Subject};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, UserRepository};
use crate::request::unknown_client;
use crate::services::networks::{NetworkMap, factor, networks};
use crate::services::shared::{lock, seconds_until};
use crate::values::ClientInfo;

/// Failed sign-ins of one client network in the current window, running ones included.
#[derive(Clone, Copy, Debug)]
struct Failures {
    start: Timestamp,
    count: u32,
}

/// Brute-force protection of password checks: account lockout and failure limits per client IP.
pub struct LoginGuard {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    threshold: u32,
    duration: SignedDuration,
    max: SignedDuration,
    window: SignedDuration,
    ip_limit: u32,
    ips: Mutex<NetworkMap<Failures>>,
}

name_only_debug!(LoginGuard);

/// One sign-in attempt, counted against its client IP while it runs ([`LoginGuard::admit`]).
/// Dropping it gives the count back; [`Slot::keep`] keeps it as a failure.
#[must_use = "dropping the slot gives the attempt back at once"]
pub struct Slot<'a> {
    guard: &'a LoginGuard,
    /// The client's address and the time the attempt was counted.
    counted: Option<(IpAddr, Timestamp)>,
}

name_only_debug!(Slot<'_>);

impl Slot<'_> {
    /// Keeps the attempt as a failure of its client IP: its password check failed.
    pub fn keep(mut self) {
        self.counted = None;
    }

    /// Keeps the attempt as a failure of its client IP for now, and returns the address and the
    /// time it was counted (`None` for a client without a known IP), so a later
    /// request that proves the password gives back exactly this slot with
    /// [`LoginGuard::forgive`]. For OPAQUE, whose sign-in proves the password in a second
    /// request.
    pub fn defer(mut self) -> Option<(IpAddr, Timestamp)> {
        self.counted.take()
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Some((ip, at)) = self.counted.take() {
            self.guard.release(ip, at);
        }
    }
}

impl LoginGuard {
    pub fn new(users: Arc<dyn UserRepository>, clock: Arc<dyn Clock>, config: &AuthConfig) -> Self {
        Self {
            users,
            clock,
            threshold: config.lockout_threshold(),
            duration: config.lockout_duration(),
            max: config.lockout_max(),
            window: config.failure_window(),
            ip_limit: config.ip_failure_limit(),
            ips: Mutex::new(NetworkMap::default()),
        }
    }

    /// Counts an attempt against its client IP, or refuses it (`RateLimited`) when the window
    /// already holds the per-IP limit of failures, finished or running. An IPv6 client counts
    /// against its /64, /56, and /48, the larger ones with larger limits. Clients without a
    /// known IP are not limited here (logged once as `rsauth.client.peer-unknown`).
    pub fn admit(&self, client: &ClientInfo) -> AuthResult<Slot<'_>> {
        let Some(ip) = client.ip() else {
            unknown_client();
            return Ok(Slot {
                guard: self,
                counted: None,
            });
        };
        // Whole microseconds, as a store keeps them: the attempt that opened a window would
        // otherwise come back from there dated before it, and never be given back.
        let now = self.clock.now();
        let now = Timestamp::from_microsecond(now.as_microsecond()).unwrap_or(now);
        let window = self.window;
        let live = |failures: &Failures| now < failures.start + window;
        let client = networks(ip);
        let mut ips = lock(&self.ips);
        let refused = client
            .iter()
            .filter_map(|network| {
                let limit = self.ip_limit.saturating_mul(factor(network.1));
                ips.get(network)
                    .filter(|failures| live(failures) && failures.count >= limit)
                    .map(|failures| failures.start + window)
            })
            .max();
        // A /48 that holds its share of counters waits like one over its limit.
        let refused = refused.or_else(|| {
            (!ips.make_room(&client, |_, failures| live(failures))).then(|| now + window)
        });
        if let Some(until) = refused {
            return Err(AuthError::RateLimited {
                retry_after_secs: seconds_until(now, until),
            });
        }
        for network in client {
            let new = Failures {
                start: now,
                count: 0,
            };
            let failures = ips.family(network.0).entry(network).or_insert(new);
            if !live(failures) {
                *failures = new;
            }
            failures.count = failures.count.saturating_add(1);
        }
        Ok(Slot {
            guard: self,
            counted: Some((ip, now)),
        })
    }

    /// Reserves a password check for `subject` (see [`Lockout::reserve`]) and returns the state
    /// with it counted, for [`LoginGuard::fail`]. Refuses with `AccountLocked` while the subject
    /// is locked or its window is full. Call it before checking the password.
    pub async fn begin(&self, subject: &Subject) -> AuthResult<Lockout> {
        let now = self.clock.now();
        match self
            .users
            .reserve(subject, now, now - self.window, self.threshold)
            .await?
        {
            Reservation::Granted(lockout) => Ok(lockout),
            // Full but not locked yet: a running check holds the last failure the window allows,
            // and the lock it may set is the wait.
            Reservation::Refused(lockout) => {
                let until = lockout
                    .locked(now)
                    .unwrap_or_else(|| now + self.duration(lockout.lockouts));
                Err(AuthError::AccountLocked {
                    retry_after_secs: seconds_until(now, until),
                })
            }
        }
    }

    /// Settles a wrong password whose check [`LoginGuard::begin`] reserved (`seen`), and returns
    /// the error for the caller to return: `InvalidCredentials`, or `AccountLocked` when this
    /// failure reached the threshold (it locks the subject then).
    pub async fn fail(&self, client: &ClientInfo, subject: &Subject, seen: Lockout) -> AuthError {
        self.settle(client, subject, seen)
            .await
            .unwrap_or_else(|error| error)
    }

    /// Clears the subject's failures after a correct password, or fails with `AccountLocked`
    /// when a concurrent failure locked it during the check.
    pub async fn succeed(&self, subject: &Subject) -> AuthResult<()> {
        self.succeed_at(subject, self.clock.now()).await
    }

    /// [`LoginGuard::succeed`] as of `at`: a lock that ends by then is lifted too.
    pub(crate) async fn succeed_at(&self, subject: &Subject, at: Timestamp) -> AuthResult<()> {
        let now = self.clock.now();
        match self.users.clear(subject, at).await? {
            None => Ok(()),
            Some(lockout) => Err(AuthError::AccountLocked {
                retry_after_secs: seconds_until(now, lockout.locked(now).unwrap_or(now)),
            }),
        }
    }

    /// Length of the lockout that follows `lockouts` earlier consecutive ones: the first
    /// duration, doubled each time, capped at the maximum.
    pub fn duration(&self, lockouts: u32) -> SignedDuration {
        let factor = 1i32 << lockouts.min(30);
        self.duration
            .checked_mul(factor)
            .map_or(self.max, |duration| duration.min(self.max))
    }

    /// Locks `subject` at once when the reservation `seen` filled the failure window, and
    /// returns the end of the lock it set. For OPAQUE (ADR-011), where an attempt can be checked
    /// by the client alone once the server answered, so the reservation that reaches the
    /// threshold must lock before the outcome is known; the attempt that proves the password
    /// lifts the lock it set again. `None` when the window is not full, or when another attempt
    /// changed the state first.
    pub async fn hold(
        &self,
        client: &ClientInfo,
        subject: &Subject,
        seen: Lockout,
    ) -> AuthResult<Option<Timestamp>> {
        if seen.failed_count < self.threshold {
            return Ok(None);
        }
        let until = self.clock.now() + self.duration(seen.lockouts);
        if !self.users.lock(subject, seen, until).await? {
            return Ok(None);
        }
        locked(client, subject, until);
        Ok(Some(until))
    }

    /// Logs a wrong password (or an unproven OPAQUE sign-in) of `subject`, the `count`-th
    /// failure in its window.
    pub fn failed(&self, client: &ClientInfo, subject: &Subject, count: u32) {
        tracing::warn!(
            user_id = name(subject),
            ip = ?client.ip(),
            count,
            "rsauth.login.failed"
        );
    }

    /// Gives back the failure a deferred slot ([`Slot::defer`]) kept: the same address, and only
    /// while its window still runs (a later window starts from zero anyway). An OPAQUE sign-in
    /// counts against the IP when it starts and proves the password in a later request, which
    /// may come from another address.
    pub fn forgive(&self, counted: Option<(IpAddr, Timestamp)>) {
        if let Some((ip, at)) = counted {
            self.release(ip, at);
        }
    }

    async fn settle(
        &self,
        client: &ClientInfo,
        subject: &Subject,
        seen: Lockout,
    ) -> AuthResult<AuthError> {
        self.failed(client, subject, seen.failed_count);
        if seen.failed_count < self.threshold {
            return Ok(AuthError::InvalidCredentials);
        }
        let now = self.clock.now();
        let until = now + self.duration(seen.lockouts);
        // `false` means a concurrent failure locked first (it is locked either way) or a correct
        // password cleared the count meanwhile; this attempt used the last check either way.
        if self.users.lock(subject, seen, until).await? {
            locked(client, subject, until);
        }
        Ok(AuthError::AccountLocked {
            retry_after_secs: seconds_until(now, until),
        })
    }

    /// Gives back an attempt of `ip` counted at `at`, in the windows that ran then and still do.
    fn release(&self, ip: IpAddr, at: Timestamp) {
        let mut ips = lock(&self.ips);
        for network in networks(ip) {
            let counters = ips.family(network.0);
            if let Some(failures) = counters.get_mut(&network)
                && failures.start <= at
                && at < failures.start + self.window
            {
                failures.count = failures.count.saturating_sub(1);
                if failures.count == 0 {
                    counters.remove(&network);
                }
            }
        }
    }
}

/// Logs the lock an attempt of `client` set.
fn locked(client: &ClientInfo, subject: &Subject, until: Timestamp) {
    tracing::warn!(
        user_id = name(subject),
        ip = ?client.ip(),
        until = %until,
        "rsauth.login.locked"
    );
}

/// The subject as logs show it: the account id, or `unknown` for a username without one.
pub(crate) fn name(subject: &Subject) -> String {
    match subject {
        Subject::User(id) | Subject::Device(id, _) => id.to_string(),
        Subject::Name(_) => "unknown".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::networks::MAX_ENTRIES;
    use crate::testing::{Fakes, SERVER};
    use crate::values::{UserId, Username};

    fn guard(config: &AuthConfig) -> (Fakes, LoginGuard) {
        let fakes = Fakes::new();
        let guard = LoginGuard::new(fakes.store.clone(), fakes.clock.clone(), config);
        (fakes, guard)
    }

    fn name(value: &str) -> Subject {
        Subject::Name(Username::new(value).expect("valid"))
    }

    fn client(ip: &str) -> ClientInfo {
        ClientInfo::new(Some(ip.parse().expect("valid address")), "")
    }

    fn counted(guard: &LoginGuard, ip: &str) -> u32 {
        let network = networks(ip.parse().expect("valid address"))[0];
        lock(&guard.ips)
            .get(&network)
            .map_or(0, |failures| failures.count)
    }

    #[tokio::test]
    async fn a_deleted_account_cannot_be_reserved() {
        let (_, guard) = guard(&AuthConfig::default());
        // Never stored, as if deleted after the sign-in loaded it.
        let error = guard
            .begin(&Subject::User(UserId::generate()))
            .await
            .expect_err("missing");
        assert!(matches!(error, AuthError::NotFound { .. }), "{error:?}");
    }

    #[test]
    fn doubles_the_lockout_up_to_the_maximum() {
        let (_, guard) = guard(&AuthConfig::default());
        assert_eq!(guard.duration(0), SignedDuration::from_mins(15));
        assert_eq!(guard.duration(1), SignedDuration::from_mins(30));
        assert_eq!(guard.duration(2), SignedDuration::from_mins(60));
        assert_eq!(guard.duration(u32::MAX), SignedDuration::from_hours(1));
    }

    #[tokio::test]
    async fn unknown_usernames_share_a_state_regardless_of_case() {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(Fakes::SETUP)
            .lockout_threshold(2)
            .build()
            .expect("valid");
        let (_, guard) = guard(&config);
        let client = ClientInfo::default();
        let seen = guard.begin(&name("Ghost")).await.expect("granted");
        let first = guard.fail(&client, &name("Ghost"), seen).await;
        assert!(matches!(first, AuthError::InvalidCredentials));
        let seen = guard.begin(&name(" ghost ")).await.expect("granted");
        let second = guard.fail(&client, &name(" ghost "), seen).await;
        assert!(matches!(second, AuthError::AccountLocked { .. }));
        assert!(guard.begin(&name("GHOST")).await.is_err());
        assert!(guard.begin(&name("someone_else")).await.is_ok());
    }

    #[tokio::test]
    async fn running_checks_fill_the_window() {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(Fakes::SETUP)
            .lockout_threshold(2)
            .build()
            .expect("valid");
        let (_, guard) = guard(&config);
        let ghost = name("ghost");
        guard.begin(&ghost).await.expect("first check");
        guard.begin(&ghost).await.expect("second check");
        // Neither check has finished, yet a third is refused before any hashing.
        let error = guard.begin(&ghost).await.expect_err("window full");
        assert_eq!(error.retry_after_secs(), Some(900));
    }

    #[test]
    fn counts_running_attempts_per_ip_and_gives_back_the_successful_ones() {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(Fakes::SETUP)
            .ip_failure_limit(2)
            .build()
            .expect("valid");
        let (_, guard) = guard(&config);
        let attacker = client("203.0.113.7");
        let first = guard.admit(&attacker).expect("first");
        let second = guard.admit(&attacker).expect("second");
        // Two attempts are running: a third is refused although neither has failed yet.
        let error = guard.admit(&attacker).expect_err("over the limit");
        assert_eq!(error.retry_after_secs(), Some(900));
        drop(first);
        assert_eq!(
            counted(&guard, "203.0.113.7"),
            1,
            "a dropped slot is given back"
        );
        second.keep();
        guard.admit(&attacker).expect("room again").keep();
        assert_eq!(counted(&guard, "203.0.113.7"), 2, "kept slots stay counted");
        assert!(guard.admit(&attacker).is_err());
        guard
            .admit(&client("198.51.100.1"))
            .expect("another client")
            .keep();
        guard
            .admit(&ClientInfo::default())
            .expect("no limit")
            .keep();
    }

    #[test]
    fn a_slot_from_an_earlier_window_gives_nothing_back() {
        let (fakes, guard) = guard(&AuthConfig::default());
        let attacker = client("203.0.113.7");
        let old = guard.admit(&attacker).expect("admitted");
        fakes.clock.advance(SignedDuration::from_mins(16));
        guard.admit(&attacker).expect("new window").keep();
        drop(old);
        assert_eq!(counted(&guard, "203.0.113.7"), 1);
    }

    #[test]
    fn forgiving_gives_back_exactly_the_deferred_slot() {
        let (fakes, guard) = guard(&AuthConfig::default());
        let first = guard
            .admit(&client("203.0.113.7"))
            .expect("admitted")
            .defer();
        guard
            .admit(&client("198.51.100.1"))
            .expect("admitted")
            .keep();
        // Proven from another address: the slot of the start is given back, not this one.
        guard.forgive(first);
        assert_eq!(counted(&guard, "203.0.113.7"), 0);
        assert_eq!(counted(&guard, "198.51.100.1"), 1);
        // A slot of an earlier window gives nothing back in the next one.
        let old = guard
            .admit(&client("203.0.113.7"))
            .expect("admitted")
            .defer();
        fakes.clock.advance(SignedDuration::from_mins(16));
        guard
            .admit(&client("203.0.113.7"))
            .expect("admitted")
            .keep();
        guard.forgive(old);
        assert_eq!(counted(&guard, "203.0.113.7"), 1);
        // Clients without a known IP have nothing to give back.
        assert!(
            guard
                .admit(&ClientInfo::default())
                .expect("admitted")
                .defer()
                .is_none()
        );
        guard.forgive(None);
    }

    fn v6(site: u16, network: u16) -> ClientInfo {
        let ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, site, network, 0, 0, 0, 1);
        ClientInfo::new(Some(ip.into()), "")
    }

    fn keep(guard: &LoginGuard, client: &ClientInfo) -> bool {
        guard.admit(client).map(Slot::keep).is_ok()
    }

    #[test]
    fn a_stored_attempt_that_opened_its_window_is_given_back() {
        let (fakes, guard) = guard(&AuthConfig::default());
        fakes.clock.advance(SignedDuration::from_nanos(1_999));
        let (ip, at) = guard
            .admit(&client("203.0.113.7"))
            .expect("admitted")
            .defer()
            .expect("counted");
        let stored = Timestamp::from_microsecond(at.as_microsecond()).expect("valid");
        guard.forgive(Some((ip, stored)));
        assert_eq!(counted(&guard, "203.0.113.7"), 0);
    }

    #[test]
    fn a_whole_48_does_not_shut_out_other_networks() {
        let (_, guard) = guard(&AuthConfig::default());
        for network in 0..=u16::MAX {
            keep(&guard, &v6(1, network));
        }
        assert!(!keep(&guard, &v6(1, 1)), "the /48 is at its limit");
        assert!(keep(&guard, &v6(2, 0)));
        assert!(keep(&guard, &client("198.51.100.1")));
    }

    #[test]
    fn one_48_gets_480_wrong_passwords_a_window() {
        let (_, guard) = guard(&AuthConfig::default());
        let mut allowed = 0;
        for network in 0..=u16::MAX {
            for _ in 0..31 {
                allowed += u32::from(keep(&guard, &v6(1, network)));
            }
        }
        assert_eq!(allowed, 480);
    }

    #[test]
    fn a_56_and_a_48_have_limits_of_their_own_and_get_slots_back() {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .opaque_setup(Fakes::SETUP)
            .ip_failure_limit(1)
            .build()
            .expect("valid");
        let (_, guard) = guard(&config);
        for network in 0..4 {
            assert!(keep(&guard, &v6(1, network)));
        }
        assert!(!keep(&guard, &v6(1, 4)), "the /56 is full");
        for block in 1..4u16 {
            for network in 0..4 {
                assert!(keep(&guard, &v6(1, (block << 8) + network)));
            }
        }
        assert!(!keep(&guard, &v6(1, 0x0400)), "the /48 is full");
        // A successful attempt counts nowhere.
        drop(guard.admit(&v6(2, 0)).expect("another /48"));
        assert!(keep(&guard, &v6(2, 0)));
    }

    #[test]
    fn expired_counters_leave_a_full_table_first() {
        let (fakes, guard) = guard(&AuthConfig::default());
        for index in 0..MAX_ENTRIES {
            let index = u32::try_from(index).expect("small");
            let client = ClientInfo::new(Some(IpAddr::V4(index.into())), "");
            assert!(keep(&guard, &client));
        }
        fakes.clock.advance(SignedDuration::from_mins(16));
        assert!(keep(&guard, &client("198.51.100.1")));
        assert_eq!(lock(&guard.ips).family(IpAddr::from([0; 4])).len(), 1);
    }
}
