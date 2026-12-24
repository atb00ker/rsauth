//! Helpers the services share.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;

use crate::error::AuthError;
use crate::ports::{Clock, UserRepository};
use crate::values::UserId;

/// Most keys an in-memory limiter keeps before it prunes, so a flood of distinct usernames or
/// addresses cannot grow memory without bound.
pub(crate) const MAX_ENTRIES: usize = 10_000;

/// The key new clients share while a per-IP map is full of live entries. No client connects
/// from `0.0.0.0`, so it never mixes with a real address. Sharing one key keeps every live
/// counter in place: evicting the oldest would let a client with many addresses reset its own.
pub(crate) const OVERFLOW: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// The key per-IP limits count under. IPv6 clients are grouped by their /64 prefix, because a
/// single host usually controls a whole /64.
pub(crate) fn ip_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        ip => ip,
    }
}

/// Whole seconds from `now` until `until`, rounded up and at least one (for `Retry-After`).
pub(crate) fn seconds_until(now: Timestamp, until: Timestamp) -> u64 {
    let millis = until.duration_since(now).as_millis().max(0).unsigned_abs();
    u64::try_from(millis.div_ceil(1000))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// Locks a limiter map. The critical sections never panic, so a poisoned lock still holds
/// consistent data and is used as is.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `value` with the characters HTML gives meaning to replaced by entities.
pub(crate) fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for char in value.chars() {
        match char {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// The answer for an account that does not wait for approval (any more).
pub(crate) fn not_pending() -> AuthError {
    AuthError::forbidden("This account is not waiting for approval.")
}

/// Stores the end of `user`'s access ([`crate::User::access_ended_at`]) once more, after the
/// transaction that ended it, and returns the time. A session works until that transaction
/// commits, so a credential the application made for it meanwhile would count as newer than the
/// time inside. A failure is logged only: the access has ended.
pub(crate) async fn stamp_access_end(
    users: &Arc<dyn UserRepository>,
    clock: &Arc<dyn Clock>,
    user: UserId,
) -> Timestamp {
    let at = clock.now();
    if let Err(error) = users.end_access(user, at).await {
        tracing::error!(user_id = %user, error = %error, "rsauth.access.end-time.failed");
    }
    at
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    #[test]
    fn groups_ipv6_by_64_prefix() {
        let first: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("valid");
        let second: IpAddr = "2001:db8:1:2:bbbb::2".parse().expect("valid");
        let other: IpAddr = "2001:db8:1:3::1".parse().expect("valid");
        assert_eq!(ip_key(first), ip_key(second));
        assert_ne!(ip_key(first), ip_key(other));
        let ipv4: IpAddr = "192.0.2.1".parse().expect("valid");
        assert_eq!(ip_key(ipv4), ipv4);
    }

    #[test]
    fn rounds_waits_up_to_whole_seconds() {
        let now = Timestamp::UNIX_EPOCH;
        assert_eq!(
            seconds_until(now, now + SignedDuration::from_millis(1500)),
            2
        );
        assert_eq!(seconds_until(now, now + SignedDuration::from_secs(60)), 60);
        assert_eq!(seconds_until(now, now), 1);
        assert_eq!(seconds_until(now, now - SignedDuration::from_secs(5)), 1);
    }
}
