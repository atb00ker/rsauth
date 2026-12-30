//! Helpers the services share.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;

use crate::entities::Principal;
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, TokenIssuer, UserRepository, VaultRepository};
use crate::values::{TokenHash, UserId};
use crate::vault_keys::VaultKeys;

/// Refuses pending accounts, which may not set up anything yet.
pub(crate) fn approved(principal: &Principal) -> AuthResult<()> {
    if principal.pending {
        Err(AuthError::AccountPending)
    } else {
        Ok(())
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

/// What a client makes of `value` (a random nonce, a `WebAuthn` challenge, or an OPAQUE session
/// key) for the server at `address`: the SHA-256 of both. A server compares it with its own
/// `AUTH_PUBLIC_URL`, so what was made for one server is refused at another (ADR-027).
pub(crate) fn server_bound(tokens: &dyn TokenIssuer, address: &str, value: &str) -> TokenHash {
    tokens.hash(&format!("{address}\n{value}"))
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

/// Whether what `user` stored opens only with a key of their own ([`crate::AccessLeft`]): the
/// account is closed to the server, or the server's copy of its key is lost. Asked after
/// a password was changed or reset, which stands also when this cannot be read.
pub(crate) async fn content_needs_key(
    vaults: Option<&Arc<dyn VaultRepository>>,
    keys: Option<&VaultKeys>,
    user: UserId,
) -> bool {
    let read = async {
        let (Some(vaults), Some(keys)) = (vaults, keys) else {
            return Ok(false);
        };
        if vaults.status(user).await?.is_none() {
            return Ok(false);
        }
        let copy = vaults.server_copy(user).await?;
        Ok::<_, AuthError>(!copy.is_some_and(|copy| keys.opens(user, &copy)))
    };
    read.await.unwrap_or_else(|error| {
        tracing::warn!(user_id = %user, error = %error, "rsauth.access.vault-read.failed");
        false
    })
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
