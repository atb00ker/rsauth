//! `HeldBodies`: how many bytes of request bodies each account has in the server's memory, so that
//! one account cannot take what all others need.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::error::{AuthError, AuthResult};
use crate::services::shared::lock;
use crate::values::UserId;

/// The most bytes that the requests of one account hold together. The two largest requests, which
/// rotate the key of the largest account, fit side by side.
pub const MAX_HELD_BYTES: usize = 32 * 1024 * 1024;

/// When a refused request may come again, in seconds. A body is held for a minute at most.
const RETRY_SECS: u64 = 5;

/// The bytes that each account holds now.
#[derive(Debug, Default)]
pub(crate) struct HeldBodies(Mutex<HashMap<UserId, usize>>);

impl HeldBodies {
    /// A request of `user` whose body is about to be read.
    pub(crate) fn begin(self: &Arc<Self>, user: UserId) -> HeldBody {
        HeldBody {
            bodies: self.clone(),
            user,
            bytes: 0,
        }
    }
}

/// The body of one request of an account: [`HeldBody::take`] every part before it is kept, and
/// keep the value until the request is done. The guard of the axum adapter does both; an
/// application without it asks [`AuthService::hold_body`](crate::AuthService::hold_body).
#[derive(Debug)]
pub struct HeldBody {
    bodies: Arc<HeldBodies>,
    user: UserId,
    bytes: usize,
}

impl HeldBody {
    /// Counts `bytes` more. `RateLimited` when the account then holds more than
    /// [`MAX_HELD_BYTES`]. A request that is the account's only one is never refused, because the
    /// limit of its route says how large it may be.
    pub fn take(&mut self, bytes: usize) -> AuthResult<()> {
        let mut held = lock(&self.bodies.0);
        let total = held.entry(self.user).or_default();
        let others = *total - self.bytes;
        if others > 0 && total.saturating_add(bytes) > MAX_HELD_BYTES {
            tracing::info!(user_id = %self.user, held = *total, "rsauth.body.refused");
            return Err(AuthError::RateLimited {
                retry_after_secs: RETRY_SECS,
            });
        }
        *total += bytes;
        self.bytes += bytes;
        Ok(())
    }
}

impl Drop for HeldBody {
    fn drop(&mut self) {
        let mut held = lock(&self.bodies.0);
        let Some(total) = held.get_mut(&self.user) else {
            return;
        };
        *total -= self.bytes;
        if *total == 0 {
            held.remove(&self.user);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HALF: usize = MAX_HELD_BYTES / 2;

    #[test]
    fn one_account_reaches_its_limit_while_another_is_served() {
        let bodies = Arc::new(HeldBodies::default());
        let (ann, bob) = (UserId::generate(), UserId::generate());
        let mut first = bodies.begin(ann);
        first.take(HALF).expect("half");
        let mut second = bodies.begin(ann);
        second.take(HALF).expect("the other half");
        let mut third = bodies.begin(ann);
        let refused = third.take(1).expect_err("full");
        assert_eq!(refused.status(), 429);
        assert!(refused.retry_after_secs().is_some());
        bodies.begin(bob).take(HALF).expect("another account");

        drop(first);
        third.take(HALF).expect("free again");
        drop((second, third));
        assert!(lock(&bodies.0).is_empty(), "nothing stays behind");
    }

    #[test]
    fn a_single_request_may_be_as_large_as_its_route_allows() {
        let bodies = Arc::new(HeldBodies::default());
        let user = UserId::generate();
        let mut large = bodies.begin(user);
        for _ in 0..3 {
            large.take(HALF).expect("alone");
        }
        assert!(bodies.begin(user).take(1).is_err());
    }
}
