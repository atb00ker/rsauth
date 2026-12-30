//! `Session`: one signed-in device.

use std::net::IpAddr;

use jiff::Timestamp;

use crate::values::{Assurance, AuthMethod, SessionId, TokenHash, UserId};

/// The sessions an account holds. When another one starts, the one unused for longest ends, so
/// a full list never refuses a sign-in.
pub const MAX_SESSIONS: u32 = 100;

/// A signed-in device. The bearer token itself is never stored, only its hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub id: SessionId,
    pub user_id: UserId,
    pub token_hash: TokenHash,
    /// How the session was established: the sign-in method first, then any second factor
    /// verified at sign-in or by a step-up (`totp`, `recovery_code`).
    pub methods: Vec<AuthMethod>,
    pub assurance: Assurance,
    pub created_at: Timestamp,
    /// Written at most once per touch interval (an hour by default).
    pub last_used_at: Timestamp,
    /// Slides forward on use, never past `created_at` plus the absolute session lifetime.
    pub expires_at: Timestamp,
    pub user_agent: String,
    pub ip: Option<IpAddr>,
    /// The last time a second factor raised the session to `aal2` (a step-up); `None` before
    /// any.
    pub stepped_up_at: Option<Timestamp>,
}

impl Session {
    /// The session's primary method if all its sign-in methods are still enabled.
    pub fn enabled_method(methods: &[AuthMethod], enabled: &[AuthMethod]) -> Option<AuthMethod> {
        let method = methods.iter().copied().find(|method| !method.is_factor())?;
        methods
            .iter()
            .all(|method| method.is_factor() || enabled.contains(method))
            .then_some(method)
    }

    /// Whether the session still verifies at `now`: before its sliding expiry and before the
    /// absolute limit `max` after creation (which also catches a lowered limit).
    pub fn is_active(&self, now: Timestamp, max: jiff::SignedDuration) -> bool {
        now < self.expires_at && now < self.created_at + max
    }
}
