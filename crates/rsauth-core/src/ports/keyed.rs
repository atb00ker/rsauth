//! `KeyedHasher`: a keyed hash (a MAC) for the values email sign-in stores, so a copy of the
//! database alone does not let anyone recover a code by trying every one.

use crate::values::TokenHash;

/// Implemented by `rsauth-crypto` with HMAC-SHA256. The core holds the keys (the server secrets
/// of [`EmailConfig`](crate::config::EmailConfig)) and decides which one to use; the adapter
/// only computes. Needed for email sign-in only ([`Ports::keyed`](crate::ports::Ports::keyed)).
pub trait KeyedHasher: Send + Sync {
    /// The keyed hash of `message` under `key`.
    fn hash(&self, key: &[u8], message: &str) -> TokenHash;

    /// PBKDF2-HMAC-SHA256 (RFC 8018) of `password` with `salt`: 32 bytes after `rounds` rounds.
    /// The work of a captcha answer (ADR-006), never the hash of a password.
    fn stretch(&self, password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32];
}
