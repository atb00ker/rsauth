//! `Names`: display names sealed at rest (`auth.users.display_name`, ADR-020).
//!
//! ```text
//! version (1 byte) || key id (8 bytes) || nonce and ciphertext of the MfaCrypto port
//! ```
//!
//! Version 1 is the port's XChaCha20-Poly1305 under `AUTH_NAME_KEY`. The key id is the first 8
//! bytes of `HMAC-SHA256(key, "rsauth.names.key-id")`, so a name sealed under another key is
//! refused as such. The associated data is the header and a label with the account id, so a name
//! copied to another account, or a header changed, fails to open. An unknown version or key id
//! is refused, never guessed.

use std::fmt;
use std::sync::Arc;

use crate::config::NamesConfig;
use crate::error::{AuthError, AuthResult};
use crate::ports::MfaCrypto;
use crate::values::{DisplayName, UserId, same};

/// The format of sealed names.
const VERSION: u8 = 1;
/// Bytes of a key id.
const KEY_ID_BYTES: usize = 8;
/// Bytes of the header: the version and the key id.
const HEADER_BYTES: usize = 1 + KEY_ID_BYTES;
/// The label key ids are derived from.
const KEY_ID_LABEL: &[u8] = b"rsauth.names.key-id";

/// Seals and opens display names for storage, under the key of [`NamesConfig`].
#[derive(Clone)]
pub struct Names {
    crypto: Arc<dyn MfaCrypto>,
    config: NamesConfig,
}

impl Names {
    /// The cipher is the two-factor port ([`MfaCrypto`]: XChaCha20-Poly1305 and HMAC-SHA256),
    /// with the key of `config`.
    pub fn new(crypto: Arc<dyn MfaCrypto>, config: NamesConfig) -> Self {
        Self { crypto, config }
    }

    /// The header every sealed name starts with.
    fn header(&self) -> [u8; HEADER_BYTES] {
        let mut header = [0u8; HEADER_BYTES];
        header[0] = VERSION;
        header[1..].copy_from_slice(&self.key_id());
        header
    }

    /// Seals `name` of `user` under `AUTH_NAME_KEY`.
    pub fn seal(&self, user: UserId, name: &DisplayName) -> Vec<u8> {
        let header = self.header();
        let sealed = self.crypto.seal(
            self.config.key().bytes(),
            name.as_str().as_bytes(),
            &aad(&header, user),
        );
        let mut out = Vec::with_capacity(HEADER_BYTES + sealed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&sealed);
        out
    }

    /// Opens what [`Names::seal`] stored for `user`. Fails (logged with the account) for an
    /// unknown version, another key's id, or a name that does not open.
    pub fn open(&self, user: UserId, stored: &[u8]) -> AuthResult<DisplayName> {
        let Some((header, sealed)) = stored.split_at_checked(HEADER_BYTES) else {
            return Err(refused(user, "rsauth.users.name-unreadable", "too short"));
        };
        if header[0] != VERSION {
            return Err(refused(
                user,
                "rsauth.users.name-version-unknown",
                "a display name has an unknown format version",
            ));
        }
        if !same(&self.key_id(), &header[1..]) {
            return Err(refused(
                user,
                "rsauth.users.name-key-unknown",
                "a display name was sealed with another key than AUTH_NAME_KEY",
            ));
        }
        let key = self.config.key().bytes();
        let Some(plain) = self.crypto.open(key, sealed, &aad(header, user)) else {
            return Err(refused(
                user,
                "rsauth.users.name-unreadable",
                "a display name does not open with its key",
            ));
        };
        let name = String::from_utf8(plain)
            .map_err(|_| refused(user, "rsauth.users.name-unreadable", "not UTF-8"))?;
        Ok(DisplayName::stored(name))
    }

    fn key_id(&self) -> [u8; KEY_ID_BYTES] {
        let mac = self
            .crypto
            .hmac_sha256(self.config.key().bytes(), KEY_ID_LABEL);
        let mut id = [0u8; KEY_ID_BYTES];
        id.copy_from_slice(&mac[..KEY_ID_BYTES]);
        id
    }
}

impl fmt::Debug for Names {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Names")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// The associated data: the header, then a label with the account id.
fn aad(header: &[u8], user: UserId) -> Vec<u8> {
    let mut out = header.to_vec();
    out.extend_from_slice(format!("rsauth/users/display-name/v1:{user}").as_bytes());
    out
}

fn refused(user: UserId, key: &'static str, detail: &'static str) -> AuthError {
    tracing::error!(user_id = %user, "{key}");
    AuthError::internal(key, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeTokens;

    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const OTHER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

    fn names(key: &str) -> Names {
        Names::new(
            Arc::new(FakeTokens::default()),
            NamesConfig::new(key).expect("valid"),
        )
    }

    fn jane() -> DisplayName {
        DisplayName::new("Jane Doe").expect("valid")
    }

    #[test]
    fn seals_with_a_version_and_key_id() {
        let names = names(KEY);
        let user = UserId::generate();
        let stored = names.seal(user, &jane());
        assert_eq!(stored[..HEADER_BYTES], names.header());
        assert_eq!(stored[0], VERSION);
        assert_eq!(names.open(user, &stored).expect("opens"), jane());
    }

    #[test]
    fn refuses_unknown_versions_and_keys() {
        let names = names(KEY);
        let user = UserId::generate();
        let mut stored = names.seal(user, &jane());
        stored[0] = 2;
        let error = names.open(user, &stored).expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("rsauth.users.name-version-unknown"),
            "{error}"
        );
        let other = self::names(OTHER).seal(user, &jane());
        let error = names.open(user, &other).expect_err("refused");
        assert!(
            error.to_string().contains("rsauth.users.name-key-unknown"),
            "{error}"
        );
    }

    #[test]
    fn refuses_other_accounts_changes_and_short_values() {
        let names = names(KEY);
        let user = UserId::generate();
        let stored = names.seal(user, &jane());
        assert!(names.open(UserId::generate(), &stored).is_err());
        let mut damaged = stored.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(names.open(user, &damaged).is_err());
        assert!(names.open(user, &stored[..HEADER_BYTES - 1]).is_err());
        assert!(names.open(user, &[]).is_err());
    }

    #[test]
    fn debug_hides_the_key() {
        let text = format!("{:?}", names(KEY));
        assert!(!text.contains(KEY), "{text}");
        assert!(text.contains("***"), "{text}");
    }
}
