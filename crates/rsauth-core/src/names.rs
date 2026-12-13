//! `Names`: display names sealed at rest (`auth.users.display_name`, ADR-020).
//!
//! ```text
//! version (1 byte) || key id (8 bytes) || nonce and ciphertext of the MfaCrypto port
//! ```
//!
//! Version 1 is the port's XChaCha20-Poly1305 under `AUTH_NAME_KEY`. The key id is the first 8
//! bytes of `HMAC-SHA256(key, "rsauth.names.key-id")`, so the server picks the key that sealed a
//! name (`AUTH_NAME_KEY` or, during a rotation, `AUTH_NAME_KEY_PREVIOUS`) instead of trying each.
//! The associated data is the header and a label with the account id, so a name copied to
//! another account, or a header changed, fails to open. An unknown version or key id is refused,
//! never guessed.
//!
//! Version 0 is a name in plain UTF-8 that the migration `add_sealed_names` left behind for
//! accounts created before it. Only [`Names::reseal`] reads it, to seal it; storage runs that
//! pass at startup, before any service reads a name, so [`Names::open`] refuses version 0.

use std::fmt;
use std::sync::Arc;

use crate::config::NamesConfig;
use crate::error::{AuthError, AuthResult};
use crate::ports::MfaCrypto;
use crate::values::{DisplayName, UserId, same};

/// The format of names sealed now.
const VERSION: u8 = 1;
/// The format the migration gave names stored before it: plain UTF-8, still to be sealed.
const PLAIN: u8 = 0;
/// Bytes of a key id.
const KEY_ID_BYTES: usize = 8;
/// Bytes of the header: the version and the key id.
pub const HEADER_BYTES: usize = 1 + KEY_ID_BYTES;
/// The label key ids are derived from.
const KEY_ID_LABEL: &[u8] = b"rsauth.names.key-id";

/// Seals and opens display names for storage, under the keys of [`NamesConfig`].
#[derive(Clone)]
pub struct Names {
    crypto: Arc<dyn MfaCrypto>,
    config: NamesConfig,
}

impl Names {
    /// The cipher is the two-factor port ([`MfaCrypto`]: XChaCha20-Poly1305 and HMAC-SHA256),
    /// with the keys of `config`.
    pub fn new(crypto: Arc<dyn MfaCrypto>, config: NamesConfig) -> Self {
        Self { crypto, config }
    }

    /// The header every name sealed under the current key starts with. Storage finds the names
    /// that [`Names::reseal`] would change by comparing their first [`HEADER_BYTES`] with it.
    pub fn header(&self) -> [u8; HEADER_BYTES] {
        let mut header = [0u8; HEADER_BYTES];
        header[0] = VERSION;
        header[1..].copy_from_slice(&self.key_id(self.config.key().bytes()));
        header
    }

    /// Seals `name` of `user` under the current key (`AUTH_NAME_KEY`).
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
    /// unknown version, a name not sealed yet, a key id of neither configured key, or a name
    /// that does not open.
    pub fn open(&self, user: UserId, stored: &[u8]) -> AuthResult<DisplayName> {
        self.unseal(user, stored).map(|(name, _)| name)
    }

    /// The stored name of `user` sealed again under the current key, when it is not already:
    /// a name the previous key sealed, or one in plain text (version 0). `None` when nothing
    /// needs to change. Fails like [`Names::open`].
    pub fn reseal(&self, user: UserId, stored: &[u8]) -> AuthResult<Option<Vec<u8>>> {
        if stored.first() == Some(&PLAIN) {
            let name = String::from_utf8(stored[1..].to_vec())
                .map_err(|_| refused(user, "rsauth.users.name-unreadable", "not UTF-8"))?;
            return Ok(Some(self.seal(user, &DisplayName::stored(name))));
        }
        let (name, previous) = self.unseal(user, stored)?;
        Ok(previous.then(|| self.seal(user, &name)))
    }

    /// The name, and `true` when the previous key sealed it.
    fn unseal(&self, user: UserId, stored: &[u8]) -> AuthResult<(DisplayName, bool)> {
        let Some((header, sealed)) = stored.split_at_checked(HEADER_BYTES) else {
            return Err(refused(user, "rsauth.users.name-unreadable", "too short"));
        };
        if header[0] != VERSION {
            return Err(refused(
                user,
                "rsauth.users.name-version-unknown",
                "a display name has an unknown or unsealed format version",
            ));
        }
        let found = self
            .config
            .keys()
            .enumerate()
            .find(|(_, key)| same(&self.key_id(key.bytes()), &header[1..]));
        let Some((index, key)) = found else {
            return Err(refused(
                user,
                "rsauth.users.name-key-unknown",
                "a display name was sealed with neither AUTH_NAME_KEY nor AUTH_NAME_KEY_PREVIOUS",
            ));
        };
        let Some(plain) = self.crypto.open(key.bytes(), sealed, &aad(header, user)) else {
            return Err(refused(
                user,
                "rsauth.users.name-unreadable",
                "a display name does not open with its key",
            ));
        };
        let name = String::from_utf8(plain)
            .map_err(|_| refused(user, "rsauth.users.name-unreadable", "not UTF-8"))?;
        Ok((DisplayName::stored(name), index > 0))
    }

    fn key_id(&self, key: &[u8; 32]) -> [u8; KEY_ID_BYTES] {
        let mac = self.crypto.hmac_sha256(key, KEY_ID_LABEL);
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
    const THIRD: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM";

    fn names(key: &str, previous: Option<&str>) -> Names {
        let mut builder = NamesConfig::builder(key);
        if let Some(previous) = previous {
            builder = builder.previous_key(previous);
        }
        Names::new(
            Arc::new(FakeTokens::default()),
            builder.build().expect("valid"),
        )
    }

    fn jane() -> DisplayName {
        DisplayName::new("Jane Doe").expect("valid")
    }

    #[test]
    fn seals_with_a_version_and_key_id() {
        let names = names(KEY, None);
        let user = UserId::generate();
        let stored = names.seal(user, &jane());
        assert_eq!(stored[..HEADER_BYTES], names.header());
        assert_eq!(stored[0], VERSION);
        assert_eq!(names.open(user, &stored).expect("opens"), jane());
        assert_eq!(names.reseal(user, &stored).expect("current"), None);
    }

    #[test]
    fn reseals_names_of_the_previous_key() {
        let user = UserId::generate();
        let stored = names(OTHER, None).seal(user, &jane());
        let rotating = names(KEY, Some(OTHER));
        assert_eq!(rotating.open(user, &stored).expect("opens"), jane());
        let resealed = rotating
            .reseal(user, &stored)
            .expect("opens")
            .expect("changed");
        assert_eq!(resealed[..HEADER_BYTES], rotating.header());
        assert_eq!(
            names(KEY, None).open(user, &resealed).expect("opens"),
            jane()
        );
    }

    #[test]
    fn seals_plain_names_only_in_reseal() {
        let names = names(KEY, None);
        let user = UserId::generate();
        let plain = [&[PLAIN][..], b"Jane Doe"].concat();
        let error = names.open(user, &plain).expect_err("not sealed yet");
        assert!(
            error
                .to_string()
                .contains("rsauth.users.name-version-unknown"),
            "{error}"
        );
        let sealed = names.reseal(user, &plain).expect("seals").expect("changed");
        assert_eq!(names.open(user, &sealed).expect("opens"), jane());
        assert!(names.reseal(user, &[PLAIN, 0xff]).is_err());
    }

    #[test]
    fn refuses_unknown_versions_and_keys() {
        let rotating = names(KEY, Some(OTHER));
        let user = UserId::generate();
        let mut stored = rotating.seal(user, &jane());
        stored[0] = 2;
        let error = rotating.open(user, &stored).expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("rsauth.users.name-version-unknown"),
            "{error}"
        );
        let third = names(THIRD, None).seal(user, &jane());
        let error = rotating.open(user, &third).expect_err("refused");
        assert!(
            error.to_string().contains("rsauth.users.name-key-unknown"),
            "{error}"
        );
    }

    #[test]
    fn refuses_other_accounts_changes_and_short_values() {
        let names = names(KEY, None);
        let user = UserId::generate();
        let stored = names.seal(user, &jane());
        assert!(names.open(UserId::generate(), &stored).is_err());
        let mut damaged = stored.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(names.open(user, &damaged).is_err());
        assert!(names.open(user, &stored[..HEADER_BYTES - 1]).is_err());
        assert!(names.open(user, &[]).is_err());
        assert!(names.reseal(user, &[]).is_err());
    }

    #[test]
    fn debug_hides_the_keys() {
        let text = format!("{:?}", names(KEY, None));
        assert!(!text.contains(KEY), "{text}");
        assert!(text.contains("***"), "{text}");
    }
}
