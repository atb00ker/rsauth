//! `EncryptionConfig`: the server key that encrypts data at rest (`AUTH_ENCRYPTION_KEY`, ADR-028).

use crate::config::mfa::Key;
use crate::config::{ConfigError, Reader};

pub(crate) const KEY: &str = "AUTH_ENCRYPTION_KEY";
pub(crate) const KEY_PREVIOUS: &str = "AUTH_ENCRYPTION_KEY_PREVIOUS";

/// The root key of server-side encryption at rest. Each use derives its own key from it
/// ([`Sealer`](crate::sealer::Sealer)), so one secret covers every encrypted field and no two uses
/// share a key. Redacted in `Debug`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptionConfig {
    key: Key,
    previous: Option<Key>,
}

impl EncryptionConfig {
    /// The server key (`AUTH_ENCRYPTION_KEY`): 32 random bytes as base64url (for example
    /// `openssl rand -base64 32 | tr '+/' '-_'`), the same on every instance and kept out of the
    /// database. Losing it loses every value encrypted under it.
    pub fn new(key: impl AsRef<str>) -> Result<Self, ConfigError> {
        Key::parse(key.as_ref())
            .map(|key| Self {
                key,
                previous: None,
            })
            .ok_or(ConfigError::new(vec![KEY]))
    }

    /// The server key before a replacement (`AUTH_ENCRYPTION_KEY_PREVIOUS`): still opens values,
    /// never seals new ones. Same format, different from the current key.
    pub fn previous(self, key: impl AsRef<str>) -> Result<Self, ConfigError> {
        Key::parse(key.as_ref())
            .filter(|previous| *previous != self.key)
            .map(|previous| Self {
                previous: Some(previous),
                ..self
            })
            .ok_or(ConfigError::new(vec![KEY_PREVIOUS]))
    }

    /// The root key; uses derive their own key from it and never use it directly.
    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    pub(crate) fn previous_key(&self) -> Option<&Key> {
        self.previous.as_ref()
    }

    /// Reads `AUTH_ENCRYPTION_KEY` and `AUTH_ENCRYPTION_KEY_PREVIOUS`; `None` while the first is
    /// not set, which leaves the second unread and so refused.
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let key = reader.text(KEY)?;
        let previous = reader.text(KEY_PREVIOUS);
        let Ok(config) = Self::new(key) else {
            reader.reject(KEY);
            return None;
        };
        let Some(previous) = previous else {
            return Some(config);
        };
        let config = config.previous(previous).ok();
        if config.is_none() {
            reader.reject(KEY_PREVIOUS);
        }
        config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_TEXT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[test]
    fn takes_a_key() {
        let config = EncryptionConfig::new(KEY_TEXT).expect("valid");
        assert_eq!(config.key().bytes()[31], 31);
        assert_eq!(format!("{config:?}").matches("***").count(), 1);
    }

    #[test]
    fn refuses_a_bad_key() {
        let error = EncryptionConfig::new("short").expect_err("invalid");
        assert_eq!(error.fields, [KEY]);
    }

    #[test]
    fn takes_another_key_as_the_previous_one() {
        let config = EncryptionConfig::new(KEY_TEXT).expect("valid");
        assert!(config.previous_key().is_none());
        for refused in ["short", KEY_TEXT] {
            let error = config.clone().previous(refused).expect_err("refused");
            assert_eq!(error.fields, [KEY_PREVIOUS], "{refused}");
        }
        let config = config
            .previous("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
            .expect("valid");
        assert_eq!(config.previous_key().map(|key| key.bytes()[0]), Some(1));
        assert_eq!(format!("{config:?}").matches("***").count(), 2);
    }
}
