//! `EncryptionConfig`: the server key that encrypts data at rest (`AUTH_ENCRYPTION_KEY`, ADR-020).

use crate::config::mfa::Key;
use crate::config::{ConfigError, Reader};

pub(crate) const KEY: &str = "AUTH_ENCRYPTION_KEY";

/// The root key of server-side encryption at rest. Each use derives its own key from it
/// (display names: [`Names`](crate::names::Names)), so one secret covers every encrypted field
/// and no two uses share a key. Redacted in `Debug`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptionConfig {
    key: Key,
}

impl EncryptionConfig {
    /// The server key (`AUTH_ENCRYPTION_KEY`): 32 random bytes as base64url (for example
    /// `openssl rand -base64 32 | tr '+/' '-_'`), the same on every instance and kept out of the
    /// database. Losing it loses every value encrypted under it.
    pub fn new(key: impl AsRef<str>) -> Result<Self, ConfigError> {
        Key::parse(key.as_ref())
            .map(|key| Self { key })
            .ok_or(ConfigError { fields: vec![KEY] })
    }

    /// The root key; uses derive their own key from it and never use it directly.
    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// Reads `AUTH_ENCRYPTION_KEY`; `None` while it is not set.
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let key = reader.text(KEY)?;
        let config = Self::new(key).ok();
        if config.is_none() {
            reader.reject(KEY);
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
}
