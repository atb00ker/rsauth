//! `NamesConfig`: the server key that seals display names at rest (`AUTH_NAME_KEY`, ADR-020).

use crate::config::mfa::Key;
use crate::config::{ConfigError, Reader};

pub(crate) const KEY: &str = "AUTH_NAME_KEY";

/// The key that seals and opens display names in storage. Redacted in `Debug`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamesConfig {
    key: Key,
}

impl NamesConfig {
    /// The server key (`AUTH_NAME_KEY`): 32 random bytes as base64url (for example
    /// `openssl rand -base64 32 | tr '+/' '-_'`), the same on every instance and kept out of the
    /// database. Postgres storage seals every display name with it; losing it loses every name.
    pub fn new(key: impl AsRef<str>) -> Result<Self, ConfigError> {
        Key::parse(key.as_ref())
            .map(|key| Self { key })
            .ok_or(ConfigError { fields: vec![KEY] })
    }

    /// The key that seals and opens every name.
    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// Reads `AUTH_NAME_KEY`; `None` while it is not set.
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
        let config = NamesConfig::new(KEY_TEXT).expect("valid");
        assert_eq!(config.key().bytes()[31], 31);
        assert_eq!(format!("{config:?}").matches("***").count(), 1);
    }

    #[test]
    fn refuses_a_bad_key() {
        let error = NamesConfig::new("short").expect_err("invalid");
        assert_eq!(error.fields, [KEY]);
    }
}
