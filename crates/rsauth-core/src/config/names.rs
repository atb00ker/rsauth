//! `NamesConfig`: the server key that seals display names at rest (`AUTH_NAME_KEY`, ADR-020).

use crate::config::mfa::Key;
use crate::config::{ConfigError, Reader};

pub(crate) const KEY: &str = "AUTH_NAME_KEY";
pub(crate) const KEY_PREVIOUS: &str = "AUTH_NAME_KEY_PREVIOUS";

/// The keys of display names in storage: the current one seals, and during a rotation the
/// previous one still opens what it sealed. Redacted in `Debug`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamesConfig {
    key: Option<Key>,
    previous: Option<Key>,
    invalid_key: bool,
    invalid_previous: bool,
}

impl NamesConfig {
    /// Starts from the server key (`AUTH_NAME_KEY`): 32 random bytes as base64url (for example
    /// `openssl rand -base64 32 | tr '+/' '-_'`), the same on every instance and kept out of the
    /// database. Postgres storage seals every display name with it; losing it loses every name.
    pub fn builder(key: impl AsRef<str>) -> NamesBuilder {
        let key = Key::parse(key.as_ref());
        NamesBuilder {
            config: Self {
                invalid_key: key.is_none(),
                key,
                previous: None,
                invalid_previous: false,
            },
        }
    }

    /// The current key, which seals every name written.
    pub(crate) fn key(&self) -> &Key {
        self.key
            .as_ref()
            .expect("a built NamesConfig always has a valid key")
    }

    /// The keys that open names: the current one first, then the previous one
    /// (`AUTH_NAME_KEY_PREVIOUS`) during a rotation.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &Key> {
        std::iter::once(self.key()).chain(self.previous.as_ref())
    }

    /// Reads `AUTH_NAME_KEY` and `AUTH_NAME_KEY_PREVIOUS`; `None` while neither is set. A
    /// previous key without a current one is refused.
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let key = reader.text(KEY);
        let previous = reader.text(KEY_PREVIOUS);
        let Some(key) = key else {
            if previous.is_some() {
                reader.reject(KEY);
            }
            return None;
        };
        let mut builder = Self::builder(key);
        if let Some(previous) = previous {
            builder = builder.previous_key(previous);
        }
        match builder.build() {
            Ok(config) => Some(config),
            Err(error) => {
                for field in error.fields {
                    reader.reject(field);
                }
                None
            }
        }
    }
}

/// Builds a [`NamesConfig`]; [`NamesBuilder::build`] validates it.
#[derive(Clone, Debug)]
pub struct NamesBuilder {
    config: NamesConfig,
}

impl NamesBuilder {
    /// The key before a rotation (`AUTH_NAME_KEY_PREVIOUS`): still opens names, never seals new
    /// ones. Same format, different from the current key.
    #[must_use]
    pub fn previous_key(mut self, key: impl AsRef<str>) -> Self {
        let key = Key::parse(key.as_ref());
        self.config.invalid_previous = key.is_none();
        self.config.previous = key;
        self
    }

    pub fn build(self) -> Result<NamesConfig, ConfigError> {
        let config = self.config;
        let checks = [
            (KEY, !config.invalid_key && config.key.is_some()),
            (
                KEY_PREVIOUS,
                !config.invalid_previous
                    && config
                        .previous
                        .as_ref()
                        .is_none_or(|previous| config.key.as_ref() != Some(previous)),
            ),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(field, _)| field)
            .collect();
        if fields.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError { fields })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_TEXT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const OTHER: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    #[test]
    fn takes_a_key_and_a_previous_one() {
        let config = NamesConfig::builder(KEY_TEXT).build().expect("valid");
        assert_eq!(config.key().bytes()[31], 31);
        assert_eq!(config.keys().count(), 1);
        let rotating = NamesConfig::builder(KEY_TEXT)
            .previous_key(OTHER)
            .build()
            .expect("valid");
        assert_eq!(rotating.keys().count(), 2);
        assert_eq!(format!("{rotating:?}").matches("***").count(), 2);
    }

    #[test]
    fn refuses_bad_keys() {
        let error = NamesConfig::builder("short").build().expect_err("invalid");
        assert_eq!(error.fields, [KEY]);
        let error = NamesConfig::builder(KEY_TEXT)
            .previous_key("short")
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [KEY_PREVIOUS]);
        let error = NamesConfig::builder(KEY_TEXT)
            .previous_key(KEY_TEXT)
            .build()
            .expect_err("same key");
        assert_eq!(error.fields, [KEY_PREVIOUS]);
    }
}
