//! `DisplayName`: the name shown to other people.

use std::fmt;

use crate::error::{AuthError, AuthResult};

/// 1 to 80 characters after trimming, without control characters, line and paragraph separators, or
/// characters that only hide or reorder text. The joiners that scripts and emoji need stay allowed
/// between other characters.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DisplayName(String);

impl DisplayName {
    /// Longest display name.
    pub const MAX_CHARS: usize = 80;

    /// Validates and trims a display name.
    pub fn new(value: &str) -> AuthResult<Self> {
        let value = value.trim_matches(|char: char| {
            char.is_whitespace() || matches!(char, '\u{200C}' | '\u{200D}')
        });
        if value.is_empty() {
            return Err(AuthError::validation(
                "displayName",
                "Display name is required.",
            ));
        }
        if value.chars().count() > Self::MAX_CHARS {
            return Err(AuthError::validation(
                "displayName",
                "Display name must be at most 80 characters long.",
            ));
        }
        if !value.chars().all(Self::shows) {
            return Err(AuthError::validation(
                "displayName",
                "Display name must not contain control or invisible characters.",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Whether a display name may hold `char`.
    pub(crate) fn shows(char: char) -> bool {
        !char.is_control()
            && !matches!(char,
                '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}'
                | '\u{17B4}' | '\u{17B5}' | '\u{180E}' | '\u{200B}'
                | '\u{200E}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
                | '\u{2800}' | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E0FFF}')
    }

    /// A display name read back from storage or derived from a valid username, trusted as
    /// written. Inputs go through [`DisplayName::new`].
    pub fn stored(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_the_value() {
        let name = DisplayName::new("  Ada Lovelace ").expect("valid");
        assert_eq!(name.as_str(), "Ada Lovelace");
    }

    #[test]
    fn requires_a_non_blank_value() {
        let error = DisplayName::new("   ").expect_err("blank");
        assert_eq!(error.to_string(), "Display name is required.");
        assert!(matches!(error, AuthError::Validation { field, .. } if field == "displayName"));
    }

    #[test]
    fn counts_characters_not_bytes() {
        assert!(DisplayName::new(&"é".repeat(80)).is_ok());
        let error = DisplayName::new(&"é".repeat(81)).expect_err("too long");
        assert_eq!(
            error.to_string(),
            "Display name must be at most 80 characters long."
        );
    }

    #[test]
    fn rejects_control_and_invisible_characters() {
        for char in [
            '\n',
            '\u{85}',
            '\u{AD}',
            '\u{200B}',
            '\u{200E}',
            '\u{2028}',
            '\u{2029}',
            '\u{202E}',
            '\u{2066}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{E0041}',
        ] {
            let error = DisplayName::new(&format!("Ada{char}Lovelace")).expect_err("refused");
            assert_eq!(
                error.to_string(),
                "Display name must not contain control or invisible characters.",
                "{char:?}"
            );
        }
    }

    #[test]
    fn keeps_the_joiners_inside_a_name() {
        for name in [
            "علی\u{200C}رضا",
            "Ada \u{1F469}\u{200D}\u{1F4BB}",
            "Zoë O’Neil-Ångström",
        ] {
            assert_eq!(DisplayName::new(name).expect("valid").as_str(), name);
        }
        assert!(DisplayName::new("\u{200D} \u{200C}").is_err());
    }
}
