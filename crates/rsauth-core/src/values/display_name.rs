//! `DisplayName`: the name shown to other people.

use std::fmt;

use crate::error::{AuthError, AuthResult};

/// 1 to 80 characters after trimming, without control characters, line and paragraph separators, or
/// characters that only hide or reorder text, and with at least one that shows. The joiners and
/// variation selectors that scripts and emoji need stay allowed between or after other characters,
/// the selectors U+E0100 to U+E01EF only directly after a Han character.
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
        if value.chars().all(Self::blank) {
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
        if !Self::marked(value).all(|(_, allowed)| allowed) {
            return Err(AuthError::validation(
                "displayName",
                "Display name must not contain control or invisible characters.",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Each character of `value`, with whether a display name may hold it at this place.
    pub(crate) fn marked(value: &str) -> impl Iterator<Item = (char, bool)> {
        let mut after_han = false;
        value.chars().map(move |char| {
            let allowed = Self::allowed(char) || (after_han && Self::selects_han(char));
            after_han = Self::is_han(char);
            (char, allowed)
        })
    }

    /// White space, a joiner, or a variation selector or format mark: nothing to see on its own.
    fn blank(char: char) -> bool {
        char.is_whitespace()
            || Self::selects_han(char)
            || matches!(char,
                '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{200C}' | '\u{200D}'
                | '\u{FE00}'..='\u{FE0F}' | '\u{1D173}'..='\u{1D17A}')
    }

    /// The variation selectors that Han characters take in names.
    fn selects_han(char: char) -> bool {
        matches!(char, '\u{E0100}'..='\u{E01EF}')
    }

    /// The Han ideographs: the unified blocks, their extensions, and the compatibility ones.
    fn is_han(char: char) -> bool {
        matches!(char,
            '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}'
            | '\u{20000}'..='\u{2FA1F}' | '\u{30000}'..='\u{323AF}')
    }

    /// Whether a display name may hold `char` anywhere.
    fn allowed(char: char) -> bool {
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
    fn refuses_a_name_with_nothing_to_see() {
        for name in ["\u{FE0F}", "\u{FE0F} \u{FE00}", "\u{180B}\u{200D}\u{1D173}"] {
            assert!(DisplayName::new(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn takes_a_han_variation_selector_only_after_a_han_character() {
        let name = "\u{845B}\u{E0100}城";
        assert_eq!(DisplayName::new(name).expect("valid").as_str(), name);
        for name in ["A\u{E0100}", "葛\u{E0100}\u{E0100}", "葛 \u{E0100}"] {
            assert!(DisplayName::new(name).is_err(), "{name:?}");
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
