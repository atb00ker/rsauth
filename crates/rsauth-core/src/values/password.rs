//! `Password`: the password policy, which the OPAQUE client applies before it registers a
//! password (the server never sees the password).

use std::fmt;

use crate::error::{AuthError, AuthResult};

/// A plaintext password. `Debug` prints `***`; there is no `Display`, so it cannot end up in a
/// log line or an error message by accident.
///
/// [`Password::new`] applies the password policy and is for passwords being set: at least the
/// deployment's minimum of characters (`AUTH_PASSWORD_MIN_LENGTH`) and at most 256 bytes. Sign-in
/// skips it, so accounts keep working if the policy tightens later.
#[derive(Clone)]
pub struct Password(String);

impl Password {
    /// Fewest characters when `AUTH_PASSWORD_MIN_LENGTH` is unset.
    pub const DEFAULT_MIN_CHARS: u32 = 15;
    /// The lowest minimum a deployment can set, and a client accepts from a server.
    pub const LOWEST_MIN_CHARS: u32 = 8;
    /// The highest minimum a deployment can set.
    pub const HIGHEST_MIN_CHARS: u32 = 64;
    /// Longest password, in bytes of UTF-8.
    pub const MAX_BYTES: usize = 256;

    /// A new password that must meet the policy with at least `min_chars` characters.
    pub fn new(value: String, min_chars: u32) -> AuthResult<Self> {
        Self::check(&value, min_chars)?;
        Ok(Self(value))
    }

    /// Applies the policy without copying the password, so a caller that holds it in zeroized
    /// memory keeps it there. Characters are Unicode code points (NIST SP 800-63B). A
    /// `min_chars` under [`Password::LOWEST_MIN_CHARS`] counts as that.
    pub fn check(value: &str, min_chars: u32) -> AuthResult<()> {
        let min_chars = min_chars.max(Self::LOWEST_MIN_CHARS) as usize;
        if value.chars().count() < min_chars {
            return Err(AuthError::validation(
                "password",
                format!("Password must be at least {min_chars} characters long."),
            ));
        }
        if value.len() > Self::MAX_BYTES {
            return Err(AuthError::validation(
                "password",
                "Password must be at most 256 bytes long.",
            ));
        }
        Ok(())
    }

    /// The plaintext, for the OPAQUE client only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Password(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_characters_against_the_minimum_and_bytes_against_the_maximum() {
        assert!(Password::new("a".repeat(15), 15).is_ok());
        assert!(Password::new("a".repeat(256), 15).is_ok());
        let short = Password::new("a".repeat(14), 15).expect_err("too short");
        assert_eq!(
            short.to_string(),
            "Password must be at least 15 characters long."
        );
        assert!(matches!(short, AuthError::Validation { field, .. } if field == "password"));
        let long = Password::new("a".repeat(257), 15).expect_err("too long");
        assert_eq!(long.to_string(), "Password must be at most 256 bytes long.");
        // Four characters in sixteen bytes are four characters.
        assert!(Password::new("\u{1f600}".repeat(4), 8).is_err());
        assert!(Password::new("\u{1f600}".repeat(64), 64).is_ok());
    }

    #[test]
    fn never_goes_below_the_lowest_minimum() {
        assert!(Password::check("a".repeat(7).as_str(), 1).is_err());
        assert!(Password::check("a".repeat(8).as_str(), 1).is_ok());
    }

    #[test]
    fn debug_is_redacted() {
        let password = Password::new("correct horse battery".to_owned(), 15).expect("valid");
        assert_eq!(format!("{password:?}"), "Password(***)");
    }
}
