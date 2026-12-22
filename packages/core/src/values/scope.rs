//! `Scope`: what a personal access token may do.

use std::fmt;
use std::str::FromStr;

use crate::error::AuthError;

/// A permission of a personal access token (ADR-022). A service route names the scope it needs
/// and admits only access tokens that hold it; the application keeps its own rules about which
/// projects or records the account may reach. `write` does not include `read`: a token that
/// needs both holds both.
///
/// Stored and serialized as `read` and `write`. More scopes may appear in later releases, so
/// match with a wildcard arm.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum Scope {
    Read,
    Write,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 2] = [Self::Read, Self::Write];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Scope {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|scope| scope.as_str() == value)
            .ok_or_else(|| AuthError::validation("scopes", "Scope must be read or write."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_text() {
        for scope in Scope::ALL {
            assert_eq!(scope.as_str().parse::<Scope>().expect("known"), scope);
            assert_eq!(scope.to_string(), scope.as_str());
        }
        assert!("admin".parse::<Scope>().is_err());
        assert!("Read".parse::<Scope>().is_err());
    }
}
