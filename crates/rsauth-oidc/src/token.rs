//! The claims of an ID token.

use rsauth_https::jws::Audience;
use serde::Deserialize;

/// The claims RSAuth reads. Unknown claims are ignored; a known one of the wrong type, or a
/// repeated one, fails the whole token.
#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) iss: Option<String>,
    pub(crate) sub: Option<String>,
    pub(crate) aud: Option<Audience>,
    pub(crate) azp: Option<String>,
    pub(crate) exp: Option<i64>,
    pub(crate) nbf: Option<i64>,
    pub(crate) iat: Option<i64>,
    pub(crate) nonce: Option<String>,
    pub(crate) preferred_username: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) email: Option<String>,
    /// The hosted domain (Google Workspace and Cloud Identity accounts).
    pub(crate) hd: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_of_the_wrong_type_fail_the_token() {
        for payload in [
            r#"{"exp":"soon"}"#,
            r#"{"nonce":1}"#,
            r#"{"sub":"a","sub":"b"}"#,
        ] {
            assert!(
                serde_json::from_str::<Claims>(payload).is_err(),
                "{payload}"
            );
        }
        assert!(serde_json::from_str::<Claims>(r#"{"unknown":[1,2],"exp":1}"#).is_ok());
    }
}
