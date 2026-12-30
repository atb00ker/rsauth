//! The claims of a Microsoft access token.

use rsauth_https::jws::Audience;
use serde::Deserialize;

/// The claims RSAuth reads. Unknown claims are ignored; a known one of the wrong type, or a
/// repeated one, fails the whole token.
#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) ver: Option<String>,
    pub(crate) iss: Option<String>,
    pub(crate) aud: Option<Audience>,
    /// The Application (client) id of the app that requested the token.
    pub(crate) azp: Option<String>,
    pub(crate) tid: Option<String>,
    pub(crate) oid: Option<String>,
    pub(crate) scp: Option<String>,
    pub(crate) exp: Option<i64>,
    pub(crate) nbf: Option<i64>,
    /// When the person last signed in; an optional claim of the app registration.
    pub(crate) auth_time: Option<i64>,
    pub(crate) preferred_username: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) upn: Option<String>,
    pub(crate) name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_of_the_wrong_type_fail_the_token() {
        for payload in [
            r#"{"exp":"soon"}"#,
            r#"{"scp":["a"]}"#,
            r#"{"exp":1.5}"#,
            r#"{"tid":"a","tid":"b"}"#,
        ] {
            assert!(
                serde_json::from_str::<Claims>(payload).is_err(),
                "{payload}"
            );
        }
        assert!(serde_json::from_str::<Claims>(r#"{"unknown":[1,2],"exp":1}"#).is_ok());
    }
}
