//! Personal access tokens of service clients (`/auth/tokens`, ADR-022).

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::lists::at_most;

/// The most scopes a request may list, far above the number that exist.
const MAX_SCOPES: usize = 16;

/// What a personal access token may do. A service route names the scope it needs. More scopes
/// may appear in a later release, so clients should skip a value they do not know.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::AccessTokenScope)]
#[non_exhaustive]
pub enum AccessTokenScope {
    Read,
    Write,
}

impl AccessTokenScope {
    /// Every scope.
    pub const ALL: [Self; 2] = [Self::Read, Self::Write];

    /// The wire value: `read` or `write`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    /// The scope with this wire value, if there is one.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scope| scope.as_str() == value)
    }
}

/// What a change of a second factor does with the account's personal access tokens.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::AccessTokenChoice)]
pub enum AccessTokenChoice {
    /// They end with the account's other sessions.
    End,
    /// They keep working.
    Keep,
}

impl From<AccessTokenChoice> for rsauth_core::AccessTokenChoice {
    fn from(choice: AccessTokenChoice) -> Self {
        match choice {
            AccessTokenChoice::End => Self::End,
            AccessTokenChoice::Keep => Self::Keep,
        }
    }
}

/// `POST /auth/tokens`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::CreateAccessTokenRequest)]
pub struct CreateAccessTokenRequest {
    /// 1 to 64 characters, to recognize the token in the list.
    pub name: String,
    /// At least one.
    #[serde(deserialize_with = "at_most::<_, _, MAX_SCOPES>")]
    #[schema(max_items = 16)]
    pub scopes: Vec<AccessTokenScope>,
    /// 1 to the server's `AUTH_ACCESS_TOKEN_MAX_DAYS` (365 by default).
    pub expires_in_days: u32,
}

/// One personal access token of the caller (`GET /auth/tokens`). The token itself is shown only
/// once, when it is created.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::AccessTokenResponse)]
pub struct AccessTokenResponse {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<AccessTokenScope>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    /// Updated at most once an hour; absent before the first use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
}

/// The one-time response from `POST /auth/tokens` or `POST /auth/read-credentials`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::CreatedAccessTokenResponse)]
pub struct CreatedAccessTokenResponse {
    /// Bearer token with prefix `rsauth_pat_` for personal tokens or `rsauth_read_` for read credentials.
    pub token: String,
    pub access_token: AccessTokenResponse,
}

impl fmt::Debug for CreatedAccessTokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedAccessTokenResponse")
            .field("token", &"***")
            .field("access_token", &self.access_token)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_round_trip() {
        for scope in AccessTokenScope::ALL {
            assert_eq!(AccessTokenScope::parse(scope.as_str()), Some(scope));
            assert_eq!(
                serde_json::to_value(scope).expect("json"),
                serde_json::json!(scope.as_str())
            );
        }
        assert_eq!(AccessTokenScope::parse("admin"), None);
    }

    #[test]
    fn debug_hides_the_token() {
        let at = Timestamp::UNIX_EPOCH;
        let created = CreatedAccessTokenResponse {
            token: "rsauth_pat_secret".to_owned(),
            access_token: AccessTokenResponse {
                id: Uuid::nil(),
                name: "MCP".to_owned(),
                scopes: vec![AccessTokenScope::Read],
                created_at: at,
                expires_at: at,
                last_used_at: None,
            },
        };
        assert!(!format!("{created:?}").contains("secret"));
    }
}
