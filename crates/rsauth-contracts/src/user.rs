//! The account as clients see it, shared by the `/auth/*` and `/admin/users` routes.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::mfa::MfaSummaryResponse;

/// Roles, from highest to lowest. More roles may appear in a later release, so clients should
/// treat an unknown value like the lowest role.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::UserRole)]
#[non_exhaustive]
pub enum UserRole {
    Administrator,
    Manager,
    User,
}

impl UserRole {
    /// Every role, from highest to lowest.
    pub const ALL: [Self; 3] = [Self::Administrator, Self::Manager, Self::User];

    /// The wire value: `administrator`, `manager`, or `user`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Administrator => "administrator",
            Self::Manager => "manager",
            Self::User => "user",
        }
    }

    /// The role with this wire value, if there is one.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.as_str() == value)
    }
}

/// An account. `Debug` prints `***` for the address.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::UserResponse)]
pub struct UserResponse {
    pub id: Uuid,
    /// The sign-in name as typed at registration; unique regardless of letter case.
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    /// A disabled account cannot sign in and its sessions stop working.
    pub disabled: bool,
    /// A first sign-in with an identity provider created the account, and it waits for
    /// approval: only `GET /auth/me` (and routes the application opens to pending accounts)
    /// answer it.
    pub pending: bool,
    /// End of the most recent lockout after repeated wrong passwords. The account is locked
    /// while this lies in the future.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<Timestamp>,
    /// The account's verified email address (lowercase), which email sign-in accepts. Absent
    /// while the account has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    /// The caller's two-factor state: only in `GET /auth/me`, and only while two-factor
    /// authentication is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa: Option<MfaSummaryResponse>,
}

impl fmt::Debug for UserResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserResponse")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .field("pending", &self.pending)
            .field("locked_until", &self.locked_until)
            .field("email", &self.email.as_ref().map(|_| "***"))
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("mfa", &self.mfa)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_lowercase_strings() {
        assert_eq!(
            serde_json::to_value(UserRole::Administrator).expect("serializes"),
            "administrator"
        );
        let role: UserRole = serde_json::from_value(serde_json::json!("manager")).expect("known");
        assert_eq!(role, UserRole::Manager);
        assert!(serde_json::from_value::<UserRole>(serde_json::json!("owner")).is_err());
    }

    #[test]
    fn wire_values_match_serde() {
        for role in UserRole::ALL {
            assert_eq!(
                serde_json::to_value(role).expect("serializes"),
                role.as_str()
            );
            assert_eq!(UserRole::parse(role.as_str()), Some(role));
        }
        assert_eq!(UserRole::parse("Administrator"), None);
    }

    #[test]
    fn users_print_no_address() {
        let at = Timestamp::UNIX_EPOCH;
        let user = UserResponse {
            id: Uuid::nil(),
            username: "alice".to_owned(),
            display_name: "Alice".to_owned(),
            role: UserRole::User,
            disabled: false,
            pending: false,
            locked_until: None,
            email: Some("alice@example.com".to_owned()),
            created_at: at,
            updated_at: at,
            mfa: None,
        };
        let printed = format!("{user:?}");
        assert!(
            !printed.contains("example.com") && printed.contains("***"),
            "{printed}"
        );
    }

    #[test]
    fn users_use_camel_case_and_omit_an_absent_lockout() {
        let at = Timestamp::UNIX_EPOCH;
        let user = UserResponse {
            id: Uuid::nil(),
            username: "alice".to_owned(),
            display_name: "Alice".to_owned(),
            role: UserRole::User,
            disabled: false,
            pending: true,
            locked_until: None,
            email: None,
            created_at: at,
            updated_at: at,
            mfa: None,
        };
        assert_eq!(
            serde_json::to_value(user).expect("serializes"),
            serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000000",
                "username": "alice",
                "displayName": "Alice",
                "role": "user",
                "disabled": false,
                "pending": true,
                "createdAt": "1970-01-01T00:00:00Z",
                "updatedAt": "1970-01-01T00:00:00Z",
            })
        );
    }
}
