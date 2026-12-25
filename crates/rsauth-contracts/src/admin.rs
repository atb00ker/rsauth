//! DTOs for the `/admin/users` routes: list, update, invitations, and resets to an enrollment.
//! Every route needs the `administrator` role.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::user::{UserResponse, UserRole};

/// What `Debug` prints instead of a secret.
const REDACTED: &str = "***";

/// Query of `GET /admin/users`: accounts ordered by username, one page at a time.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, IntoParams, PartialEq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct ListUsersQuery {
    /// Accounts to skip. Default 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Page size from 1 to 100 (values outside are clamped). Default 50.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `POST /admin/users/invite`: an account without a password, which the person sets with the
/// enrollment in the answer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::InviteUserRequest)]
pub struct InviteUserRequest {
    /// 3 to 32 letters, digits, or underscores.
    pub username: String,
    /// 1 to 80 characters.
    pub display_name: String,
    pub role: UserRole,
}

/// The answer to `POST /admin/users/invite`, `POST /admin/users/{id}/enroll`, and
/// `POST /auth/password/reset`: the account and its enrollment. Give `enrollment` to the person only (for example in the fragment of a link
/// to the application's enrollment page, `https://app.example/enroll#<enrollment>`), who sets
/// an OPAQUE password with `POST /auth/opaque/enroll/start` and `/finish`. Single use; a newer
/// enrollment of the account replaces it.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EnrollmentResponse)]
pub struct EnrollmentResponse {
    pub user: UserResponse,
    /// The enrollment token, returned only here; the server keeps a hash.
    pub enrollment: String,
    /// When `enrollment` stops working (`AUTH_OPAQUE_ENROLL_HOURS`, default 72 hours; after a
    /// password recovery, `AUTH_EMAIL_TTL_MINUTES`).
    pub expires_at: Timestamp,
    /// How many sign-in passkeys the reset removed (`0` for an invitation).
    pub passkeys_ended: u64,
    /// The address that can still sign in by mail; absent when none can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(optional))]
    pub sign_in_email: Option<String>,
    /// Only the person's devices can open what they stored (ADR-029): the new password does not
    /// open it, a key of theirs does. Say so plainly; `false` when the server can open it.
    pub content_needs_key: bool,
}

impl fmt::Debug for EnrollmentResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnrollmentResponse")
            .field("user", &self.user)
            .field("enrollment", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("passkeys_ended", &self.passkeys_ended)
            .finish()
    }
}

/// The answer to `POST /auth/opaque/password/finish` and `POST /auth/opaque/enroll/finish`:
/// what the new password ended beside the sessions and access tokens.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::PasswordSetResponse)]
pub struct PasswordSetResponse {
    /// How many sign-in passkeys it removed: the person registers them again.
    pub passkeys_ended: u64,
    /// The address that can still sign in by mail, to show the person; absent when none can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(optional))]
    pub sign_in_email: Option<String>,
    /// Only the person's devices can open what they stored (ADR-029): the new password does not
    /// open it, a key of theirs does. Say so plainly; `false` when the server can open it.
    pub content_needs_key: bool,
}

/// `GET /admin/opaque/records`: how many OPAQUE password records each server setup answers
/// (ADR-017). During a rotation `previous` falls as people sign in; at `0` the operator removes
/// `AUTH_OPAQUE_SETUP_PREVIOUS`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueRecordsResponse)]
pub struct OpaqueRecordsResponse {
    /// Records under `AUTH_OPAQUE_SETUP`.
    pub current: u64,
    /// Records under `AUTH_OPAQUE_SETUP_PREVIOUS`; absent while none is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<u64>,
}

/// `PATCH /admin/users/{id}`: every field is optional and only the given ones change. Any change
/// signs the account out everywhere. A new password is an enrollment
/// (`POST /admin/users/{id}/enroll`).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::UpdateUserRequest)]
pub struct UpdateUserRequest {
    /// 1 to 80 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<UserRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// `true` removes the account's email address: it no longer signs in or recovers the
    /// account, and gets a notice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_email: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_reads_only_the_given_fields() {
        let request: UpdateUserRequest =
            serde_json::from_value(serde_json::json!({ "role": "manager", "disabled": true }))
                .expect("valid body");
        assert_eq!(request.role, Some(UserRole::Manager));
        assert_eq!(request.disabled, Some(true));
        assert_eq!(request.display_name, None);
        assert_eq!(
            serde_json::to_value(UpdateUserRequest::default()).expect("serializes"),
            serde_json::json!({})
        );
    }

    #[test]
    fn an_invitation_has_no_password_and_debug_hides_the_enrollment() {
        let request: InviteUserRequest = serde_json::from_value(serde_json::json!({
            "username": "bob",
            "displayName": "Bob",
            "role": "user",
        }))
        .expect("valid body");
        assert_eq!(request.role, UserRole::User);
        let at = Timestamp::UNIX_EPOCH;
        let response = EnrollmentResponse {
            user: UserResponse {
                id: uuid::Uuid::nil(),
                username: "bob".to_owned(),
                display_name: "Bob".to_owned(),
                role: UserRole::User,
                disabled: false,
                pending: false,
                locked_until: None,
                email: None,
                created_at: at,
                updated_at: at,
                mfa: None,
            },
            enrollment: "secret-enrollment".to_owned(),
            expires_at: at,
            passkeys_ended: 0,
            sign_in_email: None,
            content_needs_key: false,
        };
        let json = serde_json::to_value(&response).expect("serializes");
        assert_eq!(json["enrollment"], "secret-enrollment");
        assert_eq!(json["expiresAt"], "1970-01-01T00:00:00Z");
        assert!(!format!("{response:?}").contains("secret"));
    }
}
