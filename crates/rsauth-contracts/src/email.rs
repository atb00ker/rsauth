//! DTOs for the `/auth/email/*` routes of email sign-in: the captcha, starting a sign-in,
//! redeeming its code or link, first-run setup, known devices, and confirming a new address; and for password recovery by email
//! (`POST /auth/password/forgot` takes [`EmailStartRequest`] and answers [`EmailStartResponse`],
//! `POST /auth/password/reset` takes [`PasswordResetRequest`] and answers an
//! [`crate::EnrollmentResponse`]).
//!
//! Types that carry an address, a code, or a token print `***` for them in `Debug`.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// What `Debug` prints instead of a secret or an address.
const REDACTED: &str = "***";

/// `GET /auth/email/captcha`: a challenge as the ALTCHA widget reads it, so not in `data`. Hand it
/// to the widget, or give the widget the URL, and send its payload as `captcha`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailCaptchaResponse)]
pub struct EmailCaptchaResponse {
    pub parameters: EmailCaptchaParameters,
    pub signature: String,
}

/// The work of a captcha challenge, in the terms of ALTCHA.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailCaptchaParameters)]
pub struct EmailCaptchaParameters {
    pub algorithm: String,
    pub cost: u32,
    /// Seconds since 1970.
    pub expires_at: i64,
    pub key_length: u32,
    pub key_prefix: String,
    pub nonce: String,
    pub salt: String,
}

/// `POST /auth/email/start` and `POST /auth/password/forgot`: the address to mail a code to.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailStartRequest)]
pub struct EmailStartRequest {
    pub email: String,
    /// The payload of the ALTCHA widget for a challenge of `GET /auth/email/captcha`; needed
    /// while `emailCaptcha` of `GET /auth/setup` is `true`. Works once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captcha: Option<String>,
    /// The token of `POST /auth/email/device`, when the client has one for this address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

impl fmt::Debug for EmailStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailStartRequest")
            .field("email", &REDACTED)
            .field("captcha", &self.captcha.as_ref().map(|_| REDACTED))
            .field("device", &self.device.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// `202` answer of `POST /auth/email/start` and `POST /auth/password/forgot`. Of the same form
/// for every address, whether or not it has an account or was mailed.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailStartResponse)]
pub struct EmailStartResponse {
    /// How long a mailed code (and link) works, in seconds.
    pub expires_in_secs: u64,
    /// The handle of this request: keep it until the person typed the code, and send it with it.
    pub request: String,
}

impl fmt::Debug for EmailStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailStartResponse")
            .field("expires_in_secs", &self.expires_in_secs)
            .field("request", &REDACTED)
            .finish()
    }
}

/// `POST /auth/email/change`: the new address of the caller to mail a code to.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailChangeRequest)]
pub struct EmailChangeRequest {
    pub email: String,
}

impl fmt::Debug for EmailChangeRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailChangeRequest")
            .field("email", &REDACTED)
            .finish()
    }
}

/// `202` answer of `POST /auth/email/change`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailChangeResponse)]
pub struct EmailChangeResponse {
    /// How long a mailed code works, in seconds.
    pub expires_in_secs: u64,
}

/// `POST /auth/email/device`: the token that makes this device a known one for the caller's
/// address. Keep it on the device and send it as `device` with requests for mails to that
/// address.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailDeviceResponse)]
pub struct EmailDeviceResponse {
    pub device: String,
    pub expires_at: Timestamp,
}

impl fmt::Debug for EmailDeviceResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailDeviceResponse")
            .field("device", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /auth/email/verify`: either the address, the code from the mail, and the `request` handle
/// that `POST /auth/email/start` answered, or the token from
/// the link (`#token=` in the fragment of the page the link opens). Exactly one of the two.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailVerifyRequest)]
pub struct EmailVerifyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The mailed code without its last group (`ABCD-EFGH` of `ABCD-EFGH-JKMN`), which
    /// `codeForServer` of `@rsauth/contracts` checks and takes off; letter case, spaces, and
    /// hyphens do not matter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The handle of the request the code was mailed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl fmt::Debug for EmailVerifyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |value: &Option<String>| value.as_ref().map(|_| REDACTED);
        formatter
            .debug_struct("EmailVerifyRequest")
            .field("email", &redact(&self.email))
            .field("code", &redact(&self.code))
            .field("request", &redact(&self.request))
            .field("token", &redact(&self.token))
            .finish()
    }
}

/// `POST /auth/email/confirm`: the code mailed to the caller's new address, without its last
/// group, as in [`EmailVerifyRequest::code`].
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailConfirmRequest)]
pub struct EmailConfirmRequest {
    pub code: String,
}

impl fmt::Debug for EmailConfirmRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailConfirmRequest")
            .field("code", &REDACTED)
            .finish()
    }
}

/// `POST /auth/email/setup`: the setup token that makes the caller, signed in by email, the
/// first administrator.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::EmailSetupRequest)]
pub struct EmailSetupRequest {
    pub setup_token: String,
}

impl fmt::Debug for EmailSetupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailSetupRequest")
            .field("setup_token", &REDACTED)
            .finish()
    }
}

/// `POST /auth/password/reset`: either the address, the code from the recovery mail, and the
/// `request` handle that `POST /auth/password/forgot` answered, or the token from its link (the `token` fragment of the page the link opens). Exactly one of the two.
/// The answer is an [`crate::EnrollmentResponse`]: register the new password with OPAQUE
/// (`POST /auth/opaque/enroll/start` and `/finish`) using its `enrollment`.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::PasswordResetRequest)]
pub struct PasswordResetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The mailed code without its last group (`ABCD-EFGH` of `ABCD-EFGH-JKMN`), which
    /// `codeForServer` of `@rsauth/contracts` checks and takes off; letter case, spaces, and
    /// hyphens do not matter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The handle of the request the code was mailed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl fmt::Debug for PasswordResetRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |value: &Option<String>| value.as_ref().map(|_| REDACTED);
        formatter
            .debug_struct("PasswordResetRequest")
            .field("email", &redact(&self.email))
            .field("code", &redact(&self.code))
            .field("request", &redact(&self.request))
            .field("token", &redact(&self.token))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_requests_take_either_form() {
        let code: EmailVerifyRequest =
            serde_json::from_value(serde_json::json!({ "email": "a@example.com", "code": "x" }))
                .expect("code form");
        assert_eq!(code.token, None);
        let link: EmailVerifyRequest =
            serde_json::from_value(serde_json::json!({ "token": "t" })).expect("link form");
        assert_eq!(link.email, None);
        assert_eq!(
            serde_json::to_value(&link).expect("serializes"),
            serde_json::json!({ "token": "t" })
        );
    }

    #[test]
    fn reset_requests_hide_every_secret() {
        let request: PasswordResetRequest =
            serde_json::from_value(serde_json::json!({ "token": "secret-token" }))
                .expect("link form");
        assert_eq!(request.email, None);
        let debug = format!("{request:?}");
        assert!(!debug.contains("secret"), "{debug}");
    }

    #[test]
    fn debug_hides_addresses_codes_and_tokens() {
        let request = EmailVerifyRequest {
            email: Some("jane@example.com".to_owned()),
            code: Some("ABCD-EFGH".to_owned()),
            request: Some("handle".to_owned()),
            token: None,
        };
        let debug = format!("{request:?}");
        assert!(
            !debug.contains("jane") && !debug.contains("ABCD") && !debug.contains("handle"),
            "{debug}"
        );
        let start = EmailStartRequest {
            email: "jane@example.com".to_owned(),
            captcha: Some("answer".to_owned()),
            device: Some("known".to_owned()),
        };
        let debug = format!("{start:?}");
        for hidden in ["jane", "answer", "known"] {
            assert!(!debug.contains(hidden), "{debug}");
        }
        let confirm = EmailConfirmRequest {
            code: "ABCD".to_owned(),
        };
        assert!(!format!("{confirm:?}").contains("ABCD"));
        let setup = EmailSetupRequest {
            setup_token: "secret".to_owned(),
        };
        assert!(!format!("{setup:?}").contains("secret"));
    }

    #[test]
    fn start_answers_in_camel_case() {
        let body = EmailStartResponse {
            expires_in_secs: 900,
            request: "handle".to_owned(),
        };
        assert!(!format!("{body:?}").contains("\"handle"));
        assert_eq!(
            serde_json::to_value(body).expect("serializes"),
            serde_json::json!({ "expiresInSecs": 900, "request": "handle" })
        );
    }
}
