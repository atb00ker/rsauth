//! DTOs for two-factor authentication (`/auth/mfa/*`, ADR-008): the second step of sign-in,
//! step-up, authenticator enrollment, and recovery codes, plus the summary `GET /auth/me` adds.
//!
//! Types that carry a code, a challenge, or a secret print `***` for them in `Debug`.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::tokens::AccessTokenChoice;
use crate::webauthn::WebAuthnAuthentication;

/// What `Debug` prints instead of a secret.
const REDACTED: &str = "***";

/// A kind of second factor. More kinds may come, so clients should skip a value they do not
/// know.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "snake_case")]
#[schema(as = rsauth::MfaFactor)]
#[non_exhaustive]
pub enum MfaFactor {
    /// An authenticator app: a six-digit code that changes every 30 seconds.
    Totp,
    /// A security key or passkey (WebAuthn), while the server has `AUTH_MFA_WEBAUTHN` on.
    #[serde(rename = "webauthn")]
    #[cfg_attr(feature = "ts", ts(rename = "webauthn"))]
    WebAuthn,
    /// A single-use recovery code (`ABCDE-FGHJK`).
    RecoveryCode,
}

impl MfaFactor {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Totp, Self::WebAuthn, Self::RecoveryCode];

    /// The wire value: `totp`, `webauthn`, or `recovery_code`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::WebAuthn => "webauthn",
            Self::RecoveryCode => "recovery_code",
        }
    }

    /// The kind with this wire value, if there is one.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|factor| factor.as_str() == value)
    }
}

/// Which second step a sign-in needs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "snake_case")]
#[schema(as = rsauth::MfaStatus)]
#[non_exhaustive]
pub enum MfaStatus {
    /// Send a code with `POST /auth/mfa/verify`.
    MfaRequired,
    /// Enroll an authenticator with `POST /auth/mfa/totp/begin` and `POST /auth/mfa/totp/confirm`,
    /// each with the challenge.
    MfaEnrollmentRequired,
}

/// `202` answer of `POST /auth/opaque/login/finish` and `POST /auth/email/verify` while the
/// account needs a second step. No session yet.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::MfaChallengeResponse)]
pub struct MfaChallengeResponse {
    pub status: MfaStatus,
    /// The challenge token for the second step; single use, returned only here.
    pub challenge: String,
    /// The kinds the account can verify with (empty for enrollment).
    #[serde(default)]
    pub factors: Vec<MfaFactor>,
    pub expires_at: Timestamp,
    /// Only from `POST /auth/opaque/login/finish`, while the account's password record was made
    /// under the previous server setup (ADR-017): keep it (and the password) through the second
    /// step, then use it as `SignInResponse::rekey` with the session that step answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey: Option<String>,
    /// Only from `POST /auth/opaque/login/finish`: as `SignInResponse::device`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

impl fmt::Debug for MfaChallengeResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaChallengeResponse")
            .field("status", &self.status)
            .field("challenge", &REDACTED)
            .field("factors", &self.factors)
            .field("expires_at", &self.expires_at)
            .field("rekey", &self.rekey.as_ref().map(|_| REDACTED))
            .field("device", &self.device.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// `POST /auth/mfa/verify`: the challenge from the first step and a code.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::MfaVerifyRequest)]
pub struct MfaVerifyRequest {
    pub challenge: String,
    /// A current six-digit authenticator code, or an unused recovery code (letter case, spaces,
    /// and hyphens do not matter).
    pub code: String,
}

impl fmt::Debug for MfaVerifyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaVerifyRequest")
            .field("challenge", &REDACTED)
            .field("code", &REDACTED)
            .finish()
    }
}

/// `POST /auth/mfa/step-up`, and `POST` and `DELETE /auth/mfa/recovery-codes`: a fresh second
/// factor, exactly one of `code` and `credential`.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::MfaCodeRequest)]
pub struct MfaCodeRequest {
    /// A current authenticator code or an unused recovery code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// A security key's answer to the options of `POST /auth/mfa/step-up/webauthn/begin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<WebAuthnAuthentication>,
}

impl fmt::Debug for MfaCodeRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MfaCodeRequest")
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .field("credential", &self.credential)
            .finish()
    }
}

/// `DELETE /auth/mfa/totp` and `DELETE /auth/mfa/webauthn/{id}`: a fresh second factor, exactly
/// one of `code` and `credential`, and what happens to the account's personal access tokens.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::FactorRemovalRequest)]
pub struct FactorRemovalRequest {
    /// A current authenticator code or an unused recovery code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// A security key's answer to the options of `POST /auth/mfa/step-up/webauthn/begin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<WebAuthnAuthentication>,
    /// What happens to the account's personal access tokens: required while `accessTokenChoice`
    /// of `GET /auth/setup` is `true`, refused otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_tokens: Option<AccessTokenChoice>,
}

impl fmt::Debug for FactorRemovalRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FactorRemovalRequest")
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .field("credential", &self.credential)
            .field("access_tokens", &self.access_tokens)
            .finish()
    }
}

/// `POST /auth/mfa/totp/begin`: signed in, or with the challenge of an enrollment step.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::TotpBeginRequest)]
pub struct TotpBeginRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
}

impl fmt::Debug for TotpBeginRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpBeginRequest")
            .field("challenge", &self.challenge.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// `POST /auth/mfa/totp/confirm`: a current code of the new authenticator; signed in, or with
/// the challenge of an enrollment step.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::TotpConfirmRequest)]
pub struct TotpConfirmRequest {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// What happens to the account's personal access tokens: required while `accessTokenChoice`
    /// of `GET /auth/setup` is `true`, refused otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_tokens: Option<AccessTokenChoice>,
}

impl fmt::Debug for TotpConfirmRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpConfirmRequest")
            .field("code", &REDACTED)
            .field("challenge", &self.challenge.as_ref().map(|_| REDACTED))
            .field("access_tokens", &self.access_tokens)
            .finish()
    }
}

/// A new authenticator secret, shown once: type `secret` into the app or show `uri` as a QR
/// code.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::TotpSetupResponse)]
pub struct TotpSetupResponse {
    /// Base32, without padding.
    pub secret: String,
    /// `otpauth://totp/...`.
    pub uri: String,
}

impl fmt::Debug for TotpSetupResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpSetupResponse")
            .field("secret", &REDACTED)
            .field("uri", &REDACTED)
            .finish()
    }
}

/// `POST /auth/mfa/recovery-codes`: new recovery codes, shown once; earlier ones stop working.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::RecoveryCodesResponse)]
pub struct RecoveryCodesResponse {
    /// Grouped for display, `ABCDE-FGHJK`.
    pub codes: Vec<String>,
}

impl fmt::Debug for RecoveryCodesResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryCodesResponse")
            .field("codes", &self.codes.len())
            .finish()
    }
}

/// The caller's two-factor state, in `GET /auth/me` while two-factor authentication is on.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::MfaSummaryResponse)]
pub struct MfaSummaryResponse {
    /// The kinds the account can verify with, primary ones first.
    #[serde(default)]
    pub factors: Vec<MfaFactor>,
    /// Unused recovery codes.
    pub recovery_codes: u32,
    /// The account's role requires a second factor.
    pub required: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_reads_and_writes_snake_case_values() {
        let response = MfaChallengeResponse {
            status: MfaStatus::MfaRequired,
            challenge: "challenge-token".to_owned(),
            factors: vec![
                MfaFactor::Totp,
                MfaFactor::WebAuthn,
                MfaFactor::RecoveryCode,
            ],
            expires_at: Timestamp::UNIX_EPOCH,
            rekey: None,
            device: None,
        };
        let json = serde_json::to_value(&response).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({
                "status": "mfa_required",
                "challenge": "challenge-token",
                "factors": ["totp", "webauthn", "recovery_code"],
                "expiresAt": "1970-01-01T00:00:00Z",
            })
        );
        assert!(!format!("{response:?}").contains("challenge-token"));
        let rekey = MfaChallengeResponse {
            rekey: Some("rekey-token".to_owned()),
            ..response
        };
        let json = serde_json::to_value(&rekey).expect("serializes");
        assert_eq!(json["rekey"], "rekey-token");
        assert!(!format!("{rekey:?}").contains("rekey-token"));
    }

    #[test]
    fn unknown_factor_kinds_are_refused() {
        let summary = serde_json::from_value::<MfaSummaryResponse>(serde_json::json!({
            "factors": ["push", "webauthn", "totp"],
            "recoveryCodes": 3,
            "required": false,
        }));
        assert!(summary.is_err());
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let setup = TotpSetupResponse {
            secret: "JBSWY3DPEHPK3PXP".to_owned(),
            uri: "otpauth://totp/example".to_owned(),
        };
        assert!(!format!("{setup:?}").contains("JBSWY3DPEHPK3PXP"));
        let codes = RecoveryCodesResponse {
            codes: vec!["ABCDE-FGHJK".to_owned()],
        };
        assert!(!format!("{codes:?}").contains("ABCDE"));
        let confirm: TotpConfirmRequest =
            serde_json::from_value(serde_json::json!({ "code": "123456" })).expect("valid body");
        assert_eq!(confirm.challenge, None);
        assert!(!format!("{confirm:?}").contains("123456"));
    }

    #[test]
    fn a_fresh_factor_is_a_code_or_a_credential() {
        let code: MfaCodeRequest =
            serde_json::from_value(serde_json::json!({ "code": "123456" })).expect("valid body");
        assert_eq!(code.code.as_deref(), Some("123456"));
        assert!(code.credential.is_none());
        assert!(!format!("{code:?}").contains("123456"));
        let none: MfaCodeRequest = serde_json::from_value(serde_json::json!({})).expect("valid");
        assert_eq!(none, MfaCodeRequest::default());
    }

    #[test]
    fn a_removal_carries_the_token_choice() {
        let removal: FactorRemovalRequest =
            serde_json::from_value(serde_json::json!({ "code": "123456", "accessTokens": "keep" }))
                .expect("valid body");
        assert_eq!(removal.access_tokens, Some(AccessTokenChoice::Keep));
        assert!(!format!("{removal:?}").contains("123456"));
        let none: FactorRemovalRequest =
            serde_json::from_value(serde_json::json!({ "code": "123456" })).expect("valid body");
        assert_eq!(none.access_tokens, None);
        serde_json::from_value::<FactorRemovalRequest>(
            serde_json::json!({ "accessTokens": "all" }),
        )
        .expect_err("an unknown choice");
    }

    #[test]
    fn every_factor_round_trips() {
        for factor in MfaFactor::ALL {
            assert_eq!(MfaFactor::parse(factor.as_str()), Some(factor));
            let json = serde_json::to_value(factor).expect("serializes");
            assert_eq!(json, factor.as_str());
        }
    }
}
