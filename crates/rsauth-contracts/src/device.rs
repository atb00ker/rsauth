//! Device grant (RFC 8628). Only the signed-in browser decision uses the normal JSON casing.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::UserResponse;

/// POST form to start an authorization.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[schema(as = rsauth::DeviceCodeRequest)]
pub struct DeviceCodeRequest {
    pub client_id: String,
}

/// Only show the verification URI and user code to the person.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[schema(as = rsauth::DeviceCodeResponse)]
pub struct DeviceCodeResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: i32,
    pub interval: i32,
}

/// The authenticated browser's explicit answer.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::DeviceDecisionRequest)]
pub struct DeviceDecisionRequest {
    pub user_code: String,
    pub approve: bool,
}

/// POST form for polling. The grant type is urn:ietf:params:oauth:grant-type:device_code.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[schema(as = rsauth::DeviceTokenRequest)]
pub struct DeviceTokenRequest {
    pub client_id: String,
    pub device_code: String,
    pub grant_type: String,
}

/// POST form for canceling a pending or approved request.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[schema(as = rsauth::DeviceCancelRequest)]
pub struct DeviceCancelRequest {
    pub client_id: String,
    pub device_code: String,
}

/// The new RSAuth session. The bearer is returned once.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[schema(as = rsauth::DeviceTokenResponse)]
pub struct DeviceTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    #[serde(rename = "expiresAt")]
    pub expires_at: Timestamp,
    pub user: UserResponse,
}

/// Standard OAuth error name. Only authorization_pending and slow_down allow further polls.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[schema(as = rsauth::DeviceErrorResponse)]
pub struct DeviceErrorResponse {
    pub error: String,
}

macro_rules! redacted {
    ($($type:ty),+) => {
        $(impl std::fmt::Debug for $type {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.debug_struct(stringify!($type)).finish_non_exhaustive()
            }
        })+
    };
}
redacted!(
    DeviceCodeResponse,
    DeviceDecisionRequest,
    DeviceTokenRequest,
    DeviceCancelRequest,
    DeviceTokenResponse
);
