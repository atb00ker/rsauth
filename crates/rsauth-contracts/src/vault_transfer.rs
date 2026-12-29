//! Public offers and opaque replies for the signed-in vault transfer relay.

use std::fmt;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::SharingPublicKey;

/// A transfer offer ready for the server to relay. The QR confirmation stays on the devices.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultTransferOffer)]
pub struct VaultTransferOffer {
    pub request_id: String,
    pub recipient_public: SharingPublicKey,
    pub account: String,
    pub origin: String,
    pub kid: String,
    pub epoch: i64,
    /// Unix time in seconds.
    pub expires_at: i64,
}

/// The request ID scanned by the approving device or retained by the initiating device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultTransferRequest)]
pub struct VaultTransferRequest {
    pub request_id: String,
}

/// Approval from an open vault, carrying a proof and a sealed reply.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::ApproveVaultTransferRequest)]
pub struct ApproveVaultTransferRequest {
    pub request_id: String,
    pub proof: String,
    pub sealed: String,
}

impl fmt::Debug for ApproveVaultTransferRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApproveVaultTransferRequest")
            .field("proof", &"***")
            .finish_non_exhaustive()
    }
}

/// The sealed reply, or null until another device approves.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultTransferResponse)]
pub struct VaultTransferResponse {
    #[schema(required = true)]
    pub sealed: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::{ApproveVaultTransferRequest, VaultTransferOffer, VaultTransferResponse};

    #[test]
    fn public_offers_refuse_qr_secrets_and_approval_debug_hides_proofs() {
        let mut offer = json!({
            "requestId": "id",
            "recipientPublic": {"scheme": "s", "encryption": "e", "signing": "s"},
            "account": "account",
            "origin": "https://example.com",
            "kid": "key",
            "epoch": 1,
            "expiresAt": 5
        });
        let public: VaultTransferOffer = serde_json::from_value(offer.clone()).unwrap();
        assert_eq!(serde_json::to_value(public).unwrap(), offer);
        offer["secret"] = json!("confirmation");
        assert!(serde_json::from_value::<VaultTransferOffer>(offer).is_err());

        let approval: ApproveVaultTransferRequest = serde_json::from_value(json!({
            "requestId": "id", "proof": "private-proof", "sealed": "ciphertext"
        }))
        .unwrap();
        assert!(!format!("{approval:?}").contains("private-proof"));
        assert_eq!(
            serde_json::to_value(VaultTransferResponse { sealed: None }).unwrap(),
            json!({"sealed": null})
        );
    }
}
