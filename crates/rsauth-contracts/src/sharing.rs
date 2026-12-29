//! DTOs for the `/auth/sharing*` routes: sharing between encrypted accounts (ADR-024). Binary
//! values are base64url without padding. Clients make and check everything; the server cannot open
//! any of it.

use std::fmt;

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// What `Debug` prints instead of a proof.
const REDACTED: &str = "***";

/// An account's public sharing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingPublicKey)]
pub struct SharingPublicKey {
    /// `rsauth/sharing/v1`. Clients refuse a scheme they do not know.
    pub scheme: String,
    /// X-Wing (X25519 with ML-KEM-768) encapsulation key, 1216 bytes.
    pub encryption: String,
    /// Ed25519 public key, 32 bytes.
    pub signing: String,
}

/// `POST /auth/sharing/people`: one to 100 canonical lowercase, non-nil account UUIDs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingPeopleRequest)]
pub struct SharingPeopleRequest {
    #[schema(min_items = 1, max_items = 100)]
    pub accounts: Vec<String>,
}

/// One account with its public sharing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingPerson)]
pub struct SharingPerson {
    pub account: String,
    pub public_key: SharingPublicKey,
}

/// `PUT /auth/sharing`: the next revision of the caller's sharing key. The first one comes with the
/// vault.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SaveSharingRequest)]
pub struct SaveSharingRequest {
    /// The revision the client read, 0 in a new vault.
    pub revision: i64,
    /// The vault's proof of key possession.
    pub proof: String,
    /// The key id of the vault's data key, which seals `sealed`.
    pub kid: String,
    pub public_key: SharingPublicKey,
    /// The private sharing key, sealed under the data key.
    pub sealed: String,
    /// What the account knows about others, sealed under the data key.
    pub trust: String,
}

impl fmt::Debug for SaveSharingRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SaveSharingRequest")
            .field("revision", &self.revision)
            .field("proof", &REDACTED)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The caller's own sharing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingResponse)]
pub struct SharingResponse {
    /// Grows by one with every save; send it back with the next one.
    pub revision: i64,
    /// The data key that seals `sealed` and `trust`: the vault's current one.
    pub kid: String,
    pub public_key: SharingPublicKey,
    pub sealed: String,
    pub trust: String,
}

/// A group header as a manager signed it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingHeader)]
pub struct SharingHeader {
    /// The exact JSON text that was signed.
    pub header: String,
    /// Ed25519, 64 bytes.
    pub signature: String,
}

/// The group key wrapped for one member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingGrant)]
pub struct SharingGrant {
    /// The member's account id.
    pub account: String,
    pub sealed: String,
}

/// `POST /auth/sharing/groups` and `PUT /auth/sharing/groups/{id}`: a new group, or the next
/// state of one.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingGroupRequest)]
pub struct SharingGroupRequest {
    /// The exact JSON text that was signed. It names the group, the epoch, and the members.
    pub header: String,
    pub signature: String,
    /// The vault's proof of key possession.
    pub proof: String,
    /// For everybody when the group key is new, otherwise for the members who were added.
    pub grants: Vec<SharingGrant>,
    /// The key before this one, wrapped under the new one; present when the key of an existing
    /// group is replaced, which a removal requires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
}

impl fmt::Debug for SharingGroupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharingGroupRequest")
            .field("header", &self.header)
            .field("proof", &REDACTED)
            .finish_non_exhaustive()
    }
}

/// `DELETE /auth/sharing/groups/{id}`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::DeleteSharingGroupRequest)]
pub struct DeleteSharingGroupRequest {
    /// The vault's proof of key possession.
    pub proof: String,
}

impl fmt::Debug for DeleteSharingGroupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeleteSharingGroupRequest")
            .field("proof", &REDACTED)
            .finish()
    }
}

/// An item of `GET /auth/sharing/groups`: a group or an invitation to one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingMembership)]
pub struct SharingMembership {
    pub id: String,
    /// The key id of the current group key.
    pub kid: String,
    pub epoch: i64,
    /// Whether the caller may change the group.
    pub manager: bool,
    /// `false` for an invitation the caller has not accepted.
    pub accepted: bool,
}

/// Query of `GET /auth/sharing/groups/{id}`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, IntoParams, PartialEq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct SharingGroupQuery {
    /// The last epoch this device checked. Default: the epoch that added the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
}

/// An earlier group key, wrapped under the one that replaced it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingPastKey)]
pub struct SharingPastKey {
    pub kid: String,
    pub next_kid: String,
    pub wrap: String,
}

/// A group for one of its members.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingGroupResponse)]
pub struct SharingGroupResponse {
    /// Oldest first.
    pub headers: Vec<SharingHeader>,
    /// The caller's grant of the current key.
    pub grant: String,
    pub past: Vec<SharingPastKey>,
    /// The accounts in the group now. A member of the last header who is missing here left or was
    /// deleted, and the group needs a new key.
    pub members: Vec<String>,
    /// The members whose account the server can open (ADR-029), from their vaults. What an honest
    /// server says, not signed: show it to a member who chose that only their devices can open
    /// their account, since the group is closed to the server only when nobody is listed here.
    pub open_to_server: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_refuse_unknown_fields_and_redact_proofs() {
        let key = r#"{"scheme":"s","encryption":"e","signing":"v"}"#;
        let body = |extra: &str| {
            format!(
                r#"{{"revision":0,"proof":"secret-proof","kid":"k","publicKey":{key},"sealed":"x","trust":"y"{extra}}}"#
            )
        };
        let parsed: SaveSharingRequest = serde_json::from_str(&body("")).expect("valid");
        assert!(!format!("{parsed:?}").contains("secret-proof"));
        assert!(serde_json::from_str::<SaveSharingRequest>(&body(r#","seed":"z""#)).is_err());
        let group = r#"{"header":"{}","signature":"s","proof":"secret-proof","grants":[]}"#;
        let parsed: SharingGroupRequest = serde_json::from_str(group).expect("valid");
        assert!(!format!("{parsed:?}").contains("secret-proof"));
        assert_eq!(parsed.wrap, None);
    }
}
