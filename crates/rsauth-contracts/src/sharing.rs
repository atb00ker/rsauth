//! DTOs for the `/auth/sharing*` routes: sharing between encrypted accounts (ADR-024). Binary
//! values are base64url without padding. Clients make and check everything; the server cannot open
//! any of it.

use std::fmt;

use rsauth_core::{
    ChangesInput, GrantInput, GroupChangeInput, HeaderInput, MAX_CHANGES, MAX_MEMBERS,
    OwnSlotInput, PastInput, TrustInput,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::lists::at_most;

/// What `Debug` prints instead of a proof.
const REDACTED: &str = "***";

/// An account's public sharing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingPublicKey)]
pub struct SharingPublicKey {
    /// `rsauth/sharing/v1`. Clients refuse a scheme they do not know.
    pub scheme: String,
    /// X-Wing (X25519 with ML-KEM-768) encapsulation key, 1216 bytes.
    pub encryption: String,
    /// Ed25519 public key, 32 bytes.
    pub signing: String,
    /// The earlier signing key's Ed25519 signature over this key, made by the device that turned on
    /// end-to-end encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vouch: Option<String>,
}

/// `POST /auth/sharing/people`: one to 100 canonical lowercase, non-nil account UUIDs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingPeopleRequest)]
pub struct SharingPeopleRequest {
    #[schema(min_items = 1, max_items = 100)]
    #[serde(deserialize_with = "at_most::<_, _, MAX_MEMBERS>")]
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

/// `POST /auth/sharing/changes`: one batch of changes and an optional trust update.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingChangesRequest)]
pub struct SharingChangesRequest {
    /// The vault's proof of key possession.
    pub proof: String,
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_CHANGES>")]
    #[cfg_attr(feature = "ts", ts(as = "Option<Vec<SharingGroupChange>>", optional))]
    #[schema(max_items = 2000)]
    pub groups: Vec<SharingGroupChange>,
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_CHANGES>")]
    #[cfg_attr(feature = "ts", ts(as = "Option<Vec<String>>", optional))]
    #[schema(max_items = 2000)]
    pub delete: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<SharingTrust>,
}

impl fmt::Debug for SharingChangesRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharingChangesRequest")
            .field("proof", &REDACTED)
            .finish_non_exhaustive()
    }
}

/// The batch as the core takes it, the same for every framework.
impl From<SharingChangesRequest> for ChangesInput {
    fn from(body: SharingChangesRequest) -> Self {
        let groups = body
            .groups
            .into_iter()
            .map(|group| {
                let mut input = GroupChangeInput::new(group.id, group.new);
                input.own = group.own.map(|own| OwnSlotInput {
                    kid: own.kid,
                    sealed: own.sealed,
                    parent: own.parent,
                });
                input.headers = group
                    .headers
                    .into_iter()
                    .map(|header| HeaderInput {
                        header: header.header,
                        signature: header.signature,
                    })
                    .collect();
                input.grants = group
                    .grants
                    .into_iter()
                    .map(|grant| GrantInput {
                        account: grant.account,
                        sealed: grant.sealed,
                    })
                    .collect();
                input.slot = group.slot;
                input.past = group.past.map(|past| PastInput {
                    kid: past.kid,
                    wrap: past.wrap,
                });
                input
            })
            .collect();
        let mut input = Self::new(body.proof, groups, body.delete);
        input.trust = body.trust.map(|trust| TrustInput {
            revision: trust.revision,
            sealed: trust.sealed,
        });
        input
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingGroupChange)]
pub struct SharingGroupChange {
    pub id: String,
    /// True when the device believes that the group does not exist on the server.
    pub new: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<SharingOwnSlot>,
    #[serde(default, deserialize_with = "at_most::<_, _, 2>")]
    #[cfg_attr(feature = "ts", ts(as = "Option<Vec<SharingHeader>>", optional))]
    #[schema(max_items = 2)]
    pub headers: Vec<SharingHeader>,
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_MEMBERS>")]
    #[cfg_attr(feature = "ts", ts(as = "Option<Vec<SharingGrant>>", optional))]
    #[schema(max_items = 100)]
    pub grants: Vec<SharingGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past: Option<SharingReplacedKey>,
}

/// The stored group key, wrapped under its replacement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingReplacedKey)]
pub struct SharingReplacedKey {
    pub kid: String,
    pub wrap: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingTrust)]
pub struct SharingTrust {
    /// The revision the device read before planning the change.
    pub revision: i64,
    pub sealed: String,
}

/// Receipt for a committed batch. Other devices read changed groups through their next page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingChanged)]
pub struct SharingChanged {
    pub history: String,
    pub position: i64,
    /// The next revision when the batch updated trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// Query of `GET /auth/sharing/groups`.
#[derive(Clone, Debug, Default, Deserialize, Eq, IntoParams, PartialEq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct SharingGroupsQuery {
    /// The caller's last complete position. Defaults to zero and stays fixed across pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    /// The previous page's position, omitted on the first page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<i64>,
    /// The previous page's `afterGroup`, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_group: Option<String>,
    /// The last position at which the caller knows the headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen: Option<i64>,
}

/// Query of `GET /auth/sharing/groups/{id}`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, IntoParams, PartialEq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct SharingGroupQuery {
    /// First header epoch to return. Omit for the headers that introduce the caller to the group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
    /// Return the past keys after this position. Omit for all of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past: Option<i64>,
}

/// Where the next read of a group starts: the `from` and `past` of its query.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingGroupRest)]
pub struct SharingGroupRest {
    pub from: i64,
    pub past: i64,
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

/// A page of changes that the caller can see.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingPage)]
pub struct SharingPage {
    /// Identifies this database history. It changes after restoring a backup.
    pub history: String,
    /// The caller's current account key id.
    pub kid: String,
    /// Position for the next page or the next round.
    pub position: i64,
    /// The revision of the caller's stored trust.
    pub revision: i64,
    pub more: bool,
    /// Set while the page ends inside `position`: send it back as `afterGroup`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(optional))]
    pub after_group: Option<String>,
    pub groups: Vec<SharingGroup>,
    /// Groups the caller could see before and has since lost access to.
    pub gone: Vec<String>,
}

/// The group material visible to the caller.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingGroup)]
pub struct SharingGroup {
    pub id: String,
    /// The private group's key, sealed for its owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<SharingOwnSlot>,
    /// Oldest first, ending with the current header for a shared group.
    pub headers: Vec<SharingHeader>,
    /// The caller's grant when they are one of the group's own people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// Present only for accepted members of the parent when a slot is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    pub past: Vec<SharingPastKey>,
    /// False while the caller is only invited.
    pub accepted: bool,
    pub members: Vec<SharingMember>,
    /// Set while the answer left out headers or past keys: read the group again from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest: Option<SharingGroupRest>,
}

/// A private group key sealed for the owner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::SharingOwnSlot)]
pub struct SharingOwnSlot {
    pub kid: String,
    pub sealed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// A group's own member and their current key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SharingMember)]
pub struct SharingMember {
    pub account: String,
    pub accepted: bool,
    /// Whether the server can open this member's account vault.
    pub open: bool,
    /// Identifies the member's current key. Clients take a key that a header names only when this
    /// and `signing` are both the header's.
    pub fingerprint: String,
    pub signing: String,
    /// The member's earlier signing key's signature over their current key, when they turned on
    /// end-to-end encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vouch: Option<String>,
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
        let group = r#"{"proof":"secret-proof","groups":[],"delete":[]}"#;
        let parsed: SharingChangesRequest = serde_json::from_str(group).expect("valid");
        assert!(!format!("{parsed:?}").contains("secret-proof"));
        assert_eq!(parsed.trust, None);
    }
}
