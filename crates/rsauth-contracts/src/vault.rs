//! DTOs for the `/auth/vault*` routes of the encryption vault that every account has (ADR-007,
//! ADR-029). Binary values
//! are base64url without padding. Request bodies refuse unknown fields, so a plaintext secret
//! (`passphrase`, `recoveryKey`) sent by mistake fails validation instead of reaching a log.
//!
//! Types that carry a proof print `***` for it in `Debug`.

use std::fmt;

use jiff::Timestamp;
use rsauth_core::{MAX_PRIVATE_GROUPS, MAX_SLOTS};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::lists::at_most;
use crate::sharing::SaveSharingRequest;

/// What `Debug` prints instead of a proof.
const REDACTED: &str = "***";

/// A slot's way to unlock the vault.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "snake_case")]
#[schema(as = rsauth::VaultSlotKind)]
#[non_exhaustive]
pub enum VaultSlotKind {
    /// An encryption passphrase through Argon2id (at most one).
    Passphrase,
    /// A random recovery key shown once (at most ten).
    RecoveryKey,
    /// The PRF output of a security key or passkey (at most ten).
    SecurityKey,
    /// The export key of the account's OPAQUE password (at most one, never the only slot;
    /// ADR-016). Only while password sign-in is enabled.
    Password,
    /// The server can open the account (at most one, ADR-029). It has no wrap: the server keeps
    /// its copy of the key apart from the header, so the person decides with this slot alone.
    Server,
}

/// Argon2id parameters of a passphrase slot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultKdf)]
pub struct VaultKdf {
    /// Always `argon2id`.
    pub alg: String,
    /// Memory in KiB, 19456 to 131072. A new `rsauth/v1` slot under 47104 KiB needs `t` of at
    /// least 2.
    pub m: u32,
    /// Passes, 1 to 16.
    pub t: u32,
    /// Lanes, 1 to 4.
    pub p: u32,
    /// 16 to 64 bytes.
    pub salt: String,
}

/// A slot as the client sends it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultSlotRequest)]
pub struct VaultSlotRequest {
    /// A UUID the client picks, lowercase and hyphenated.
    pub id: String,
    pub kind: VaultSlotKind,
    /// The scheme of the RSAuth client library: `rsauth/v1`.
    pub scheme: String,
    /// What the user calls the slot; at most 64 characters, no leading or trailing whitespace.
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub label: String,
    /// The data key wrapped under the slot's key: `nonce.ciphertext`. Empty or absent for a server
    /// slot.
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub wrap: String,
    /// Passphrase slots only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<VaultKdf>,
    /// Security key slots only: the PRF input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_salt: Option<String>,
    /// Security key slots only: the WebAuthn credential id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Security key slots only, and required there: the relying party id the credential is bound
    /// to (ADR-012), a lowercase domain or `localhost`. Sealed by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// Password slots only: the HKDF salt of the key derived from the OPAQUE export key, 16 to
    /// 64 bytes (ADR-016).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

/// A stored slot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultSlotResponse)]
pub struct VaultSlotResponse {
    pub id: String,
    pub kind: VaultSlotKind,
    pub scheme: String,
    pub label: String,
    /// Absent for a server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<VaultKdf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// The relying party id of a security key slot's credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// The HKDF salt of a password slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// A password slot that no longer opens with the account's password: the password changed or
    /// was reset since the slot was wrapped, the account has none, or password sign-in is off
    /// (ADR-016). Unlock with another slot and replace it. A server slot whose copy the server
    /// cannot open any more, for example after its secret was replaced: an unlocked device gives
    /// it back (`PUT /auth/vault/server`). Always `false` for other kinds. Worked out by the server
    /// and not sealed: a hint.
    #[serde(default)]
    pub stale: bool,
    /// When a client last reported unlocking with this slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The caller's vault: the header and every slot, sorted by id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultResponse)]
pub struct VaultResponse {
    /// How the client derives the key id, the verifier, and the seal: `rsauth/v1`. Clients
    /// refuse a scheme they do not know.
    pub scheme: String,
    /// Key id of the data key, 16 bytes.
    pub kid: String,
    /// Grows by one with every change; send it back with the next change.
    pub epoch: i64,
    /// SHA-256 of the proof of key possession.
    pub verifier: String,
    /// The client's MAC over the header and the slots, made with the data key.
    pub seal: String,
    pub slots: Vec<VaultSlotResponse>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// `POST /auth/vault`: a new vault with the account's sharing key, sealed for its start epoch
/// (`epoch`). Clients make it at the first sign-in without asking anything.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::CreateVaultRequest)]
pub struct CreateVaultRequest {
    /// The header's scheme: `rsauth/v1`, the only one the server accepts.
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    #[serde(deserialize_with = "at_most::<_, _, MAX_SLOTS>")]
    #[schema(max_items = 24)]
    pub slots: Vec<VaultSlotRequest>,
    /// The epoch the vault starts at and is sealed for (`GET /auth/vault/next`). Must be above
    /// the epoch of the account's last vault.
    pub epoch: i64,
    /// The sharing key and trust, sealed under the new key, at revision 0.
    pub sharing: SaveSharingRequest,
    /// The data key sealed to the server (`GET /auth/vault/server`), exactly when `slots` has a
    /// server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

impl fmt::Debug for CreateVaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreateVaultRequest")
            .field("kid", &self.kid)
            .field("epoch", &self.epoch)
            .field("slots", &self.slots)
            .finish_non_exhaustive()
    }
}

/// `GET /auth/vault/next`: the epoch a new vault of the caller starts at.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultNextResponse)]
pub struct VaultNextResponse {
    pub epoch: i64,
}

/// `PATCH /auth/vault`: one atomic change of the slots (removals, then replacements, then
/// additions), sealed for `epoch + 1`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::ChangeVaultRequest)]
pub struct ChangeVaultRequest {
    /// The epoch the client read.
    pub epoch: i64,
    /// The proof of key possession.
    pub proof: String,
    pub seal: String,
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_SLOTS>")]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[schema(max_items = 24)]
    pub add: Vec<VaultSlotRequest>,
    /// Slots that exist, with new wraps or labels; the kind stays.
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_SLOTS>")]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[schema(max_items = 24)]
    pub replace: Vec<VaultSlotRequest>,
    /// Ids of slots to remove.
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_SLOTS>")]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[schema(max_items = 24)]
    pub remove: Vec<String>,
    /// The data key sealed to the server, exactly when `add` has a server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

impl fmt::Debug for ChangeVaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChangeVaultRequest")
            .field("epoch", &self.epoch)
            .field("proof", &REDACTED)
            .field("seal", &self.seal)
            .field("add", &self.add)
            .field("replace", &self.replace)
            .field("remove", &self.remove)
            .finish_non_exhaustive()
    }
}

/// `POST /auth/vault/rotate`: a new data key with a new key id and slot set, proven with the old
/// one and sealed for `epoch + 1`. Without the server slot it closes the account to the server,
/// with a new sharing key.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::RotateVaultRequest)]
pub struct RotateVaultRequest {
    pub epoch: i64,
    /// The proof of the current (old) key.
    pub proof: String,
    /// The new header's scheme: `rsauth/v1`, the only one the server accepts.
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    #[serde(deserialize_with = "at_most::<_, _, MAX_SLOTS>")]
    #[schema(max_items = 24)]
    pub slots: Vec<VaultSlotRequest>,
    /// The old key's MAC that retires it in favor of `kid` (ADR-023).
    pub retired_seal: String,
    /// The old data key wrapped under the new one.
    pub retired_wrap: String,
    /// The sharing key and trust sealed under the new key, at the stored revision.
    pub sharing: SaveSharingRequest,
    /// All current private group slots, resealed under the new vault key.
    #[serde(default, deserialize_with = "at_most::<_, _, MAX_PRIVATE_GROUPS>")]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[schema(max_items = 20000)]
    pub own: Vec<VaultOwnSlot>,
    /// The new data key sealed to the server, exactly when `slots` has a server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

impl fmt::Debug for RotateVaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RotateVaultRequest")
            .field("epoch", &self.epoch)
            .field("proof", &REDACTED)
            .field("scheme", &self.scheme)
            .field("kid", &self.kid)
            .field("verifier", &self.verifier)
            .field("seal", &self.seal)
            .field("slots", &self.slots)
            .field("retired_seal", &self.retired_seal)
            .field("retired_wrap", &self.retired_wrap)
            .field("sharing", &self.sharing)
            .finish_non_exhaustive()
    }
}

/// A private group slot resealed during an account key rotation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultOwnSlot)]
pub struct VaultOwnSlot {
    pub id: String,
    pub kid: String,
    pub sealed: String,
    /// The group that contains this one, when nested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// `GET /auth/vault/server`: what a device seals the data key to when it gives the server a copy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultServerResponse)]
pub struct VaultServerResponse {
    /// The server's X-Wing public key. It changes with the server's secret: read it for each use.
    pub public_key: String,
}

/// `PUT /auth/vault/server`: gives the server its copy of the data key again when the server slot
/// is `stale`. The header stays as it is.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::RestoreServerKeyRequest)]
pub struct RestoreServerKeyRequest {
    pub proof: String,
    /// The data key sealed to the server's current public key.
    pub server_key: String,
}

impl fmt::Debug for RestoreServerKeyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RestoreServerKeyRequest")
            .field("proof", &REDACTED)
            .finish_non_exhaustive()
    }
}

/// `POST /auth/vault/open`: a new device of the person asks the server for the data key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::OpenVaultRequest)]
pub struct OpenVaultRequest {
    /// An X-Wing public key that the device made for this one request.
    pub device_key: String,
}

/// The answer of `POST /auth/vault/open`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpenVaultResponse)]
pub struct OpenVaultResponse {
    /// The key id of the data key.
    pub kid: String,
    /// The data key sealed to `deviceKey`. The device checks it against the vault's header.
    pub sealed: String,
}

/// `POST /auth/vault/start-over`: deletes the vault that the person confirmed, for somebody who has
/// no way left to unlock it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::StartOverRequest)]
pub struct StartOverRequest {
    /// The key id of the vault that the person saw before they confirmed.
    pub kid: String,
}

/// Query of `GET /auth/vault/retired`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, IntoParams, PartialEq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct VaultRetiredQuery {
    /// The last epoch of the previous answer, when that one was full (100 keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(type = "number"))]
    pub after: Option<i64>,
}

/// An item of `GET /auth/vault/retired`: a data key the account's vaults no longer use (ADR-023).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultRetiredKeyResponse)]
pub struct VaultRetiredKeyResponse {
    pub kid: String,
    /// The epoch of the vault's last header under this key.
    pub epoch: i64,
    /// The key that replaced it; absent when the person started over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_kid: Option<String>,
    /// The key's MAC over the fields above, present with `nextKid`. A client that holds the key
    /// checks it before it accepts that the key is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
    /// The key wrapped under the one that replaced it; present with `nextKid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
    pub retired_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_refuse_plaintext_secrets() {
        let body = r#"{"scheme":"rsauth/v1","kid":"a","verifier":"b","seal":"c","slots":[],"epoch":1,"passphrase":"hunter2"}"#;
        assert!(serde_json::from_str::<CreateVaultRequest>(body).is_err());
        let slot =
            r#"{"id":"a","kind":"recovery_key","scheme":"rsauth/v1","wrap":"x","recoveryKey":"k"}"#;
        assert!(serde_json::from_str::<VaultSlotRequest>(slot).is_err());
        let slot = r#"{"id":"a","kind":"recovery_key","scheme":"rsauth/v1","wrap":"x"}"#;
        let parsed: VaultSlotRequest = serde_json::from_str(slot).expect("valid");
        assert_eq!(parsed.label, "");
        assert_eq!(parsed.kind, VaultSlotKind::RecoveryKey);
    }

    #[test]
    fn changes_default_to_empty_lists_and_redact_proofs() {
        let body = r#"{"epoch":3,"proof":"secret-proof","seal":"s","remove":["a"]}"#;
        let parsed: ChangeVaultRequest = serde_json::from_str(body).expect("valid");
        assert!(parsed.add.is_empty() && parsed.replace.is_empty());
        assert!(!format!("{parsed:?}").contains("secret-proof"));
        let restore = RestoreServerKeyRequest {
            proof: "secret-proof".to_owned(),
            server_key: "k".to_owned(),
        };
        assert!(!format!("{restore:?}").contains("secret-proof"));
        let server = r#"{"id":"a","kind":"server","scheme":"rsauth/v1"}"#;
        let parsed: VaultSlotRequest = serde_json::from_str(server).expect("valid");
        assert_eq!(
            (parsed.kind, parsed.wrap.as_str()),
            (VaultSlotKind::Server, "")
        );
    }
}
