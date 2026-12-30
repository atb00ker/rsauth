//! What a client sends to change a vault, and the checks of each field.

use std::collections::BTreeSet;

use jiff::Timestamp;

use crate::entities::{KeySlot, MAX_PRIVATE_GROUPS, OwnSlot, OwnSlotInput, SharingInput};
use crate::error::{AuthError, AuthResult};
use crate::values::{
    CredentialId, GroupId, KdfParams, Kid, Label, PrfSalt, RpId, Salt, SealedOwnSlot, SlotId,
    SlotKind, VaultScheme, Wrap,
};

/// Argon2id parameters of a passphrase slot, as the client sends them.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KdfInput {
    pub alg: String,
    /// Memory in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    /// base64url.
    pub salt: String,
}

impl KdfInput {
    pub fn new(alg: impl Into<String>, m: u32, t: u32, p: u32, salt: impl Into<String>) -> Self {
        Self {
            alg: alg.into(),
            m,
            t,
            p,
            salt: salt.into(),
        }
    }
}

/// A slot as the client sends it. Binary values are base64url.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SlotInput {
    /// A UUID the client picks, lowercase and hyphenated.
    pub id: String,
    /// `passphrase`, `recovery_key`, `security_key`, `password`, or `server`.
    pub kind: String,
    pub scheme: String,
    pub label: String,
    /// `nonce.ciphertext`; empty for a server slot.
    pub wrap: String,
    /// Required for passphrase slots, refused for the others.
    pub kdf: Option<KdfInput>,
    /// Required for security key slots, refused for the others.
    pub prf_salt: Option<String>,
    /// Required for security key slots, refused for the others.
    pub credential_id: Option<String>,
    /// The relying party id of a security key slot's credential (ADR-012): required for security
    /// key slots, refused for the others.
    pub rp_id: Option<String>,
    /// The HKDF salt of a password slot (ADR-016); required for password slots, refused for the
    /// others.
    pub salt: Option<String>,
}

impl SlotInput {
    pub fn new(
        id: impl Into<String>,
        kind: impl Into<String>,
        scheme: impl Into<String>,
        label: impl Into<String>,
        wrap: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: kind.into(),
            scheme: scheme.into(),
            label: label.into(),
            wrap: wrap.into(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: None,
        }
    }

    /// A server slot (ADR-029): an id and nothing else.
    pub fn server(id: impl Into<String>) -> Self {
        Self::new(
            id,
            SlotKind::Server.as_str(),
            VaultScheme::RsAuthV1.as_str(),
            "",
            "",
        )
    }

    #[must_use]
    pub fn kdf(mut self, kdf: KdfInput) -> Self {
        self.kdf = Some(kdf);
        self
    }

    #[must_use]
    pub fn security_key(
        mut self,
        prf_salt: impl Into<String>,
        credential_id: impl Into<String>,
    ) -> Self {
        self.prf_salt = Some(prf_salt.into());
        self.credential_id = Some(credential_id.into());
        self
    }

    /// The relying party id of the security key's credential.
    #[must_use]
    pub fn rp_id(mut self, rp_id: impl Into<String>) -> Self {
        self.rp_id = Some(rp_id.into());
        self
    }

    /// The HKDF salt of a password slot.
    #[must_use]
    pub fn password(mut self, salt: impl Into<String>) -> Self {
        self.salt = Some(salt.into());
        self
    }

    /// Checks every field (`field` prefixes the names in errors, for example `slots[0]`) and
    /// the fields its kind requires and refuses. A password slot is bound to `record`.
    pub(super) fn parse(&self, field: &str, at: Timestamp, record: &Record) -> AuthResult<KeySlot> {
        let name = |part: &str| format!("{field}.{part}");
        let kind = SlotKind::parse(&self.kind, &name("kind"))?;
        let server = kind == SlotKind::Server;
        if server && !(self.wrap.is_empty() && self.label.is_empty()) {
            return Err(AuthError::validation(
                name("kind"),
                "A server slot has only an id.",
            ));
        }
        let wrap = (!server)
            .then(|| Wrap::parse(&self.wrap, &name("wrap")))
            .transpose()?;
        let mut slot = KeySlot::new(
            SlotId::parse(&self.id, &name("id"))?,
            kind,
            VaultScheme::parse(&self.scheme, &name("scheme"))?,
            Label::parse(&self.label, &name("label"))?,
            wrap,
            at,
        );
        let needs_kdf = kind == SlotKind::Passphrase;
        let needs_key = kind == SlotKind::SecurityKey;
        match (&self.kdf, needs_kdf) {
            (Some(kdf), true) => {
                slot = slot.kdf(KdfParams::parse(
                    &kdf.alg,
                    kdf.m,
                    kdf.t,
                    kdf.p,
                    &kdf.salt,
                    &name("kdf"),
                )?);
            }
            (None, true) => {
                return Err(AuthError::validation(
                    name("kdf"),
                    "A passphrase slot needs KDF parameters.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("kdf"),
                    "Only passphrase slots have KDF parameters.",
                ));
            }
            (None, false) => {}
        }
        match (&self.prf_salt, &self.credential_id, needs_key) {
            (Some(salt), Some(credential), true) => {
                slot = slot.security_key(
                    PrfSalt::parse(salt, &name("prfSalt"))?,
                    CredentialId::parse(credential, &name("credentialId"))?,
                );
            }
            (None, _, true) => {
                return Err(AuthError::validation(
                    name("prfSalt"),
                    "A security key slot needs a PRF salt.",
                ));
            }
            (_, None, true) => {
                return Err(AuthError::validation(
                    name("credentialId"),
                    "A security key slot needs a credential id.",
                ));
            }
            (Some(_), _, false) => {
                return Err(AuthError::validation(
                    name("prfSalt"),
                    "Only security key slots have a PRF salt.",
                ));
            }
            (_, Some(_), false) => {
                return Err(AuthError::validation(
                    name("credentialId"),
                    "Only security key slots have a credential id.",
                ));
            }
            (None, None, false) => {}
        }
        match (&self.rp_id, needs_key) {
            (Some(rp_id), true) => slot = slot.rp_id(RpId::parse(rp_id, &name("rpId"))?),
            (None, true) => {
                return Err(AuthError::validation(
                    name("rpId"),
                    "A security key slot needs a relying party id.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("rpId"),
                    "Only security key slots have a relying party id.",
                ));
            }
            (None, false) => {}
        }
        match (&self.salt, kind == SlotKind::Password) {
            (Some(salt), true) => {
                let salt = Salt::parse(salt, &name("salt"))?;
                let bound = match record {
                    Record::Off => {
                        return Err(AuthError::validation(
                            name("kind"),
                            "Password slots need password sign-in.",
                        ));
                    }
                    Record::Missing => {
                        return Err(AuthError::validation(
                            name("kind"),
                            "The account has no password to make a password slot from.",
                        ));
                    }
                    Record::Bound(digest) => digest.to_vec(),
                };
                slot = slot.password(salt, bound);
            }
            (None, true) => {
                return Err(AuthError::validation(
                    name("salt"),
                    "A password slot needs a salt.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("salt"),
                    "Only password slots have a salt.",
                ));
            }
            (None, false) => {}
        }
        Ok(slot)
    }

    /// Whether this only relabels `slot`.
    pub(super) fn keeps_wrap(&self, slot: &KeySlot) -> bool {
        self.id == slot.id.to_string() && slot.wrap.as_ref().map(Wrap::as_str) == Some(&*self.wrap)
    }

    pub(super) fn is_password(&self) -> bool {
        self.kind == SlotKind::Password.as_str()
    }
}

/// What a new password wrap is bound to.
#[derive(Clone, Debug)]
pub(super) enum Record {
    /// Password sign-in is off: password slots are refused.
    Off,
    /// The account has no OPAQUE record.
    Missing,
    /// SHA-256 of the credential identifier of the account's OPAQUE record.
    Bound([u8; 32]),
}

/// A new vault: scheme, key id, verifier, the seal for its start epoch, at least one slot, and the
/// account's sharing key sealed under it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NewVault {
    /// The header's scheme (`rsauth/v1`, [`crate::VaultScheme`]); unknown schemes are refused.
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<SlotInput>,
    /// The epoch the vault starts at, above the account's retired epoch
    /// ([`crate::VaultService::next`]); 1 unless [`NewVault::epoch`] sets it.
    pub epoch: i64,
    pub sharing: SharingInput,
    /// The data key sealed to [`crate::VaultService::server_key`]; set exactly when `slots` has a server
    /// slot.
    pub server_key: Option<String>,
}

impl NewVault {
    pub fn new(
        scheme: impl Into<String>,
        kid: impl Into<String>,
        verifier: impl Into<String>,
        seal: impl Into<String>,
        slots: Vec<SlotInput>,
        sharing: SharingInput,
    ) -> Self {
        Self {
            scheme: scheme.into(),
            kid: kid.into(),
            verifier: verifier.into(),
            seal: seal.into(),
            slots,
            epoch: 1,
            sharing,
            server_key: None,
        }
    }

    /// The data key sealed to the server, for the server slot.
    #[must_use]
    pub fn server_key(mut self, sealed: impl Into<String>) -> Self {
        self.server_key = Some(sealed.into());
        self
    }

    /// Starts the vault at `epoch` instead of 1.
    pub fn epoch(mut self, epoch: i64) -> Self {
        self.epoch = epoch;
        self
    }
}

/// One atomic change of a vault's slots: remove, then replace, then add. `epoch` is the epoch
/// the client read, `seal` covers the result at `epoch + 1`. `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct VaultChange {
    pub epoch: i64,
    pub proof: String,
    pub seal: String,
    pub add: Vec<SlotInput>,
    /// Slots that exist, with new wraps or labels; the kind stays.
    pub replace: Vec<SlotInput>,
    /// Ids of slots to remove.
    pub remove: Vec<String>,
    /// The data key sealed to [`crate::VaultService::server_key`]; set exactly when `add` has a server
    /// slot.
    pub server_key: Option<String>,
}

impl VaultChange {
    pub fn new(epoch: i64, proof: impl Into<String>, seal: impl Into<String>) -> Self {
        Self {
            epoch,
            proof: proof.into(),
            seal: seal.into(),
            add: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
            server_key: None,
        }
    }

    /// The data key sealed to the server, for a new server slot.
    #[must_use]
    pub fn server_key(mut self, sealed: impl Into<String>) -> Self {
        self.server_key = Some(sealed.into());
        self
    }

    #[must_use]
    pub fn insert(mut self, slot: SlotInput) -> Self {
        self.add.push(slot);
        self
    }

    #[must_use]
    pub fn replace(mut self, slot: SlotInput) -> Self {
        self.replace.push(slot);
        self
    }

    #[must_use]
    pub fn remove(mut self, id: impl Into<String>) -> Self {
        self.remove.push(id.into());
        self
    }
}

/// A private group's own slot, resealed under a new vault key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RekeyedSlot {
    pub group: String,
    pub slot: OwnSlotInput,
}

/// A new data key: a new key id, verifier, full slot set, and the sharing key sealed under it, with
/// the old key's proof. The seal covers the new vault at `epoch + 1` (`vault.epoch` is not read).
/// `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Rotation {
    pub epoch: i64,
    pub proof: String,
    pub vault: NewVault,
    /// Made with the old key: retires it in favor of the new one (ADR-023).
    pub retired_seal: String,
    /// The old key wrapped under the new one.
    pub retired_wrap: String,
    /// Private group slots sealed under the new vault key.
    pub own: Vec<RekeyedSlot>,
}

impl Rotation {
    pub fn new(
        epoch: i64,
        proof: impl Into<String>,
        vault: NewVault,
        retired_seal: impl Into<String>,
        retired_wrap: impl Into<String>,
        own: Vec<RekeyedSlot>,
    ) -> Self {
        Self {
            epoch,
            proof: proof.into(),
            vault,
            retired_seal: retired_seal.into(),
            retired_wrap: retired_wrap.into(),
            own,
        }
    }

    pub(super) fn own_slots(&self) -> AuthResult<Vec<(GroupId, OwnSlot)>> {
        if self.own.len() > MAX_PRIVATE_GROUPS {
            return Err(AuthError::validation("own", "Too many private groups."));
        }
        let mut ids = BTreeSet::new();
        self.own
            .iter()
            .map(|RekeyedSlot { group, slot }| {
                let id = GroupId::parse(group, "own.id")?;
                if !ids.insert(id) {
                    return Err(AuthError::validation("own", "A group was listed twice."));
                }
                Ok((
                    id,
                    OwnSlot {
                        kid: Kid::parse(&slot.kid, "own.kid")?,
                        sealed: SealedOwnSlot::parse(&slot.sealed, "own.sealed")?,
                        parent: slot
                            .parent
                            .as_deref()
                            .map(|id| GroupId::parse(id, "own.parent"))
                            .transpose()?,
                    },
                ))
            })
            .collect()
    }
}

impl std::fmt::Debug for VaultChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultChange")
            .field("epoch", &self.epoch)
            .field("proof", &"***")
            .field("seal", &self.seal)
            .field("add", &self.add)
            .field("replace", &self.replace)
            .field("remove", &self.remove)
            .finish()
    }
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Rotation")
            .field("epoch", &self.epoch)
            .field("proof", &"***")
            .field("vault", &self.vault)
            .field("retired_seal", &self.retired_seal)
            .field("retired_wrap", &self.retired_wrap)
            .finish()
    }
}
