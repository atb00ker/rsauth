//! The end-to-end encryption vault of an account (ADR-007): its header and key slots. Every
//! value is opaque to the server; only clients that hold the data key can check the seal.

use jiff::Timestamp;

use crate::values::{
    CredentialId, KdfParams, Kid, Label, PrfSalt, RetiredWrap, RpId, Salt, Scheme, Seal, SlotId,
    SlotKind, UserId, VaultScheme, Verifier, Wrap,
};

/// The most slots one vault holds.
pub const MAX_SLOTS: usize = 24;

/// One way to unlock the vault: the data key wrapped under a key derived from the slot's
/// secret.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KeySlot {
    pub id: SlotId,
    pub kind: SlotKind,
    pub scheme: Scheme,
    pub label: Label,
    /// Argon2id parameters; set for passphrase slots only.
    pub kdf: Option<KdfParams>,
    /// The PRF input; set for security key slots only.
    pub prf_salt: Option<PrfSalt>,
    /// The WebAuthn credential; set for security key slots only.
    pub credential_id: Option<CredentialId>,
    /// The relying party id the credential is bound to (ADR-012); set for security key slots
    /// only.
    pub rp_id: Option<RpId>,
    /// The HKDF salt of the key derived from the OPAQUE export key; password slots only
    /// (ADR-016).
    pub salt: Option<Salt>,
    /// SHA-256 of the credential identifier of the OPAQUE record a password slot is wrapped
    /// against (the identifier is random per registration of the password), set by the server
    /// when it stores a new wrap; password slots only.
    pub password_record: Option<Vec<u8>>,
    /// Whether a password slot no longer opens with the account's password: the password changed
    /// or was reset since the wrap, the account has none, or password sign-in is off. Worked out
    /// by `VaultService` on every read, never stored, and not sealed (a hint for the settings
    /// page; the wrap failing to open is the proof). Always `false` for other kinds.
    pub stale: bool,
    pub wrap: Wrap,
    /// When a client last reported unlocking with this slot.
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl KeySlot {
    /// A slot without KDF parameters, security key, or password fields (add them with
    /// [`KeySlot::kdf`], [`KeySlot::security_key`], and [`KeySlot::password`]), created and
    /// updated at `at`.
    pub fn new(
        id: SlotId,
        kind: SlotKind,
        scheme: Scheme,
        label: Label,
        wrap: Wrap,
        at: Timestamp,
    ) -> Self {
        Self {
            id,
            kind,
            scheme,
            label,
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: None,
            password_record: None,
            stale: false,
            wrap,
            last_used_at: None,
            created_at: at,
            updated_at: at,
        }
    }

    /// The same slot with Argon2id parameters.
    #[must_use]
    pub fn kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = Some(kdf);
        self
    }

    /// The same slot with a security key's PRF salt and credential id.
    #[must_use]
    pub fn security_key(mut self, prf_salt: PrfSalt, credential_id: CredentialId) -> Self {
        self.prf_salt = Some(prf_salt);
        self.credential_id = Some(credential_id);
        self
    }

    /// The same slot with the relying party id of its security key.
    #[must_use]
    pub fn rp_id(mut self, rp_id: RpId) -> Self {
        self.rp_id = Some(rp_id);
        self
    }

    /// The same slot with a password slot's HKDF salt, wrapped against the OPAQUE record whose
    /// credential identifier hashes to `record`.
    #[must_use]
    pub fn password(mut self, salt: Salt, record: Vec<u8>) -> Self {
        self.salt = Some(salt);
        self.password_record = Some(record);
        self
    }

    /// The same slot with stored timestamps.
    #[must_use]
    pub fn stamped(
        mut self,
        last_used_at: Option<Timestamp>,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        self.last_used_at = last_used_at;
        self.created_at = created_at;
        self.updated_at = updated_at;
        self
    }
}

/// An account's vault: the header (scheme, key id, epoch, verifier, seal) and its slots, sorted
/// by id.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Vault {
    pub user_id: UserId,
    /// How the client derives the key id, verifier, and seal (ADR-018).
    pub scheme: VaultScheme,
    pub kid: Kid,
    /// Starts at 1 and grows by one with every change of the header or the slots.
    pub epoch: i64,
    pub verifier: Verifier,
    pub seal: Seal,
    pub slots: Vec<KeySlot>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Vault {
    /// A new vault at epoch 1, created and updated at `at`; [`Vault::stamped`] sets another
    /// start epoch.
    pub fn new(
        user_id: UserId,
        scheme: VaultScheme,
        kid: Kid,
        verifier: Verifier,
        seal: Seal,
        mut slots: Vec<KeySlot>,
        at: Timestamp,
    ) -> Self {
        slots.sort_by_key(|slot| slot.id);
        Self {
            user_id,
            scheme,
            kid,
            epoch: 1,
            verifier,
            seal,
            slots,
            created_at: at,
            updated_at: at,
        }
    }

    /// The same vault with a stored epoch and timestamps.
    #[must_use]
    pub fn stamped(mut self, epoch: i64, created_at: Timestamp, updated_at: Timestamp) -> Self {
        self.epoch = epoch;
        self.created_at = created_at;
        self.updated_at = updated_at;
        self
    }

    /// What an application server needs: whether encryption is on, and which key is current.
    pub fn status(&self) -> VaultStatus {
        VaultStatus {
            kid: self.kid.clone(),
            epoch: self.epoch,
        }
    }
}

/// A data key that was replaced or turned off (ADR-023). Clients check `seal` with the key itself,
/// and open records it still protects through `wrap`; the server can do neither.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RetiredKey {
    pub user_id: UserId,
    pub kid: Kid,
    /// The epoch of the vault's last header under this key.
    pub epoch: i64,
    pub seal: Seal,
    /// The key that replaced it and this key wrapped under that one; `None` when encryption was
    /// turned off.
    pub next: Option<(Kid, RetiredWrap)>,
    pub retired_at: Timestamp,
}

impl RetiredKey {
    /// The key of `vault`, retired with none after it.
    pub fn new(vault: &Vault, seal: Seal, at: Timestamp) -> Self {
        Self {
            user_id: vault.user_id,
            kid: vault.kid.clone(),
            epoch: vault.epoch,
            seal,
            next: None,
            retired_at: at,
        }
    }

    /// A stored retired key.
    pub fn stored(
        user_id: UserId,
        kid: Kid,
        epoch: i64,
        seal: Seal,
        next: Option<(Kid, RetiredWrap)>,
        retired_at: Timestamp,
    ) -> Self {
        Self {
            user_id,
            kid,
            epoch,
            seal,
            next,
            retired_at,
        }
    }

    /// Replaced by `kid`, which wraps it.
    #[must_use]
    pub fn replaced(mut self, kid: Kid, wrap: RetiredWrap) -> Self {
        self.next = Some((kid, wrap));
        self
    }
}

/// Why an application's server refuses a record ([`admit`]). Answer it as a conflict: the client
/// reads the vault and the retired keys again, then sends the record as they require.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Refusal {
    /// The account's records are encrypted, and this one is not.
    Plaintext,
    /// The record is encrypted under another key than the account's current one.
    OtherKey,
    /// The record is encrypted, and the account has no vault.
    Off,
}

impl Refusal {
    /// A stable code for the application's error body.
    pub fn code(self) -> &'static str {
        match self {
            Self::Plaintext => "ENCRYPTION_REQUIRED",
            Self::OtherKey => "ENCRYPTION_KEY_REPLACED",
            Self::Off => "ENCRYPTION_OFF",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Plaintext => "This account is encrypted. Unlock it to save changes.",
            Self::OtherKey => "The encryption key was replaced. Unlock the account again.",
            Self::Off => "Encryption is turned off for this account.",
        })
    }
}

/// Whether an application's server may store a record of the account whose
/// [`crate::VaultService::status`] is `status`: `kid` is the key id of its envelope, `None` for
/// plaintext. An encrypted account takes only its current key, any other only plaintext.
pub fn admit(status: Option<&VaultStatus>, kid: Option<&str>) -> Result<(), Refusal> {
    match (status, kid) {
        (Some(_), None) => Err(Refusal::Plaintext),
        (Some(status), Some(kid)) if status.kid.as_str() != kid => Err(Refusal::OtherKey),
        (None, Some(_)) => Err(Refusal::Off),
        (Some(_), Some(_)) | (None, None) => Ok(()),
    }
}

/// The current key of a vault, for application servers that refuse plaintext while a vault
/// exists and records encrypted under any other key.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct VaultStatus {
    pub kid: Kid,
    pub epoch: i64,
}

impl VaultStatus {
    pub fn new(kid: Kid, epoch: i64) -> Self {
        Self { kid, epoch }
    }
}
