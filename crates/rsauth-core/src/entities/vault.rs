//! The end-to-end encryption vault of an account (ADR-007): its header and key slots. Every
//! value is opaque to the server; only clients that hold the data key can check the seal.

use jiff::Timestamp;

use crate::values::{
    CredentialId, KdfParams, Kid, Label, PrfSalt, RetiredWrap, RpId, Salt, Seal, SlotId, SlotKind,
    UserId, VaultScheme, Verifier, Wrap,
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
    pub scheme: VaultScheme,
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
    /// page; the wrap failing to open is the proof). On a server slot, whether the server cannot
    /// open its copy any more: a device gives it another one. Always `false` for other kinds.
    pub stale: bool,
    /// `None` for a server slot, whose copy of the key is not part of the header.
    pub wrap: Option<Wrap>,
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
        scheme: VaultScheme,
        label: Label,
        wrap: Option<Wrap>,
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

    /// Whether the server holds a copy of the data key (ADR-029).
    pub fn server_can_open(&self) -> bool {
        self.slots.iter().any(|slot| slot.kind == SlotKind::Server)
    }

    /// What an application server needs to know which key is current.
    pub fn status(&self) -> VaultStatus {
        VaultStatus {
            kid: self.kid.clone(),
            epoch: self.epoch,
        }
    }
}

/// A data key that is no longer in use (ADR-023).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RetiredKey {
    pub user_id: UserId,
    pub kid: Kid,
    /// The epoch of the vault's last header under this key.
    pub epoch: i64,
    /// The key that replaced it; `None` when the person started over, which nobody can prove.
    pub next: Option<Successor>,
    pub retired_at: Timestamp,
}

/// What a client leaves when it replaces a data key. Clients check `seal` with the replaced key,
/// and open records it still protects through `wrap`; the server can do neither.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Successor {
    pub kid: Kid,
    /// Made with the replaced key.
    pub seal: Seal,
    /// The replaced key wrapped under the new one.
    pub wrap: RetiredWrap,
}

impl RetiredKey {
    /// The key of `vault`, retired at `at` in favor of `next`.
    pub fn new(vault: &Vault, next: Option<Successor>, at: Timestamp) -> Self {
        Self::stored(vault.user_id, vault.kid.clone(), vault.epoch, next, at)
    }

    /// A stored retired key.
    pub fn stored(
        user_id: UserId,
        kid: Kid,
        epoch: i64,
        next: Option<Successor>,
        retired_at: Timestamp,
    ) -> Self {
        Self {
            user_id,
            kid,
            epoch,
            next,
            retired_at,
        }
    }
}

/// The retired keys in one answer of `VaultService::retired`.
pub const RETIRED_KEYS_PAGE: u32 = 100;
/// The accounts in one answer of `VaultService::started_over`.
pub const STARTED_OVER_PAGE: u32 = 500;

/// An account that started over (`VaultService::started_over`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct StartedOver {
    pub user_id: UserId,
    pub at: Timestamp,
}

impl StartedOver {
    pub fn new(user_id: UserId, at: Timestamp) -> Self {
        Self { user_id, at }
    }
}

/// The server's copy of a data key as it is stored, with what it has to match (ADR-029).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ServerCopy {
    pub kid: Kid,
    pub verifier: Verifier,
    /// From `VaultKeys::deposit`; `None` when the account has a server slot and the copy is lost.
    pub sealed: Option<Vec<u8>>,
}

impl ServerCopy {
    pub fn new(kid: Kid, verifier: Verifier, sealed: Option<Vec<u8>>) -> Self {
        Self {
            kid,
            verifier,
            sealed,
        }
    }
}

/// Why an application's server refuses a record ([`admit`]). Answer it as a conflict: the client
/// reads the vault and the retired keys again, then sends the record as they require.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Refusal {
    /// The record is not encrypted. No account stores readable records.
    Plaintext,
    /// The record is encrypted under another key than the account's current one.
    OtherKey,
    /// The account has no vault yet, or not any more. The client makes one first.
    NoVault,
}

impl Refusal {
    /// A stable code for the application's error body.
    pub fn code(self) -> &'static str {
        match self {
            Self::Plaintext => "ENCRYPTION_REQUIRED",
            Self::OtherKey => "ENCRYPTION_KEY_REPLACED",
            Self::NoVault => "ENCRYPTION_NOT_SET_UP",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Plaintext => "Changes have to be encrypted. Reload the app and try again.",
            Self::OtherKey => "The encryption key was replaced. Reload the account and try again.",
            Self::NoVault => {
                "Encryption is not set up for this account yet. Reload the app and try again."
            }
        })
    }
}

/// Whether an application's server may store a record of the account whose
/// [`crate::VaultService::status`] is `status`: `kid` is the key id of its envelope, `None` for
/// plaintext. Every account is encrypted, so a readable record is always refused, and one under
/// another key than the current one too.
pub fn admit(status: Option<&VaultStatus>, kid: Option<&str>) -> Result<(), Refusal> {
    match (status, kid) {
        (_, None) => Err(Refusal::Plaintext),
        (None, Some(_)) => Err(Refusal::NoVault),
        (Some(status), Some(kid)) if status.kid.as_str() != kid => Err(Refusal::OtherKey),
        (Some(_), Some(_)) => Ok(()),
    }
}

/// The current key of a vault, for application servers that refuse records encrypted under any
/// other key.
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
