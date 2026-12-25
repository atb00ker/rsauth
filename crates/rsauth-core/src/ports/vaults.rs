//! `VaultRepository`: the storage of end-to-end encryption vaults, and `Digest`, the hash the
//! proof of key possession is checked with. Only `VaultService` uses them, and only while the
//! vault is on (`AUTH_VAULT`).

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{RetiredKey, SharingKey, Vault, VaultStatus};
use crate::error::AuthResult;
use crate::values::{SlotId, UserId};

/// What a rotation of the data key replaces, stored with the new vault.
#[derive(Clone, Copy, Debug)]
pub struct Replaced<'a> {
    /// The key that the rotation replaces.
    pub retired: &'a RetiredKey,
    /// The account's sharing key sealed under the new key, `None` when it has none.
    pub sharing: Option<&'a SharingKey>,
}

/// Storage for vaults (`auth.vaults`), their slots (`auth.vault_slots`), and the keys they no
/// longer use (`auth.vault_retired_keys`). Writes are guarded
/// by the epoch: the service decides the new state, and the repository stores it only when
/// nothing changed in between.
#[async_trait]
pub trait VaultRepository: Send + Sync {
    /// The user's vault with its slots, sorted by id.
    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>>;

    /// The user's key id and epoch, without the slots.
    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>>;

    /// Stores a new vault and its slots in one transaction; `false` (and nothing stored) when
    /// the user already has one.
    async fn insert(&self, vault: &Vault) -> AuthResult<bool>;

    /// Replaces the stored header (key id, epoch, verifier, seal, `updated_at`) and the whole
    /// slot set with `vault`'s in one transaction, only while the stored vault is the one
    /// created at `vault.created_at` and its epoch is `epoch`; `false` (and nothing changed)
    /// otherwise, also when the vault is gone. For a rotation, `replaced` is stored in the same
    /// transaction: the retired key, and the sharing key in place of the stored one, which must
    /// be at the revision before it. `false` also when it is not, or when `replaced.sharing` is
    /// `None` and the account has a sharing key. The creation time tells a vault that was
    /// disabled and created again (whose epoch starts at 1 again) from the one the change read.
    async fn save(
        &self,
        vault: &Vault,
        epoch: i64,
        replaced: Option<Replaced<'_>>,
    ) -> AuthResult<bool>;

    /// Deletes the vault of `retired`'s user and its slots while it is the one created at
    /// `created_at` and its epoch is `retired`'s, and stores `retired` in the same transaction;
    /// `false` (and nothing changed) otherwise. `VaultInUse` when other records still
    /// reference the vault.
    async fn delete(&self, retired: &RetiredKey, created_at: Timestamp) -> AuthResult<bool>;

    /// Whether [`VaultRepository::delete`] would find the user's vault free: `VaultInUse` when
    /// other records still reference it. Changes nothing.
    async fn check_delete(&self, user: UserId) -> AuthResult<()>;

    /// The keys the user's vaults no longer use, by epoch, oldest first. A new vault starts
    /// above the last one's epoch.
    async fn retired(&self, user: UserId) -> AuthResult<Vec<RetiredKey>>;

    /// Sets a slot's `last_used_at` (the epoch stays); `false` when the slot does not exist.
    async fn touch(&self, user: UserId, slot: SlotId, at: Timestamp) -> AuthResult<bool>;
}

/// Implemented by `rsauth-crypto` with SHA-256. The core compares the result with the stored
/// verifier in constant time.
pub trait Digest: Send + Sync {
    /// The SHA-256 of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}
