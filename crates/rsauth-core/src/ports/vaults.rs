//! `VaultRepository`: the storage of end-to-end encryption vaults, and `Digest`, the hash the
//! proof of key possession is checked with. `VaultService` uses them; the password services only
//! ask whether an account's content still opens after a reset.

mod transfer;

pub use crate::ports::vaults::transfer::{
    HeldSession, StoredTransfer, TRANSFER_ATTEMPTS, TRANSFER_POLL, TransferVault,
    VaultTransferOffer, VaultTransferOfferInput, VaultTransferOp, VaultTransferReply,
    VaultTransferSession,
};
pub(crate) use crate::ports::vaults::transfer::{VAULT_TRANSFER, transfer_id};

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{
    OwnSlot, RetiredKey, ServerCopy, SharingKey, StartedOver, Vault, VaultStatus,
};
use crate::error::AuthResult;
use crate::values::{GroupId, Kid, SlotId, UserId};
use crate::vault_keys::AccountKey;

/// What a rotation of the data key replaces, stored with the new vault.
#[derive(Clone, Copy, Debug)]
pub struct Replaced<'a> {
    /// The key that the rotation replaces.
    pub retired: &'a RetiredKey,
    /// The account's sharing key sealed under the new key.
    pub sharing: &'a SharingKey,
    /// The full set of private group slots sealed under the new key.
    pub own: &'a [(GroupId, OwnSlot)],
}

/// What [`VaultRepository::retired_summary`] found.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetiredSummary {
    /// The highest epoch among the retired keys, 0 without one.
    pub last_epoch: i64,
    /// Whether the key asked for is one of them.
    pub used: bool,
}

/// Storage for vaults (`auth.vaults`), their slots (`auth.vault_slots`), the server's copies of
/// their keys (`auth.vault_server_keys`), and the keys they no longer use
/// (`auth.vault_retired_keys`). Writes are guarded
/// by the epoch: the service decides the new state, and the repository stores it only when
/// nothing changed in between.
#[async_trait]
pub trait VaultRepository: Send + Sync {
    /// Relays one operation of a vault transfer in one transaction: lock the caller's vault
    /// ([`TransferVault`]), the transfer ([`StoredTransfer`]) and the sessions it names
    /// ([`HeldSession`]), apply the rules of [`VaultTransferSession`] and [`StoredTransfer`], and
    /// save the changed transfer. An account has one transfer: `Begin` replaces the stored one
    /// when [`StoredTransfer::check_replace`] allows it, and answers `VaultConflict` when its id
    /// is taken by another account.
    async fn relay_transfer(
        &self,
        session: VaultTransferSession<'_>,
        operation: VaultTransferOp<'_>,
    ) -> AuthResult<VaultTransferReply>;

    /// The user's vault with its slots, sorted by id.
    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>>;

    /// The user's key id and epoch, without the slots.
    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>>;

    /// Stores a new vault with its slots, the account's sharing key, and the server's copy of the
    /// data key (with a server slot) in one transaction; `false` (and nothing stored) when the
    /// user already has a vault.
    async fn insert(
        &self,
        vault: &Vault,
        sharing: &SharingKey,
        server_key: Option<&[u8]>,
    ) -> AuthResult<bool>;

    /// Replaces the stored header (key id, epoch, verifier, seal, `updated_at`) and the whole
    /// slot set with `vault`'s in one transaction, only while the stored vault is the one
    /// created at `vault.created_at` and its epoch is `epoch`; `false` (and nothing changed)
    /// otherwise, also when the vault is gone. For a rotation, `replaced` is stored in the same
    /// transaction: the retired key, the sharing key at its next revision (`false` otherwise), and
    /// every private group's slot. Return [`crate::AuthError::SharingConflict`] if the rotation's
    /// group, key, or parent IDs differ from the current set. `server_key` becomes the server's copy of
    /// the data key; `None` keeps the stored one while `vault` has a server slot, and deletes it
    /// otherwise. The creation time tells a vault that was deleted and created again from the one
    /// the change read.
    async fn save(
        &self,
        vault: &Vault,
        epoch: i64,
        replaced: Option<Replaced<'_>>,
        server_key: Option<&[u8]>,
    ) -> AuthResult<bool>;

    /// The server's copy of the user's data key with the key id and verifier of the vault it
    /// belongs to, read from one snapshot; `None` without a vault or without a server slot.
    async fn server_copy(&self, user: UserId) -> AuthResult<Option<ServerCopy>>;

    /// Stores the server's copy of the data key again; `false` (and nothing changed) unless the
    /// user's vault has the key `kid` and a server slot.
    async fn restore_server_copy(&self, user: UserId, kid: &Kid, sealed: &[u8])
    -> AuthResult<bool>;

    /// Deletes the vault of `retired`'s user with everything that belongs to it (its slots, the
    /// server's copy of the key, the sharing key, and the user's place in groups), and the groups
    /// that have no other member, while the vault is the one created at `created_at` and its epoch
    /// is `retired`'s, and stores `retired` in the same transaction; `false` (and nothing changed)
    /// otherwise. Records of the application that reference the vault go with it, or refuse the
    /// deletion with `VaultInUse`, as their foreign key says.
    async fn delete(&self, retired: &RetiredKey, created_at: Timestamp) -> AuthResult<bool>;

    /// The accounts that started over at `since` or later, oldest first.
    /// The accounts that started over, ordered by `(at, user_id)` and at most
    /// [`STARTED_OVER_PAGE`](crate::STARTED_OVER_PAGE): from `since` on, or after `(since, after)`.
    async fn started_over(
        &self,
        since: Timestamp,
        after: Option<UserId>,
    ) -> AuthResult<Vec<StartedOver>>;

    /// The retired keys after epoch `after`, oldest first, at most
    /// [`RETIRED_KEYS_PAGE`](crate::RETIRED_KEYS_PAGE).
    async fn retired_after(&self, user: UserId, after: i64) -> AuthResult<Vec<RetiredKey>>;

    /// What a new vault or key needs to know of the retired keys: the highest epoch among them,
    /// and whether `kid` is one of them.
    async fn retired_summary(&self, user: UserId, kid: Option<&Kid>) -> AuthResult<RetiredSummary>;

    /// Sets a slot's `last_used_at` (the epoch stays); `false` when the slot does not exist.
    async fn touch(&self, user: UserId, slot: SlotId, at: Timestamp) -> AuthResult<bool>;
}

/// Implemented by `rsauth-crypto` with SHA-256. The core compares the result with the stored
/// verifier in constant time.
pub trait Digest: Send + Sync {
    /// The SHA-256 of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

/// Hybrid public key encryption of data keys on their way between a device and the server
/// (ADR-029), and what identifies a data key. Implemented by `rsauth-crypto` with the client
/// library of the vault, so the format exists once.
pub trait KeyBoxes: Send + Sync {
    /// The public key of the server's key pair made from `seed`, base64url.
    fn public_key(&self, seed: &[u8; 32]) -> String;

    /// The data key that a device of `account` sealed to that key pair; `None` when it does not
    /// open for this account and key id.
    fn receive(
        &self,
        seed: &[u8; 32],
        account: UserId,
        kid: &Kid,
        sealed: &str,
    ) -> Option<AccountKey>;

    /// `key` sealed to `device`, the public key a device of `account` made for one request;
    /// `None` when that is not a key.
    fn hand_over(&self, device: &str, account: UserId, key: &AccountKey) -> Option<String>;

    /// The verifier that a vault under `key` has, base64url.
    fn verifier(&self, key: &AccountKey) -> String;
}
