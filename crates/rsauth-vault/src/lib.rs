//! RSAuth end-to-end encryption vault, client side (ADR-007).
//!
//! A client makes the data key ([`Keys::generate`]), wraps it into one slot per secret (a
//! passphrase through Argon2id, a recovery key, a security key's PRF output, the OPAQUE export
//! key of the sign-in password), seals the header, and sends only opaque values to the server
//! ([`Keys::create`]). Any one slot unlocks it again
//! ([`unlock`]), which also checks the seal, so a server that changes, drops, or rolls back
//! slots is noticed. Changes carry the proof of key possession ([`Keys::change`],
//! [`Keys::rotate`]).
//!
//! Every account has a vault, made at the first sign-in without a question. By default it has a
//! server slot: the server holds the data key too, a new device gets it from there ([`DeviceKey`]),
//! and nothing asks or warns. [`Keys::enable_end_to_end`] takes that access away, and from then on
//! every check applies on each device that saw it ([`Memory`], ADR-029).
//!
//! Applications encrypt their records with
//! [`Keys::seal_value`] and their files with [`Keys::file_sealer`] under labels of their own, and
//! ask [`standing`] on every read of the vault whether they may send anything (ADR-023). To share
//! records, accounts have an [`Identity`] and share a collection under its own key through [`KeyRing`] (ADR-024).
//! [`prf`] builds the WebAuthn options of security key slots and reads their PRF output from the
//! browser's credential (ADR-012). [`password`]
//! derives the key of a password slot from OPAQUE's export key (ADR-016).
//!
//! Every primitive comes from RustCrypto (`chacha20poly1305`, `argon2`, `hkdf`, `hmac`,
//! `sha2`, `x-wing`) or `ed25519-dalek`; this crate fixes formats and associated data. It does no
//! IO: the caller passes randomness in ([`Random`]). It builds for `wasm32-unknown-unknown`.

pub mod encoding;
pub mod error;
pub mod file;
pub mod frame;
pub mod group;
pub mod group_slots;
pub mod identity;
pub mod kdf;
pub mod key;
pub mod keys;
pub mod memory;
pub mod password;
pub mod prf;
pub mod record;
pub mod recovery;
pub mod retired;
pub mod ring;
pub mod server;
pub mod slot;
pub mod transfer;
pub mod trust;

#[cfg(test)]
mod access_tests;
#[cfg(test)]
mod ring_tests;
#[cfg(test)]
mod sharing_tests;
#[cfg(test)]
mod tests;

pub use crate::error::VaultError;
pub use crate::file::{
    FILE_CHUNK_BYTES, FILE_HEADER_BYTES, FileOpener, FileSealer, SEALED_CHUNK_BYTES, sealed_size,
};
pub use crate::group::{
    Caller, GROUP_SCHEME, Grant, GroupHeader, GroupRest, GroupState, MAX_CHANGES, MAX_LISTED,
    MAX_MEMBERS, Member, Parent, PastKey, Person, SignedHeader,
};
pub use crate::group_slots::{OwnKey, OwnSlot, open_parent_slot, seal_parent_slot};
pub use crate::identity::{
    BOX_ALGORITHM, Identity, PublicKey, SHARING_SCHEME, SaveSharing, Sharing,
};
pub use crate::kdf::KdfParams;
pub use crate::key::{DataKey, Kid};
pub use crate::keys::{
    Change, Changes, Closing, Current, Header, Keys, MAX_SLOTS, NewVault, RECORD_ALGORITHM,
    Rotation, State, VAULT_SCHEME, unlock,
};
pub use crate::memory::{Access, Memory, Standing, standing};
pub use crate::record::{Envelope, RECORD_PADDING};
pub use crate::recovery::RecoveryKey;
pub use crate::retired::RetiredKey;
pub use crate::ring::{
    Changed, GroupEdit, GroupPage, HeldGroup, KeyRing, Operation, People, Plan, Planned,
    RecordCheckpoint, RecordCheckpointApproval, RecordRepair, RecordSnapshot, ReplacedKey,
    ResealedSlot, Round, SealedTrust, SharingChanges, SnapshotRecord, SnapshotScope,
};
pub use crate::server::{DeviceKey, Repair, ServerKey, hand_over};
pub use crate::slot::{SCHEME, Secret, Slot, SlotKind, check_rp_id, new_id, new_prf_salt};
pub use crate::transfer::{
    TransferContext, TransferRequest, VaultTransfer, approve_transfer, transfer_request_id,
};
pub use crate::trust::{Familiarity, KeyChange, Notice, Trust};

/// A source of cryptographically secure random bytes: the operating system ([`OsRandom`], feature
/// `os`) or `crypto.getRandomValues` in applications, a fixed stream only in tests. Nonces come
/// from it, so a source that repeats itself reuses nonces and breaks every key it touches.
pub trait Random {
    fn fill(&mut self, bytes: &mut [u8]);
}

/// The operating system's generator (`getrandom`). Panics only on a platform without one,
/// where no key could be made safely anyway.
#[cfg(feature = "os")]
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

#[cfg(feature = "os")]
impl Random for OsRandom {
    fn fill(&mut self, bytes: &mut [u8]) {
        if let Err(error) = getrandom::fill(bytes) {
            panic!("the platform has no secure random generator: {error}");
        }
    }
}

/// Closures for applications with their own generator, such as `crypto.getRandomValues`
/// behind WebAssembly bindings. Never a fixed or seeded stream outside tests.
impl<F: FnMut(&mut [u8])> Random for F {
    fn fill(&mut self, bytes: &mut [u8]) {
        self(bytes);
    }
}

/// `N` random bytes.
pub(crate) fn random<const N: usize>(source: &mut dyn Random) -> [u8; N] {
    let mut bytes = [0u8; N];
    source.fill(&mut bytes);
    bytes
}
