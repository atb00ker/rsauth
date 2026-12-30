//! `VaultKeys`: the server's copies of data keys (`auth.vault_server_keys`, ADR-029), for accounts
//! that the server can open.
//!
//! A device seals the data key to a key pair that the server derives from its secret
//! ([`EncryptionConfig`]). The server opens it, checks that it is the vault's key, and stores it
//! under the [`Sealer`]. So a key is never in the clear in a request or in the database, and a
//! server with another secret opens none of them.

use std::fmt;
use std::sync::Arc;

use crate::config::EncryptionConfig;
use crate::entities::ServerCopy;
use crate::error::{AuthError, AuthResult};
use crate::ports::{KeyBoxes, MfaCrypto};
use crate::sealer::{Place, SealedField, Sealer};
use crate::values::{Kid, UserId, Verifier, same};

/// What the seed of the server's key pair is derived for.
const SEED: &[u8] = b"rsauth/vault/server/seed/v1";

/// An account's data key while the server uses it. Its bytes are overwritten when it is dropped;
/// `Debug` hides them.
pub struct AccountKey {
    kid: Kid,
    bytes: [u8; 32],
}

impl AccountKey {
    pub fn new(kid: Kid, bytes: [u8; 32]) -> Self {
        Self { kid, bytes }
    }

    pub fn kid(&self) -> &Kid {
        &self.kid
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl Drop for AccountKey {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

impl fmt::Debug for AccountKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// Overwrites `bytes`. `black_box` keeps the compiler from leaving the writes out.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Receives, stores, and opens the server's copies of data keys.
#[derive(Clone)]
pub struct VaultKeys {
    sealer: Sealer,
    boxes: Arc<dyn KeyBoxes>,
    /// Of the current server key, then of the previous one.
    seeds: Vec<[u8; 32]>,
    public: String,
}

impl VaultKeys {
    /// The column of the copies. The row and the account are the account's id.
    pub const FIELD: SealedField =
        SealedField::new("vault-keys", "auth.vault_server_keys", "sealed");

    pub fn new(
        crypto: Arc<dyn MfaCrypto>,
        boxes: Arc<dyn KeyBoxes>,
        config: &EncryptionConfig,
    ) -> Self {
        let sealer = Sealer::own(crypto, config);
        let seeds = sealer.derive(SEED);
        let public = seeds
            .first()
            .map(|seed| boxes.public_key(seed))
            .unwrap_or_default();
        Self {
            sealer,
            boxes,
            seeds,
            public,
        }
    }

    /// What devices seal a data key to, base64url. It changes with the server's secret.
    pub(crate) fn public(&self) -> &str {
        &self.public
    }

    /// The copy to store of the data key that a device of `user` sealed in `deposit`, once it is
    /// the key of the vault with `kid` and `verifier`; `Validation` on `serverKey` otherwise. A
    /// device that read the public key before the secret was replaced is accepted.
    pub(crate) fn deposit(
        &self,
        user: UserId,
        kid: &Kid,
        verifier: &Verifier,
        deposit: &str,
    ) -> AuthResult<Vec<u8>> {
        let mut keys = self.seeds.iter();
        let key = keys.find_map(|seed| self.boxes.receive(seed, user, kid, deposit));
        let key = key.filter(|key| self.belongs(key, verifier));
        let key = key.ok_or_else(|| {
            AuthError::validation(
                "serverKey",
                "Must be the vault's key, sealed to the server's current key.",
            )
        })?;
        Ok(self.sealer.seal(&place(user), key.bytes()))
    }

    /// Whether the server can open `copy` of `user`'s data key. A copy that does not open is
    /// logged as `rsauth.vault.server-copy.unreadable` with the account id, so an operator sees a
    /// wrong or lost `AUTH_ENCRYPTION_KEY`.
    pub(crate) fn opens(&self, user: UserId, copy: &ServerCopy) -> bool {
        match self.open(user, copy) {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(user_id = %user, code = error.code(), "rsauth.vault.server-copy.unreadable");
                false
            }
        }
    }

    /// The data key in `copy`, which belongs to `user`. `ServerKeyLost` when the copy is gone, was
    /// sealed under a secret that this server does not have, or is not the key of the vault.
    pub(crate) fn open(&self, user: UserId, copy: &ServerCopy) -> AuthResult<AccountKey> {
        let sealed = copy.sealed.as_deref().ok_or(AuthError::ServerKeyLost)?;
        let mut plain = self
            .sealer
            .open(&place(user), sealed)
            .map_err(|_| AuthError::ServerKeyLost)?;
        let bytes = plain.as_slice().try_into();
        let key = bytes.map(|bytes| AccountKey::new(copy.kid.clone(), bytes));
        wipe(&mut plain);
        let key = key.map_err(|_| AuthError::ServerKeyLost)?;
        if self.belongs(&key, &copy.verifier) {
            Ok(key)
        } else {
            tracing::error!(user_id = %user, "rsauth.vault.server-key-mismatch");
            Err(AuthError::ServerKeyLost)
        }
    }

    /// `key` sealed to `device`, for the device that asked; `Validation` when that is not a key.
    pub(crate) fn hand_over(
        &self,
        user: UserId,
        key: &AccountKey,
        device: &str,
    ) -> AuthResult<String> {
        self.boxes
            .hand_over(device, user, key)
            .ok_or_else(|| AuthError::validation("deviceKey", "Must be an X-Wing public key."))
    }

    fn belongs(&self, key: &AccountKey, verifier: &Verifier) -> bool {
        let expected = self.boxes.verifier(key);
        same(expected.as_bytes(), verifier.as_str().as_bytes())
    }
}

impl fmt::Debug for VaultKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VaultKeys(..)")
    }
}

fn place(user: UserId) -> Place {
    VaultKeys::FIELD.at(user, user)
}
