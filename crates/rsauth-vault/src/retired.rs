//! Retired data keys (ADR-023): the record a client leaves when it replaces the key.
//!
//! The record proves to every device that holds the old key that a holder of that key retired it,
//! so a server can neither hide a vault nor put one of its own in its place. It also holds the old
//! key wrapped under the new one, so records that were not encrypted again yet still open.
//!
//! A key that ended because the person started over ([`RetiredKey::started_over`]) has only the
//! server's word for it.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::frame::{frame, optional};
use crate::key::{DataKey, KEY_BYTES, Kid, hkdf};
use crate::keys::Keys;

const RETIRED: &str = "rsauth/vault/retired/v1";
const WRAP: &str = "rsauth/vault/retired-key/v1";

/// A retired key as `GET /auth/vault/retired` lists it; the time is ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetiredKey {
    /// The key id that was retired.
    pub kid: String,
    /// The epoch of the last header under that key.
    pub epoch: i64,
    /// The key id that replaced it; absent when the person started over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_kid: Option<String>,
    /// Made with the retired key over the fields above; present with `next_kid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
    /// The retired key wrapped under the key that replaced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
}

impl RetiredKey {
    /// Whether the server says that the person started over with a new vault. Nobody can prove it.
    pub fn started_over(&self) -> bool {
        self.next_kid.is_none() && self.seal.is_none()
    }
}

impl Keys {
    fn retirement(&self, epoch: i64, next: &Kid) -> [u8; KEY_BYTES] {
        let next = optional(Some(next.bytes()));
        let input = frame(RETIRED, &[self.kid().bytes(), &epoch.to_be_bytes(), &next]);
        let key = hkdf(self.key().bytes(), None, RETIRED);
        // HMAC takes a key of any length, so this never fails.
        Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map(|mac| mac.chain_update(&input).finalize().into_bytes().into())
            .unwrap_or_default()
    }

    /// The seal that retires this key at `epoch`, replaced by `next`.
    pub(crate) fn retire(&self, epoch: i64, next: &Kid) -> String {
        encode(&self.retirement(epoch, next))
    }

    /// `old` wrapped under this key, which replaced it.
    pub(crate) fn wrap_past(
        &self,
        source: &mut dyn Random,
        old: &Self,
    ) -> Result<String, VaultError> {
        let fields: [&[u8]; 2] = [self.kid().bytes(), old.kid().bytes()];
        self.encrypt(source, WRAP, &fields, old.key().bytes())
            .map(|wrap| encode(&wrap))
    }

    /// Checks that a holder of this key made `retired` ([`VaultError::Unproven`] otherwise).
    pub fn check_retired(&self, retired: &RetiredKey) -> Result<(), VaultError> {
        let (Some(next), Some(seal)) = (&retired.next_kid, &retired.seal) else {
            return Err(VaultError::Unproven);
        };
        let next = Kid::parse(next).map_err(|_| VaultError::Unproven)?;
        let given = decode(seal, "seal").map_err(|_| VaultError::Unproven)?;
        let expected = self.retirement(retired.epoch, &next);
        if retired.kid == self.kid().to_string() && bool::from(expected.ct_eq(given.as_slice())) {
            Ok(())
        } else {
            Err(VaultError::Unproven)
        }
    }

    /// The key that this one replaced, from its wrap. To read records from before several
    /// rotations, repeat it with each key it returns.
    pub fn open_retired(&self, retired: &RetiredKey) -> Result<Self, VaultError> {
        if retired.next_kid.as_deref() != Some(self.kid().to_string().as_str()) {
            return Err(VaultError::OtherKey);
        }
        let old = Kid::parse(&retired.kid)?;
        let keys = self.unwrap_past(&old, retired.wrap.as_deref().unwrap_or_default())?;
        keys.check_retired(retired)?;
        Ok(keys)
    }

    /// The key `old` from what [`Keys::wrap_past`] made.
    pub(crate) fn unwrap_past(&self, old: &Kid, wrap: &str) -> Result<Self, VaultError> {
        let wrap = decode(wrap, "wrap")?;
        let key = self.decrypt(WRAP, &[self.kid().bytes(), old.bytes()], &wrap)?;
        let key: Zeroizing<[u8; KEY_BYTES]> =
            Zeroizing::new(key.as_slice().try_into().map_err(|_| VaultError::Damaged)?);
        Ok(Self::new(DataKey::new(*key), *old))
    }
}
