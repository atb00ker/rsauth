//! Retired data keys (ADR-023): the record a client leaves when it replaces the key or turns
//! encryption off, and [`standing`], which tells a device what to do with the vault it reads.
//!
//! The record proves to every device that holds the old key that a holder of that key retired it,
//! so a server can neither hide a vault nor put one of its own in its place. After a rotation it
//! also holds the old key wrapped under the new one, so records that were not encrypted again yet
//! still open.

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
use crate::keys::{Header, Keys};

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
    /// The key id that replaced it; absent when encryption was turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_kid: Option<String>,
    /// Made with the retired key over the fields above.
    pub seal: String,
    /// The retired key wrapped under the key that replaced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
}

/// What a device does with the account's records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Standing {
    /// Encryption is off: records are plaintext.
    Off,
    /// There is a signed end of the held key, and this device is not turning encryption off now:
    /// send nothing and ask the person whether they turned it off. Only when they confirm it,
    /// forget the key and the epoch, which makes the answer [`Standing::Off`].
    Ended,
    /// Encryption is on and this device lacks the current key: send nothing and ask the person
    /// to unlock.
    Locked,
    /// Encryption is on and the held key is current: send encrypted records only.
    Unlocked,
}

impl Keys {
    fn retirement(&self, epoch: i64, next: Option<&Kid>) -> [u8; KEY_BYTES] {
        let next = next.map(Kid::bytes).map(<[u8; _]>::as_slice);
        let input = frame(
            RETIRED,
            &[self.kid().bytes(), &epoch.to_be_bytes(), &optional(next)],
        );
        let key = hkdf(self.key().bytes(), None, RETIRED);
        // HMAC takes a key of any length, so this never fails.
        Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map(|mac| mac.chain_update(&input).finalize().into_bytes().into())
            .unwrap_or_default()
    }

    /// The seal that retires this key at `epoch`, replaced by `next` or by nothing.
    pub(crate) fn retire(&self, epoch: i64, next: Option<&Kid>) -> String {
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
        let next = retired
            .next_kid
            .as_deref()
            .map(Kid::parse)
            .transpose()
            .map_err(|_| VaultError::Unproven)?;
        let given = decode(&retired.seal, "seal").map_err(|_| VaultError::Unproven)?;
        let expected = self.retirement(retired.epoch, next.as_ref());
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

/// What the account's vault means to this device. `held` is the key it keeps, `seen` the highest
/// epoch it stored for the account (0 for none), `header` the vault (`None` for `VAULT_MISSING`),
/// and `retired` the answer of `GET /auth/vault/retired`, needed only when `held` is not the
/// header's key.
///
/// `turning_off` is `true` only while the person is turning encryption off on this device: from
/// their wish until the key and the epoch are forgotten after a real end, or until the attempt ends
/// in any other way (refused, not answered, cancelled). Never store it. A signed end cannot be
/// taken back, so the server can show one that it refused at any later time, and this device then
/// answers [`Standing::Ended`].
///
/// A device that holds a key accepts its end only with proof: [`VaultError::Unproven`] means the
/// server may hide the vault or have replaced it, so send nothing. It also stops a device that
/// cannot check the proof: one that is locked while encryption is turned off elsewhere, or that
/// was away while the key was replaced and encryption then turned off. Say that encryption seems
/// to be off and let the person confirm it; then forget the key and the epoch. Store a header's
/// epoch only once a key checked it.
pub fn standing(
    held: Option<&Keys>,
    seen: i64,
    header: Option<&Header>,
    retired: &[RetiredKey],
    turning_off: bool,
) -> Result<Standing, VaultError> {
    if header.is_some_and(|header| header.epoch < seen) {
        return Err(VaultError::Rollback);
    }
    let missing = if header.is_some() {
        Standing::Locked
    } else {
        Standing::Off
    };
    let Some(held) = held else {
        return if header.is_none() && seen > 0 {
            Err(VaultError::Unproven)
        } else {
            Ok(missing)
        };
    };
    let kid = held.kid().to_string();
    if let Some(header) = header.filter(|header| header.kid == kid) {
        return held.check(header).map(|()| Standing::Unlocked);
    }
    let end = retired
        .iter()
        .find(|retired| retired.kid == kid)
        .ok_or(VaultError::Unproven)?;
    held.check_retired(end)?;
    match header {
        Some(header) if header.epoch <= end.epoch => Err(VaultError::Rollback),
        None if end.next_kid.is_some() => Err(VaultError::Unproven),
        None if !turning_off => Ok(Standing::Ended),
        _ => Ok(missing),
    }
}
