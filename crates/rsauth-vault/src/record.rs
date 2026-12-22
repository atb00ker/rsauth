//! Encrypted records (ADR-023): the [`Envelope`] an application stores in place of a record's
//! JSON. The label, kind, and id are authenticated, so an envelope never opens as another record.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::keys::Keys;

/// JSON is padded with spaces to a multiple of this many bytes, so a ciphertext's size says
/// little about its record.
pub const RECORD_PADDING: usize = 256;

/// An encrypted record. The server reads only `kid`: whether it is the account's current key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// The key id of the data key that sealed the record.
    pub kid: String,
    /// What [`Keys::seal_record`] returns, base64url.
    pub sealed: String,
}

impl Keys {
    /// Encrypts a record's JSON text. `label` names the application's format, for example
    /// `my-app/record/v1`.
    pub fn seal_json(
        &self,
        source: &mut dyn Random,
        label: &str,
        kind: &str,
        id: &str,
        json: &str,
    ) -> Result<Envelope, VaultError> {
        let size = json.len().div_ceil(RECORD_PADDING).max(1) * RECORD_PADDING;
        // Allocated once at its full size, so no copy of the plaintext is left behind unwiped.
        let mut padded = Zeroizing::new(Vec::with_capacity(size));
        padded.extend_from_slice(json.as_bytes());
        padded.resize(size, b' ');
        let sealed = self.seal_record(source, label, kind, id, &padded)?;
        Ok(Envelope {
            kid: self.kid().to_string(),
            sealed: encode(&sealed),
        })
    }

    /// The JSON text of an envelope made with the same label, kind, and id. An envelope of
    /// another key is [`VaultError::OtherKey`]: open it with a retired key, or skip it.
    pub fn open_json(
        &self,
        label: &str,
        kind: &str,
        id: &str,
        envelope: &Envelope,
    ) -> Result<Zeroizing<String>, VaultError> {
        if envelope.kid != self.kid().to_string() {
            return Err(VaultError::OtherKey);
        }
        let sealed = decode(&envelope.sealed, "sealed")?;
        let json = self.open_record(label, kind, id, &sealed)?;
        let text = std::str::from_utf8(&json).map_err(|_| VaultError::Damaged)?;
        Ok(Zeroizing::new(text.trim_end_matches(' ').to_owned()))
    }

    /// [`Keys::seal_json`] of a value.
    pub fn seal_value<T: Serialize>(
        &self,
        source: &mut dyn Random,
        label: &str,
        kind: &str,
        id: &str,
        value: &T,
    ) -> Result<Envelope, VaultError> {
        let json = serde_json::to_string(value)
            .map(Zeroizing::new)
            .map_err(|error| VaultError::invalid(format!("record: {error}")))?;
        self.seal_json(source, label, kind, id, &json)
    }

    /// [`Keys::open_json`] as a value. JSON that does not fit `T` is [`VaultError::Damaged`].
    pub fn open_value<T: DeserializeOwned>(
        &self,
        label: &str,
        kind: &str,
        id: &str,
        envelope: &Envelope,
    ) -> Result<T, VaultError> {
        let json = self.open_json(label, kind, id, envelope)?;
        serde_json::from_str(&json).map_err(|_| VaultError::Damaged)
    }
}
