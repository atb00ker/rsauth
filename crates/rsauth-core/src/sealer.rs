//! `Sealer`: encryption at rest for what a server has to read (ADR-028), under the server key
//! (`AUTH_ENCRYPTION_KEY`).
//!
//! ```text
//! sealed value:  version (1 byte) || key id (8 bytes) || nonce and ciphertext of the MfaCrypto port
//! lookup hash:   version (1 byte) || key id (8 bytes) || HMAC-SHA256 (32 bytes)
//! ```
//!
//! Version 1 is the port's XChaCha20-Poly1305 and HMAC-SHA256. The key id is the first 8 bytes of
//! `HMAC-SHA256(server key, "rsauth/sealed/key-id/v1")`: it names the server key, so one prefix
//! tells which values still need the previous key. Nothing else uses the server key directly:
//! every application, purpose, and account has a key derived from it. The associated data holds
//! the header and the whole [`Place`], so a value copied to another place does not open. An
//! unknown version or key id is refused, never guessed.

use std::fmt;
use std::sync::Arc;

use crate::config::EncryptionConfig;
use crate::error::{AuthError, AuthResult};
use crate::names::Names;
use crate::ports::MfaCrypto;
use crate::values::UserId;

/// The format of sealed values and lookup hashes.
const VERSION: u8 = 1;
const KEY_ID_BYTES: usize = 8;
const HEADER_BYTES: usize = 1 + KEY_ID_BYTES;

const KEY_ID_LABEL: &[u8] = b"rsauth/sealed/key-id/v1";
const KEY_LABEL: &[u8] = b"rsauth/sealed/key/v1";
const VALUE_LABEL: &[u8] = b"rsauth/sealed/value/v1";
const LOOKUP_KEY_LABEL: &[u8] = b"rsauth/lookup/key/v1";
const LOOKUP_LABEL: &[u8] = b"rsauth/lookup/value/v1";

/// A column that holds sealed values or lookup hashes: what it is for, its table, and its name.
/// The three are part of every value, so changing one makes the stored values unreadable.
///
/// ```
/// use rsauth_core::SealedField;
///
/// const TOKEN: SealedField =
///     SealedField::new("calendar-tokens", "app.calendars", "refresh_token");
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedField {
    purpose: &'static str,
    table: &'static str,
    name: &'static str,
}

impl SealedField {
    /// `purpose` picks the key. `table` (with its schema) and `name` are the column.
    pub const fn new(purpose: &'static str, table: &'static str, name: &'static str) -> Self {
        Self {
            purpose,
            table,
            name,
        }
    }

    /// The place of one value: the account it belongs to (`None` for a value of no single
    /// account) and the primary key of its row as text, as Postgres writes it with `::text`
    /// (`row(a, b)::text` for a key of several columns). Two rows must never give the same text.
    pub fn at(self, account: impl Into<Option<UserId>>, row: impl fmt::Display) -> Place {
        Place {
            field: self,
            account: account.into(),
            row: row.to_string(),
        }
    }

    pub fn table(&self) -> &'static str {
        self.table
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// Where a sealed value is stored ([`SealedField::at`]). It opens nowhere else.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Place {
    field: SealedField,
    account: Option<UserId>,
    row: String,
}

impl Place {
    fn owner(&self) -> Vec<u8> {
        optional(self.account.map(|id| id.as_uuid().into_bytes()))
    }
}

/// A server key with its id.
#[derive(Clone)]
struct ServerKey {
    bytes: [u8; 32],
    header: [u8; HEADER_BYTES],
}

/// Seals what a server stores and has to read again, and hashes what it looks up, under keys
/// derived from the server key ([`EncryptionConfig`]). New values use the current key, and the
/// previous one (`AUTH_ENCRYPTION_KEY_PREVIOUS`) still opens older ones.
///
/// This protects a copied database or backup. Whoever controls the running server, or has the
/// key, reads everything. The length of a value stays visible.
#[derive(Clone)]
pub struct Sealer {
    crypto: Arc<dyn MfaCrypto>,
    current: ServerKey,
    previous: Option<ServerKey>,
    /// `None` for RSAuth's own values, which no application's name can reach.
    application: Option<String>,
}

impl Sealer {
    /// A sealer for `application`, a fixed name of its own: applications that share a server key
    /// or a database cannot open each other's values. The name is part of every value.
    pub fn new(
        crypto: Arc<dyn MfaCrypto>,
        config: &EncryptionConfig,
        application: impl Into<String>,
    ) -> Self {
        Self {
            application: Some(application.into()),
            ..Self::own(crypto, config)
        }
    }

    /// The sealer of RSAuth's own values.
    pub(crate) fn own(crypto: Arc<dyn MfaCrypto>, config: &EncryptionConfig) -> Self {
        let server_key = |bytes: &[u8; 32]| {
            let mut header = [VERSION; HEADER_BYTES];
            header[1..].copy_from_slice(&crypto.hmac_sha256(bytes, KEY_ID_LABEL)[..KEY_ID_BYTES]);
            ServerKey {
                bytes: *bytes,
                header,
            }
        };
        let current = server_key(config.key().bytes());
        let previous = config.previous_key().map(|key| server_key(key.bytes()));
        Self {
            crypto,
            current,
            previous,
            application: None,
        }
    }

    /// The display names of RSAuth's accounts under the same server keys.
    pub fn names(&self) -> Names {
        Names::from(Self {
            application: None,
            ..self.clone()
        })
    }

    /// Seals `value` for `place` under the current key.
    pub fn seal(&self, place: &Place, value: &[u8]) -> Vec<u8> {
        let ServerKey { bytes, header } = &self.current;
        let sealed = self.crypto.seal(
            &self.value_key(bytes, place),
            value,
            &self.bound(header, place),
        );
        [header.as_slice(), &sealed].concat()
    }

    /// Opens what [`Sealer::seal`] stored at `place`, under the current or the previous key.
    /// Fails with `Internal` (logged with the column and account) for an unknown version, a key
    /// that is not configured, and a value that was changed or belongs to another place.
    pub fn open(&self, place: &Place, stored: &[u8]) -> AuthResult<Vec<u8>> {
        let Some((header, sealed)) = stored.split_at_checked(HEADER_BYTES) else {
            return Err(refused(place, "rsauth.sealed.unreadable", "too short"));
        };
        if header[0] != VERSION {
            return Err(refused(
                place,
                "rsauth.sealed.version-unknown",
                "a sealed value has an unknown format version",
            ));
        }
        let Some(key) = self.keys().find(|key| key.header == header) else {
            return Err(refused(
                place,
                "rsauth.sealed.key-unknown",
                "a value was sealed with neither AUTH_ENCRYPTION_KEY nor \
                 AUTH_ENCRYPTION_KEY_PREVIOUS",
            ));
        };
        self.crypto
            .open(
                &self.value_key(&key.bytes, place),
                sealed,
                &self.bound(header, place),
            )
            .ok_or_else(|| {
                refused(
                    place,
                    "rsauth.sealed.unreadable",
                    "a sealed value was changed or belongs to another place",
                )
            })
    }

    /// [`Sealer::open`] for text.
    pub fn open_text(&self, place: &Place, stored: &[u8]) -> AuthResult<String> {
        String::from_utf8(self.open(place, stored)?)
            .map_err(|_| refused(place, "rsauth.sealed.unreadable", "not UTF-8"))
    }

    /// The keyed hash to store for finding `value` again by exact match, under the current key.
    /// Equal values in one column have equal hashes, so whoever reads the database sees which
    /// rows share a value and how often. A hash is not bound to its row: check after the lookup
    /// that the row found is one the caller may reach. Bring the value into one form first (such as lowercase).
    pub fn hash(&self, field: SealedField, value: &[u8]) -> Vec<u8> {
        self.hash_under(&self.current, field, value)
    }

    /// The hashes to look `value` up with (`WHERE code_hash = ANY($1)`): under the current key,
    /// and under the previous one while it is set.
    pub fn hashes(&self, field: SealedField, value: &[u8]) -> Vec<Vec<u8>> {
        self.keys()
            .map(|key| self.hash_under(key, field, value))
            .collect()
    }

    /// The first bytes of every value sealed or hashed under the current key. A stored value that
    /// starts with others still needs the previous key.
    pub fn header(&self) -> &[u8] {
        &self.current.header
    }

    /// 32 bytes for `label` from the current and the previous key, in this order: secrets that the
    /// server derives instead of storing them.
    pub(crate) fn derive(&self, label: &[u8]) -> Vec<[u8; 32]> {
        let message = frame(&[label, &self.owner()]);
        self.keys()
            .map(|key| self.crypto.hmac_sha256(&key.bytes, &message))
            .collect()
    }

    fn keys(&self) -> impl Iterator<Item = &ServerKey> {
        std::iter::once(&self.current).chain(&self.previous)
    }

    fn hash_under(&self, key: &ServerKey, field: SealedField, value: &[u8]) -> Vec<u8> {
        let lookup_key = self.crypto.hmac_sha256(
            &key.bytes,
            &frame(&[LOOKUP_KEY_LABEL, &self.owner(), field.purpose.as_bytes()]),
        );
        let hash = self.crypto.hmac_sha256(
            &lookup_key,
            &frame(&[
                LOOKUP_LABEL,
                field.table.as_bytes(),
                field.name.as_bytes(),
                value,
            ]),
        );
        [key.header.as_slice(), &hash].concat()
    }

    /// The key of the place's application, purpose, and account.
    fn value_key(&self, server_key: &[u8; 32], place: &Place) -> [u8; 32] {
        self.crypto.hmac_sha256(
            server_key,
            &frame(&[
                KEY_LABEL,
                &self.owner(),
                place.field.purpose.as_bytes(),
                &place.owner(),
            ]),
        )
    }

    /// The associated data of a value at `place`.
    fn bound(&self, header: &[u8], place: &Place) -> Vec<u8> {
        frame(&[
            VALUE_LABEL,
            header,
            &self.owner(),
            place.field.purpose.as_bytes(),
            &place.owner(),
            place.field.table.as_bytes(),
            place.field.name.as_bytes(),
            place.row.as_bytes(),
        ])
    }

    fn owner(&self) -> Vec<u8> {
        optional(self.application.as_deref())
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sealer")
            .field("application", &self.application)
            .finish_non_exhaustive()
    }
}

/// Each part as a 4-byte big-endian length and its bytes, so no two lists encode alike.
fn frame(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|part| 4 + part.len()).sum());
    for part in parts {
        let length = u32::try_from(part.len()).expect("a part is shorter than 4 GiB");
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Empty when absent, `0x01` and the bytes when present.
fn optional(value: Option<impl AsRef<[u8]>>) -> Vec<u8> {
    value.map_or_else(Vec::new, |bytes| [&[1], bytes.as_ref()].concat())
}

fn refused(place: &Place, key: &'static str, detail: &'static str) -> AuthError {
    tracing::error!(
        table = place.field.table,
        field = place.field.name,
        user_id = place.account.map(tracing::field::display),
        "{key}"
    );
    AuthError::internal(key, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeTokens;

    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const OTHER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    const TOKEN: SealedField = SealedField::new("tokens", "app.calendars", "token");

    fn config(key: &str) -> EncryptionConfig {
        EncryptionConfig::new(key).expect("valid")
    }

    fn sealer(config: &EncryptionConfig, application: &str) -> Sealer {
        Sealer::new(Arc::new(FakeTokens::default()), config, application)
    }

    fn reason(error: &AuthError) -> String {
        error.to_string()
    }

    #[test]
    fn opens_only_at_its_place() {
        let sealer = sealer(&config(KEY), "my-app");
        let user = UserId::generate();
        let place = TOKEN.at(user, 7);
        let stored = sealer.seal(&place, b"secret");
        assert!(stored.starts_with(sealer.header()));
        assert_eq!(sealer.open(&place, &stored).expect("opens"), b"secret");
        assert_eq!(sealer.open_text(&place, &stored).expect("text"), "secret");

        let moved = [
            TOKEN.at(user, 8),
            TOKEN.at(UserId::generate(), 7),
            TOKEN.at(None, 7),
            SealedField::new("other", "app.calendars", "token").at(user, 7),
            SealedField::new("tokens", "app.contacts", "token").at(user, 7),
            SealedField::new("tokens", "app.calendars", "secret").at(user, 7),
            // The same characters, split elsewhere.
            SealedField::new("tokens", "app.calendar", "stoken").at(user, 7),
        ];
        for place in moved {
            let error = sealer.open(&place, &stored).expect_err("refused");
            assert!(
                reason(&error).contains("rsauth.sealed.unreadable"),
                "{place:?}: {error}"
            );
        }
    }

    #[test]
    fn applications_and_rsauth_itself_are_apart() {
        let config = config(KEY);
        let place = TOKEN.at(None, 1);
        let ours = sealer(&config, "my-app");
        let stored = ours.seal(&place, b"secret");
        for other in [
            sealer(&config, "other-app"),
            sealer(&config, ""),
            Sealer::own(Arc::new(FakeTokens::default()), &config),
        ] {
            assert!(other.open(&place, &stored).is_err(), "{other:?}");
            assert_ne!(other.hash(TOKEN, b"code"), ours.hash(TOKEN, b"code"));
        }
    }

    #[test]
    fn keys_differ_by_application_purpose_and_account_and_from_the_server_key() {
        let config = config(KEY);
        let root = config.key().bytes();
        let ours = sealer(&config, "my-app");
        let user = UserId::generate();
        let keys = [
            *root,
            ours.value_key(root, &TOKEN.at(user, 1)),
            ours.value_key(root, &TOKEN.at(None, 1)),
            ours.value_key(root, &TOKEN.at(UserId::generate(), 1)),
            ours.value_key(root, &SealedField::new("other", "t", "f").at(user, 1)),
            sealer(&config, "other-app").value_key(root, &TOKEN.at(user, 1)),
        ];
        for (index, key) in keys.iter().enumerate() {
            assert!(!keys[..index].contains(key), "key {index} is used twice");
        }
    }

    #[test]
    fn refuses_changed_short_and_unknown_values() {
        let sealer = sealer(&config(KEY), "my-app");
        let place = TOKEN.at(None, 1);
        let stored = sealer.seal(&place, b"secret");
        let mut damaged = stored.clone();
        *damaged.last_mut().expect("not empty") ^= 1;
        let mut version = stored.clone();
        version[0] = 2;
        let mut key = stored.clone();
        key[1] ^= 1;
        for (value, expected) in [
            (&damaged[..], "rsauth.sealed.unreadable"),
            (&stored[..HEADER_BYTES], "rsauth.sealed.unreadable"),
            (&stored[..3], "rsauth.sealed.unreadable"),
            (&[], "rsauth.sealed.unreadable"),
            (&version, "rsauth.sealed.version-unknown"),
            (&key, "rsauth.sealed.key-unknown"),
        ] {
            let error = sealer.open(&place, value).expect_err("refused");
            assert!(reason(&error).contains(expected), "{error}");
        }
        let binary = sealer.seal(&place, &[0xff]);
        assert!(sealer.open_text(&place, &binary).is_err());
    }

    #[test]
    fn a_replaced_key_opens_old_values_and_seals_new_ones() {
        let place = TOKEN.at(None, 1);
        let before = sealer(&config(KEY), "my-app");
        let during = sealer(&config(OTHER).previous(KEY).expect("valid"), "my-app");
        let after = sealer(&config(OTHER), "my-app");
        let old = before.seal(&place, b"secret");
        assert!(!old.starts_with(during.header()));
        assert_eq!(during.open(&place, &old).expect("previous"), b"secret");
        let new = during.seal(&place, b"secret");
        assert_eq!(after.open(&place, &new).expect("current"), b"secret");
        let error = after.open(&place, &old).expect_err("refused");
        assert!(
            reason(&error).contains("rsauth.sealed.key-unknown"),
            "{error}"
        );
    }

    #[test]
    fn hashes_find_equal_values_of_one_column_across_a_replacement() {
        let before = sealer(&config(KEY), "my-app");
        let during = sealer(&config(OTHER).previous(KEY).expect("valid"), "my-app");
        let stored = before.hash(TOKEN, b"code");
        assert_eq!(stored, before.hash(TOKEN, b"code"));
        assert_eq!(before.hashes(TOKEN, b"code"), std::slice::from_ref(&stored));
        assert_eq!(
            during.hashes(TOKEN, b"code"),
            [during.hash(TOKEN, b"code"), stored.clone()]
        );
        assert_ne!(stored, before.hash(TOKEN, b"other"));
        for field in [
            SealedField::new("other", "app.calendars", "token"),
            SealedField::new("tokens", "app.contacts", "token"),
            SealedField::new("tokens", "app.calendars", "secret"),
        ] {
            assert_ne!(stored, before.hash(field, b"code"));
        }
    }

    #[test]
    fn debug_hides_the_keys() {
        let text = format!("{:?}", sealer(&config(KEY), "my-app"));
        assert_eq!(text, "Sealer { application: Some(\"my-app\"), .. }");
    }
}
