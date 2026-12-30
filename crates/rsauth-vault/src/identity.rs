//! An account's sharing key (ADR-024): a key pair that lets other accounts encrypt for it and
//! check what it signed. [`Identity`] is the private half, sealed under the account's data key on
//! the server; [`PublicKey`] is what other accounts get.
//!
//! Encryption is X-Wing (X25519 with ML-KEM-768), signatures are Ed25519. Both come from one
//! random seed.

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x_wing::{CIPHERTEXT_SIZE, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey};
use zeroize::Zeroizing;

use crate::encoding::{decode, decode_exact, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::key::{DataKey, KEY_BYTES, NONCE_BYTES, hkdf};
use crate::keys::Keys;
use crate::memory::Access;
use crate::slot::check_id;
use crate::trust::{TRUST, Trust};
use crate::{Random, random};

/// The scheme of a [`PublicKey`]: X-Wing and Ed25519.
pub const SHARING_SCHEME: &str = "rsauth/sharing/v1";
/// The algorithm id in front of a value sealed for one account: X-Wing, then XChaCha20-Poly1305.
pub const BOX_ALGORITHM: u8 = 1;

const ENCRYPTION: &str = "rsauth/sharing/encryption/v1";
const SIGNING: &str = "rsauth/sharing/signing/v1";
const SEED: &str = "rsauth/sharing/seed/v1";
const BOX: &str = "rsauth/sharing/box/v1";
const VOUCH: &str = "rsauth/sharing/vouch/v1";

/// An account's public sharing key. The server hands it out, so it could hand out another one:
/// compare [`PublicKey::code`] with the person, and pin the key in [`Trust`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    /// `rsauth/sharing/v1` ([`SHARING_SCHEME`]).
    pub scheme: String,
    /// X-Wing encapsulation key, 1216 bytes, base64url.
    pub encryption: String,
    /// Ed25519 public key, 32 bytes, base64url.
    pub signing: String,
    /// The account's earlier signing key's signature over this key, as the server serves it: set
    /// when the account turned on end-to-end encryption ([`Identity::vouch_for`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vouch: Option<String>,
}

impl PublicKey {
    /// Whether both name the same key, whatever signature for it either carries.
    pub(crate) fn same_key(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.encryption == other.encryption
            && self.signing == other.signing
    }

    fn parts(&self) -> Result<(EncapsulationKey, [u8; KEY_BYTES]), VaultError> {
        if self.scheme != SHARING_SCHEME {
            return Err(VaultError::UnknownScheme(self.scheme.clone()));
        }
        let encryption = decode(&self.encryption, "encryption")?;
        let encryption = EncapsulationKey::try_from(encryption.as_slice())
            .map_err(|_| VaultError::invalid("encryption is not an X-Wing key"))?;
        Ok((encryption, decode_exact(&self.signing, "signing")?))
    }

    fn digest(&self, account: &str) -> Result<[u8; KEY_BYTES], VaultError> {
        check_id(account)?;
        self.parts()?;
        let fields = [account, &self.encryption, &self.signing].map(str::as_bytes);
        Ok(Sha256::digest(frame(&self.scheme, &fields)).into())
    }

    /// What identifies this key of `account`: a hash of both, base64url.
    pub fn fingerprint(&self, account: &str) -> Result<String, VaultError> {
        self.digest(account).map(|digest| encode(&digest))
    }

    /// The fingerprint as six groups of five digits, for two people to compare over a call or in
    /// person.
    pub fn code(&self, account: &str) -> Result<String, VaultError> {
        code_of(&self.digest(account)?)
    }

    /// Encrypts `message` so that only `account`, whose key this is, can open it
    /// ([`Identity::open`]). It does not say who sent it: anyone with the public key can.
    pub fn seal(
        &self,
        source: &mut dyn Random,
        account: &str,
        label: &str,
        fields: &[&[u8]],
        message: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let (key, _) = self.parts()?;
        let aad = box_aad(&self.fingerprint(account)?, label, fields);
        seal_box(source, &key, &aad, message)
    }
}

/// Encrypts `message` to `key`: the algorithm id, the X-Wing ciphertext, the nonce, and the
/// XChaCha20-Poly1305 ciphertext.
pub(crate) fn seal_box(
    source: &mut dyn Random,
    key: &EncapsulationKey,
    aad: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let entropy: Zeroizing<[u8; 64]> = Zeroizing::new(random(source));
    let (ciphertext, shared) = key.encapsulate_deterministic(&(*entropy).into());
    let shared = Zeroizing::new(shared.0);
    let (nonce, sealed) = box_key(&shared).seal(source, message, aad)?;
    let mut out = Vec::with_capacity(1 + CIPHERTEXT_SIZE + NONCE_BYTES + sealed.len());
    out.push(BOX_ALGORITHM);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Opens what [`seal_box`] made for the public half of `key`.
pub(crate) fn open_box(
    key: &DecapsulationKey,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (&algorithm, rest) = sealed.split_first().ok_or(VaultError::Damaged)?;
    if algorithm != BOX_ALGORITHM {
        return Err(VaultError::UnknownAlgorithm(algorithm));
    }
    let (ciphertext, rest) = rest
        .split_first_chunk::<CIPHERTEXT_SIZE>()
        .ok_or(VaultError::Damaged)?;
    let (nonce, message) = rest
        .split_first_chunk::<NONCE_BYTES>()
        .ok_or(VaultError::Damaged)?;
    let shared = Zeroizing::new(key.decapsulate(&Ciphertext::from(*ciphertext)).0);
    box_key(&shared).open(nonce, message, aad)
}

fn box_key(shared: &[u8; KEY_BYTES]) -> DataKey {
    DataKey::new(*hkdf(shared, None, BOX))
}

fn box_aad(fingerprint: &str, label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut all: Vec<&[u8]> = vec![&[BOX_ALGORITHM], fingerprint.as_bytes(), label.as_bytes()];
    all.extend_from_slice(fields);
    frame(BOX, &all)
}

/// Whether `signature` (base64url) over `message` was made with the Ed25519 key `signing`.
pub(crate) fn signed_by(signing: &str, message: &[u8], signature: &str) -> bool {
    let check = || -> Option<()> {
        let key = VerifyingKey::from_bytes(&decode_exact(signing, "signing").ok()?).ok()?;
        let signature = Signature::from_bytes(&decode_exact(signature, "signature").ok()?);
        key.verify_strict(message, &signature).ok()
    };
    check().is_some()
}

/// What an account's earlier signing key signs for its next sharing key, by its fingerprint.
fn vouch_message(account: &str, fingerprint: &str) -> Vec<u8> {
    frame(VOUCH, &[account.as_bytes(), fingerprint.as_bytes()])
}

/// Whether `vouch` is the signature of `account`'s earlier signing key `earlier` over the key with
/// `fingerprint` ([`Identity::vouch_for`]).
pub(crate) fn vouched(account: &str, earlier: &str, fingerprint: &str, vouch: &str) -> bool {
    signed_by(earlier, &vouch_message(account, fingerprint), vouch)
}

/// The private half of an account's sharing key. A secret, like [`Keys`].
#[derive(Clone)]
pub struct Identity {
    account: String,
    seed: Zeroizing<[u8; KEY_BYTES]>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// A new sharing key for `account`, the id RSAuth gives it.
    pub fn generate(source: &mut dyn Random, account: &str) -> Result<Self, VaultError> {
        check_id(account)?;
        let seed = Zeroizing::new(random(source));
        Ok(Self::new(account.to_owned(), seed))
    }

    pub(crate) fn new(account: String, seed: Zeroizing<[u8; KEY_BYTES]>) -> Self {
        Self { account, seed }
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    /// `account.seed`, for a caller that cannot hold this type. A secret.
    pub fn export(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{}.{}", self.account, *self.seed_text()))
    }

    /// Reads what [`Identity::export`] wrote.
    pub fn import(text: &str) -> Result<Self, VaultError> {
        let (account, seed) = text
            .split_once('.')
            .ok_or_else(|| VaultError::invalid("a sharing key is account.seed"))?;
        check_id(account)?;
        let seed = Zeroizing::new(decode_exact(seed, "seed")?);
        Ok(Self::new(account.to_owned(), seed))
    }

    pub(crate) fn seed_text(&self) -> Zeroizing<String> {
        Zeroizing::new(encode(self.seed.as_ref()))
    }

    fn decapsulation(&self) -> DecapsulationKey {
        DecapsulationKey::from(*hkdf(self.seed.as_ref(), None, ENCRYPTION))
    }

    fn signing(&self) -> SigningKey {
        SigningKey::from_bytes(&hkdf(self.seed.as_ref(), None, SIGNING))
    }

    /// What other accounts get.
    pub fn public(&self) -> PublicKey {
        use x_wing::{Decapsulator, KeyExport};
        let encryption = self.decapsulation().encapsulation_key().to_bytes();
        PublicKey {
            scheme: SHARING_SCHEME.to_owned(),
            encryption: encode(&encryption),
            signing: encode(self.signing().verifying_key().as_bytes()),
            vouch: None,
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> String {
        use ed25519_dalek::ed25519::signature::Signer;
        encode(&self.signing().sign(message).to_bytes())
    }

    /// Signs `next`, this account's new sharing key, with this one, so that the people it shares
    /// with see that the key they accepted confirmed the new one. Only a device that holds this key
    /// can make it.
    pub fn vouch_for(&self, next: &PublicKey) -> Result<String, VaultError> {
        let fingerprint = next.fingerprint(&self.account)?;
        Ok(self.sign(&vouch_message(&self.account, &fingerprint)))
    }

    /// Opens what [`PublicKey::seal`] made for this key with the same label and fields.
    pub fn open(
        &self,
        label: &str,
        fields: &[&[u8]],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let aad = box_aad(&self.public().fingerprint(&self.account)?, label, fields);
        open_box(&self.decapsulation(), &aad, sealed)
    }

    /// The body of `PUT /auth/sharing`: this key and `trust`, both sealed under the account's data
    /// key. `revision` is that of the stored state, 0 when there is none; the server refuses the
    /// body when another device saved in between. A rotation of the data key carries it, made with
    /// the new keys ([`Keys::rotate`]).
    pub fn save(
        &self,
        source: &mut dyn Random,
        keys: &Keys,
        trust: &Trust,
        revision: i64,
    ) -> Result<SaveSharing, VaultError> {
        let fields = [keys.kid().bytes(), self.account.as_bytes()];
        let sealed = keys.encrypt(source, SEED, &fields, self.seed.as_ref())?;
        let book = trust.seal(source, keys, &self.account, revision)?;
        Ok(SaveSharing {
            revision,
            proof: keys.proof(),
            kid: keys.kid().to_string(),
            public_key: self.public(),
            sealed: encode(&sealed),
            trust: book,
        })
    }
}

/// Body of `PUT /auth/sharing`. Holds the proof of the vault: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSharing {
    pub revision: i64,
    pub proof: Zeroizing<String>,
    pub kid: String,
    pub public_key: PublicKey,
    pub sealed: String,
    pub trust: String,
}

impl std::fmt::Debug for SaveSharing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SaveSharing")
            .field("revision", &self.revision)
            .field("proof", &"***")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// `GET /auth/sharing`: the account's own sharing key and trust, sealed. The times are ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sharing {
    pub revision: i64,
    /// The data key that seals `sealed` and `trust`: the vault's current one, since a rotation
    /// stores them again.
    pub kid: String,
    pub public_key: PublicKey,
    pub sealed: String,
    pub trust: String,
}

impl Sharing {
    /// The sharing key and trust of `account`. [`VaultError::OtherKey`] when they are sealed
    /// under another data key, [`VaultError::Rollback`] when `seen`, the highest revision this
    /// device stored, is above theirs and only the person's devices can open the account
    /// (`access`, from [`crate::Standing::Ready`]). Pass the vault's current keys only: whoever holds a
    /// replaced key can seal a state of their own under it, so never open one with a retired key.
    pub fn open(
        &self,
        keys: &Keys,
        account: &str,
        seen: i64,
        access: Access,
    ) -> Result<(Identity, Trust), VaultError> {
        check_id(account)?;
        if access == Access::EndToEnd && self.revision < seen {
            return Err(VaultError::Rollback);
        }
        if self.kid != keys.kid().to_string() {
            return Err(VaultError::OtherKey);
        }
        let fields = [keys.kid().bytes(), account.as_bytes()];
        let seed = keys.decrypt(SEED, &fields, &decode(&self.sealed, "sealed")?)?;
        let seed = Zeroizing::new(
            seed.as_slice()
                .try_into()
                .map_err(|_| VaultError::Damaged)?,
        );
        let identity = Identity::new(account.to_owned(), seed);
        if !identity.public().same_key(&self.public_key) {
            return Err(VaultError::Damaged);
        }
        let revision = self.revision.to_be_bytes();
        let fields = [keys.kid().bytes(), account.as_bytes(), &revision];
        let json = keys.decrypt(TRUST, &fields, &decode(&self.trust, "trust")?)?;
        let trust = serde_json::from_slice(&json).map_err(|_| VaultError::Damaged)?;
        Ok((identity, trust))
    }
}

/// Compares a group key's published check with the one of an opened key, in constant time.
pub(crate) fn same_check(expected: &str, actual: &[u8; KEY_BYTES]) -> bool {
    decode(expected, "check").is_ok_and(|expected| bool::from(expected.ct_eq(actual.as_slice())))
}

/// Six groups of five digits from a key's digest.
fn code_of(digest: &[u8; KEY_BYTES]) -> Result<String, VaultError> {
    let (half, _) = digest.split_first_chunk().ok_or(VaultError::Damaged)?;
    let digits = format!("{:030}", u128::from_be_bytes(*half) % 10_u128.pow(30));
    let groups: Vec<_> = (0..6).map(|group| &digits[group * 5..][..5]).collect();
    Ok(groups.join(" "))
}

/// The code ([`PublicKey::code`]) of the key with `fingerprint`.
pub(crate) fn fingerprint_code(fingerprint: &str) -> Result<String, VaultError> {
    code_of(&decode_exact(fingerprint, "fingerprint")?)
}
