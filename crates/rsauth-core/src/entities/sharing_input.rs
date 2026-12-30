use jiff::Timestamp;

use crate::entities::{PublicKey, SHARING_SCHEME, SharingKey};
use crate::error::{AuthError, AuthResult};
use crate::values::{EncryptionKey, Kid, SealedIdentity, SealedTrust, SigningKey, UserId};

/// The public half of a sharing key as the client sends it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PublicKeyInput {
    pub scheme: String,
    pub encryption: String,
    pub signing: String,
}

/// An account's sharing key as the client sends it.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct SharingInput {
    /// The stored revision, 0 for a new vault.
    pub revision: i64,
    /// The proof of the vault's data key, as for every change of the vault.
    pub proof: String,
    pub kid: String,
    pub public_key: PublicKeyInput,
    pub sealed: String,
    pub trust: String,
}

impl SharingInput {
    pub fn new(
        revision: i64,
        proof: impl Into<String>,
        kid: impl Into<String>,
        public_key: PublicKeyInput,
        sealed: impl Into<String>,
        trust: impl Into<String>,
    ) -> Self {
        Self {
            revision,
            proof: proof.into(),
            kid: kid.into(),
            public_key,
            sealed: sealed.into(),
            trust: trust.into(),
        }
    }
}

impl std::fmt::Debug for SharingInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharingInput")
            .field("revision", &self.revision)
            .field("proof", &"***")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SharingInput {
    /// The stored form of this input: the next revision of `user`'s sharing key under `kid`.
    pub(crate) fn stored(
        &self,
        user: UserId,
        kid: Kid,
        created_at: Timestamp,
        now: Timestamp,
    ) -> AuthResult<SharingKey> {
        if self.public_key.scheme != SHARING_SCHEME {
            return Err(AuthError::validation(
                "publicKey.scheme",
                "Must be rsauth/sharing/v1.",
            ));
        }
        Ok(SharingKey {
            user_id: user,
            revision: next(self.revision)?,
            kid,
            public_key: PublicKey {
                scheme: self.public_key.scheme.clone(),
                encryption: EncryptionKey::parse(
                    &self.public_key.encryption,
                    "publicKey.encryption",
                )?,
                signing: SigningKey::parse(&self.public_key.signing, "publicKey.signing")?,
            },
            sealed: SealedIdentity::parse(&self.sealed, "sealed")?,
            trust: SealedTrust::parse(&self.trust, "trust")?,
            created_at,
            updated_at: now,
        })
    }
}

/// The caller's own slot of a private group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnSlotInput {
    pub kid: String,
    pub sealed: String,
    pub parent: Option<String>,
}

fn next(count: i64) -> AuthResult<i64> {
    count
        .checked_add(1)
        .ok_or_else(|| AuthError::validation("revision", "Is out of range."))
}
