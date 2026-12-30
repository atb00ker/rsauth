use jiff::Timestamp;

use crate::entities::{PublicKey, SHARING_SCHEME, SharingKey};
use crate::error::{AuthError, AuthResult};
use crate::values::{
    EncryptionKey, Kid, SealedIdentity, SealedTrust, Signature, SigningKey, UserId,
};

/// The public half of a sharing key as the client sends it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PublicKeyInput {
    pub scheme: String,
    pub encryption: String,
    pub signing: String,
    /// The earlier signing key's signature over this key, when the account turns on end-to-end
    /// encryption.
    pub vouch: Option<String>,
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
    /// `earlier` is the stored key it follows, `None` for a new vault. The same public key keeps
    /// the stored signature; a new one takes the input's, which only a key that follows another
    /// may carry.
    pub(crate) fn stored(
        &self,
        user: UserId,
        kid: Kid,
        earlier: Option<&SharingKey>,
        created_at: Timestamp,
        now: Timestamp,
    ) -> AuthResult<SharingKey> {
        if self.public_key.scheme != SHARING_SCHEME {
            return Err(AuthError::validation(
                "publicKey.scheme",
                "Must be rsauth/sharing/v1.",
            ));
        }
        let public_key = PublicKey {
            scheme: self.public_key.scheme.clone(),
            encryption: EncryptionKey::parse(&self.public_key.encryption, "publicKey.encryption")?,
            signing: SigningKey::parse(&self.public_key.signing, "publicKey.signing")?,
        };
        let vouch = match (earlier, &self.public_key.vouch) {
            (Some(earlier), _) if earlier.public_key == public_key => earlier.vouch.clone(),
            (None, Some(_)) => {
                return Err(AuthError::validation(
                    "publicKey.vouch",
                    "A new vault has no earlier key to sign for it.",
                ));
            }
            (_, Some(vouch)) => Some(Signature::parse(vouch, "publicKey.vouch")?),
            (_, None) => None,
        };
        Ok(SharingKey {
            user_id: user,
            revision: next(self.revision)?,
            kid,
            public_key,
            vouch,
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
