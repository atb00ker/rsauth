//! PIN/UV auth protocols one and two (CTAP 2.1, sections 6.5.6 and 6.5.7): the shared secret
//! with the key that carries the PIN and the PRF salts and outputs.

use aes::Aes256;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use ciborium::Value;
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hkdf, hmac};
use rsauth_vault::VaultError;
use zeroize::Zeroizing;

use crate::data::{field, integer};
use crate::hid::failed;

const IV_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Protocol {
    One,
    Two,
}

impl Protocol {
    pub(crate) fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// The proof that `message` comes from the holder of `key`.
    pub(crate) fn authenticate(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), message);
        let length = match self {
            Self::One => 16,
            Self::Two => 32,
        };
        tag.as_ref()[..length].to_vec()
    }
}

/// The secret agreed with a key for one exchange.
pub(crate) struct Shared {
    protocol: Protocol,
    hmac: Zeroizing<[u8; 32]>,
    aes: Zeroizing<[u8; 32]>,
    /// This side's public key, as COSE.
    pub(crate) public: Value,
}

impl Shared {
    /// Agrees on a secret with `theirs`, the COSE key of the security key.
    pub(crate) fn agree(protocol: Protocol, theirs: &Value) -> Result<Self, VaultError> {
        let invalid = || failed("the security key sent an invalid key");
        let coordinate = |key| {
            field(theirs, key)
                .and_then(Value::as_bytes)
                .filter(|bytes| bytes.len() == 32)
                .ok_or_else(invalid)
        };
        let point = [&[0x04], &coordinate(-2)?[..], &coordinate(-3)?[..]].concat();

        let unavailable = |_| failed("the system could not make a key");
        let private =
            EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).map_err(unavailable)?;
        let ours = private.compute_public_key().map_err(unavailable)?;
        let (x, y) = ours.as_ref()[1..].split_at(32);
        let public = Value::Map(vec![
            (integer(1), integer(2)),
            (integer(3), integer(-25)),
            (integer(-1), integer(1)),
            (integer(-2), Value::Bytes(x.to_vec())),
            (integer(-3), Value::Bytes(y.to_vec())),
        ]);
        let theirs = UnparsedPublicKey::new(&ECDH_P256, point);
        let (hmac, aes) = agree_ephemeral(private, &theirs, |secret| match protocol {
            Protocol::One => {
                let mut key = Zeroizing::new([0; 32]);
                key.copy_from_slice(digest::digest(&digest::SHA256, secret).as_ref());
                (key.clone(), key)
            }
            Protocol::Two => (
                derive(secret, b"CTAP2 HMAC key"),
                derive(secret, b"CTAP2 AES key"),
            ),
        })
        .map_err(|_| invalid())?;
        Ok(Self {
            protocol,
            hmac,
            aes,
            public,
        })
    }

    /// `plain` is a whole number of AES blocks.
    pub(crate) fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, VaultError> {
        let mut init_vector = [0; IV_BYTES];
        if self.protocol == Protocol::Two {
            SystemRandom::new()
                .fill(&mut init_vector)
                .map_err(|_| failed("the system has no random source"))?;
        }
        let sealed = cbc::Encryptor::<Aes256>::new((&*self.aes).into(), &init_vector.into())
            .encrypt_padded_vec::<NoPadding>(plain);
        Ok(match self.protocol {
            Protocol::One => sealed,
            Protocol::Two => [&init_vector[..], &sealed].concat(),
        })
    }

    pub(crate) fn decrypt(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let damaged = || failed("the security key sent a damaged answer");
        let (init_vector, sealed) = match self.protocol {
            Protocol::One => ([0; IV_BYTES], sealed),
            Protocol::Two => {
                let (init_vector, sealed) = sealed.split_first_chunk().ok_or_else(damaged)?;
                (*init_vector, sealed)
            }
        };
        cbc::Decryptor::<Aes256>::new((&*self.aes).into(), &init_vector.into())
            .decrypt_padded_vec::<NoPadding>(sealed)
            .map(Zeroizing::new)
            .map_err(|_| damaged())
    }

    pub(crate) fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        self.protocol.authenticate(&*self.hmac, message)
    }
}

fn derive(secret: &[u8], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[0; 32])
        .extract(secret)
        .expand(&[label], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut *key))
        .expect("32 bytes is a valid HKDF-SHA256 length");
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AES-256 of FIPS 197, appendix C.3: one CBC block under a zero IV is one AES block.
    const PLAIN: [u8; 16] = *b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff";
    const CIPHER: [u8; 16] = *b"\x8e\xa2\xb7\xca\x51\x67\x45\xbf\xea\xfc\x49\x90\x4b\x49\x60\x89";

    fn shared(protocol: Protocol) -> Shared {
        let key = std::array::from_fn(|i| u8::try_from(i).expect("below 32"));
        Shared {
            protocol,
            hmac: Zeroizing::new(key),
            aes: Zeroizing::new(key),
            public: Value::Null,
        }
    }

    #[test]
    fn protocol_one_is_aes_cbc_under_a_zero_iv_without_padding() {
        let shared = shared(Protocol::One);
        assert_eq!(shared.encrypt(&PLAIN).expect("sealed"), CIPHER);
        assert_eq!(*shared.decrypt(&CIPHER).expect("opened"), PLAIN);
        assert_eq!(shared.authenticate(&PLAIN).len(), 16);
        shared.decrypt(&CIPHER[1..]).expect_err("not whole blocks");
    }

    #[test]
    fn protocol_two_puts_a_random_iv_in_front() {
        let shared = shared(Protocol::Two);
        let sealed = shared.encrypt(&PLAIN).expect("sealed");
        assert_eq!(sealed.len(), 32);
        assert_ne!(sealed, shared.encrypt(&PLAIN).expect("sealed"));
        assert_eq!(*shared.decrypt(&sealed).expect("opened"), PLAIN);
        assert_eq!(shared.authenticate(&PLAIN).len(), 32);
        shared.decrypt(&sealed[..15]).expect_err("no IV");
    }
}
