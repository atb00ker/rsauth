//! Implementation of the `KeyedHasher` port: HMAC-SHA256, and PBKDF2 on top of it.

use hmac::{Hmac, KeyInit as _, Mac as _};
use rsauth_core::{KeyedHasher, TokenHash};
use sha2::Sha256;

/// HMAC-SHA256 (RFC 2104), keyed by the server secret the core passes in. Email sign-in stores
/// codes and link tokens only as these hashes, so a copy of the database without the secret
/// does not let anyone recover a code by trying every one.
#[derive(Clone, Copy, Debug, Default)]
pub struct HmacHasher;

impl KeyedHasher for HmacHasher {
    fn hash(&self, key: &[u8], message: &str) -> TokenHash {
        // HMAC accepts keys of any length (long keys are hashed first), so this cannot fail.
        let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes keys of any length");
        mac.update(message.as_bytes());
        TokenHash::new(mac.finalize().into_bytes().into())
    }

    fn stretch(&self, password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
        let keyed =
            <Hmac<Sha256>>::new_from_slice(password).expect("HMAC takes keys of any length");
        let mac = |parts: &[&[u8]]| -> [u8; 32] {
            let mut mac = keyed.clone();
            parts.iter().for_each(|part| mac.update(part));
            mac.finalize().into_bytes().into()
        };
        // The first block of PBKDF2 (RFC 8018, section 5.2), which is all of a 32-byte key.
        let mut last = mac(&[salt, &1u32.to_be_bytes()]);
        let mut key = last;
        for _ in 1..rounds {
            last = mac(&[&last]);
            key.iter_mut()
                .zip(last)
                .for_each(|(byte, next)| *byte ^= next);
        }
        key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(hash: &TokenHash) -> String {
        hash.as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn matches_the_rfc_4231_vectors() {
        // Test case 2.
        assert_eq!(
            hex(&HmacHasher.hash(b"Jefe", "what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block size.
        assert_eq!(
            hex(&HmacHasher.hash(
                &[0xaa; 131],
                "Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn stretches_as_rfc_7914_does() {
        // Section 11, whose vectors are 64 bytes long: the first 32 are the first block.
        let hex = |key: [u8; 32]| -> String { hex(&TokenHash::new(key)) };
        assert_eq!(
            hex(HmacHasher.stretch(b"passwd", b"salt", 1)),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        assert_eq!(
            hex(HmacHasher.stretch(b"Password", b"NaCl", 80_000)),
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
        );
    }

    /// A challenge that the solver of `altcha-lib` 2.10.0 answered: the nonce with the counter 645
    /// behind it, the salt, and the key it derived.
    #[test]
    fn stretches_as_the_altcha_solver_does() {
        let password = 0x56e6_6766_314a_962a_2edc_90f0_d7df_9860_u128.to_be_bytes();
        let password = [password.as_slice(), &645u32.to_be_bytes()].concat();
        let salt = 0xfeff_ab6f_e096_dce5_752d_907a_ee94_b222_u128.to_be_bytes();
        assert_eq!(
            hex(&TokenHash::new(HmacHasher.stretch(&password, &salt, 5_000))),
            "004fda2844986e9bf0cfe43ceda4d1867b33aade3f0810769e17991c8cfa0162"
        );
    }

    #[test]
    fn depends_on_key_and_message() {
        let one = HmacHasher.hash(b"key-one", "message");
        assert_ne!(one, HmacHasher.hash(b"key-two", "message"));
        assert_ne!(one, HmacHasher.hash(b"key-one", "massage"));
        assert_eq!(one, HmacHasher.hash(b"key-one", "message"));
    }
}
