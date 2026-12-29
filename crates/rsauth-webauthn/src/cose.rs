//! COSE public keys (RFC 9052, RFC 9053, and RFC 9964 for ML-DSA) of the supported algorithms,
//! and their signature checks on aws-lc-rs.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, PqdsaVerificationAlgorithm, RSA_PKCS1_2048_8192_SHA256,
    RsaPublicKeyComponents, UnparsedPublicKey,
};
use rsauth_core::{EDDSA, ES256, ML_DSA_44, ML_DSA_65, ML_DSA_87, RS256};

use crate::cbor::{self, Value};

/// COSE key labels and values.
const KTY: i128 = 1;
const ALG: i128 = 3;
const CRV: i128 = -1;
const X: i128 = -2;
const Y: i128 = -3;
const RSA_N: i128 = -1;
const RSA_E: i128 = -2;
const KTY_OKP: i128 = 1;
const KTY_EC2: i128 = 2;
const KTY_RSA: i128 = 3;
/// Algorithm Key Pair (RFC 9964).
const KTY_AKP: i128 = 7;
/// The public key of an `AKP` key.
const AKP_PUB: i128 = -1;
const CRV_P256: i128 = 1;
const CRV_ED25519: i128 = 6;
/// Shortest RSA modulus accepted, in bytes (2048 bits).
const MIN_RSA_BYTES: usize = 256;

/// A public key of a supported algorithm.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PublicKey {
    /// ES256: the uncompressed P-256 point (`0x04`, x, y).
    Es256(Vec<u8>),
    /// EdDSA with Ed25519: the 32-byte key.
    EdDsa(Vec<u8>),
    /// RS256: the modulus and the exponent, big endian.
    Rs256 { n: Vec<u8>, e: Vec<u8> },
    /// ML-DSA: the parameter set and the raw public key.
    MlDsa(MlDsa, Vec<u8>),
}

/// The ML-DSA parameter sets of FIPS 204.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MlDsa {
    Dsa44,
    Dsa65,
    Dsa87,
}

impl MlDsa {
    fn named(alg: i64) -> Option<Self> {
        match alg {
            ML_DSA_44 => Some(Self::Dsa44),
            ML_DSA_65 => Some(Self::Dsa65),
            ML_DSA_87 => Some(Self::Dsa87),
            _ => None,
        }
    }

    fn id(self) -> i64 {
        match self {
            Self::Dsa44 => ML_DSA_44,
            Self::Dsa65 => ML_DSA_65,
            Self::Dsa87 => ML_DSA_87,
        }
    }

    fn algorithm(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::Dsa44 => &aws_lc_rs::signature::ML_DSA_44,
            Self::Dsa65 => &aws_lc_rs::signature::ML_DSA_65,
            Self::Dsa87 => &aws_lc_rs::signature::ML_DSA_87,
        }
    }

    /// The key of this set that `public` holds, when it has the set's length (FIPS 204,
    /// table 2); an encoded `SubjectPublicKeyInfo` is refused.
    pub(crate) fn key(self, public: &[u8]) -> Option<PublicKey> {
        let length = match self {
            Self::Dsa44 => 1312,
            Self::Dsa65 => 1952,
            Self::Dsa87 => 2592,
        };
        (public.len() == length).then(|| PublicKey::MlDsa(self, public.to_vec()))
    }
}

impl PublicKey {
    /// The key a COSE key encodes, when its type, algorithm, and curve are supported.
    pub(crate) fn parse(value: &Value) -> Option<Self> {
        let kty = value.int_key(KTY)?.as_integer()?;
        let alg = i64::try_from(value.int_key(ALG)?.as_integer()?).ok()?;
        let bytes = |label: i128| value.int_key(label).and_then(Value::as_bytes);
        match (kty, alg) {
            (KTY_EC2, ES256) => {
                let (x, y) = (bytes(X)?, bytes(Y)?);
                if value.int_key(CRV)?.as_integer()? != CRV_P256 || x.len() != 32 || y.len() != 32 {
                    return None;
                }
                Some(Self::Es256([&[4u8][..], x, y].concat()))
            }
            (KTY_OKP, EDDSA) => {
                let x = bytes(X)?;
                (value.int_key(CRV)?.as_integer()? == CRV_ED25519 && x.len() == 32)
                    .then(|| Self::EdDsa(x.to_vec()))
            }
            (KTY_RSA, RS256) => {
                let (n, e) = (strip(bytes(RSA_N)?), strip(bytes(RSA_E)?));
                (n.len() >= MIN_RSA_BYTES && !e.is_empty() && e.len() <= 4).then(|| Self::Rs256 {
                    n: n.to_vec(),
                    e: e.to_vec(),
                })
            }
            (KTY_AKP, alg) => MlDsa::named(alg)?.key(bytes(AKP_PUB)?),
            _ => None,
        }
    }

    /// The key a stored COSE key encodes.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        Self::parse(&cbor::decode(bytes).ok()?)
    }

    /// The COSE algorithm.
    pub(crate) fn algorithm(&self) -> i64 {
        match self {
            Self::Es256(_) => ES256,
            Self::EdDsa(_) => EDDSA,
            Self::Rs256 { .. } => RS256,
            Self::MlDsa(set, _) => set.id(),
        }
    }

    /// Whether `signature` (ASN.1 DER for ES256) signs `message` under this key.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Es256(point) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
                .verify(message, signature)
                .is_ok(),
            Self::EdDsa(key) => UnparsedPublicKey::new(&ED25519, key)
                .verify(message, signature)
                .is_ok(),
            Self::Rs256 { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok(),
            Self::MlDsa(set, key) => UnparsedPublicKey::new(set.algorithm(), key)
                .verify(message, signature)
                .is_ok(),
        }
    }
}

/// Big-endian integer bytes without leading zeros.
fn strip(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: Vec<(i128, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (Value::Integer(key), value))
                .collect(),
        )
    }

    #[test]
    fn reads_supported_keys_and_refuses_others() {
        let p256 = map(vec![
            (KTY, Value::Integer(KTY_EC2)),
            (ALG, Value::Integer(-7)),
            (CRV, Value::Integer(CRV_P256)),
            (X, Value::Bytes(vec![1; 32])),
            (Y, Value::Bytes(vec![2; 32])),
        ]);
        let key = PublicKey::parse(&p256).expect("ES256");
        assert_eq!(key.algorithm(), ES256);
        let okp = map(vec![
            (KTY, Value::Integer(KTY_OKP)),
            (ALG, Value::Integer(-8)),
            (CRV, Value::Integer(CRV_ED25519)),
            (X, Value::Bytes(vec![3; 32])),
        ]);
        assert_eq!(PublicKey::parse(&okp).expect("EdDSA").algorithm(), EDDSA);
        let rsa = map(vec![
            (KTY, Value::Integer(KTY_RSA)),
            (ALG, Value::Integer(-257)),
            (RSA_N, Value::Bytes([vec![0], vec![0xc5; 256]].concat())),
            (RSA_E, Value::Bytes(vec![1, 0, 1])),
        ]);
        assert_eq!(PublicKey::parse(&rsa).expect("RS256").algorithm(), RS256);
        // A short RSA key, the P-384 curve, and an EC key under another algorithm.
        let short = map(vec![
            (KTY, Value::Integer(KTY_RSA)),
            (ALG, Value::Integer(-257)),
            (RSA_N, Value::Bytes(vec![0xc5; 128])),
            (RSA_E, Value::Bytes(vec![1, 0, 1])),
        ]);
        assert!(PublicKey::parse(&short).is_none());
        let p384 = map(vec![
            (KTY, Value::Integer(KTY_EC2)),
            (ALG, Value::Integer(-7)),
            (CRV, Value::Integer(2)),
            (X, Value::Bytes(vec![1; 32])),
            (Y, Value::Bytes(vec![2; 32])),
        ]);
        assert!(PublicKey::parse(&p384).is_none());
        let es384 = map(vec![
            (KTY, Value::Integer(KTY_EC2)),
            (ALG, Value::Integer(-35)),
            (CRV, Value::Integer(CRV_P256)),
            (X, Value::Bytes(vec![1; 32])),
            (Y, Value::Bytes(vec![2; 32])),
        ]);
        assert!(PublicKey::parse(&es384).is_none());
        assert!(PublicKey::decode(&[0xff]).is_none());
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    /// The `COSE_Sign1` examples of RFC 9964, appendix A.2: each key, the signed bytes, and the
    /// signature.
    #[test]
    fn verifies_the_ml_dsa_examples_of_rfc_9964() {
        let examples: serde_json::Value =
            serde_json::from_str(include_str!("rfc9964.json")).expect("json");
        let examples = examples.as_array().expect("array");
        let ids: Vec<i64> = examples
            .iter()
            .map(|example| {
                let field = |name: &str| hex(example[name].as_str().expect(name));
                let key = PublicKey::decode(&field("key")).expect("COSE key");
                let (message, mut signature) = (field("toBeSigned"), field("signature"));
                assert!(key.verify(&message, &signature));
                assert!(!key.verify(&message[1..], &signature));
                signature[0] ^= 1;
                assert!(!key.verify(&message, &signature));
                key.algorithm()
            })
            .collect();
        assert_eq!(ids, [ML_DSA_44, ML_DSA_65, ML_DSA_87]);
    }

    #[test]
    fn refuses_ml_dsa_keys_of_the_wrong_shape() {
        let key = |kty: i128, alg: i64, length: usize| {
            PublicKey::parse(&map(vec![
                (KTY, Value::Integer(kty)),
                (ALG, Value::Integer(alg.into())),
                (AKP_PUB, Value::Bytes(vec![1; length])),
            ]))
        };
        assert!(key(KTY_AKP, ML_DSA_44, 1312).is_some());
        // Another set's length, another key type, and an id RFC 9964 does not register.
        assert!(key(KTY_AKP, ML_DSA_44, 1952).is_none());
        assert!(key(KTY_OKP, ML_DSA_44, 1312).is_none());
        assert!(key(KTY_AKP, -51, 1312).is_none());
    }
}
