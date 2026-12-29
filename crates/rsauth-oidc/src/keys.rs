//! The provider's signing keys: parsed from the JSON Web Key Set its discovery document names,
//! and cached in a [`KeyCache`] (fresh for a day, stale keys answer while one refresh runs behind
//! them, unknown key ids refresh at most once per cooldown, stored keys outlive failed refreshes
//! for three days). A refresh fetches the discovery document and then the key set.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87,
    PqdsaVerificationAlgorithm, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384,
    RSA_PSS_2048_8192_SHA512, RsaPublicKeyComponents, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsauth_core::{AuthError, AuthResult, BoxError};
use rsauth_https::{KeyCache, KeyLoader};
use serde::Deserialize;

use crate::discovery;
use crate::fetch::{DocumentSource, MAX_BODY_BYTES};

pub(crate) use rsauth_https::Timing;

/// Most keys kept from one set.
const MAX_KEYS: usize = 64;

/// One public signing key of the provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    kind: Kind,
    /// The algorithm the key set pins it to, if any.
    alg: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Kind {
    /// Big-endian modulus and exponent.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// An uncompressed point (`04 || x || y`) on P-256.
    P256(Vec<u8>),
    /// An uncompressed point on P-384.
    P384(Vec<u8>),
    /// An Ed25519 public key.
    Ed25519(Vec<u8>),
    /// An ML-DSA public key (RFC 9964 `AKP`), bound to its parameter set.
    MlDsa(MlDsa, Vec<u8>),
}

/// The ML-DSA parameter sets of FIPS 204 under their JOSE names (RFC 9964).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MlDsa {
    Dsa44,
    Dsa65,
    Dsa87,
}

impl MlDsa {
    fn named(alg: &str) -> Option<Self> {
        match alg {
            "ML-DSA-44" => Some(Self::Dsa44),
            "ML-DSA-65" => Some(Self::Dsa65),
            "ML-DSA-87" => Some(Self::Dsa87),
            _ => None,
        }
    }

    fn algorithm(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::Dsa44 => &ML_DSA_44,
            Self::Dsa65 => &ML_DSA_65,
            Self::Dsa87 => &ML_DSA_87,
        }
    }

    /// The length of a raw public key (FIPS 204, table 2).
    fn public_len(self) -> usize {
        match self {
            Self::Dsa44 => 1312,
            Self::Dsa65 => 1952,
            Self::Dsa87 => 2592,
        }
    }
}

impl Key {
    /// Whether `signature` is this key's signature of `message` with `alg`. False when the key
    /// cannot sign with `alg` (another key type or curve, or the key set pins another
    /// algorithm). RSA moduli below 2048 bits are refused.
    pub(crate) fn verify(&self, alg: &str, message: &[u8], signature: &[u8]) -> bool {
        if self.alg.as_deref().is_some_and(|pinned| pinned != alg) {
            return false;
        }
        match (&self.kind, alg) {
            (Kind::Rsa { n, e }, _) => {
                let algorithm = match alg {
                    "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &RSA_PSS_2048_8192_SHA256,
                    "PS384" => &RSA_PSS_2048_8192_SHA384,
                    "PS512" => &RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n, e }
                    .verify(algorithm, message, signature)
                    .is_ok()
            }
            (Kind::P256(point), "ES256") => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            (Kind::P384(point), "ES384") => UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            (Kind::Ed25519(public), "EdDSA") => UnparsedPublicKey::new(&ED25519, public)
                .verify(message, signature)
                .is_ok(),
            (Kind::MlDsa(set, public), _) if MlDsa::named(alg) == Some(*set) => {
                UnparsedPublicKey::new(set.algorithm(), public)
                    .verify(message, signature)
                    .is_ok()
            }
            _ => false,
        }
    }
}

/// One entry of a key set; only the members RSAuth reads.
#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
    #[serde(rename = "pub")]
    public: Option<String>,
}

#[derive(Deserialize)]
struct Set {
    keys: Vec<serde_json::Value>,
}

fn bytes(value: Option<&String>) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value?)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

/// The key of one entry, or `None` for entries RSAuth cannot use (encryption keys, symmetric
/// keys, unknown types or curves, malformed members).
fn key(jwk: &Jwk) -> Option<Key> {
    if jwk.usage.as_deref().is_some_and(|usage| usage != "sig") {
        return None;
    }
    let kind = match (jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("RSA", _) => Kind::Rsa {
            n: bytes(jwk.n.as_ref())?,
            e: bytes(jwk.e.as_ref())?,
        },
        ("EC", Some(curve @ ("P-256" | "P-384"))) => {
            let size = if curve == "P-256" { 32 } else { 48 };
            let (x, y) = (bytes(jwk.x.as_ref())?, bytes(jwk.y.as_ref())?);
            if x.len() != size || y.len() != size {
                return None;
            }
            let mut point = Vec::with_capacity(1 + 2 * size);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            if curve == "P-256" {
                Kind::P256(point)
            } else {
                Kind::P384(point)
            }
        }
        ("OKP", Some("Ed25519")) => {
            let x = bytes(jwk.x.as_ref())?;
            if x.len() != 32 {
                return None;
            }
            Kind::Ed25519(x)
        }
        // RFC 9964: `alg` is required and names the parameter set; `pub` is the raw public key
        // of exactly that set's length (an encoded `SubjectPublicKeyInfo` is refused).
        ("AKP", _) => {
            let set = MlDsa::named(jwk.alg.as_deref()?)?;
            let public = bytes(jwk.public.as_ref())?;
            if public.len() != set.public_len() {
                return None;
            }
            Kind::MlDsa(set, public)
        }
        _ => return None,
    };
    Some(Key {
        kind,
        alg: jwk.alg.clone(),
    })
}

/// The signing keys of a key set, by key id. Entries without a key id and the ones [`key`]
/// skips are left out; the first entry of a repeated key id wins. Fails when none is left.
pub(crate) fn parse(body: &[u8]) -> Result<HashMap<String, Key>, BoxError> {
    let set: Set = serde_json::from_slice(body)?;
    let mut keys = HashMap::new();
    for value in set.keys {
        if keys.len() == MAX_KEYS {
            break;
        }
        let Ok(jwk) = serde_json::from_value::<Jwk>(value) else {
            continue;
        };
        let Some(kid) = jwk.kid.clone().filter(|kid| !kid.is_empty()) else {
            continue;
        };
        if let Some(key) = key(&jwk) {
            keys.entry(kid).or_insert(key);
        }
    }
    if keys.is_empty() {
        return Err("the key set holds no usable signing key".into());
    }
    Ok(keys)
}

/// Where the provider's documents are, and what they must say.
pub(crate) struct Provider {
    /// The configured issuer, compared exactly.
    pub(crate) issuer: String,
    pub(crate) discovery_url: String,
    /// The key set URL the operator pinned for keys on another origin.
    pub(crate) keys_url: Option<String>,
}

/// Fetches the discovery document, then the key set it names, for the cache.
struct Loader {
    source: Arc<dyn DocumentSource>,
    provider: Provider,
}

impl Loader {
    /// One document, refused when it is larger than a fetch may read (a custom source might
    /// not limit it).
    async fn document(&self, url: &str) -> Result<Vec<u8>, BoxError> {
        let body = self.source.fetch(url).await?;
        if body.len() > MAX_BODY_BYTES {
            return Err("the provider's document is too large".into());
        }
        Ok(body)
    }
}

#[async_trait]
impl KeyLoader<Key> for Loader {
    async fn load(&self) -> Result<HashMap<String, Key>, BoxError> {
        let provider = &self.provider;
        let discovery = self.document(&provider.discovery_url).await?;
        let url = discovery::keys_url(&discovery, &provider.issuer, provider.keys_url.as_deref())?;
        parse(&self.document(&url).await?)
    }
}

/// The cached key set of one provider.
pub(crate) struct Keys {
    cache: KeyCache<Key>,
}

impl Keys {
    pub(crate) fn new(source: Arc<dyn DocumentSource>, provider: Provider, timing: Timing) -> Self {
        let loader = Loader { source, provider };
        Self {
            cache: KeyCache::new(Arc::new(loader), "oidc", timing),
        }
    }

    /// The key with id `kid` ([`KeyCache::get`]): `None` for an id the provider does not use,
    /// an internal error when no usable keys could be fetched.
    pub(crate) async fn get(&self, kid: &str) -> AuthResult<Option<Key>> {
        self.cache.get(kid).await.map_err(|_| {
            AuthError::internal(
                "rsauth.oidc.keys.unavailable",
                "the provider's signing keys could not be fetched",
            )
        })
    }
}

#[cfg(test)]
mod tests;
