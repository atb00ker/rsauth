//! The server's copy of the data key (ADR-029), for an account that the server can open.
//!
//! The key never travels in the clear, so a proxy that ends TLS and its logs do not see it. A
//! device seals it to the server's public key ([`Keys::deposit`], opened by
//! [`ServerKey::receive`]), and the server seals it to a key that a new device made for one
//! request ([`hand_over`], opened by [`DeviceKey::open`]). Both use X-Wing and XChaCha20-Poly1305,
//! bound to the direction, the receiving key, the account, and the key id.
//!
//! This keeps the key from whoever only reads the traffic. Whoever changes it can put a key of
//! their own in place of the server's; TLS is what prevents that.

use serde::{Deserialize, Serialize};
use x_wing::{DecapsulationKey, Decapsulator, EncapsulationKey, KeyExport};
use zeroize::Zeroizing;

use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::identity::{open_box, seal_box};
use crate::key::{DataKey, KEY_BYTES, Kid, hkdf};
use crate::keys::{Header, Keys};
use crate::memory::{Access, Memory};
use crate::slot::check_id;
use crate::{Random, random};

const SERVER: &str = "rsauth/vault/server/encryption/v1";
const DEPOSIT: &str = "rsauth/vault/server/deposit/v1";
const DEVICE: &str = "rsauth/vault/device/encryption/v1";
const HAND_OVER: &str = "rsauth/vault/device/hand-over/v1";

/// An X-Wing key pair made from a seed.
struct Pair {
    private: DecapsulationKey,
    public: String,
}

impl Pair {
    fn new(seed: &[u8; KEY_BYTES], purpose: &str) -> Self {
        let private = DecapsulationKey::from(*hkdf(seed, None, purpose));
        let public = encode(&private.encapsulation_key().to_bytes());
        Self { private, public }
    }

    fn open(
        &self,
        purpose: &str,
        account: &str,
        kid: &Kid,
        sealed: &str,
    ) -> Result<Keys, VaultError> {
        let aad = bound(purpose, &self.public, account, kid);
        let sealed = decode(sealed, "sealed").map_err(|_| VaultError::Damaged)?;
        let key = open_box(&self.private, &aad, &sealed)?;
        let key: Zeroizing<[u8; KEY_BYTES]> =
            Zeroizing::new(key.as_slice().try_into().map_err(|_| VaultError::Damaged)?);
        Ok(Keys::new(DataKey::new(*key), *kid))
    }
}

fn bound(purpose: &str, public: &str, account: &str, kid: &Kid) -> Vec<u8> {
    frame(
        purpose,
        &[public.as_bytes(), account.as_bytes(), kid.bytes()],
    )
}

/// Seals the data key to the X-Wing key `public`.
fn seal(
    source: &mut dyn Random,
    purpose: &str,
    public: &str,
    account: &str,
    keys: &Keys,
) -> Result<String, VaultError> {
    check_id(account)?;
    let key = EncapsulationKey::try_from(decode(public, "key")?.as_slice())
        .map_err(|_| VaultError::invalid("key is not an X-Wing key"))?;
    let aad = bound(purpose, public, account, keys.kid());
    seal_box(source, &key, &aad, keys.key().bytes()).map(|sealed| encode(&sealed))
}

/// The server's key pair, made from a seed that it derives from its secret.
pub struct ServerKey(Pair);

impl std::fmt::Debug for ServerKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ServerKey(..)")
    }
}

impl ServerKey {
    pub fn new(seed: &[u8; KEY_BYTES]) -> Self {
        Self(Pair::new(seed, SERVER))
    }

    /// What devices seal the data key to, base64url.
    pub fn public(&self) -> &str {
        &self.0.public
    }

    /// The data key `kid` of `account` from what [`Keys::deposit`] made. Compare its
    /// [`Keys::verifier`] with the vault's before storing it.
    pub fn receive(&self, account: &str, kid: &Kid, sealed: &str) -> Result<Keys, VaultError> {
        self.0.open(DEPOSIT, account, kid, sealed)
    }
}

/// Seals the data key of `account` to `device`, the public key of a [`DeviceKey`].
pub fn hand_over(
    source: &mut dyn Random,
    device: &str,
    account: &str,
    keys: &Keys,
) -> Result<String, VaultError> {
    seal(source, HAND_OVER, device, account, keys)
}

/// A key pair that a device makes for one request to open the account through the server.
pub struct DeviceKey(Pair);

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DeviceKey(..)")
    }
}

impl DeviceKey {
    pub fn generate(source: &mut dyn Random) -> Self {
        Self::new(&Zeroizing::new(random(source)))
    }

    /// The key pair of `seed`, 32 random bytes, for a caller that cannot hold this type.
    pub fn new(seed: &[u8; KEY_BYTES]) -> Self {
        Self(Pair::new(seed, DEVICE))
    }

    /// The body of `POST /auth/vault/open` (`deviceKey`), base64url.
    pub fn public(&self) -> &str {
        &self.0.public
    }

    /// The keys from the server's answer `sealed`, after they checked `header`.
    /// [`VaultError::OnlyMyDevices`] when `memory` says that this device saw the account closed to
    /// the server: it never opens again on the server's word, only with the person's own slot.
    pub fn open(
        &self,
        memory: &Memory,
        header: &Header,
        account: &str,
        sealed: &str,
    ) -> Result<Keys, VaultError> {
        if memory.access() == Some(Access::OnlyMyDevices) {
            return Err(VaultError::OnlyMyDevices);
        }
        if header.access() != Access::Server {
            return Err(VaultError::MissingSlot);
        }
        let keys = self
            .0
            .open(HAND_OVER, account, &Kid::parse(&header.kid)?, sealed)?;
        keys.check(header)?;
        Ok(keys)
    }
}

/// Body of `PUT /auth/vault/server`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Repair {
    pub proof: String,
    pub server_key: String,
}

impl std::fmt::Debug for Repair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Repair(..)")
    }
}

impl Keys {
    /// The data key sealed to the server's public key `server` (`GET /auth/vault/server`), which
    /// goes with every request that gives an account a server slot. It lets the server read
    /// everything under this key, also when it refuses the request.
    pub fn deposit(
        &self,
        source: &mut dyn Random,
        server: &str,
        account: &str,
    ) -> Result<String, VaultError> {
        seal(source, DEPOSIT, server, account, self)
    }

    /// Gives the server its copy again when it lost it (the server slot is `stale`), for example
    /// with its secret. [`VaultError::MissingSlot`] unless these keys sealed `header` with a
    /// server slot in it.
    pub fn repair(
        &self,
        source: &mut dyn Random,
        header: &Header,
        server: &str,
        account: &str,
    ) -> Result<Repair, VaultError> {
        self.check(header)?;
        if header.access() != Access::Server {
            return Err(VaultError::MissingSlot);
        }
        Ok(Repair {
            proof: self.proof(),
            server_key: self.deposit(source, server, account)?,
        })
    }
}
