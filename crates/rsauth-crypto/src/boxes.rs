//! `VaultBoxes`: `KeyBoxes` with `rsauth-vault`, the library the devices use, so both ends of a
//! request share one implementation of the format.

use rsauth_core::{AccountKey, KeyBoxes, Kid, UserId};
use rsauth_vault::{DataKey, Keys, OsRandom, ServerKey, hand_over};

/// X-Wing and XChaCha20-Poly1305 with the operating system's randomness (ADR-029).
#[derive(Clone, Copy, Debug, Default)]
pub struct VaultBoxes;

/// `key` as the vault library holds it; `None` never happens for a key id the core parsed.
fn keys(key: &AccountKey) -> Option<Keys> {
    let kid = rsauth_vault::Kid::parse(key.kid().as_str()).ok()?;
    Some(Keys::new(DataKey::new(*key.bytes()), kid))
}

impl KeyBoxes for VaultBoxes {
    fn public_key(&self, seed: &[u8; 32]) -> String {
        ServerKey::new(seed).public().to_owned()
    }

    fn receive(
        &self,
        seed: &[u8; 32],
        account: UserId,
        kid: &Kid,
        sealed: &str,
    ) -> Option<AccountKey> {
        let id = rsauth_vault::Kid::parse(kid.as_str()).ok()?;
        let account = account.to_string();
        let keys = ServerKey::new(seed).receive(&account, &id, sealed).ok()?;
        Some(AccountKey::new(kid.clone(), *keys.key().bytes()))
    }

    fn hand_over(&self, device: &str, account: UserId, key: &AccountKey) -> Option<String> {
        let account = account.to_string();
        hand_over(&mut OsRandom, device, &account, &keys(key)?).ok()
    }

    fn verifier(&self, key: &AccountKey) -> String {
        keys(key).map(|keys| keys.verifier()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use rsauth_core::UserId;
    use rsauth_vault::DeviceKey;

    use super::*;

    #[test]
    fn both_ends_agree() {
        let account = UserId::generate();
        let name = account.to_string();
        let device_keys = Keys::generate(&mut OsRandom);
        let kid = Kid::parse(&device_keys.kid().to_string(), "kid").expect("valid");
        let seed = [3; 32];
        let public = VaultBoxes.public_key(&seed);
        let sent = device_keys.deposit(&mut OsRandom, &public, &name);
        let sent = sent.expect("sealed");
        let received = VaultBoxes.receive(&seed, account, &kid, &sent);
        let key = received.expect("opened");
        assert_eq!(key.bytes(), device_keys.key().bytes());
        assert_eq!(VaultBoxes.verifier(&key), device_keys.verifier());
        for (seed, account) in [([4; 32], account), (seed, UserId::generate())] {
            assert!(VaultBoxes.receive(&seed, account, &kid, &sent).is_none());
        }
        assert!(VaultBoxes.receive(&seed, account, &kid, "").is_none());

        let device = DeviceKey::generate(&mut OsRandom);
        let sealed = VaultBoxes.hand_over(device.public(), account, &key);
        assert!(sealed.is_some());
        assert!(VaultBoxes.hand_over("AAAA", account, &key).is_none());
    }
}
