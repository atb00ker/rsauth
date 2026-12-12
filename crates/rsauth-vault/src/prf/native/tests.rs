use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};

use super::*;
use crate::encoding::encode;
use crate::prf::Attachment;
use crate::{DataKey, Kid, RecoveryKey, SlotKind};

const RP: &str = "vault.example.com";
const ACCOUNT: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000abcd";

fn stream(start: u8) -> impl FnMut(&mut [u8]) {
    let mut next = start;
    move |bytes: &mut [u8]| {
        for byte in bytes {
            *byte = next;
            next = next.wrapping_add(1);
        }
    }
}

fn keys() -> Keys {
    Keys::new(DataKey::new([7; 32]), Kid::new([9; 16]))
}

fn setup() -> Setup {
    Setup::new(RP, "Example", ACCOUNT, "alice").attachment(Attachment::SecurityKey)
}

/// What a fake key does at creation.
#[derive(Clone, Copy, PartialEq)]
enum Creation {
    /// Evaluates PRF and returns the output.
    Output,
    /// Says PRF is enabled but returns no output (some platforms and older keys).
    Enabled,
    /// Has no PRF.
    NoPrf,
}

/// A fake CTAP2 key: `hmac-secret` is HMAC-SHA256 under a per-credential secret, on the
/// browser's hash of the PRF input ([`hmac_salt`]), as a direct CTAP2 client must send it.
struct FakeKey {
    id: Vec<u8>,
    secret: [u8; 32],
    creation: Creation,
    /// Added to the secret after creation: an authenticator whose output changes.
    drift: u8,
    created: bool,
    /// Answer every assertion with this credential id instead of its own.
    answer_as: Option<Vec<u8>>,
    asserted: usize,
    cancel: bool,
}

impl FakeKey {
    fn new(id: &[u8], creation: Creation) -> Self {
        Self {
            id: id.to_vec(),
            secret: [id[0]; 32],
            creation,
            drift: 0,
            created: false,
            answer_as: None,
            asserted: 0,
            cancel: false,
        }
    }

    fn hmac_secret(&self, salt: &str) -> String {
        let salt = crate::encoding::decode(salt, "salt").expect("salt");
        let mut secret = self.secret;
        if self.created {
            secret[0] = secret[0].wrapping_add(self.drift);
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).expect("key");
        mac.update(&hmac_salt(&salt));
        encode(&mac.finalize().into_bytes())
    }

    fn credential(&self, id: &[u8], prf: Value) -> Value {
        json!({
            "id": encode(id),
            "rawId": encode(id),
            "type": "public-key",
            "response": {},
            "clientExtensionResults": { "prf": prf },
        })
    }
}

impl Authenticator for FakeKey {
    fn create(&mut self, options: &CreationOptions) -> Result<Value, VaultError> {
        if self.cancel {
            return Err(VaultError::Authenticator("cancelled".to_owned()));
        }
        assert_eq!(
            options.authenticator_selection.user_verification,
            "required"
        );
        let prf = match self.creation {
            Creation::Output => json!({
                "enabled": true,
                "results": { "first": self.hmac_secret(&options.extensions.prf.eval.first) },
            }),
            Creation::Enabled => json!({ "enabled": true }),
            Creation::NoPrf => json!({ "enabled": false }),
        };
        self.created = true;
        Ok(self.credential(&self.id, prf))
    }

    fn get(&mut self, options: &RequestOptions) -> Result<Value, VaultError> {
        if self.cancel {
            return Err(VaultError::Authenticator("cancelled".to_owned()));
        }
        assert_eq!(options.user_verification, "required");
        self.asserted += 1;
        let id = encode(&self.id);
        let Some(salt) = options.extensions.prf.eval_by_credential.get(&id) else {
            return Err(VaultError::Authenticator(
                "no credential on this key".to_owned(),
            ));
        };
        if self.creation == Creation::NoPrf {
            return Ok(self.credential(&self.id, json!({})));
        }
        let answer = self.answer_as.clone().unwrap_or_else(|| self.id.clone());
        Ok(self.credential(
            &answer,
            json!({ "results": { "first": self.hmac_secret(&salt.first) } }),
        ))
    }
}

/// A vault with a recovery key only, at epoch 1.
fn vault(keys: &Keys) -> Header {
    let recovery = keys
        .recovery(
            &mut stream(90),
            "0195a2b4-7c1d-7e3f-8a9b-000000000002",
            "Recovery key",
            &RecoveryKey::new([5; 32]),
        )
        .expect("recovery slot");
    keys.create(vec![recovery], 1).expect("created").header()
}

fn add(keys: &Keys, header: &Header, slot: Slot, seen: i64) -> Header {
    keys.change(header, Some(seen))
        .insert(slot)
        .finish()
        .expect("change")
        .1
}

#[test]
fn the_hmac_salt_is_the_browser_hash() {
    // SHA-256("WebAuthn PRF" || 0x00 || [7; 32]), computed independently.
    assert_eq!(
        encode(&hmac_salt(&[7; 32])),
        encode(
            &data_encoding::HEXLOWER
                .decode(b"e959c5e15957bc93d49d3807eb01449a2455a3740635a1d76f988d27fa45c348")
                .expect("hex")
        )
    );
    assert_ne!(hmac_salt(&[7; 32]), hmac_salt(&[8; 32]));
}

#[test]
fn a_key_with_output_at_creation_enrolls_and_unlocks() {
    let keys = keys();
    let header = vault(&keys);
    let mut key = FakeKey::new(&[1; 48], Creation::Output);
    let slot = enroll(&mut key, &mut stream(10), &keys, &setup(), "Blue key").expect("slot");
    assert_eq!(slot.kind, SlotKind::SecurityKey);
    assert_eq!(slot.rp_id.as_deref(), Some(RP));
    assert_eq!(slot.label, "Blue key");
    assert_eq!(key.asserted, 1, "one fresh assertion before save");
    let id = slot.id.clone();
    let header = add(&keys, &header, slot, 1);
    let (opened, used) = unlock(&mut key, &mut stream(20), RP, &header, Some(2)).expect("unlock");
    assert_eq!(opened.key(), keys.key());
    assert_eq!(used, id);
}

#[test]
fn a_key_without_output_at_creation_is_evaluated_by_assertion() {
    let keys = keys();
    let mut key = FakeKey::new(&[2; 16], Creation::Enabled);
    let slot = enroll(&mut key, &mut stream(10), &keys, &setup(), "Green key").expect("slot");
    assert_eq!(key.asserted, 2, "one to evaluate, one fresh to confirm");
    let header = add(&keys, &vault(&keys), slot, 1);
    unlock(&mut key, &mut stream(20), RP, &header, Some(2)).expect("unlock");
}

#[test]
fn a_key_whose_output_changes_never_becomes_a_slot() {
    let keys = keys();
    let mut key = FakeKey::new(&[3; 32], Creation::Output);
    key.drift = 1;
    assert_eq!(
        enroll(&mut key, &mut stream(10), &keys, &setup(), "Key"),
        Err(VaultError::WrongSecret)
    );
}

#[test]
fn a_key_without_prf_is_refused() {
    let keys = keys();
    let mut key = FakeKey::new(&[4; 32], Creation::NoPrf);
    assert_eq!(
        enroll(&mut key, &mut stream(10), &keys, &setup(), "Key"),
        Err(VaultError::NoPrf)
    );
}

#[test]
fn an_answer_from_another_credential_is_refused() {
    let keys = keys();
    let mut key = FakeKey::new(&[5; 32], Creation::Enabled);
    key.answer_as = Some(vec![6; 32]);
    assert!(matches!(
        enroll(&mut key, &mut stream(10), &keys, &setup(), "Key"),
        Err(VaultError::Invalid(_))
    ));
}

#[test]
fn a_cancelled_ceremony_passes_the_error_through() {
    let keys = keys();
    let mut key = FakeKey::new(&[7; 32], Creation::Output);
    key.cancel = true;
    assert_eq!(
        enroll(&mut key, &mut stream(10), &keys, &setup(), "Key"),
        Err(VaultError::Authenticator("cancelled".to_owned()))
    );
}

#[test]
fn unlock_needs_a_slot_at_the_relying_party() {
    let keys = keys();
    let mut key = FakeKey::new(&[8; 32], Creation::Output);
    let slot = enroll(&mut key, &mut stream(10), &keys, &setup(), "Key").expect("slot");
    let header = add(&keys, &vault(&keys), slot, 1);
    assert_eq!(
        unlock(&mut key, &mut stream(20), "example.org", &header, Some(2)).map(|_| ()),
        Err(VaultError::MissingSlot)
    );
    assert_eq!(
        unlock(&mut key, &mut stream(20), RP, &vault(&keys), None).map(|_| ()),
        Err(VaultError::MissingSlot)
    );
}

#[test]
fn either_of_two_keys_unlocks_its_own_slot() {
    let keys = keys();
    let mut blue = FakeKey::new(&[9; 32], Creation::Output);
    let mut green = FakeKey::new(&[10; 32], Creation::Enabled);
    let blue_slot = enroll(&mut blue, &mut stream(10), &keys, &setup(), "Blue").expect("blue");
    let green_slot = enroll(&mut green, &mut stream(30), &keys, &setup(), "Green").expect("green");
    let green_id = green_slot.id.clone();
    let header = add(&keys, &vault(&keys), blue_slot, 1);
    let header = add(&keys, &header, green_slot, 2);
    let (_, used) = unlock(&mut green, &mut stream(50), RP, &header, Some(3)).expect("green");
    assert_eq!(used, green_id);
}
