//! [`Keys`]: an unlocked vault (data key and key id), with everything a client does with it:
//! make slots, seal the header and check it, prove possession, build the requests of the vault
//! routes, and encrypt application data. [`unlock`] opens a vault with one slot's secret.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::identity::{Identity, SaveSharing};
use crate::kdf::{KdfParams, check_passphrase};
use crate::key::{DataKey, KEY_BYTES, Kid, NONCE_BYTES, hkdf};
use crate::memory::Access;
use crate::password;
use crate::prf::Target;
use crate::recovery::RecoveryKey;
use crate::ring::{KeyRing, ResealedSlot};
use crate::slot::{SCHEME, Secret, Slot, SlotKind, check_id, check_rp_id, label, new_id};
use crate::trust::Trust;

/// The scheme of the header this library makes and reads (ADR-007, ADR-018): the key id, the
/// verifier from `rsauth/vault/proof/v1`, and the seal from `rsauth/vault/seal/v1`. A header of
/// another scheme is refused ([`VaultError::UnknownVaultScheme`]).
pub const VAULT_SCHEME: &str = "rsauth/v1";
/// The algorithm id of record encryption: the first byte of every sealed record, XChaCha20-
/// Poly1305 with a random 24-byte nonce under the data key ([`Keys::encrypt`]). Other ids are
/// refused ([`VaultError::UnknownAlgorithm`]).
pub const RECORD_ALGORITHM: u8 = 1;
const SEAL: &str = "rsauth/vault/seal/v1";
const PROOF: &str = "rsauth/vault/proof/v1";
/// The most slots one vault holds (the server's limit).
pub const MAX_SLOTS: usize = 24;

/// The vault as `GET /auth/vault` returns it (`data`); timestamps are ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    /// `rsauth/v1` ([`VAULT_SCHEME`]).
    pub scheme: String,
    pub kid: String,
    pub epoch: i64,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
}

impl Header {
    /// The password slot (ADR-016), if the vault has one.
    pub fn password(&self) -> Option<&Slot> {
        self.slots
            .iter()
            .find(|slot| slot.kind == SlotKind::Password)
    }
}

/// Body of `POST /auth/vault`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewVault {
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
    /// The start epoch the seal covers.
    pub epoch: i64,
    /// The account's sharing key, stored together with the vault.
    pub sharing: SaveSharing,
    /// The data key sealed to the server, exactly when `slots` has a server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

impl NewVault {
    /// The header the server stores for this request (at `epoch`).
    pub fn header(&self) -> Header {
        Header {
            scheme: self.scheme.clone(),
            kid: self.kid.clone(),
            epoch: self.epoch,
            verifier: self.verifier.clone(),
            seal: self.seal.clone(),
            slots: sorted(self.slots.clone()),
        }
    }
}

/// Body of `PATCH /auth/vault`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub epoch: i64,
    pub proof: Zeroizing<String>,
    pub seal: String,
    pub add: Vec<Slot>,
    pub replace: Vec<Slot>,
    pub remove: Vec<String>,
    /// The data key sealed to the server, exactly when `add` has a server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

/// Body of `POST /auth/vault/rotate`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rotation {
    pub epoch: i64,
    pub proof: Zeroizing<String>,
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
    /// Retires the old key in favor of the new one ([`crate::RetiredKey`]).
    pub retired_seal: String,
    /// The old key wrapped under the new one, for records not encrypted again yet.
    pub retired_wrap: String,
    /// The sharing state sealed under the new key.
    pub sharing: SaveSharing,
    /// All private group slots sealed under the new account key.
    #[serde(default)]
    pub own: Vec<ResealedSlot>,
    /// The new data key sealed to the server, exactly when `slots` has a server slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

/// The vault that a new key replaces, as this device read and checked it.
#[derive(Clone, Copy, Debug)]
pub struct Current<'a> {
    pub keys: &'a Keys,
    pub header: &'a Header,
    /// [`crate::Memory::seen`].
    pub seen: Option<i64>,
}

/// The sharing state that goes along with a new data key, from [`crate::Sharing::open`].
#[derive(Clone, Copy, Debug)]
pub struct State<'a> {
    pub identity: &'a Identity,
    pub trust: &'a Trust,
    /// Of the stored state.
    pub revision: i64,
}

/// What [`Keys::enable_end_to_end`] makes. Send `rotation`; once the server took it, use the rest in
/// place of what the device had.
#[derive(Clone, Debug)]
pub struct Closing {
    pub rotation: Rotation,
    pub header: Header,
    pub identity: Identity,
    pub trust: Trust,
    pub ring: KeyRing,
}

fn sorted(mut slots: Vec<Slot>) -> Vec<Slot> {
    slots.sort_by(|left, right| left.id.cmp(&right.id));
    slots
}

/// An unlocked vault: the data key and its key id.
#[derive(Clone)]
pub struct Keys {
    pub(crate) key: DataKey,
    kid: Kid,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Keys")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl Keys {
    pub fn new(key: DataKey, kid: Kid) -> Self {
        Self { key, kid }
    }

    /// A new data key and key id.
    pub fn generate(source: &mut dyn Random) -> Self {
        let kid = Kid::generate(source);
        Self::new(DataKey::generate(source), kid)
    }

    pub fn key(&self) -> &DataKey {
        &self.key
    }

    pub fn kid(&self) -> &Kid {
        &self.kid
    }

    /// `kid.key` in base64url, for the device's secret store.
    pub fn export(&self) -> Zeroizing<String> {
        let kid = self.kid.to_string();
        let key = Zeroizing::new(encode(self.key.bytes()));
        let mut text = Zeroizing::new(String::with_capacity(kid.len() + 1 + key.len()));
        text.push_str(&kid);
        text.push('.');
        text.push_str(&key);
        text
    }

    /// Reads what [`Keys::export`] wrote.
    pub fn import(text: &str) -> Result<Self, VaultError> {
        let (kid, key) = text
            .split_once('.')
            .ok_or_else(|| VaultError::invalid("keys must be kid.key"))?;
        let bytes = Zeroizing::new(decode(key, "key")?);
        let key: Zeroizing<[u8; KEY_BYTES]> = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::invalid("key must be 32 bytes"))?,
        );
        Ok(Self::new(DataKey::new(*key), Kid::parse(kid)?))
    }

    /// The proof of key possession the server checks on every change, base64url.
    pub fn proof(&self) -> Zeroizing<String> {
        Zeroizing::new(encode(self.proof_bytes().as_ref()))
    }

    fn proof_bytes(&self) -> Zeroizing<[u8; KEY_BYTES]> {
        let info = frame(PROOF, &[VAULT_SCHEME.as_bytes()]);
        hkdf(self.key.bytes(), Some(self.kid.bytes()), info)
    }

    /// `SHA-256(proof)`, base64url, which the server stores.
    pub fn verifier(&self) -> String {
        encode(&Sha256::digest(self.proof_bytes().as_ref()))
    }

    /// A passphrase slot with default Argon2id parameters and a fresh salt. Refuses passphrases
    /// under 12 characters.
    pub fn passphrase(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        passphrase: &str,
    ) -> Result<Slot, VaultError> {
        let kdf = KdfParams::generate(source);
        self.passphrase_with(source, id, label, passphrase, kdf)
    }

    /// A passphrase slot with the caller's Argon2id parameters, for clients that calibrate the
    /// cost to the machine. Refuses parameters outside the library's bounds and passphrases under
    /// 12 characters. Give every slot a fresh salt ([`KdfParams::generate`], then change the cost).
    pub fn passphrase_with(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<Slot, VaultError> {
        check_passphrase(passphrase)?;
        kdf.check()?;
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::Passphrase,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: Some(kdf),
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: None,
            stale: false,
        };
        slot.seal(
            source,
            &self.key,
            &self.kid,
            &Secret::Passphrase(passphrase),
        )
    }

    /// A recovery key slot.
    pub fn recovery(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        key: &RecoveryKey,
    ) -> Result<Slot, VaultError> {
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::RecoveryKey,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: None,
            stale: false,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::RecoveryKey(key))
    }

    /// A security key slot for the credential and salt of `target`: `output` is the credential's
    /// PRF output on that salt (32 bytes), and `rp_id` the relying party id the credential is
    /// bound to (ADR-012), sealed with the slot; [`Keys::check`] refuses a security key slot
    /// without one. [`crate::prf`] builds the WebAuthn options and reads `output` from the
    /// browser's credential.
    pub fn security_key(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        target: &Target,
        output: &[u8],
        rp_id: &str,
    ) -> Result<Slot, VaultError> {
        check_rp_id(rp_id)?;
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::SecurityKey,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: Some(encode(&target.prf_salt)),
            credential_id: Some(encode(&target.credential_id)),
            rp_id: Some(rp_id.to_owned()),
            salt: None,
            stale: false,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::SecurityKey(output))
    }

    /// A password slot (ADR-016) from `export_key`, the 64-byte OPAQUE export key of the
    /// registration, password change, enrollment, or sign-in that just finished, with a fresh
    /// salt. After a password change, make it with the same `id` and label as the slot it
    /// replaces and send it as a replacement right after the change finishes: the old slot
    /// opens only with the old password's export key.
    pub fn password(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        export_key: &[u8],
    ) -> Result<Slot, VaultError> {
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::Password,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: Some(encode(&password::new_salt(source))),
            stale: false,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::Password(export_key))
    }

    /// Checks that `secret` opens `slot` to this key, before the slot is sent (the "unwrap before
    /// save" rule; [`VaultError::WrongSecret`] otherwise). For a new security key slot, pass the
    /// output of a fresh assertion ([`crate::prf::Target::new`], [`crate::prf::request_options`]),
    /// never the output the creation returned: that one made the wrap, so it always passes, while
    /// some authenticators give a different output at creation than at every later unlock.
    pub fn confirm(&self, slot: &Slot, secret: &Secret<'_>) -> Result<(), VaultError> {
        if slot.open(&self.kid, secret)? == self.key {
            Ok(())
        } else {
            Err(VaultError::WrongSecret)
        }
    }

    /// The seal of a header with this key at `epoch` over `slots`.
    pub fn seal(&self, epoch: i64, verifier: &str, slots: &[Slot]) -> Result<String, VaultError> {
        let epoch = u64::try_from(epoch)
            .ok()
            .filter(|epoch| *epoch >= 1)
            .ok_or_else(|| VaultError::invalid("epoch must be at least 1"))?;
        let verifier = decode(verifier, "verifier")?;
        let slots = sorted(slots.to_vec());
        let count = u32::try_from(slots.len()).unwrap_or(u32::MAX);
        let mut fields = vec![
            self.kid.bytes().to_vec(),
            epoch.to_be_bytes().to_vec(),
            verifier,
            count.to_be_bytes().to_vec(),
        ];
        for slot in &slots {
            fields.push(slot.sealed_fields()?);
        }
        let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        let key = hkdf(self.key.bytes(), None, SEAL);
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::invalid("seal key"))?;
        mac.update(&frame(SEAL, &parts));
        Ok(encode(&mac.finalize().into_bytes()))
    }

    /// Checks a header read from the server: same key id, the verifier of this key, every slot
    /// with exactly the optional fields of its kind (a relying party id only and always on a
    /// security key slot, a salt only and always on a password slot), and a seal made with this
    /// key over exactly these slots at this epoch. Anything else is [`VaultError::Seal`]. Clients
    /// should also refuse an epoch lower than one they saw.
    pub fn check(&self, header: &Header) -> Result<(), VaultError> {
        known(header)?;
        let kid = Kid::parse(&header.kid).map_err(|_| VaultError::Seal)?;
        if kid != self.kid || header.verifier != self.verifier() {
            return Err(VaultError::Seal);
        }
        if header.slots.iter().any(|slot| slot.check().is_err()) {
            return Err(VaultError::Seal);
        }
        // What no seal can be made of is as broken as a wrong one.
        let expected = self
            .seal(header.epoch, &header.verifier, &header.slots)
            .map_err(|_| VaultError::Seal)?;
        let given = decode(&header.seal, "seal").map_err(|_| VaultError::Seal)?;
        let expected = decode(&expected, "seal")?;
        let key = hkdf(self.key.bytes(), None, SEAL);
        // Compare through a MAC verification, which runs in constant time.
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::invalid("seal key"))?;
        mac.update(&expected);
        let tag = mac.clone().finalize().into_bytes();
        let mut other = Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::invalid("seal key"))?;
        other.update(&given);
        other.verify(&tag).map_err(|_| VaultError::Seal)
    }

    /// [`Keys::check`], and refuses a header older than `seen`, the highest epoch this client
    /// stored for the account ([`VaultError::Rollback`]). Store `header.epoch` after each check:
    /// the seal alone cannot tell an old genuine header from the current one.
    pub fn current(&self, header: &Header, seen: i64) -> Result<(), VaultError> {
        self.check(header)?;
        if header.epoch < seen {
            return Err(VaultError::Rollback);
        }
        Ok(())
    }

    /// [`Keys::current`] with `Some(seen)`, [`Keys::check`] with `None`. Every operation that
    /// reads a header takes `seen`, so skipping the rollback check is a choice the caller makes
    /// in writing (`None`: the first time an account's vault is read on this device).
    pub fn verify(&self, header: &Header, seen: Option<i64>) -> Result<(), VaultError> {
        match seen {
            Some(seen) => self.current(header, seen),
            None => self.check(header),
        }
    }

    /// The request that creates the account's vault and stores its sharing key `identity`. A
    /// client sends it at the first sign-in without asking anything ([`crate::Standing::Create`]).
    ///
    /// `server` is the server's public key (`GET /auth/vault/server`) for an account that the
    /// server can open: no other slot is needed then. Without it, `slots` needs at least one.
    ///
    /// `epoch` is the higher of the server's start epoch (`GET /auth/vault/next`) and one above
    /// [`crate::Memory::epoch`]. Labels are trimmed as the server requires.
    pub fn create(
        &self,
        source: &mut dyn Random,
        identity: &Identity,
        slots: Vec<Slot>,
        server: Option<&str>,
        epoch: i64,
    ) -> Result<NewVault, VaultError> {
        let (slots, server_key) = self.admit(source, slots, server, identity.account())?;
        let header = self.header(slots, epoch)?;
        Ok(NewVault {
            scheme: header.scheme,
            kid: header.kid,
            verifier: header.verifier,
            seal: header.seal,
            slots: header.slots,
            epoch,
            sharing: identity.save(source, self, &Trust::new(), 0)?,
            server_key,
        })
    }

    /// `slots` with a server slot, and this key sealed to `server`; unchanged without one.
    fn admit(
        &self,
        source: &mut dyn Random,
        mut slots: Vec<Slot>,
        server: Option<&str>,
        account: &str,
    ) -> Result<(Vec<Slot>, Option<String>), VaultError> {
        if slots.iter().any(|slot| slot.kind == SlotKind::Server) {
            return Err(VaultError::invalid(
                "the library adds the server slot itself, from the server's key",
            ));
        }
        let Some(server) = server else {
            return Ok((slots, None));
        };
        let sealed = self.deposit(source, server, account)?;
        slots.push(Slot::server(&new_id(source)));
        Ok((slots, Some(sealed)))
    }

    /// A header with `slots`, sealed at `epoch`.
    pub(crate) fn header(&self, slots: Vec<Slot>, epoch: i64) -> Result<Header, VaultError> {
        if epoch < 1 {
            return Err(VaultError::invalid("a vault starts at epoch 1 or later"));
        }
        let slots = check_set(slots)?;
        let verifier = self.verifier();
        Ok(Header {
            scheme: VAULT_SCHEME.to_owned(),
            kid: self.kid.to_string(),
            epoch,
            seal: self.seal(epoch, &verifier, &slots)?,
            verifier,
            slots,
        })
    }

    /// Starts a change of `header`'s slots. [`Changes::finish`] checks the header first
    /// ([`Keys::verify`] with `seen`).
    pub fn change(&self, header: &Header, seen: Option<i64>) -> Changes<'_> {
        Changes {
            keys: self,
            header: header.clone(),
            seen,
            add: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
            server_key: None,
        }
    }

    /// The request that replaces the vault `current` with this key and `slots`, and the header the
    /// server will store when it accepts it (one epoch above the replaced one). A holder that keeps
    /// the vault itself, with no server in between, stores that header and its epoch.
    ///
    /// Complete a group read immediately before calling so the ring includes every private group.
    ///
    /// Who can open the account stays as it is: `server` is the server's public key exactly when
    /// the vault has a server slot. [`Keys::enable_end_to_end`] takes the server's access away.
    pub fn rotate(
        &self,
        source: &mut dyn Random,
        current: Current<'_>,
        slots: Vec<Slot>,
        state: State<'_>,
        ring: &KeyRing,
        server: Option<&str>,
    ) -> Result<(Rotation, Header), VaultError> {
        if server.is_some() != (current.header.access() == Access::Server) {
            return Err(VaultError::invalid(
                "a new key does not change who can open the account",
            ));
        }
        self.succeed(source, current, slots, state, ring, server)
    }

    /// Closes the account to the server: the request that replaces the data key with this one and
    /// the sharing key with a new one, under `slots`, none of which the server can open. Make a
    /// slot that the server never sees the secret of, and [`Keys::confirm`] it, before calling this.
    ///
    /// Complete a group read immediately before calling. The ring must have opened every group
    /// so the new trust can check its signed header on other devices.
    ///
    /// It protects what is written from then on. The server had the old keys, so afterwards renew
    /// every group the account manages ([`crate::KeyRing::chores`]), encrypt every record
    /// again, and say so in the setting until that is done. The accepted sharing keys count as not
    /// compared any more ([`Trust::uncompared`]).
    pub fn enable_end_to_end(
        &self,
        source: &mut dyn Random,
        current: Current<'_>,
        slots: Vec<Slot>,
        state: State<'_>,
        ring: &KeyRing,
    ) -> Result<Closing, VaultError> {
        let mut trust = state.trust.clone();
        trust.doubt();
        let ring = ring.close(state.identity.account(), &mut trust)?;
        let earlier = state.identity;
        let identity = trust.replace(source, earlier)?;
        let state = State {
            identity: &identity,
            trust: &trust,
            revision: state.revision,
        };
        let (mut rotation, header) = self.succeed(source, current, slots, state, &ring, None)?;
        rotation.sharing.public_key.vouch = Some(earlier.vouch_for(&identity.public())?);
        Ok(Closing {
            rotation,
            header,
            identity,
            trust,
            ring,
        })
    }

    fn succeed(
        &self,
        source: &mut dyn Random,
        current: Current<'_>,
        slots: Vec<Slot>,
        state: State<'_>,
        ring: &KeyRing,
        server: Option<&str>,
    ) -> Result<(Rotation, Header), VaultError> {
        let old = current.keys;
        old.verify(current.header, current.seen)?;
        if self.kid == old.kid || self.key == old.key {
            return Err(VaultError::invalid("a new key needs a new key id"));
        }
        let (slots, server_key) = self.admit(source, slots, server, state.identity.account())?;
        let epoch = current.header.epoch;
        let next = self.header(slots, next(epoch)?)?;
        let rotation = Rotation {
            epoch,
            proof: old.proof(),
            scheme: next.scheme.clone(),
            kid: next.kid.clone(),
            verifier: next.verifier.clone(),
            seal: next.seal.clone(),
            slots: next.slots.clone(),
            retired_seal: old.retire(epoch, &self.kid),
            retired_wrap: self.wrap_past(source, old)?,
            sharing: state
                .identity
                .save(source, self, state.trust, state.revision)?,
            own: ring.reseal(source, self)?,
            server_key,
        };
        Ok((rotation, next))
    }

    /// Encrypts application data under the data key. The associated data is the algorithm id and `label` (chosen by
    /// the application, for example `my-app/record/v1`) framed with `fields`, so a ciphertext
    /// never opens under another label or other fields. Put everything that names the data in
    /// `fields` (at least the record's kind and id): a server can otherwise swap two
    /// ciphertexts under the same label. [`Keys::seal_record`] does that for records.
    ///
    /// The result is one value to store: the algorithm id ([`RECORD_ALGORITHM`], one byte), the
    /// 24-byte nonce, and the ciphertext with its tag.
    pub fn encrypt(
        &self,
        source: &mut dyn Random,
        label: &str,
        fields: &[&[u8]],
        message: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let (nonce, ciphertext) = self.key.seal(
            source,
            message,
            &record_aad(RECORD_ALGORITHM, label, fields),
        )?;
        let mut sealed = Vec::with_capacity(1 + NONCE_BYTES + ciphertext.len());
        sealed.push(RECORD_ALGORITHM);
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// [`Keys::encrypt`] bound to the key id, `kind`, and `id`, so a record never opens as
    /// another record, another kind, or under another key.
    pub fn seal_record(
        &self,
        source: &mut dyn Random,
        label: &str,
        kind: &str,
        id: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let kid = self.kid.to_string();
        self.encrypt(
            source,
            label,
            &[kid.as_bytes(), kind.as_bytes(), id.as_bytes()],
            message,
        )
    }

    /// Opens what [`Keys::seal_record`] made with the same label, kind, and id; anything else
    /// is `Damaged`, and another algorithm id `UnknownAlgorithm`.
    pub fn open_record(
        &self,
        label: &str,
        kind: &str,
        id: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let kid = self.kid.to_string();
        self.decrypt(
            label,
            &[kid.as_bytes(), kind.as_bytes(), id.as_bytes()],
            sealed,
        )
    }

    /// Decrypts what [`Keys::encrypt`] made with the same label and fields. Refuses an
    /// algorithm id other than [`RECORD_ALGORITHM`] ([`VaultError::UnknownAlgorithm`]); a value
    /// too short to hold a nonce and a tag, or one that does not authenticate, is `Damaged`.
    pub fn decrypt(
        &self,
        label: &str,
        fields: &[&[u8]],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (&algorithm, rest) = sealed.split_first().ok_or(VaultError::Damaged)?;
        if algorithm != RECORD_ALGORITHM {
            return Err(VaultError::UnknownAlgorithm(algorithm));
        }
        let (nonce, ciphertext) = rest
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or(VaultError::Damaged)?;
        self.key
            .open(nonce, ciphertext, &record_aad(algorithm, label, fields))
    }
}

/// The associated data of a record: the algorithm id, then the label and fields, framed, so the
/// id byte in front of the ciphertext is authenticated as well.
pub(crate) fn record_aad(algorithm: u8, label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let algorithm = [algorithm];
    let mut all: Vec<&[u8]> = Vec::with_capacity(1 + fields.len());
    all.push(&algorithm);
    all.extend_from_slice(fields);
    frame(label, &all)
}

/// Refuses a header of a scheme this library does not know.
pub(crate) fn known(header: &Header) -> Result<(), VaultError> {
    if header.scheme == VAULT_SCHEME {
        Ok(())
    } else {
        Err(VaultError::UnknownVaultScheme(header.scheme.clone()))
    }
}

fn next(epoch: i64) -> Result<i64, VaultError> {
    epoch
        .checked_add(1)
        .ok_or_else(|| VaultError::invalid("epoch overflow"))
}

/// A slot as the server accepts it: a canonical id, a trimmed label, and exactly the optional
/// fields of its kind ([`Slot::check`]).
fn prepare(mut slot: Slot) -> Result<Slot, VaultError> {
    check_id(&slot.id)?;
    slot.label = label(&slot.label)?;
    slot.check()?;
    Ok(slot)
}

/// The server's rules of a whole slot set: at least one and at most [`MAX_SLOTS`], each kind
/// within its limit, unique ids, one slot per security key credential, and never a password
/// slot alone (a password reset would lose the data key with it, ADR-016). Returns the slots
/// prepared and sorted.
fn check_set(slots: Vec<Slot>) -> Result<Vec<Slot>, VaultError> {
    let slots = slots
        .into_iter()
        .map(prepare)
        .collect::<Result<Vec<_>, _>>()?;
    if slots.is_empty() {
        return Err(VaultError::invalid("a vault needs at least one slot"));
    }
    if slots.len() > MAX_SLOTS {
        return Err(VaultError::invalid("a vault holds at most 24 slots"));
    }
    for (kind, max) in [
        (SlotKind::Passphrase, 1),
        (SlotKind::RecoveryKey, 10),
        (SlotKind::SecurityKey, 10),
        (SlotKind::Password, 1),
        (SlotKind::Server, 1),
    ] {
        if slots.iter().filter(|slot| slot.kind == kind).count() > max {
            return Err(VaultError::invalid(format!(
                "a vault holds at most {max} {} slots",
                kind.as_str()
            )));
        }
    }
    let mut ids: Vec<&str> = slots.iter().map(|slot| slot.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != slots.len() {
        return Err(VaultError::invalid("slot ids must be unique"));
    }
    let mut credentials: Vec<&str> = slots
        .iter()
        .filter_map(|slot| slot.credential_id.as_deref())
        .collect();
    let count = credentials.len();
    credentials.sort_unstable();
    credentials.dedup();
    if credentials.len() != count {
        return Err(VaultError::invalid(
            "each security key may have only one slot",
        ));
    }
    if slots.iter().all(|slot| slot.kind == SlotKind::Password) {
        return Err(VaultError::invalid(
            "a password slot cannot be the only slot: add a recovery key or another slot",
        ));
    }
    Ok(sorted(slots))
}

/// A change of a vault's slots being built: removals, then replacements, then additions, as the
/// server applies them.
#[derive(Debug)]
pub struct Changes<'a> {
    keys: &'a Keys,
    header: Header,
    seen: Option<i64>,
    add: Vec<Slot>,
    replace: Vec<Slot>,
    remove: Vec<String>,
    server_key: Option<String>,
}

impl Changes<'_> {
    /// Lets the server open `account` again: adds a server slot, with the data key sealed to the
    /// server's public key `server` (`GET /auth/vault/server`). Nothing is encrypted again. The
    /// server can read everything under this key from the moment it gets the request, also when it
    /// refuses it, so only a new key ([`Keys::enable_end_to_end`]) takes that back.
    pub fn open_to_server(
        mut self,
        source: &mut dyn Random,
        server: &str,
        account: &str,
    ) -> Result<Self, VaultError> {
        self.server_key = Some(self.keys.deposit(source, server, account)?);
        self.add.push(Slot::server(&new_id(source)));
        Ok(self)
    }

    #[must_use]
    pub fn insert(mut self, slot: Slot) -> Self {
        self.add.push(slot);
        self
    }

    #[must_use]
    pub fn replace(mut self, slot: Slot) -> Self {
        self.replace.push(slot);
        self
    }

    #[must_use]
    pub fn remove(mut self, id: impl Into<String>) -> Self {
        self.remove.push(id.into());
        self
    }

    /// Checks the header ([`Keys::check`]), then returns the request and the header the server
    /// will store when it accepts it. Applies the server's rules: each slot id at most once,
    /// removals, then replacements (same kind), then additions, and the limits of a slot set.
    pub fn finish(self) -> Result<(Change, Header), VaultError> {
        self.keys.verify(&self.header, self.seen)?;
        if self.add.is_empty() && self.replace.is_empty() && self.remove.is_empty() {
            return Err(VaultError::invalid("the change is empty"));
        }
        let add = self
            .add
            .into_iter()
            .map(prepare)
            .collect::<Result<Vec<_>, _>>()?;
        let replace = self
            .replace
            .into_iter()
            .map(prepare)
            .collect::<Result<Vec<_>, _>>()?;
        let mut named: Vec<&str> = self
            .remove
            .iter()
            .map(String::as_str)
            .chain(replace.iter().map(|slot| slot.id.as_str()))
            .chain(add.iter().map(|slot| slot.id.as_str()))
            .collect();
        let count = named.len();
        named.sort_unstable();
        named.dedup();
        if named.len() != count {
            return Err(VaultError::invalid(
                "each slot may appear only once in a change",
            ));
        }
        let server = |slot: &&Slot| slot.kind == SlotKind::Server;
        if add.iter().filter(server).count() != usize::from(self.server_key.is_some()) {
            return Err(VaultError::invalid(
                "the library adds the server slot itself, from the server's key",
            ));
        }
        let mut stored = self.header.slots.iter().filter(server);
        if stored.any(|slot| named_in(&self.remove, &replace, &slot.id)) {
            return Err(VaultError::invalid(
                "only a new key takes the server's access away",
            ));
        }
        let mut slots = self.header.slots.clone();
        for id in &self.remove {
            let position = slots
                .iter()
                .position(|slot| &slot.id == id)
                .ok_or(VaultError::MissingSlot)?;
            slots.remove(position);
        }
        for slot in &replace {
            let stored = slots
                .iter_mut()
                .find(|stored| stored.id == slot.id)
                .ok_or(VaultError::MissingSlot)?;
            if stored.kind != slot.kind {
                return Err(VaultError::invalid("a slot keeps its kind"));
            }
            *stored = slot.clone();
        }
        for slot in &add {
            if slots.iter().any(|stored| stored.id == slot.id) {
                return Err(VaultError::invalid("a slot with this id already exists"));
            }
            slots.push(slot.clone());
        }
        if slots.is_empty() {
            return Err(VaultError::invalid("at least one slot must remain"));
        }
        let slots = check_set(slots)?;
        let epoch = next(self.header.epoch)?;
        let seal = self.keys.seal(epoch, &self.header.verifier, &slots)?;
        let header = Header {
            scheme: self.header.scheme.clone(),
            kid: self.header.kid.clone(),
            epoch,
            verifier: self.header.verifier.clone(),
            seal: seal.clone(),
            slots: sorted(slots),
        };
        let change = Change {
            epoch: self.header.epoch,
            proof: self.keys.proof(),
            seal,
            add,
            replace,
            remove: self.remove,
            server_key: self.server_key,
        };
        Ok((change, header))
    }
}

fn named_in(remove: &[String], replace: &[Slot], id: &str) -> bool {
    remove.iter().any(|removed| removed == id) || replace.iter().any(|slot| slot.id == id)
}

/// Opens `header` with the secret of slot `id`: unwraps the data key (only `rsauth/v1` slots
/// open), then checks the header with it ([`Keys::verify`] with
/// `seen`), so a vault the server changed, or rolled back below `seen`, never unlocks.
pub fn unlock(
    header: &Header,
    id: &str,
    secret: &Secret<'_>,
    seen: Option<i64>,
) -> Result<Keys, VaultError> {
    known(header)?;
    let kid = Kid::parse(&header.kid)?;
    let slot = header
        .slots
        .iter()
        .find(|slot| slot.id == id)
        .ok_or(VaultError::MissingSlot)?;
    if slot.scheme != SCHEME {
        return Err(VaultError::UnknownScheme(slot.scheme.clone()));
    }
    let key = slot.open(&kid, secret)?;
    let keys = Keys::new(key, kid);
    keys.verify(header, seen)?;
    Ok(keys)
}

impl std::fmt::Debug for Change {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Change")
            .field("epoch", &self.epoch)
            .field("add", &self.add.len())
            .field("replace", &self.replace.len())
            .field("remove", &self.remove)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Rotation")
            .field("epoch", &self.epoch)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NewVault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewVault")
            .field("kid", &self.kid)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}
