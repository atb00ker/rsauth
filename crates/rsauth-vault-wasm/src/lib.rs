//! WebAssembly bindings to `rsauth-vault` (ADR-007) for the npm package `@rsauth/vault`, whose
//! typed wrapper is `packages/vault/ts/index.ts`.
//!
//! Keys cross the boundary as the text of `Keys::export` (`kid.key`, base64url), which the
//! application keeps in its secret store. Headers, slots and request bodies cross as the JSON the
//! vault routes use. Errors are thrown as `Error`s whose `name` is the `VaultError` variant, so
//! an application can tell a wrong secret from a forged vault. Randomness comes from
//! `crypto.getRandomValues`.

use js_sys::Error;
use rsauth_vault::prf::{self, Attachment, Credential, Setup, Target};
use rsauth_vault::{
    Access, Caller, Current, DeviceKey, Envelope, FILE_HEADER_BYTES, Familiarity, FileOpener,
    FileSealer, Group, GroupChange, GroupExport, GroupHeader, GroupState, Header, Identity, Keys,
    Memory, PublicKey, RecoveryKey, RetiredKey, Seat, Secret, Sharing, Slot, Standing, State,
    Trust, VaultError, new_id, new_prf_salt, unlock,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::{JsValue, wasm_bindgen};
use zeroize::Zeroizing;

fn system(bytes: &mut [u8]) {
    // The browser's generator does not fail; a platform without one cannot encrypt at all.
    getrandom::fill(bytes).expect("the platform has a secure random generator");
}

fn thrown(error: VaultError) -> JsValue {
    let name = match &error {
        VaultError::Invalid(_) => "Invalid",
        VaultError::WeakPassphrase(_) => "WeakPassphrase",
        VaultError::RecoveryTypo => "RecoveryTypo",
        VaultError::WrongSecret => "WrongSecret",
        VaultError::Seal => "Seal",
        VaultError::Rollback => "Rollback",
        VaultError::Restored => "Restored",
        VaultError::UnknownScheme(_) => "UnknownScheme",
        VaultError::UnknownVaultScheme(_) => "UnknownVaultScheme",
        VaultError::UnknownAlgorithm(_) => "UnknownAlgorithm",
        VaultError::Unproven => "Unproven",
        VaultError::OtherKey => "OtherKey",
        VaultError::MissingSlot => "MissingSlot",
        VaultError::Damaged => "Damaged",
        VaultError::NoPrf => "NoPrf",
        VaultError::StalePassword => "StalePassword",
        VaultError::Untrusted(_) => "Untrusted",
        VaultError::KeyChanged(_) => "KeyChanged",
        VaultError::StartedOver => "StartedOver",
        VaultError::OnlyMyDevices => "OnlyMyDevices",
        _ => "Invalid",
    };
    let thrown = Error::new(&error.to_string());
    thrown.set_name(name);
    if let VaultError::Untrusted(account) | VaultError::KeyChanged(account) = &error {
        // Setting a property of a fresh `Error` cannot fail.
        let _ = js_sys::Reflect::set(&thrown, &"account".into(), &account.into());
    }
    thrown.into()
}

fn invalid(message: impl std::fmt::Display) -> JsValue {
    thrown(VaultError::Invalid(message.to_string()))
}

fn read<T: DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(invalid)
}

fn write<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::json_compatible();
    value.serialize(&serializer).map_err(invalid)
}

fn keys(text: &str) -> Result<Keys, JsValue> {
    Keys::import(text).map_err(thrown)
}

/// A new data key and key id, as `kid.key`.
#[wasm_bindgen(js_name = generateKeys)]
pub fn generate_keys() -> String {
    Keys::generate(&mut system).export().to_string()
}

/// The key id of `keys`.
#[wasm_bindgen(js_name = keyId)]
pub fn key_id(keys_text: &str) -> Result<String, JsValue> {
    Ok(keys(keys_text)?.kid().to_string())
}

/// A new slot id (a random UUID).
#[wasm_bindgen(js_name = newSlotId)]
pub fn new_slot_id() -> String {
    new_id(&mut system)
}

/// A new recovery key, formatted for the user to write down.
#[wasm_bindgen(js_name = newRecoveryKey)]
pub fn new_recovery_key() -> String {
    RecoveryKey::generate(&mut system).format()
}

/// A new PRF salt for a security key slot (32 bytes).
#[wasm_bindgen(js_name = newPrfSalt)]
pub fn new_prf_salt_bytes() -> Vec<u8> {
    new_prf_salt(&mut system).to_vec()
}

/// A passphrase slot (default Argon2id parameters, fresh salt). Throws `WeakPassphrase`.
#[wasm_bindgen(js_name = passphraseSlot)]
pub fn passphrase_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    passphrase: &str,
) -> Result<JsValue, JsValue> {
    let passphrase = Zeroizing::new(passphrase.to_owned());
    let slot = keys(keys_text)?
        .passphrase(&mut system, id, label, &passphrase)
        .map_err(thrown)?;
    write(&slot)
}

/// A recovery key slot. Throws `RecoveryTypo` for a mistyped key.
#[wasm_bindgen(js_name = recoverySlot)]
pub fn recovery_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    recovery: &str,
) -> Result<JsValue, JsValue> {
    let recovery = RecoveryKey::parse(recovery).map_err(thrown)?;
    let slot = keys(keys_text)?
        .recovery(&mut system, id, label, &recovery)
        .map_err(thrown)?;
    write(&slot)
}

/// A security key slot: `output` is the credential's WebAuthn PRF output on `prf_salt`, bound to
/// the relying party id `rp_id` of the credential (required: ADR-012).
#[wasm_bindgen(js_name = securityKeySlot)]
pub fn security_key_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    credential_id: &[u8],
    prf_salt: &[u8],
    output: &[u8],
    rp_id: &str,
) -> Result<JsValue, JsValue> {
    let target = Target::new(credential_id, prf_salt).map_err(thrown)?;
    let slot = keys(keys_text)?
        .security_key(&mut system, id, label, &target, output, rp_id)
        .map_err(thrown)?;
    write(&slot)
}

/// A password slot (ADR-016) wrapped under the key derived from `export_key`, the 64-byte OPAQUE
/// export key of the registration, password change, enrollment, or sign-in that just finished.
#[wasm_bindgen(js_name = passwordSlot)]
pub fn password_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    export_key: &[u8],
) -> Result<JsValue, JsValue> {
    let export_key = Zeroizing::new(export_key.to_vec());
    let slot = keys(keys_text)?
        .password(&mut system, id, label, &export_key)
        .map_err(thrown)?;
    write(&slot)
}

/// Who a vault-only credential is for, as the wrapper passes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeySetup {
    rp_id: String,
    rp_name: String,
    account: String,
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    attachment: Option<String>,
}

/// `PublicKeyCredentialCreationOptionsJSON` of a vault-only credential evaluating PRF on
/// `prf_salt`, excluding the credentials of `slots` (`null` for none) at the same relying party.
#[wasm_bindgen(js_name = securityKeyCreationOptions)]
pub fn security_key_creation_options(
    setup: JsValue,
    prf_salt: &[u8],
    slots: JsValue,
) -> Result<JsValue, JsValue> {
    let input: KeySetup = read(setup)?;
    let slots: Option<Vec<Slot>> = read(slots)?;
    let attachment = match input.attachment.as_deref() {
        None | Some("any") => Attachment::Any,
        Some("security_key") => Attachment::SecurityKey,
        Some("platform") => Attachment::Platform,
        Some(_) => return Err(invalid("attachment must be any, security_key, or platform")),
    };
    let setup = Setup::new(input.rp_id, input.rp_name, input.account, input.name)
        .display(input.display_name)
        .attachment(attachment)
        .exclude(slots.as_deref().unwrap_or_default());
    write(&setup.options(&mut system, prf_salt).map_err(thrown)?)
}

/// Request options that unlock with any security key slot of `slots` serving `rp_id`.
#[wasm_bindgen(js_name = securityKeyRequestOptions)]
pub fn security_key_request_options(rp_id: &str, slots: JsValue) -> Result<JsValue, JsValue> {
    let slots: Vec<Slot> = read(slots)?;
    let targets = Target::slots(rp_id, &slots).map_err(thrown)?;
    write(&prf::request_options(&mut system, rp_id, &targets).map_err(thrown)?)
}

/// Request options that evaluate PRF on `prf_salt` with one credential that has no slot yet.
#[wasm_bindgen(js_name = securityKeyEvaluationOptions)]
pub fn security_key_evaluation_options(
    rp_id: &str,
    credential_id: &[u8],
    prf_salt: &[u8],
) -> Result<JsValue, JsValue> {
    let target = Target::new(credential_id, prf_salt).map_err(thrown)?;
    write(&prf::request_options(&mut system, rp_id, &[target]).map_err(thrown)?)
}

/// The server's second-factor creation options with the PRF input `prf_salt`.
#[wasm_bindgen(js_name = extendCreationOptions)]
pub fn extend_creation_options(options: JsValue, prf_salt: &[u8]) -> Result<JsValue, JsValue> {
    let mut options: serde_json::Value = read(options)?;
    prf::extend_creation(&mut options, prf_salt).map_err(thrown)?;
    write(&options)
}

#[derive(Serialize)]
struct Extended {
    options: serde_json::Value,
    count: usize,
}

/// The server's second-factor request options with the salts of `slots` for the allowed
/// credentials that hold one, and how many did.
#[wasm_bindgen(js_name = extendRequestOptions)]
pub fn extend_request_options(options: JsValue, slots: JsValue) -> Result<JsValue, JsValue> {
    let mut options: serde_json::Value = read(options)?;
    let slots: Vec<Slot> = read(slots)?;
    let count = prf::extend_request(&mut options, &slots).map_err(thrown)?;
    write(&Extended { options, count })
}

/// A credential's JSON without its PRF result, for the server.
#[wasm_bindgen(js_name = withoutPrf)]
pub fn without_prf(credential: JsValue) -> Result<JsValue, JsValue> {
    let mut credential: serde_json::Value = read(credential)?;
    prf::strip(&mut credential);
    write(&credential)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Read {
    credential_id: Vec<u8>,
    /// Wiped here once written out; the JavaScript copy is the caller's.
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<Zeroizing<Vec<u8>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discoverable: Option<bool>,
}

/// The credential id and PRF output of a new credential. Throws `NoPrf`.
#[wasm_bindgen(js_name = readCreated)]
pub fn read_created(credential: JsValue) -> Result<JsValue, JsValue> {
    let credential: Credential = read(credential)?;
    let created = credential.created().map_err(thrown)?;
    write(&Read {
        credential_id: created.credential_id,
        output: created
            .output
            .as_ref()
            .map(|output| Zeroizing::new(output.bytes().to_vec())),
        discoverable: created.discoverable,
    })
}

/// The credential id and PRF output of an assertion. Throws `NoPrf`.
#[wasm_bindgen(js_name = readAsserted)]
pub fn read_asserted(credential: JsValue) -> Result<JsValue, JsValue> {
    let credential: Credential = read(credential)?;
    let asserted = credential.asserted().map_err(thrown)?;
    write(&Read {
        credential_id: asserted.credential_id,
        output: Some(Zeroizing::new(asserted.output.bytes().to_vec())),
        discoverable: None,
    })
}

#[derive(Serialize)]
struct Opened {
    keys: String,
    slot: String,
}

/// The keys from the security key slot of an assertion's credential (`seen` as for `open`).
#[wasm_bindgen(js_name = openWithSecurityKey)]
pub fn open_with_security_key(
    header: JsValue,
    credential: JsValue,
    seen: Option<f64>,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let credential: Credential = read(credential)?;
    let (keys, slot) = prf::open(&header, &credential, seen).map_err(thrown)?;
    write(&Opened {
        keys: keys.export().to_string(),
        slot,
    })
}

/// The `POST /auth/vault` body for `slots` and the sharing key `identity_text`, sealed for the
/// start epoch `epoch` (1 or more). With `server`, the server's public key, the server can open
/// the account: its slot is added and the key sealed to it.
#[wasm_bindgen(js_name = createVault)]
pub fn create_vault(
    keys_text: &str,
    identity_text: &str,
    slots: JsValue,
    server: Option<String>,
    epoch: f64,
) -> Result<JsValue, JsValue> {
    let slots: Vec<Slot> = read(slots)?;
    let epoch = crate::epoch(epoch)
        .filter(|epoch| *epoch >= 1)
        .ok_or_else(|| invalid("epoch must be a whole number from 1."))?;
    let created = keys(keys_text)?.create(
        &mut system,
        &identity(identity_text)?,
        slots,
        server.as_deref(),
        epoch,
    );
    write(&created.map_err(thrown)?)
}

/// What unlocks a slot, as the wrapper passes it.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Unlock {
    Passphrase {
        passphrase: Zeroizing<String>,
    },
    RecoveryKey {
        recovery: Zeroizing<String>,
    },
    SecurityKey {
        output: Zeroizing<Vec<u8>>,
    },
    Password {
        #[serde(rename = "exportKey")]
        export_key: Zeroizing<Vec<u8>>,
    },
}

/// The keys from slot `id` of `header`, after its seal checked and its epoch is not below
/// `seen` (`null` only on a first read). Throws `WrongSecret`, `StalePassword` (a password slot
/// made with an earlier password), `Seal`, `Rollback`, `RecoveryTypo`, `MissingSlot`, or
/// `UnknownScheme`.
#[wasm_bindgen]
pub fn open(
    header: JsValue,
    id: &str,
    secret: JsValue,
    seen: Option<f64>,
) -> Result<String, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let secret: Unlock = read(secret)?;
    let opened = match &secret {
        Unlock::Passphrase { passphrase } => {
            unlock(&header, id, &Secret::Passphrase(passphrase), seen)
        }
        Unlock::RecoveryKey { recovery } => {
            let recovery = RecoveryKey::parse(recovery).map_err(thrown)?;
            unlock(&header, id, &Secret::RecoveryKey(&recovery), seen)
        }
        Unlock::SecurityKey { output } => unlock(&header, id, &Secret::SecurityKey(output), seen),
        Unlock::Password { export_key } => unlock(&header, id, &Secret::Password(export_key), seen),
    };
    Ok(opened.map_err(thrown)?.export().to_string())
}

/// Checks a header with the keys: the seal (`Seal`) and that its epoch is not below `seen`, the
/// highest epoch the application stored (`Rollback`).
#[wasm_bindgen]
pub fn check(keys_text: &str, header: JsValue, seen: f64) -> Result<(), JsValue> {
    let seen = epoch(seen).ok_or_else(|| invalid("seen must be a whole number from 0."))?;
    let header: Header = read(header)?;
    keys(keys_text)?.current(&header, seen).map_err(thrown)
}

/// Throws `WrongSecret` unless `secret` opens `slot` to `keys`: check a new slot with a fresh
/// unlock before sending it.
#[wasm_bindgen(js_name = confirmSlot)]
pub fn confirm_slot(keys_text: &str, slot: JsValue, secret: JsValue) -> Result<(), JsValue> {
    let slot: Slot = read(slot)?;
    let secret: Unlock = read(secret)?;
    let keys = keys(keys_text)?;
    match &secret {
        Unlock::Passphrase { passphrase } => keys.confirm(&slot, &Secret::Passphrase(passphrase)),
        Unlock::RecoveryKey { recovery } => {
            let recovery = RecoveryKey::parse(recovery).map_err(thrown)?;
            keys.confirm(&slot, &Secret::RecoveryKey(&recovery))
        }
        Unlock::SecurityKey { output } => keys.confirm(&slot, &Secret::SecurityKey(output)),
        Unlock::Password { export_key } => keys.confirm(&slot, &Secret::Password(export_key)),
    }
    .map_err(thrown)
}

/// The largest integer a JavaScript number holds exactly (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// An optional epoch from JavaScript: `null` or `undefined` skips the rollback check.
fn epochs(seen: Option<f64>) -> Result<Option<i64>, JsValue> {
    seen.map(|seen| epoch(seen).ok_or_else(|| invalid("seen must be a whole number from 0.")))
        .transpose()
}

/// An epoch from JavaScript: a whole number from 0 to `Number.MAX_SAFE_INTEGER`. Anything else
/// (`NaN` from `undefined`, a fraction, a negative number) would quietly turn the check off.
fn epoch(seen: f64) -> Option<i64> {
    (seen.fract() == 0.0 && (0.0..=MAX_SAFE).contains(&seen)).then_some(seen as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_must_be_whole_safe_numbers() {
        assert_eq!(epoch(0.0), Some(0));
        assert_eq!(epoch(-0.0), Some(0));
        assert_eq!(epoch(7.0), Some(7));
        assert_eq!(epoch(MAX_SAFE), Some(9_007_199_254_740_991));
        for bad in [f64::NAN, f64::INFINITY, -1.0, 1.5, MAX_SAFE + 2.0] {
            assert_eq!(epoch(bad), None, "{bad}");
        }
    }
}

/// What a change does to the slots.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edit {
    #[serde(default)]
    insert: Vec<Slot>,
    #[serde(default)]
    replace: Vec<Slot>,
    #[serde(default)]
    remove: Vec<String>,
    /// Lets the server open the account again (switching back, ADR-029).
    #[serde(default)]
    open_to_server: Option<Opening>,
}

/// The server's public key and the account, for a server slot.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Opening {
    server: String,
    account: String,
}

#[derive(Serialize)]
struct Edited {
    change: rsauth_vault::Change,
    header: Header,
}

/// The `PATCH /auth/vault` body (`change`) and the header the server will store (`header`).
#[wasm_bindgen]
pub fn change(
    keys_text: &str,
    header: JsValue,
    edit: JsValue,
    seen: Option<f64>,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let edit: Edit = read(edit)?;
    let keys = keys(keys_text)?;
    let mut changes = keys.change(&header, seen);
    for slot in edit.insert {
        changes = changes.insert(slot);
    }
    for slot in edit.replace {
        changes = changes.replace(slot);
    }
    for id in edit.remove {
        changes = changes.remove(id);
    }
    if let Some(opening) = edit.open_to_server {
        changes = changes
            .open_to_server(&mut system, &opening.server, &opening.account)
            .map_err(thrown)?;
    }
    let (change, header) = changes.finish().map_err(thrown)?;
    write(&Edited { change, header })
}

#[derive(Serialize)]
struct Rotated {
    rotation: rsauth_vault::Rotation,
    header: Header,
}

/// The account's sharing state as `rotate` and `onlyMyDevices` carry it over.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Carried {
    identity: Zeroizing<String>,
    trust: Trust,
    revision: i64,
}

/// The `POST /auth/vault/rotate` body (`rotation`): `next` replaces `current` with `slots` (made
/// with `next`) and carries the sharing state `state` over, and the header the server will store
/// (`header`). With `server`, the server's public key, the new key goes to the server too: give it
/// while the account has a server slot, and only then. Applications with groups use
/// `rsauth-vault` from their own WebAssembly module.
#[wasm_bindgen]
pub fn rotate(
    next: &str,
    current: &str,
    header: JsValue,
    slots: JsValue,
    seen: Option<f64>,
    state: JsValue,
    server: Option<String>,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let slots: Vec<Slot> = read(slots)?;
    let state: Carried = read(state)?;
    let identity = identity(&state.identity)?;
    let current = keys(current)?;
    let (rotation, header) = keys(next)?
        .rotate(
            &mut system,
            Current {
                keys: &current,
                header: &header,
                seen,
            },
            slots,
            State {
                identity: &identity,
                trust: &state.trust,
                revision: state.revision,
            },
            &rsauth_vault::KeyRing::new(),
            server.as_deref(),
        )
        .map_err(thrown)?;
    write(&Rotated { rotation, header })
}

#[derive(Serialize)]
struct Closed {
    rotation: rsauth_vault::Rotation,
    header: Header,
    identity: Zeroizing<String>,
    trust: Trust,
}

/// The switch to "Only my devices can open it" (ADR-029): the `POST /auth/vault/rotate` body
/// (`rotation`) that replaces the data key and the sharing key and removes the server slot, the
/// header the server will store, and the new sharing key and trust to keep once the server took
/// it. Applications with groups use `rsauth-vault` from their own WebAssembly module.
#[wasm_bindgen(js_name = onlyMyDevices)]
pub fn only_my_devices(
    next: &str,
    current: &str,
    header: JsValue,
    slots: JsValue,
    seen: Option<f64>,
    state: JsValue,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let slots: Vec<Slot> = read(slots)?;
    let state: Carried = read(state)?;
    let identity = identity(&state.identity)?;
    let current = keys(current)?;
    let closing = keys(next)?
        .only_my_devices(
            &mut system,
            Current {
                keys: &current,
                header: &header,
                seen,
            },
            slots,
            State {
                identity: &identity,
                trust: &state.trust,
                revision: state.revision,
            },
            &rsauth_vault::KeyRing::new(),
        )
        .map_err(thrown)?;
    write(&Closed {
        rotation: closing.rotation,
        header: closing.header,
        identity: closing.identity.export(),
        trust: closing.trust,
    })
}

/// The data key sealed to the server's public key `server`, for `account`.
#[wasm_bindgen]
pub fn deposit(keys_text: &str, server: &str, account: &str) -> Result<String, JsValue> {
    keys(keys_text)?
        .deposit(&mut system, server, account)
        .map_err(thrown)
}

/// The `PUT /auth/vault/server` body that gives the server its copy again, after checking that
/// these keys sealed `header` with a server slot in it.
#[wasm_bindgen]
pub fn repair(
    keys_text: &str,
    header: JsValue,
    server: &str,
    account: &str,
) -> Result<JsValue, JsValue> {
    let header: Header = read(header)?;
    let repair = keys(keys_text)?
        .repair(&mut system, &header, server, account)
        .map_err(thrown)?;
    write(&repair)
}

/// Where to keep what this device remembers of an account: the server's address and the username
/// as the person typed it.
#[wasm_bindgen(js_name = memoryPlace)]
pub fn memory_place(server: &str, username: &str) -> String {
    Memory::place(server, username)
}

/// A key pair that a device makes for one `POST /auth/vault/open` (`rsauth_vault::DeviceKey`).
#[wasm_bindgen(js_name = DeviceKey)]
#[derive(Debug)]
pub struct WasmDeviceKey(DeviceKey);

#[wasm_bindgen(js_class = DeviceKey)]
impl WasmDeviceKey {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(DeviceKey::generate(&mut system))
    }

    /// The body's `deviceKey`.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> String {
        self.0.public().to_owned()
    }

    /// The keys from the server's answer, checked against `header`. Throws `OnlyMyDevices` when
    /// `memory` says that this device saw the account closed to the server.
    pub fn open(
        &self,
        memory: JsValue,
        header: JsValue,
        account: &str,
        sealed: &str,
    ) -> Result<String, JsValue> {
        let memory: Memory = read(memory)?;
        let header: Header = read(header)?;
        let keys = self
            .0
            .open(&memory, &header, account, sealed)
            .map_err(thrown)?;
        Ok(keys.export().to_string())
    }
}

impl Default for WasmDeviceKey {
    fn default() -> Self {
        Self::new()
    }
}

fn field_bytes(fields: &[String]) -> Vec<&[u8]> {
    fields.iter().map(String::as_bytes).collect()
}

/// Encrypts `message` under the data key, bound to `label` and `fields`: the algorithm id
/// (one byte), the nonce, and the ciphertext, as one value to store.
#[wasm_bindgen]
pub fn encrypt(
    keys_text: &str,
    label: &str,
    fields: Vec<String>,
    message: &[u8],
) -> Result<Vec<u8>, JsValue> {
    keys(keys_text)?
        .encrypt(&mut system, label, &field_bytes(&fields), message)
        .map_err(thrown)
}

/// Decrypts what `encrypt` made with the same label and fields. Throws `Damaged`, or
/// `UnknownAlgorithm` for another algorithm id.
#[wasm_bindgen]
pub fn decrypt(
    keys_text: &str,
    label: &str,
    fields: Vec<String>,
    sealed: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let plain = keys(keys_text)?
        .decrypt(label, &field_bytes(&fields), sealed)
        .map_err(thrown)?;
    Ok(plain.to_vec())
}

/// Encrypts a record's JSON text as the envelope `{ kid, sealed }` (ADR-023).
#[wasm_bindgen(js_name = sealJson)]
pub fn seal_json(
    keys_text: &str,
    label: &str,
    kind: &str,
    id: &str,
    json: &str,
) -> Result<JsValue, JsValue> {
    let envelope = keys(keys_text)?
        .seal_json(&mut system, label, kind, id, json)
        .map_err(thrown)?;
    write(&envelope)
}

/// The JSON text of an envelope. Throws `OtherKey` or `Damaged`.
#[wasm_bindgen(js_name = openJson)]
pub fn open_json(
    keys_text: &str,
    label: &str,
    kind: &str,
    id: &str,
    envelope: JsValue,
) -> Result<String, JsValue> {
    let envelope: Envelope = read(envelope)?;
    let json = keys(keys_text)?
        .open_json(label, kind, id, &envelope)
        .map_err(thrown)?;
    Ok(json.to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Stood {
    standing: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<Memory>,
}

/// What this device does with the account's records (`rsauth_vault::standing`): `create`,
/// `ask_server`, `locked`, or `ready` with the memory to store before sending anything. Throws
/// `Unproven`, `Rollback`, `Seal`, `StartedOver`, `MissingSlot`, or `UnknownVaultScheme`.
#[wasm_bindgen]
pub fn standing(
    held: Option<String>,
    memory: JsValue,
    header: JsValue,
    retired: JsValue,
) -> Result<JsValue, JsValue> {
    let held = held.as_deref().map(keys).transpose()?;
    let memory: Memory = read(memory)?;
    let header: Option<Header> = read(header)?;
    let retired: Vec<RetiredKey> = read(retired)?;
    let standing = rsauth_vault::standing(held.as_ref(), &memory, header.as_ref(), &retired);
    write(&match standing.map_err(thrown)? {
        Standing::Create => Stood {
            standing: "create",
            memory: None,
        },
        Standing::AskServer => Stood {
            standing: "ask_server",
            memory: None,
        },
        Standing::Locked => Stood {
            standing: "locked",
            memory: None,
        },
        Standing::Ready(memory) => Stood {
            standing: "ready",
            memory: Some(memory),
        },
    })
}

/// The key that `keys_text` replaced, from its retired entry. Throws `OtherKey`, `Damaged`, or
/// `Unproven`.
#[wasm_bindgen(js_name = openRetired)]
pub fn open_retired(keys_text: &str, retired: JsValue) -> Result<String, JsValue> {
    let retired: RetiredKey = read(retired)?;
    let old = keys(keys_text)?.open_retired(&retired).map_err(thrown)?;
    Ok(old.export().to_string())
}

/// Seals one file chunk by chunk (`rsauth_vault::FileSealer`).
#[wasm_bindgen(js_name = FileSealer)]
#[derive(Debug)]
pub struct WasmFileSealer(FileSealer);

#[wasm_bindgen(js_class = FileSealer)]
impl WasmFileSealer {
    #[wasm_bindgen(constructor)]
    pub fn new(keys_text: &str, label: &str, id: &str) -> Result<Self, JsValue> {
        Ok(Self(keys(keys_text)?.file_sealer(&mut system, label, id)))
    }

    /// The first bytes of the sealed file.
    pub fn header(&self) -> Vec<u8> {
        self.0.header().to_vec()
    }

    pub fn seal(&mut self, chunk: &[u8], last: bool) -> Result<Vec<u8>, JsValue> {
        self.0.seal(chunk, last).map_err(thrown)
    }
}

/// Opens the chunks of one sealed file (`rsauth_vault::FileOpener`).
#[wasm_bindgen(js_name = FileOpener)]
#[derive(Debug)]
pub struct WasmFileOpener(FileOpener);

#[wasm_bindgen(js_class = FileOpener)]
impl WasmFileOpener {
    /// `header` is the file's first bytes and `sealed_size` its whole size.
    #[wasm_bindgen(constructor)]
    pub fn new(
        keys_text: &str,
        label: &str,
        id: &str,
        header: &[u8],
        sealed_size: f64,
    ) -> Result<Self, JsValue> {
        let size = whole(sealed_size)?;
        let header = header.get(..FILE_HEADER_BYTES).unwrap_or(header);
        let opener = keys(keys_text)?.file_opener(label, id, header, size);
        opener.map(Self).map_err(thrown)
    }

    /// How many chunks the file has.
    pub fn chunks(&self) -> f64 {
        self.0.chunks() as f64
    }

    /// The size of the file once opened.
    pub fn size(&self) -> f64 {
        self.0.size() as f64
    }

    pub fn open(&self, index: f64, sealed: &[u8]) -> Result<Vec<u8>, JsValue> {
        let chunk = self.0.open(whole(index)?, sealed).map_err(thrown)?;
        Ok(chunk.to_vec())
    }
}

/// A size or an index from JavaScript: a whole number from 0.
fn whole(value: f64) -> Result<u64, JsValue> {
    epoch(value)
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| invalid("a size or index must be a whole number from 0."))
}

fn identity(text: &str) -> Result<Identity, JsValue> {
    Identity::import(text).map_err(thrown)
}

/// A new sharing key for `account`, as `account.seed` (ADR-024).
#[wasm_bindgen(js_name = generateIdentity)]
pub fn generate_identity(account: &str) -> Result<String, JsValue> {
    let identity = Identity::generate(&mut system, account).map_err(thrown)?;
    Ok(identity.export().to_string())
}

/// The public half of a sharing key.
#[wasm_bindgen(js_name = publicKey)]
pub fn public_key(identity_text: &str) -> Result<JsValue, JsValue> {
    write(&identity(identity_text)?.public())
}

/// The six groups of five digits two people compare.
#[wasm_bindgen(js_name = keyCode)]
pub fn key_code(account: &str, key: JsValue) -> Result<String, JsValue> {
    let key: PublicKey = read(key)?;
    key.code(account).map_err(thrown)
}

/// The `PUT /auth/sharing` body.
#[wasm_bindgen(js_name = saveSharing)]
pub fn save_sharing(
    identity_text: &str,
    keys_text: &str,
    trust: JsValue,
    revision: f64,
) -> Result<JsValue, JsValue> {
    let trust: Trust = read(trust)?;
    let revision =
        epoch(revision).ok_or_else(|| invalid("revision must be a whole number from 0."))?;
    let saved = identity(identity_text)?
        .save(&mut system, &keys(keys_text)?, &trust, revision)
        .map_err(thrown)?;
    write(&saved)
}

#[derive(Serialize)]
struct OpenedSharing {
    identity: Zeroizing<String>,
    trust: Trust,
}

/// The sharing key and trust of `account`, who can be opened as `access` says. Throws `OtherKey`,
/// `Rollback`, or `Damaged`.
#[wasm_bindgen(js_name = openSharing)]
pub fn open_sharing(
    sharing: JsValue,
    keys_text: &str,
    account: &str,
    seen: f64,
    access: JsValue,
) -> Result<JsValue, JsValue> {
    let sharing: Sharing = read(sharing)?;
    let access: Access = read(access)?;
    let seen = epoch(seen).ok_or_else(|| invalid("seen must be a whole number from 0."))?;
    let (identity, trust) = sharing
        .open(&keys(keys_text)?, account, seen, access)
        .map_err(thrown)?;
    let identity = identity.export();
    write(&OpenedSharing { identity, trust })
}

/// `new`, `accepted`, `verified`, or `changed`.
#[wasm_bindgen]
pub fn familiarity(trust: JsValue, account: &str, key: JsValue) -> Result<String, JsValue> {
    let trust: Trust = read(trust)?;
    let key: PublicKey = read(key)?;
    let known = trust.familiarity(account, &key).map_err(thrown)?;
    Ok(match known {
        Familiarity::New => "new",
        Familiarity::Accepted => "accepted",
        Familiarity::Verified => "verified",
        Familiarity::Changed => "changed",
    }
    .to_owned())
}

/// `trust` with `key` accepted as `account`'s.
#[wasm_bindgen(js_name = acceptKey)]
pub fn accept_key(
    trust: JsValue,
    account: &str,
    key: JsValue,
    verified: bool,
) -> Result<JsValue, JsValue> {
    let mut trust: Trust = read(trust)?;
    let key: PublicKey = read(key)?;
    trust.accept(account, &key, verified).map_err(thrown)?;
    write(&trust)
}

/// The people whose key nobody compared: everyone, while the server can open the account.
#[wasm_bindgen]
pub fn uncompared(trust: JsValue) -> Result<Vec<String>, JsValue> {
    let trust: Trust = read(trust)?;
    Ok(trust.uncompared().into_iter().map(str::to_owned).collect())
}

/// The members of a group header whose key is not the accepted one.
#[wasm_bindgen(js_name = changedMembers)]
pub fn changed_members(trust: JsValue, header: JsValue) -> Result<Vec<String>, JsValue> {
    let trust: Trust = read(trust)?;
    let header: GroupHeader = read(header)?;
    let changed = trust.changed(&header).into_iter();
    Ok(changed.map(str::to_owned).collect())
}

/// `trust` without a group the account left.
#[wasm_bindgen(js_name = forgetGroup)]
pub fn forget_group(trust: JsValue, group: &str) -> Result<JsValue, JsValue> {
    let mut trust: Trust = read(trust)?;
    trust.forget(group);
    write(&trust)
}

/// A new sharing key in place of `identity_text`, and the trust that keeps the old one.
#[wasm_bindgen(js_name = replaceIdentity)]
pub fn replace_identity(trust: JsValue, identity_text: &str) -> Result<JsValue, JsValue> {
    let mut trust: Trust = read(trust)?;
    let identity = trust
        .replace(&mut system, &identity(identity_text)?)
        .map_err(thrown)?
        .export();
    write(&OpenedSharing { identity, trust })
}

#[derive(Serialize)]
struct Changed {
    group: GroupExport,
    change: GroupChange,
    trust: Trust,
}

/// A new group, the request that creates it, and the trust to save.
#[wasm_bindgen(js_name = createGroup)]
pub fn create_group(
    identity_text: &str,
    keys_text: &str,
    trust: JsValue,
    access: JsValue,
    id: &str,
    seats: JsValue,
) -> Result<JsValue, JsValue> {
    let mut trust: Trust = read(trust)?;
    let access: Access = read(access)?;
    let seats: Vec<Seat> = read(seats)?;
    let identity = identity(identity_text)?;
    let keys = keys(keys_text)?;
    let caller = Caller {
        identity: &identity,
        keys: &keys,
        access,
    };
    let (group, change) =
        Group::create(&mut system, caller, &mut trust, id, &seats).map_err(thrown)?;
    let group = group.export();
    write(&Changed {
        group,
        change,
        trust,
    })
}

#[derive(Serialize)]
struct OpenedGroup {
    group: GroupExport,
    trust: Trust,
}

/// Opens a shared group using its signed headers and the caller's grant, then returns updated trust.
#[wasm_bindgen(js_name = openGroup)]
pub fn open_group(
    identity_text: &str,
    trust: JsValue,
    id: &str,
    state: JsValue,
    access: JsValue,
) -> Result<JsValue, JsValue> {
    let mut trust: Trust = read(trust)?;
    let state: GroupState = read(state)?;
    let access: Access = read(access)?;
    let group = identity(identity_text)?
        .open_group(&mut trust, id, &state, access)
        .map_err(thrown)?
        .export();
    write(&OpenedGroup { group, trust })
}

fn group(value: JsValue) -> Result<Group, JsValue> {
    Group::import(read(value)?).map_err(thrown)
}

/// The group with `seats` as its members, the request that changes it, and the trust to save.
#[wasm_bindgen(js_name = changeGroup)]
pub fn change_group(
    current: JsValue,
    identity_text: &str,
    keys_text: &str,
    trust: JsValue,
    access: JsValue,
    seats: JsValue,
    renew: bool,
) -> Result<JsValue, JsValue> {
    let mut trust: Trust = read(trust)?;
    let access: Access = read(access)?;
    let seats: Vec<Seat> = read(seats)?;
    let identity = identity(identity_text)?;
    let keys = keys(keys_text)?;
    let caller = Caller {
        identity: &identity,
        keys: &keys,
        access,
    };
    let (group, change) = group(current)?
        .change(&mut system, caller, &mut trust, &seats, renew)
        .map_err(thrown)?;
    let group = group.export();
    write(&Changed {
        group,
        change,
        trust,
    })
}

/// The group key with id `kid`, the current or an earlier one. Throws `OtherKey`.
#[wasm_bindgen(js_name = groupKeys)]
pub fn group_keys(current: JsValue, kid: &str) -> Result<String, JsValue> {
    let keys = group(current)?.key(kid).map_err(thrown)?;
    Ok(keys.export().to_string())
}

/// Whether the group needs a new key before anything more goes into it: a member left, or the
/// sharing key `identity_text` replaced one the server had.
#[wasm_bindgen(js_name = needsRenewal)]
pub fn needs_renewal(current: JsValue, identity_text: &str) -> Result<bool, JsValue> {
    group(current)?
        .needs_renewal(&identity(identity_text)?)
        .map_err(thrown)
}

/// The members the group's header lists who are gone.
#[wasm_bindgen(js_name = departedMembers)]
pub fn departed_members(current: JsValue) -> Result<Vec<String>, JsValue> {
    let group = group(current)?;
    Ok(group.departed().into_iter().map(str::to_owned).collect())
}

/// Encrypts `message` so that only `account`, whose key `key` is, can open it.
#[wasm_bindgen(js_name = sealFor)]
pub fn seal_for(
    key: JsValue,
    account: &str,
    label: &str,
    fields: Vec<String>,
    message: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let key: PublicKey = read(key)?;
    let fields: Vec<&[u8]> = fields.iter().map(String::as_bytes).collect();
    key.seal(&mut system, account, label, &fields, message)
        .map_err(thrown)
}

/// Opens what `sealFor` made for this account.
#[wasm_bindgen(js_name = openFor)]
pub fn open_for(
    identity_text: &str,
    label: &str,
    fields: Vec<String>,
    sealed: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let fields: Vec<&[u8]> = fields.iter().map(String::as_bytes).collect();
    let message = identity(identity_text)?
        .open(label, &fields, sealed)
        .map_err(thrown)?;
    Ok(message.to_vec())
}
