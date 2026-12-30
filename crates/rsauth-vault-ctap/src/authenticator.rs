//! WebAuthn's two ceremonies on a security key: the options of `rsauth_vault::prf` become CTAP2
//! commands, and the answers become the JSON a browser would report.

use std::io;
use std::time::{Duration, Instant};

use ciborium::Value;
use ring::digest::{SHA256, digest};
use rsauth_vault::VaultError;
use rsauth_vault::encoding::{decode, encode};
use rsauth_vault::prf::native::{Authenticator, hmac_salt};
use rsauth_vault::prf::{CreationOptions, Descriptor, RequestOptions};
use serde_json::json;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::ctap::{
    CLIENT_PIN, Device, Failure, GET_ASSERTION, Info, MAKE_CREDENTIAL, NO_CREDENTIALS,
    OPERATION_DENIED, PIN_INVALID, PIN_REQUIRED, UV_BLOCKED, UV_INVALID,
};
use crate::data::{Signed, field, integer, malformed, text};
use crate::hid::{Transport, failed};
use crate::pin::{Protocol, Shared};

const GET_RETRIES: i64 = 1;
const GET_KEY_AGREEMENT: i64 = 2;
const GET_PIN_TOKEN: i64 = 5;
const TOKEN_BY_UV: i64 = 6;
const TOKEN_BY_PIN: i64 = 9;

/// Token permissions (CTAP 2.1, section 6.5.5.7).
const MAY_MAKE_CREDENTIAL: i64 = 0x01;
const MAY_GET_ASSERTION: i64 = 0x02;

/// What the application shows the person while a key waits for them.
pub trait Prompt {
    /// Asks for the key's PIN. `retries` is how many attempts the key has left before it blocks
    /// the PIN, and `wrong` says that the last one was refused. `None` cancels.
    fn pin(&mut self, retries: u8, wrong: bool) -> Option<String>;

    /// The key waits for a touch.
    fn touch(&mut self);

    /// The only key to unlock with says that it holds no key for this account. A hint: some
    /// keys tell only after the PIN, so unlocking goes on.
    fn unknown_key(&mut self) {}

    /// Whether the person gave up. Asked often while a key waits.
    fn cancelled(&mut self) -> bool {
        false
    }
}

type Finder = Box<dyn FnMut() -> io::Result<Vec<Box<dyn Transport>>>>;

/// The security keys of this machine, as the [`Authenticator`] of vault slots. Every ceremony
/// verifies the person: with the key's fingerprint reader, or else with its PIN.
pub struct SecurityKeys<P> {
    find: Finder,
    prompt: P,
}

impl<P> std::fmt::Debug for SecurityKeys<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityKeys").finish_non_exhaustive()
    }
}

/// How a request proves that the person was verified.
enum Verification {
    /// `pinUvAuthParam` from a token.
    Token(Zeroizing<Vec<u8>>),
    /// The key verifies while it runs the request (CTAP 2.0 built-in verification).
    BuiltIn,
}

impl Verification {
    /// Whether the command goes again with the PIN: a key without token permissions checks its
    /// reader only with the command itself, and tells with `failure` that it did not work.
    fn needs_pin(&self, info: &Info, failure: &Failure) -> bool {
        matches!(self, Self::BuiltIn)
            && info.pin
            && matches!(
                failure,
                Failure::Status(PIN_REQUIRED | OPERATION_DENIED | UV_BLOCKED | UV_INVALID)
            )
    }

    /// The parameters that carry it: the proof at `param` with its protocol after it, or the
    /// `uv` option at `options`.
    fn apply(
        &self,
        parameters: &mut Vec<(i64, Value)>,
        (param, options): (i64, i64),
        protocol: Protocol,
        hash: &[u8],
    ) {
        match self {
            Self::Token(token) => {
                parameters.push((param, Value::Bytes(protocol.authenticate(token, hash))));
                parameters.push((param + 1, integer(protocol.number().into())));
            }
            Self::BuiltIn => {
                parameters.push((options, map([("uv", Value::Bool(true))])));
            }
        }
    }
}

impl<P: Prompt> SecurityKeys<P> {
    /// The USB security keys that are plugged in.
    #[cfg(target_os = "linux")]
    pub fn usb(prompt: P) -> Self {
        Self::new(crate::usb::keys, prompt)
    }

    /// The keys that `find` returns, for another platform or another way to reach them. It is
    /// called once for every ceremony.
    pub fn new(
        find: impl FnMut() -> io::Result<Vec<Box<dyn Transport>>> + 'static,
        prompt: P,
    ) -> Self {
        Self {
            find: Box::new(find),
            prompt,
        }
    }

    fn transports(&mut self) -> Result<Vec<Box<dyn Transport>>, VaultError> {
        let transports = (self.find)().map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                failed("you are not allowed to open the security key")
            } else {
                failed(format!("the security keys cannot be read ({error})"))
            }
        })?;
        if transports.is_empty() {
            return Err(failed("plug in your security key"));
        }
        Ok(transports)
    }

    /// The protocol the key speaks that this crate prefers, and a secret agreed under it.
    fn agree(
        &mut self,
        device: &mut Device,
        info: &Info,
    ) -> Result<(Protocol, Shared), VaultError> {
        let protocol = protocol(info);
        let answer = device.command(
            CLIENT_PIN,
            client_pin(protocol, GET_KEY_AGREEMENT),
            &mut self.prompt,
        )?;
        let shared = Shared::agree(protocol, field(&answer, 1).ok_or_else(malformed)?)?;
        Ok((protocol, shared))
    }

    /// Verifies the person for one ceremony at `rp_id`.
    fn verify(
        &mut self,
        device: &mut Device,
        info: &Info,
        rp_id: &str,
        permission: i64,
    ) -> Result<Verification, VaultError> {
        if info.uv {
            if !info.permissions {
                return Ok(Verification::BuiltIn);
            }
            let (protocol, shared) = self.agree(device, info)?;
            let mut parameters = client_pin(protocol, TOKEN_BY_UV);
            parameters.extend([
                (3, shared.public.clone()),
                (9, integer(permission)),
                (10, text(rp_id)),
            ]);
            match device.command(CLIENT_PIN, parameters, &mut self.prompt) {
                Ok(answer) => return token(&shared, &answer),
                // The PIN still works when the reader does not.
                Err(Failure::Status(UV_BLOCKED | UV_INVALID)) if info.pin => {}
                Err(failure) => return Err(failure.into()),
            }
        }
        self.verify_pin(device, info, rp_id, permission)
    }

    /// Verifies the person with the key's PIN.
    fn verify_pin(
        &mut self,
        device: &mut Device,
        info: &Info,
        rp_id: &str,
        permission: i64,
    ) -> Result<Verification, VaultError> {
        if !info.pin {
            return Err(failed("set a PIN on your security key first"));
        }
        let mut wrong = false;
        loop {
            let (protocol, shared) = self.agree(device, info)?;
            let answer = device.command(
                CLIENT_PIN,
                client_pin(protocol, GET_RETRIES),
                &mut self.prompt,
            )?;
            let retries = field(&answer, 3)
                .and_then(Value::as_integer)
                .and_then(|retries| u8::try_from(retries).ok())
                .ok_or_else(malformed)?;
            let asked = Instant::now();
            let pin = Zeroizing::new(
                self.prompt
                    .pin(retries, wrong)
                    .ok_or_else(|| failed("cancelled"))?,
            );
            // The time the person types does not count against the key.
            device.deadline += asked.elapsed();
            let hash = pin_hash(&pin);
            let mut parameters = client_pin(protocol, GET_PIN_TOKEN);
            parameters.extend([
                (3, shared.public.clone()),
                (6, Value::Bytes(shared.encrypt(&hash[..16])?)),
            ]);
            if info.permissions {
                parameters[1].1 = integer(TOKEN_BY_PIN);
                parameters.extend([(9, integer(permission)), (10, text(rp_id))]);
            }
            match device.command(CLIENT_PIN, parameters, &mut self.prompt) {
                Ok(answer) => return token(&shared, &answer),
                Err(Failure::Status(PIN_INVALID)) => wrong = true,
                Err(failure) => return Err(failure.into()),
            }
        }
    }

    /// Whether `device` holds `credential` at `rp_id`, asked without a touch.
    fn holds(
        &mut self,
        device: &mut Device,
        rp_id: &str,
        credential: &Descriptor,
        verification: Option<(&Verification, Protocol)>,
    ) -> Result<bool, VaultError> {
        let hash = [0; 32];
        let mut parameters = vec![
            (1, text(rp_id)),
            (2, Value::Bytes(hash.to_vec())),
            (3, Value::Array(vec![descriptor(credential)?])),
            (5, map([("up", Value::Bool(false))])),
        ];
        if let Some((token @ Verification::Token(_), protocol)) = verification {
            token.apply(&mut parameters, (6, 5), protocol, &hash);
        }
        match device.command(GET_ASSERTION, parameters, &mut self.prompt) {
            Ok(_) => Ok(true),
            Err(Failure::Status(NO_CREDENTIALS)) => Ok(false),
            Err(failure) => Err(failure.into()),
        }
    }

    /// The key to assert with. Keys that fail are left out: the only one left, or else the
    /// first that admits to a credential.
    fn holder(
        &mut self,
        options: &RequestOptions,
        deadline: Instant,
    ) -> Result<Device, VaultError> {
        let mut failure = None;
        let mut devices = Vec::new();
        for transport in self.transports()? {
            match Device::open(transport, deadline) {
                Ok(device) => devices.push(device),
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        match devices.len() {
            0 => return Err(failure.unwrap_or_else(|| failed("plug in your security key"))),
            1 => {
                let mut device = devices.remove(0);
                // A failure here shows again, with its reason, when the key is used.
                if matches!(self.holds_any(&mut device, options), Ok(false)) {
                    self.prompt.unknown_key();
                }
                return Ok(device);
            }
            _ => {}
        }
        // A key that failed here may be the right one, so its reason is the one to report.
        let mut failure = None;
        for mut device in devices {
            match self.holds_any(&mut device, options) {
                Ok(true) => return Ok(device),
                Ok(false) => {}
                Err(error) if self.prompt.cancelled() => return Err(error),
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        Err(failure.unwrap_or_else(|| Failure::Status(NO_CREDENTIALS).into()))
    }

    /// Whether `device` admits to one of the credentials, asked before the PIN.
    fn holds_any(
        &mut self,
        device: &mut Device,
        options: &RequestOptions,
    ) -> Result<bool, VaultError> {
        for credential in &options.allow_credentials {
            if self.holds(device, &options.rp_id, credential, None)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<P: Prompt> Authenticator for SecurityKeys<P> {
    fn create(&mut self, options: &CreationOptions) -> Result<serde_json::Value, VaultError> {
        let selection = &options.authenticator_selection;
        if selection.authenticator_attachment.as_deref() == Some("platform") {
            return Err(failed("this application can only use security keys"));
        }
        let deadline = deadline(options.timeout);
        let mut transports = self.transports()?;
        if transports.len() > 1 {
            return Err(failed("plug in only the security key you want to add"));
        }
        let mut device = Device::open(transports.remove(0), deadline)?;
        let info = device.info(&mut self.prompt)?;
        if !info.hmac_secret {
            // Without a `prf` result the ceremonies report `NoPrf`.
            return Err(VaultError::NoPrf);
        }
        let mut verification =
            self.verify(&mut device, &info, &options.rp.id, MAY_MAKE_CREDENTIAL)?;
        let protocol = protocol(&info);

        let hash = digest(&SHA256, &decode(&options.challenge, "challenge")?);
        let algorithms = options
            .pub_key_cred_params
            .iter()
            .map(|parameters| {
                map([
                    ("alg", integer(parameters.alg)),
                    ("type", text(&parameters.kind)),
                ])
            })
            .collect();
        let mut parameters = vec![
            (1, Value::Bytes(hash.as_ref().to_vec())),
            (
                2,
                map([
                    ("id", text(&options.rp.id)),
                    ("name", text(&options.rp.name)),
                ]),
            ),
            (
                3,
                map([
                    ("id", Value::Bytes(decode(&options.user.id, "user.id")?)),
                    ("name", text(&options.user.name)),
                    ("displayName", text(&options.user.display_name)),
                ]),
            ),
            (4, Value::Array(algorithms)),
            (6, map([("hmac-secret", Value::Bool(true))])),
        ];
        if !options.exclude_credentials.is_empty() {
            let excluded = options
                .exclude_credentials
                .iter()
                .map(descriptor)
                .collect::<Result<_, _>>()?;
            parameters.push((5, Value::Array(excluded)));
        }
        let answer = loop {
            let mut parameters = parameters.clone();
            let mut wanted = Vec::new();
            if selection.require_resident_key {
                wanted.push(("rk", Value::Bool(true)));
            }
            match &verification {
                Verification::Token(token) => {
                    parameters.push((8, Value::Bytes(protocol.authenticate(token, hash.as_ref()))));
                    parameters.push((9, integer(protocol.number().into())));
                }
                Verification::BuiltIn => wanted.push(("uv", Value::Bool(true))),
            }
            if !wanted.is_empty() {
                parameters.push((7, map(wanted)));
            }
            match device.command(MAKE_CREDENTIAL, parameters, &mut self.prompt) {
                Err(failure) if verification.needs_pin(&info, &failure) => {
                    verification =
                        self.verify_pin(&mut device, &info, &options.rp.id, MAY_MAKE_CREDENTIAL)?;
                }
                answer => break answer?,
            }
        };
        let data = field(&answer, 2)
            .and_then(Value::as_bytes)
            .ok_or_else(malformed)?;
        let signed = Signed::read(data, &options.rp.id)?;
        let id = signed.credential.ok_or_else(malformed)?;
        let enabled = signed.hmac_secret == Some(Value::Bool(true));
        Ok(credential(&id, &json!({ "enabled": enabled })))
    }

    fn get(&mut self, options: &RequestOptions) -> Result<serde_json::Value, VaultError> {
        let mut device = self.holder(options, deadline(options.timeout))?;
        let info = device.info(&mut self.prompt)?;
        if !info.hmac_secret {
            return Err(VaultError::NoPrf);
        }
        let mut verification =
            self.verify(&mut device, &info, &options.rp_id, MAY_GET_ASSERTION)?;

        // `hmac-secret` takes one salt, so find out which credential is on the key first.
        let chosen = match options.allow_credentials.as_slice() {
            [only] => only,
            several => {
                let protocol = protocol(&info);
                let mut held = None;
                for candidate in several {
                    let with = Some((&verification, protocol));
                    if self.holds(&mut device, &options.rp_id, candidate, with)? {
                        held = Some(candidate);
                        break;
                    }
                }
                held.ok_or(Failure::Status(NO_CREDENTIALS))?
            }
        };
        let salt = options
            .extensions
            .prf
            .eval_by_credential
            .get(&chosen.id)
            .ok_or(VaultError::NoPrf)?;
        let salt = hmac_salt(&decode(&salt.first, "prf salt")?);

        let hash = digest(&SHA256, &decode(&options.challenge, "challenge")?);
        let (shared, answer) = loop {
            // A wrong PIN makes the key take a new key agreement key, so agree each time.
            let (protocol, shared) = self.agree(&mut device, &info)?;
            let sealed = shared.encrypt(&salt)?;
            let proof = shared.authenticate(&sealed);
            let mut extension = vec![
                (integer(1), shared.public.clone()),
                (integer(2), Value::Bytes(sealed)),
                (integer(3), Value::Bytes(proof)),
            ];
            if protocol == Protocol::Two {
                extension.push((integer(4), integer(2)));
            }
            let mut parameters = vec![
                (1, text(&options.rp_id)),
                (2, Value::Bytes(hash.as_ref().to_vec())),
                (3, Value::Array(vec![descriptor(chosen)?])),
                (4, map([("hmac-secret", Value::Map(extension))])),
            ];
            verification.apply(&mut parameters, (6, 5), protocol, hash.as_ref());
            match device.command(GET_ASSERTION, parameters, &mut self.prompt) {
                Err(failure) if verification.needs_pin(&info, &failure) => {
                    verification =
                        self.verify_pin(&mut device, &info, &options.rp_id, MAY_GET_ASSERTION)?;
                }
                answer => break (shared, answer?),
            }
        };
        let data = field(&answer, 2)
            .and_then(Value::as_bytes)
            .ok_or_else(malformed)?;
        let signed = Signed::read(data, &options.rp_id)?;
        let sealed = signed
            .hmac_secret
            .as_ref()
            .and_then(Value::as_bytes)
            .ok_or(VaultError::NoPrf)?;
        let output = shared.decrypt(sealed)?;
        let output = output.get(..32).ok_or_else(malformed)?;
        let id = decode(&chosen.id, "allowCredentials")?;
        Ok(credential(
            &id,
            &json!({ "results": { "first": encode(output) } }),
        ))
    }
}

/// When the ceremony that starts now has to be over: one limit for all of its commands.
fn deadline(timeout: u32) -> Instant {
    Instant::now() + Duration::from_millis(timeout.into())
}

/// SHA-256 of the PIN in NFC, leaving no other copy of the PIN or its hash behind.
fn pin_hash(pin: &str) -> Zeroizing<[u8; 32]> {
    // NFC makes no string more than three times as long in UTF-8, so the buffer never grows.
    let mut normal = Zeroizing::new(String::with_capacity(pin.len() * 3));
    normal.extend(pin.nfc());
    let mut hash = Zeroizing::new([0; 32]);
    Sha256::new_with_prefix(normal.as_bytes()).finalize_into((&mut *hash).into());
    hash
}

fn protocol(info: &Info) -> Protocol {
    if info.protocols.contains(&2) {
        Protocol::Two
    } else {
        Protocol::One
    }
}

fn client_pin(protocol: Protocol, subcommand: i64) -> Vec<(i64, Value)> {
    vec![
        (1, integer(protocol.number().into())),
        (2, integer(subcommand)),
    ]
}

fn token(shared: &Shared, answer: &Value) -> Result<Verification, VaultError> {
    let sealed = field(answer, 2)
        .and_then(Value::as_bytes)
        .ok_or_else(malformed)?;
    Ok(Verification::Token(shared.decrypt(sealed)?))
}

fn map<'a>(entries: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (text(key), value))
            .collect(),
    )
}

fn descriptor(credential: &Descriptor) -> Result<Value, VaultError> {
    Ok(map([
        ("id", Value::Bytes(decode(&credential.id, "credential id")?)),
        ("type", text(&credential.kind)),
    ]))
}

/// The credential's JSON, as `credential.toJSON()` reports it.
fn credential(id: &[u8], prf: &serde_json::Value) -> serde_json::Value {
    let id = encode(id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {},
        "clientExtensionResults": { "prf": prf },
    })
}

#[cfg(test)]
mod tests;
