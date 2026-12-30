//! The CTAP2 commands this crate needs (CTAP 2.1, section 6).

use std::time::Instant;

use ciborium::Value;
use rsauth_vault::VaultError;
use zeroize::Zeroizing;

use crate::authenticator::Prompt;
use crate::data::{field, integer, malformed, named, read, write};
use crate::hid::{Channel, Transport};

pub(crate) const MAKE_CREDENTIAL: u8 = 0x01;
pub(crate) const GET_ASSERTION: u8 = 0x02;
pub(crate) const GET_INFO: u8 = 0x04;
pub(crate) const CLIENT_PIN: u8 = 0x06;

pub(crate) const UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub(crate) const CREDENTIAL_EXCLUDED: u8 = 0x19;
pub(crate) const OPERATION_DENIED: u8 = 0x27;
pub(crate) const NO_CREDENTIALS: u8 = 0x2e;
const USER_ACTION_TIMEOUT: u8 = 0x2f;
pub(crate) const PIN_INVALID: u8 = 0x31;
/// The key wants the proof of a PIN token (`CTAP2_ERR_PUAT_REQUIRED`).
pub(crate) const PIN_REQUIRED: u8 = 0x36;
const PIN_BLOCKED: u8 = 0x32;
const PIN_AUTH_BLOCKED: u8 = 0x34;
const PIN_POLICY_VIOLATION: u8 = 0x37;
const ACTION_TIMEOUT: u8 = 0x3a;
pub(crate) const UV_BLOCKED: u8 = 0x3c;
pub(crate) const UV_INVALID: u8 = 0x3f;

/// Why a command failed: the key's status, or anything before it.
#[derive(Debug)]
pub(crate) enum Failure {
    Status(u8),
    Other(VaultError),
}

impl From<VaultError> for Failure {
    fn from(error: VaultError) -> Self {
        Self::Other(error)
    }
}

impl From<Failure> for VaultError {
    fn from(failure: Failure) -> Self {
        let status = match failure {
            Failure::Other(error) => return error,
            Failure::Status(status) => status,
        };
        let message = match status {
            CREDENTIAL_EXCLUDED => "this security key is already set up",
            UNSUPPORTED_ALGORITHM => "this security key supports none of the key types asked for",
            OPERATION_DENIED => "cancelled on the security key",
            NO_CREDENTIALS => "this security key holds no key for this account",
            USER_ACTION_TIMEOUT | ACTION_TIMEOUT => "no touch in time",
            PIN_INVALID => "wrong PIN",
            PIN_BLOCKED => "the PIN is blocked: the security key has to be reset",
            PIN_AUTH_BLOCKED => "too many wrong PINs: unplug the security key and plug it in again",
            PIN_POLICY_VIOLATION => "the security key does not accept this PIN",
            UV_BLOCKED | UV_INVALID => "the security key did not recognize you",
            _ => {
                return Self::Authenticator(format!(
                    "the security key refused the request (CTAP status {status:#04x})"
                ));
            }
        };
        Self::Authenticator(message.to_owned())
    }
}

/// What a key says it can do.
pub(crate) struct Info {
    pub(crate) hmac_secret: bool,
    /// A PIN is set.
    pub(crate) pin: bool,
    /// Built-in user verification (a fingerprint reader) is set up.
    pub(crate) uv: bool,
    /// PIN/UV tokens with permissions (CTAP 2.1).
    pub(crate) permissions: bool,
    pub(crate) protocols: Vec<i64>,
}

/// One open key.
pub(crate) struct Device {
    channel: Channel,
    /// When the ceremony's time is up.
    pub(crate) deadline: Instant,
}

impl Device {
    pub(crate) fn open(
        transport: Box<dyn Transport>,
        deadline: Instant,
    ) -> Result<Self, VaultError> {
        Ok(Self {
            channel: Channel::open(transport)?,
            deadline,
        })
    }

    /// Sends `command` with its integer-keyed parameters, sorted by key as the canonical CBOR of
    /// CTAP asks, and returns the answer's map.
    pub(crate) fn command(
        &mut self,
        command: u8,
        mut parameters: Vec<(i64, Value)>,
        prompt: &mut dyn Prompt,
    ) -> Result<Value, Failure> {
        let mut request = Zeroizing::new(vec![command]);
        if !parameters.is_empty() {
            parameters.sort_by_key(|(key, _)| *key);
            let map = parameters
                .into_iter()
                .map(|(key, value)| (integer(key), value))
                .collect();
            request.extend(write(&Value::Map(map)));
        }
        let answer = self.channel.call(&request, self.deadline, prompt)?;
        let (&status, mut body) = answer.split_first().ok_or_else(malformed)?;
        if status != 0 {
            return Err(Failure::Status(status));
        }
        if body.is_empty() {
            return Ok(Value::Map(Vec::new()));
        }
        Ok(read(&mut body)?)
    }

    pub(crate) fn info(&mut self, prompt: &mut dyn Prompt) -> Result<Info, VaultError> {
        let info = self.command(GET_INFO, Vec::new(), prompt)?;
        let option = |name| {
            field(&info, 4)
                .and_then(|options| named(options, name))
                .and_then(Value::as_bool)
                == Some(true)
        };
        let list = |key| {
            field(&info, key)
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
        };
        Ok(Info {
            hmac_secret: list(2)
                .iter()
                .any(|name| name.as_text() == Some("hmac-secret")),
            pin: option("clientPin"),
            uv: option("uv"),
            permissions: option("pinUvAuthToken"),
            protocols: list(6)
                .iter()
                .filter_map(|number| number.as_integer()?.try_into().ok())
                .collect(),
        })
    }
}
