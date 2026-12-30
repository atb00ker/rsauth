//! Open a vault with end-to-end encryption by scanning the new device's QR code (ADR-032).

use std::fmt;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::encoding::{decode, decode_exact, encode};
use crate::frame::frame;
use crate::key::{DataKey, KEY_BYTES, Kid, NONCE_BYTES, TAG_BYTES};
use crate::slot::check_id;
use crate::{
    Access, Header, Identity, Keys, Memory, PublicKey, Random, RetiredKey, Standing, VaultError,
    new_id, standing,
};

const TRANSFER: &str = "rsauth/vault/transfer/v1";
/// The latest end that a device or the server accepts, in seconds from its own clock.
const LIFETIME: i64 = 300;
/// The end that a new device asks for. A minute below the limit, so clocks that differ by
/// up to a minute still accept it.
const REQUESTED: i64 = 240;
const PAYLOAD_BYTES: usize = KEY_BYTES * 2 + size_of::<i64>();
const SEALED_BYTES: usize = 1 + x_wing::CIPHERTEXT_SIZE + NONCE_BYTES + PAYLOAD_BYTES + TAG_BYTES;

/// What this device knows locally. Use the actual server origin and signed-in account,
/// and the memory stored for that origin and username. Read the clock in Unix seconds.
#[derive(Clone, Copy, Debug)]
pub struct TransferContext<'a> {
    pub origin: &'a str,
    pub account: &'a str,
    pub header: &'a Header,
    pub memory: &'a Memory,
    pub retired: &'a [RetiredKey],
    pub now: i64,
}

/// The public request sent to the relay. The QR code stays on the devices.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TransferRequest {
    pub request_id: String,
    pub recipient_public: PublicKey,
    pub account: String,
    pub origin: String,
    pub kid: String,
    pub epoch: i64,
    pub expires_at: i64,
}

impl TransferRequest {
    fn binding(&self) -> Result<String, VaultError> {
        let fingerprint = self.recipient_public.fingerprint(&self.account)?;
        let fields = [
            self.request_id.as_bytes(),
            fingerprint.as_bytes(),
            self.account.as_bytes(),
            self.origin.as_bytes(),
            self.kid.as_bytes(),
            &self.epoch.to_be_bytes(),
            &self.expires_at.to_be_bytes(),
        ];
        Ok(encode(&Sha256::digest(frame(TRANSFER, &fields))))
    }

    fn check(&self, local: TransferContext<'_>) -> Result<(), VaultError> {
        if local.now < 0 || self.expires_at <= local.now || self.expires_at - local.now > LIFETIME {
            return Err(VaultError::invalid("Start a new device transfer."));
        }
        if self.account != local.account || self.origin != local.origin {
            return Err(VaultError::Damaged);
        }
        if local.header.epoch < self.epoch || local.header.epoch < local.memory.epoch() {
            return Err(VaultError::Rollback);
        }
        if self.kid != local.header.kid || self.epoch != local.header.epoch {
            return Err(VaultError::OtherKey);
        }
        Ok(())
    }
}

impl TransferContext<'_> {
    fn ready(self, keys: &Keys) -> Result<Memory, VaultError> {
        let state = standing(Some(keys), self.memory, Some(self.header), self.retired)?;
        match state {
            Standing::Ready(memory) if memory.access() == Some(Access::EndToEnd) => Ok(memory),
            _ => Err(VaultError::Unproven),
        }
    }
}

/// One request, held in memory on the new device until it opens or expires.
pub struct VaultTransfer {
    recipient: Identity,
    request: TransferRequest,
    binding: String,
    secret: Zeroizing<[u8; KEY_BYTES]>,
}

impl fmt::Debug for VaultTransfer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VaultTransfer(..)")
    }
}

impl VaultTransfer {
    /// Starts a four-minute request for a signed-in device that still needs to unlock.
    pub fn begin(source: &mut dyn Random, local: TransferContext<'_>) -> Result<Self, VaultError> {
        check_origin(local.origin)?;
        let header = local.header;
        Kid::parse(&header.kid)?;
        if header.epoch < 1 || header.access() != Access::EndToEnd {
            return Err(VaultError::invalid(
                "This transfer requires end-to-end encryption.",
            ));
        }
        standing(None, local.memory, Some(header), local.retired)?;
        let recipient = Identity::generate(source, local.account)?;
        let request = TransferRequest {
            request_id: new_id(source),
            recipient_public: recipient.public(),
            account: local.account.to_owned(),
            origin: local.origin.to_owned(),
            kid: header.kid.clone(),
            epoch: header.epoch,
            expires_at: local
                .now
                .checked_add(REQUESTED)
                .ok_or_else(|| VaultError::invalid("Invalid transfer time."))?,
        };
        request.check(local)?;
        let mut secret = Zeroizing::new([0; KEY_BYTES]);
        source.fill(secret.as_mut_slice());
        Ok(Self {
            recipient,
            binding: request.binding()?,
            request,
            secret,
        })
    }

    /// The public fields the new device sends to the relay.
    pub fn request(&self) -> &TransferRequest {
        &self.request
    }

    /// Render this text as a QR code locally. Never send it to the server or log it.
    pub fn qr(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(format!(
            "{TRANSFER}.{}.{}.",
            self.request.request_id, self.binding
        ));
        text.reserve_exact(BASE64URL_NOPAD.encode_len(KEY_BYTES));
        BASE64URL_NOPAD.encode_append(self.secret.as_slice(), &mut text);
        text
    }

    /// Consumes the approval once. Store the returned memory with the key before syncing.
    pub fn finish(
        self,
        local: TransferContext<'_>,
        sealed: &str,
    ) -> Result<(Keys, Memory), VaultError> {
        self.request.check(local)?;
        if sealed.len() != BASE64URL_NOPAD.encode_len(SEALED_BYTES) {
            return Err(VaultError::Damaged);
        }
        let plain = self.recipient.open(
            TRANSFER,
            &[self.binding.as_bytes()],
            &decode(sealed, "sealed")?,
        )?;
        let (secret, rest) = plain
            .split_first_chunk::<KEY_BYTES>()
            .ok_or(VaultError::Damaged)?;
        // Anyone can encrypt to the public recipient. Only the scanning device saw this secret.
        if !bool::from(self.secret.ct_eq(secret)) {
            return Err(VaultError::Damaged);
        }
        let (key, epoch) = rest
            .split_first_chunk::<KEY_BYTES>()
            .ok_or(VaultError::Damaged)?;
        let seen = i64::from_be_bytes(epoch.try_into().map_err(|_| VaultError::Damaged)?);
        if seen != self.request.epoch {
            return Err(VaultError::Damaged);
        }
        let keys = Keys::new(DataKey::new(*key), Kid::parse(&self.request.kid)?);
        let memory = local.ready(&keys)?;
        Ok((keys, memory))
    }
}

struct Scan<'a> {
    id: &'a str,
    binding: &'a str,
    secret: Zeroizing<[u8; KEY_BYTES]>,
}

fn scan(qr: &str) -> Result<Scan<'_>, VaultError> {
    let mut parts = qr.split('.');
    let invalid = || VaultError::invalid("Scan the new device's QR code.");
    if parts.next() != Some(TRANSFER) {
        return Err(invalid());
    }
    let id = parts.next().ok_or_else(invalid)?;
    check_id(id)?;
    let binding = parts.next().ok_or_else(invalid)?;
    let code = parts.next().ok_or_else(invalid)?;
    let length = BASE64URL_NOPAD.encode_len(KEY_BYTES);
    if parts.next().is_some() || binding.len() != length || code.len() != length {
        return Err(invalid());
    }
    decode_exact::<KEY_BYTES>(binding, "binding")?;
    let mut secret = Zeroizing::new([0; KEY_BYTES]);
    BASE64URL_NOPAD
        .decode_mut(code.as_bytes(), secret.as_mut_slice())
        .map_err(|_| invalid())?;
    Ok(Scan {
        id,
        binding,
        secret,
    })
}

/// The only part of the scanned code needed to look up the request on the current server.
pub fn transfer_request_id(qr: &str) -> Result<&str, VaultError> {
    Ok(scan(qr)?.id)
}

/// On the open device, confirm the scanned request and seal the key for its recipient.
/// Send the returned ciphertext with the request ID and the usual vault proof.
pub fn approve_transfer(
    source: &mut dyn Random,
    local: TransferContext<'_>,
    keys: &Keys,
    request: &TransferRequest,
    qr: &str,
) -> Result<String, VaultError> {
    let scanned = scan(qr)?;
    request.check(local)?;
    if scanned.id != request.request_id || scanned.binding != request.binding()? {
        return Err(VaultError::Damaged);
    }
    let memory = local.ready(keys)?;
    let mut plain = Zeroizing::new([0; PAYLOAD_BYTES]);
    plain[..KEY_BYTES].copy_from_slice(scanned.secret.as_slice());
    plain[KEY_BYTES..2 * KEY_BYTES].copy_from_slice(keys.key().bytes());
    plain[2 * KEY_BYTES..].copy_from_slice(&memory.epoch().to_be_bytes());
    let sealed = request.recipient_public.seal(
        source,
        local.account,
        TRANSFER,
        &[scanned.binding.as_bytes()],
        plain.as_slice(),
    )?;
    Ok(encode(&sealed))
}

fn check_origin(origin: &str) -> Result<(), VaultError> {
    let invalid = || VaultError::invalid("Use the server origin without a path.");
    let (scheme, address) = origin.split_once("://").ok_or_else(invalid)?;
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (address, None),
    };
    let default = match scheme {
        "https" => 443,
        "http" if matches!(host, "localhost" | "127.0.0.1" | "[::1]") => 80,
        _ => return Err(invalid()),
    };
    if let Some(port) = port {
        let number = port.parse::<u16>().map_err(|_| invalid())?;
        if number == default || number.to_string() != port {
            return Err(invalid());
        }
    }
    let valid = match host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        Some(ip) => ip
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|address| address.to_string() == ip),
        None => host
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_')),
    };
    if host.is_empty() || origin.len() > 512 || !valid {
        return Err(invalid());
    }
    Ok(())
}
