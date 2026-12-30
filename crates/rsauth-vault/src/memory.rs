//! What a device remembers about an account, and [`standing`], which tells it what to do with the
//! vault it reads (ADR-023, ADR-029).
//!
//! A server can claim that it may open an account. A device that saw the account when only the
//! person's devices could open it remembers that, and from then on every change needs the proof of
//! a key that the server never had.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::encode;
use crate::error::VaultError;
use crate::frame::frame;
use crate::keys::{Header, Keys, known};
use crate::retired::RetiredKey;
use crate::slot::SlotKind;

const PLACE: &str = "rsauth/vault/memory/v1";

/// Who can open an account.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// The person's devices and the server. Nothing asks or warns: the server holds the key, so no
    /// check protects anything.
    Server,
    /// The person's devices. Every check applies.
    EndToEnd,
}

impl Header {
    /// Who can open the account, from the slots. True only of a header that a key checked
    /// ([`Standing::Ready`]).
    pub fn access(&self) -> Access {
        if self.slots.iter().any(|slot| slot.kind == SlotKind::Server) {
            Access::Server
        } else {
            Access::EndToEnd
        }
    }
}

/// The last header of an account that this device checked.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Seen {
    kid: String,
    epoch: i64,
    /// Derived from the data key, so that a key made up under the same key id is noticed.
    verifier: String,
    access: Access,
}

/// What a device keeps about an account, also after signing out: store it as JSON at
/// [`Memory::place`], outside of what a sign-out or the server can delete. It holds no secret.
///
/// Forget it only when the person says so on this device, for example after
/// [`VaultError::StartedOver`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Memory(Option<Seen>);

impl Memory {
    /// Nothing remembered: the first time on this device.
    pub fn new() -> Self {
        Self::default()
    }

    /// Where to store the memory of an account: under the server's address and the username as the
    /// person typed it, never under anything the server answers, such as an account id, which the
    /// server could change.
    ///
    /// For a sign-in that types no name, `username` is a name of the device's own: the method
    /// (`google`) for the first account of that method on this device, and the method, a colon,
    /// and what the person calls the account (`google:work`) for each further one. Before such a
    /// sign-in, the person picks an account that this device knows or adds a new one. Do not ask
    /// for the name as free text again: another spelling starts an empty memory.
    pub fn place(server: &str, username: &str) -> String {
        let server = server.trim().trim_end_matches('/').to_lowercase();
        let username = username.trim().to_lowercase();
        let fields = [server.as_bytes(), username.as_bytes()];
        encode(&Sha256::digest(frame(PLACE, &fields)))
    }

    /// Who could open the account when this device last checked it, `None` before that.
    pub fn access(&self) -> Option<Access> {
        self.0.as_ref().map(|seen| seen.access)
    }

    /// The epoch of the last checked header, 0 for none. A new vault starts above it.
    pub fn epoch(&self) -> i64 {
        self.0.as_ref().map_or(0, |seen| seen.epoch)
    }

    /// The epoch below which a header is refused ([`Keys::verify`]): `None` while the server can
    /// open the account, where an older vault after a restored database is no reason to ask.
    pub fn seen(&self) -> Option<i64> {
        self.closed().map(|seen| seen.epoch)
    }

    fn closed(&self) -> Option<&Seen> {
        self.0
            .as_ref()
            .filter(|seen| seen.access == Access::EndToEnd)
    }

    pub(crate) fn of(header: &Header) -> Self {
        Self(Some(Seen {
            kid: header.kid.clone(),
            epoch: header.epoch,
            verifier: header.verifier.clone(),
            access: header.access(),
        }))
    }
}

/// What a device does with the account's records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Standing {
    /// The account has no vault: make one without asking ([`Keys::create`]), under the held key if
    /// there is one. Send nothing before.
    Create,
    /// Ask the server for the key ([`crate::DeviceKey`]) without asking the person, then ask again
    /// with it.
    AskServer,
    /// Send nothing. Ask the person to unlock with one of their slots, then ask again with the key.
    Locked,
    /// The held key is current: send records encrypted under it. Store the memory now, before
    /// sending anything. Its [`Memory::access`] is the setting to show.
    Ready(Memory),
}

/// What the account's vault means to this device. Ask on every read of the vault, and use a key
/// for nothing else before the answer is [`Standing::Ready`].
///
/// `held` is the key this device has, `memory` what it stored, `header` the vault (`None` for
/// `VAULT_MISSING`), and `retired` all pages of `GET /auth/vault/retired`, every time: the
/// remembered key may be older than `held`, and only they prove that it was replaced.
///
/// While the memory says that the server can open the account, or is empty, the device follows the
/// server. Once it says that only the person's devices can, everything needs proof: an older header
/// is [`VaultError::Rollback`]; a missing vault, and a key that no holder of the remembered one put
/// in its place, are [`VaultError::Unproven`]; and [`VaultError::StartedOver`] is what the server
/// says about a person who started over, whoever could open the account. On each of these, send nothing and tell the person.
pub fn standing(
    held: Option<&Keys>,
    memory: &Memory,
    header: Option<&Header>,
    retired: &[RetiredKey],
) -> Result<Standing, VaultError> {
    let closed = memory.closed();
    let current = header.map(|header| header.kid.as_str());
    let held_kid = held.map(|held| held.kid().to_string());
    // Records under the held key, and changes that were not sent, belong to what was deleted.
    if let Some(kid) = &held_kid
        && current != Some(kid)
        && started_over(kid, retired)
    {
        return Err(VaultError::StartedOver);
    }
    let ended = |seen: &Seen| {
        if started_over(&seen.kid, retired) {
            VaultError::StartedOver
        } else {
            VaultError::Unproven
        }
    };
    let Some(header) = header else {
        return closed.map_or(Ok(Standing::Create), |seen| Err(ended(seen)));
    };
    known(header)?;
    if let Some(seen) = closed
        && header.epoch < seen.epoch
    {
        return Err(VaultError::Rollback);
    }
    if let Some(held) = held.filter(|_| held_kid.as_deref() == current) {
        held.check(header)?;
        if let Some(seen) = closed
            && !follows(held, seen, retired)
        {
            return Err(ended(seen));
        }
        return Ok(Standing::Ready(Memory::of(header)));
    }
    let Some(seen) = closed else {
        return Ok(match header.access() {
            Access::Server => Standing::AskServer,
            Access::EndToEnd => Standing::Locked,
        });
    };
    if header.kid != seen.kid {
        // Replacements that end in a start over say that the person started over.
        let end = retired.iter().find(|end| end.kid == seen.kid);
        let end = end.filter(|_| !started_over(&seen.kid, retired));
        let end = end.ok_or_else(|| ended(seen))?;
        // Without the key, the proof is checked once the person unlocked.
        if let Some(held) = held.filter(|held| held.verifier() == seen.verifier) {
            held.check_retired(end)?;
        }
    }
    Ok(Standing::Locked)
}

/// Whether the server says that the key `kid`, or one that replaced it, ended because the person
/// started over.
fn started_over(kid: &str, retired: &[RetiredKey]) -> bool {
    let mut kid = kid;
    // Every step goes on by one key.
    for _ in retired {
        let Some(end) = retired.iter().find(|end| end.kid == kid) else {
            return false;
        };
        match &end.next_kid {
            Some(next) => kid = next,
            None => return end.started_over(),
        }
    }
    false
}

/// Whether `held` is the remembered key, or replaced it: each retired key opens under the one
/// after it, and only a holder of the remembered key could wrap it. The key id proves nothing, so
/// the end of the chain is compared by its verifier.
fn follows(held: &Keys, seen: &Seen, retired: &[RetiredKey]) -> bool {
    let mut keys = held.clone();
    // Every step goes back by one key.
    for _ in 0..=retired.len() {
        let kid = keys.kid().to_string();
        if kid == seen.kid {
            return keys.verifier() == seen.verifier;
        }
        let before = retired
            .iter()
            .find(|end| end.next_kid.as_deref() == Some(&kid));
        match before.map(|end| keys.open_retired(end)) {
            Some(Ok(before)) => keys = before,
            _ => return false,
        }
    }
    false
}
