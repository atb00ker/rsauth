//! Slots for private groups and groups nested inside another group.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::encoding::{decode, encode};
use crate::key::{DataKey, KEY_BYTES, KID_BYTES, Kid};
use crate::slot::{check_id, id_bytes, id_text};
use crate::{Keys, Random, VaultError};

const OWN_SLOT: &str = "rsauth/group/own-slot/v1";
const PARENT_SLOT: &str = "rsauth/group/parent-slot/v1";
const NO_PARENT: [u8; 16] = [0; 16];

/// The key of a private group, sealed for its owner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnSlot {
    pub kid: String,
    pub sealed: String,
    /// The group it lies in, copied from the sealed text for the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// The plaintext of an own slot.
#[derive(Debug)]
pub struct OwnKey {
    pub keys: Keys,
    /// The account key id that was current when the group key was made.
    pub origin: Kid,
    pub parent: Option<String>,
}

impl OwnSlot {
    /// Seals a private group key under its owner's current account key.
    pub fn seal(
        source: &mut dyn Random,
        account: &Keys,
        group: &str,
        own: &OwnKey,
    ) -> Result<Self, VaultError> {
        check_id(group)?;
        let parent = own
            .parent
            .as_deref()
            .map(id_bytes)
            .transpose()?
            .unwrap_or(NO_PARENT);
        let kid = own.keys.kid().to_string();
        let mut plain = Zeroizing::new([0; KEY_BYTES + KID_BYTES + NO_PARENT.len()]);
        plain[..KEY_BYTES].copy_from_slice(own.keys.key().bytes());
        plain[KEY_BYTES..KEY_BYTES + KID_BYTES].copy_from_slice(own.origin.bytes());
        plain[KEY_BYTES + KID_BYTES..].copy_from_slice(&parent);
        let fields = [group, &kid].map(str::as_bytes);
        let sealed = account.encrypt(source, OWN_SLOT, &fields, plain.as_slice())?;
        Ok(Self {
            kid,
            sealed: encode(&sealed),
            parent: own.parent.clone(),
        })
    }

    /// Opens a private group key and checks the sealed parent against the slot metadata.
    pub fn open(&self, account: &Keys, group: &str) -> Result<OwnKey, VaultError> {
        check_id(group)?;
        let fields = [group, &self.kid].map(str::as_bytes);
        let sealed = decode(&self.sealed, "own slot")?;
        let plain = account.decrypt(OWN_SLOT, &fields, &sealed)?;
        let (key, rest) = plain
            .split_first_chunk::<KEY_BYTES>()
            .ok_or(VaultError::Damaged)?;
        let (origin, rest) = rest
            .split_first_chunk::<KID_BYTES>()
            .ok_or(VaultError::Damaged)?;
        let place: &[u8; NO_PARENT.len()] = rest.try_into().map_err(|_| VaultError::Damaged)?;
        let parent = (*place != NO_PARENT).then(|| id_text(place));
        if parent != self.parent {
            return Err(VaultError::Seal);
        }
        Ok(OwnKey {
            keys: Keys::new(DataKey::new(*key), Kid::parse(&self.kid)?),
            origin: Kid::new(*origin),
            parent,
        })
    }
}

/// Seals the key of `group` for `parent`. Both arguments are pairs of id and keys.
pub fn seal_parent_slot(
    source: &mut dyn Random,
    parent: (&str, &Keys),
    group: (&str, &Keys),
) -> Result<String, VaultError> {
    let (parent, parent_keys) = parent;
    let (group, group_keys) = group;
    check_id(parent)?;
    check_id(group)?;
    let parent_kid = parent_keys.kid().to_string();
    let group_kid = group_keys.kid().to_string();
    let fields = [parent, &parent_kid, group, &group_kid].map(str::as_bytes);
    let sealed = parent_keys.encrypt(source, PARENT_SLOT, &fields, group_keys.key().bytes())?;
    Ok(encode(&sealed))
}

/// Opens the key of `group` using the parent's group id and keys.
pub fn open_parent_slot(
    parent: (&str, &Keys),
    group: &str,
    kid: &Kid,
    sealed: &str,
) -> Result<Keys, VaultError> {
    let (parent, parent_keys) = parent;
    check_id(parent)?;
    check_id(group)?;
    let parent_kid = parent_keys.kid().to_string();
    let group_kid = kid.to_string();
    let fields = [parent, &parent_kid, group, &group_kid].map(str::as_bytes);
    let sealed = decode(sealed, "parent slot")?;
    let plain = parent_keys.decrypt(PARENT_SLOT, &fields, &sealed)?;
    let key: &[u8; KEY_BYTES] = plain
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Damaged)?;
    Ok(Keys::new(DataKey::new(*key), *kid))
}
