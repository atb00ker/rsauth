use std::collections::BTreeMap;
use std::io::{self, Write};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::group::{GroupHeader, PastKey, Person};
use crate::key::Kid;
use crate::keys::Keys;
use crate::memory::Access;
use crate::ring::{HeldGroup, KeyRing, Place, Waiting};
use crate::slot::check_id;

const RING: &str = "rsauth/ring/v1";

#[derive(Default)]
pub(super) struct JsonLength(pub(super) usize);

impl Write for JsonLength {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(data.len())
            .ok_or_else(|| io::Error::other("the ring is too large to serialize"))?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRing {
    access: Access,
    history: Option<String>,
    position: i64,
    groups: BTreeMap<String, StoredGroup>,
    waiting: BTreeMap<String, Waiting>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredGroup {
    keys: Zeroizing<String>,
    past: Vec<PastKey>,
    mark: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Box<GroupHeader>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Vec<Person>>,
}

impl From<&HeldGroup> for StoredGroup {
    fn from(group: &HeldGroup) -> Self {
        let mut stored = Self {
            keys: group.keys.export(),
            past: group.past.clone(),
            mark: group.mark.clone(),
            origin: None,
            parent: None,
            header: None,
            digest: None,
            accepted: None,
            members: None,
        };
        match &group.place {
            Place::Private { origin, parent } => {
                stored.origin = Some(origin.to_string());
                stored.parent.clone_from(parent);
            }
            Place::Shared {
                header,
                digest,
                accepted,
                members,
            } => {
                stored.header = Some(header.clone());
                stored.digest = Some(digest.clone());
                stored.accepted = Some(*accepted);
                stored.members = Some(members.clone());
            }
        }
        stored
    }
}

impl StoredGroup {
    fn open(self, id: &str) -> Result<HeldGroup, VaultError> {
        check_id(id)?;
        let keys = Keys::import(&self.keys)?;
        let place = match (
            self.origin,
            self.header,
            self.digest,
            self.accepted,
            self.members,
        ) {
            (Some(origin), None, None, None, None) => {
                if let Some(parent) = self.parent.as_deref() {
                    check_id(parent)?;
                    if parent == id {
                        return Err(VaultError::Seal);
                    }
                }
                Place::Private {
                    origin: Kid::parse(&origin)?,
                    parent: self.parent,
                }
            }
            (None, Some(header), Some(digest), Some(accepted), Some(members))
                if self.parent.is_none()
                    && header.group == id
                    && header.kid == keys.kid().to_string() =>
            {
                Place::Shared {
                    header,
                    digest,
                    accepted,
                    members,
                }
            }
            _ => return Err(VaultError::Seal),
        };
        let held = HeldGroup {
            keys,
            past: self.past,
            mark: self.mark,
            place,
        };
        held.check_mark()?;
        Ok(held)
    }
}

impl KeyRing {
    /// Seals the ring under the account key for device storage.
    pub fn seal(
        &self,
        source: &mut dyn Random,
        keys: &Keys,
        account: &str,
    ) -> Result<String, VaultError> {
        check_id(account)?;
        let stored = StoredRing {
            access: self.access,
            history: self.history.clone(),
            position: self.position,
            groups: self
                .groups
                .iter()
                .map(|(id, group)| (id.clone(), StoredGroup::from(group)))
                .collect(),
            waiting: self.waiting.clone(),
        };
        // Measure first so the plaintext buffer can never release an unwiped allocation as it grows.
        let mut length = JsonLength::default();
        serde_json::to_writer(&mut length, &stored).map_err(|_| VaultError::Seal)?;
        let mut plain = Zeroizing::new(vec![0; length.0]);
        serde_json::to_writer(plain.as_mut_slice(), &stored).map_err(|_| VaultError::Seal)?;
        let kid = keys.kid().to_string();
        let fields = [account, kid.as_str()].map(str::as_bytes);
        let sealed = keys.encrypt(source, RING, &fields, &plain)?;
        Ok(format!("{kid}.{}", encode(&sealed)))
    }

    /// Opens a stored ring. Returns `OtherKey` if it was sealed under another account key.
    pub fn unseal(keys: &Keys, account: &str, text: &str) -> Result<Self, VaultError> {
        check_id(account)?;
        let (kid, sealed) = text.split_once('.').ok_or(VaultError::Damaged)?;
        if Kid::parse(kid)? != *keys.kid() {
            return Err(VaultError::OtherKey);
        }
        let fields = [account, kid].map(str::as_bytes);
        let plain = keys.decrypt(RING, &fields, &decode(sealed, "ring")?)?;
        let stored: StoredRing = serde_json::from_slice(&plain).map_err(|_| VaultError::Seal)?;
        if stored.position < 0 {
            return Err(VaultError::Seal);
        }
        if let Some(history) = stored.history.as_deref() {
            check_id(history)?;
        }
        for (id, waiting) in &stored.waiting {
            check_id(id)?;
            if waiting.ask.is_some_and(|epoch| epoch < 0) {
                return Err(VaultError::Seal);
            }
            if let Some(parent) = waiting.parent.as_deref() {
                check_id(parent)?;
                if parent == id {
                    return Err(VaultError::Seal);
                }
            }
        }
        let groups = stored
            .groups
            .into_iter()
            .map(|(id, group)| {
                let held = group.open(&id)?;
                Ok((id, held))
            })
            .collect::<Result<_, VaultError>>()?;
        Ok(Self {
            access: stored.access,
            history: stored.history,
            position: stored.position,
            groups,
            waiting: stored.waiting,
        })
    }
}
