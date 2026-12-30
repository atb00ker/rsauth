use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::group::{Grant, SignedHeader};
use crate::group_slots::OwnSlot;
use crate::identity::PublicKey;
use crate::ring::HeldGroup;
use crate::trust::Trust;

/// Body of `POST /auth/sharing/changes`. Its vault proof is secret.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SharingChanges {
    pub proof: Zeroizing<String>,
    #[serde(default)]
    pub groups: Vec<GroupEdit>,
    #[serde(default)]
    pub delete: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<SealedTrust>,
}

impl fmt::Debug for SharingChanges {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharingChanges")
            .field("groups", &self.groups.len())
            .field("delete", &self.delete.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupEdit {
    pub id: String,
    pub new: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<OwnSlot>,
    #[serde(default)]
    pub headers: Vec<SignedHeader>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past: Option<ReplacedKey>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplacedKey {
    pub kid: String,
    pub wrap: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedTrust {
    /// The revision read before this change.
    pub revision: i64,
    pub sealed: String,
}

/// The receipt of a committed batch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changed {
    pub history: String,
    pub position: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum Operation {
    Create {
        group: String,
        parent: Option<String>,
    },
    Share {
        group: String,
        people: Vec<String>,
        inside: Vec<String>,
    },
    Add {
        group: String,
        people: Vec<String>,
    },
    Remove {
        group: String,
        people: Vec<String>,
    },
    Managers {
        group: String,
        people: Vec<String>,
    },
    Move {
        group: String,
        parent: Option<String>,
    },
    Stop {
        group: String,
    },
    Renew {
        group: String,
    },
    Delete {
        group: String,
    },
}

/// Lookup results. An explicit `None` means the account has no usable public key.
pub type People = BTreeMap<String, Option<PublicKey>>;

#[derive(Debug)]
#[non_exhaustive]
pub enum Planned {
    Nothing,
    /// Fetch these accounts' public keys, record every result, and plan again.
    People(Vec<String>),
    Ready(Box<Plan>),
}

/// A request and the local state to keep after the server commits it.
#[derive(Debug)]
pub struct Plan {
    pub(super) request: SharingChanges,
    pub(super) groups: BTreeMap<String, HeldGroup>,
    pub(super) trust: Option<Trust>,
    pub(super) refresh_members: bool,
}

impl Plan {
    pub fn request(&self) -> &SharingChanges {
        &self.request
    }

    /// The group's proposed keys, for writing records in the same transaction.
    pub fn group(&self, id: &str) -> Option<&HeldGroup> {
        self.groups.get(id)
    }
}
