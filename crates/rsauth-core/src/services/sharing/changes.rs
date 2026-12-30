pub(super) mod header;
mod snapshot;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;

use crate::entities::{MAX_CHANGES, PastKey, SignedHeader, VaultStatus};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::Digest;
use crate::services::sharing::changes::header::{Head, ParsedHeader, account, header_error};
use crate::values::{
    GroupId, Kid, Proof, RetiredWrap, SealedGrant, SealedOwnSlot, SealedParentSlot, SealedTrust,
    UserId, Verifier,
};

/// A device's group changes, deletions and optional trust update.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct ChangesInput {
    pub proof: String,
    pub groups: Vec<GroupChangeInput>,
    pub delete: Vec<String>,
    pub trust: Option<TrustInput>,
}

/// New sealed trust, replacing the revision the device read.
#[derive(Clone, Eq, PartialEq)]
pub struct TrustInput {
    pub revision: i64,
    pub sealed: String,
}

/// The caller's own slot of a private group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnSlotInput {
    pub kid: String,
    pub sealed: String,
    pub parent: Option<String>,
}

/// A group header and its signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderInput {
    pub header: String,
    pub signature: String,
}

/// The group key sealed to one recipient.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantInput {
    pub account: String,
    pub sealed: String,
}

/// A replaced group key, wrapped under the new one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PastInput {
    pub kid: String,
    pub wrap: String,
}

impl ChangesInput {
    pub fn new(
        proof: impl Into<String>,
        groups: Vec<GroupChangeInput>,
        delete: Vec<String>,
    ) -> Self {
        Self {
            proof: proof.into(),
            groups,
            delete,
            trust: None,
        }
    }
}

name_only_debug!(ChangesInput, TrustInput);

/// A group as sent by a device. Supply either an own slot or signed headers.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct GroupChangeInput {
    pub id: String,
    pub new: bool,
    pub own: Option<OwnSlotInput>,
    pub headers: Vec<HeaderInput>,
    pub grants: Vec<GrantInput>,
    pub slot: Option<String>,
    pub past: Option<PastInput>,
}

impl GroupChangeInput {
    pub fn new(id: impl Into<String>, new: bool) -> Self {
        Self {
            id: id.into(),
            new,
            own: None,
            headers: Vec::new(),
            grants: Vec::new(),
            slot: None,
            past: None,
        }
    }
}

/// A parsed batch. The repository loads these inputs and checks them in its write transaction.
pub struct GroupChanges {
    pub(crate) actor: UserId,
    pub(crate) at: Timestamp,
    proof: [u8; 32],
    groups: Vec<GroupChange>,
    delete: BTreeSet<GroupId>,
    trust: Option<(i64, SealedTrust)>,
    job: Option<VaultStatus>,
}

name_only_debug!(GroupChanges);

struct GroupChange {
    id: GroupId,
    new: bool,
    next: Next,
    past: Option<(Kid, RetiredWrap)>,
}

enum Next {
    Private {
        kid: Kid,
        sealed: SealedOwnSlot,
        parent: Option<GroupId>,
    },
    Shared(Box<SharedChange>),
}

struct SharedChange {
    first: Option<ParsedHeader>,
    last: ParsedHeader,
    grants: BTreeMap<UserId, SealedGrant>,
    slot: Option<SealedParentSlot>,
}

impl GroupChange {
    fn parse(input: &GroupChangeInput, id: GroupId, actor: UserId) -> AuthResult<Self> {
        let next = match &input.own {
            Some(OwnSlotInput {
                kid,
                sealed,
                parent,
            }) => {
                if !input.headers.is_empty() || !input.grants.is_empty() || input.slot.is_some() {
                    return Err(AuthError::validation(
                        "groups",
                        "A group with an own slot has no headers, grants or parent slot.",
                    ));
                }
                let parent = parent
                    .as_deref()
                    .map(|id| GroupId::parse(id, "groups"))
                    .transpose()?;
                if parent == Some(id) {
                    return Err(AuthError::validation(
                        "groups",
                        "A group cannot be its own parent.",
                    ));
                }
                Next::Private {
                    kid: Kid::parse(kid, "own")?,
                    sealed: SealedOwnSlot::parse(sealed, "own")?,
                    parent,
                }
            }
            None if input.headers.is_empty() => {
                return Err(AuthError::validation(
                    "groups",
                    "A group needs an own slot or headers.",
                ));
            }
            None => Self::parse_shared(input, id, actor)?,
        };
        let past = input
            .past
            .as_ref()
            .map(|past| {
                Ok((
                    Kid::parse(&past.kid, "past")?,
                    RetiredWrap::parse(&past.wrap, "past")?,
                ))
            })
            .transpose()?;
        Ok(Self {
            id,
            new: input.new,
            next,
            past,
        })
    }

    fn parse_shared(input: &GroupChangeInput, id: GroupId, actor: UserId) -> AuthResult<Next> {
        let (first, last) = match input.headers.as_slice() {
            [last] => (None, ParsedHeader::parse(last, id, actor)?),
            [first, last] => (
                Some(ParsedHeader::parse(first, id, actor)?),
                ParsedHeader::parse(last, id, actor)?,
            ),
            _ => return Err(header_error("Supply one or two headers.")),
        };
        if let Some(first) = &first
            && (first.head.kid != last.head.kid
                || first.head.parent != last.head.parent
                || first.head.epoch.checked_add(1) != Some(last.head.epoch))
        {
            return Err(header_error("The headers do not fit together."));
        }
        let mut grants = BTreeMap::new();
        for grant in &input.grants {
            let user = account(&grant.account, "grants")?;
            if grants
                .insert(user, SealedGrant::parse(&grant.sealed, "grants")?)
                .is_some()
            {
                return Err(AuthError::validation(
                    "grants",
                    "A grant recipient is listed twice.",
                ));
            }
        }
        Ok(Next::Shared(Box::new(SharedChange {
            first,
            last,
            grants,
            slot: input
                .slot
                .as_deref()
                .map(|slot| SealedParentSlot::parse(slot, "slot"))
                .transpose()?,
        })))
    }

    fn head(&self) -> Option<&Head> {
        match &self.next {
            Next::Private { .. } => None,
            Next::Shared(shared) => Some(&shared.last.head),
        }
    }

    fn kid(&self) -> &Kid {
        match &self.next {
            Next::Private { kid, .. } => kid,
            Next::Shared(shared) => &shared.last.head.kid,
        }
    }

    fn parent(&self) -> Option<GroupId> {
        match &self.next {
            Next::Private { parent, .. } => *parent,
            Next::Shared(shared) => shared.last.head.parent.as_ref().map(|(id, _)| *id),
        }
    }
}

impl GroupChanges {
    /// Parses a request for the authenticated actor and, for a job, the vault it opened.
    pub fn parse(
        input: &ChangesInput,
        actor: UserId,
        at: Timestamp,
        digest: &dyn Digest,
        job: Option<VaultStatus>,
    ) -> AuthResult<Self> {
        let count = input.groups.len().saturating_add(input.delete.len());
        if !(1..=MAX_CHANGES).contains(&count) {
            return Err(AuthError::validation(
                "groups",
                format!("Change or delete 1 to {MAX_CHANGES} groups."),
            ));
        }
        let mut ids = BTreeSet::new();
        let mut name = |text| {
            let id = GroupId::parse(text, "groups")?;
            if !ids.insert(id) {
                return Err(AuthError::validation("groups", "A group is listed twice."));
            }
            Ok(id)
        };
        let groups = input
            .groups
            .iter()
            .map(|input| GroupChange::parse(input, name(input.id.as_str())?, actor))
            .collect::<AuthResult<_>>()?;
        let delete = input
            .delete
            .iter()
            .map(|id| name(id.as_str()))
            .collect::<AuthResult<_>>()?;
        let proof = Proof::parse(&input.proof, "proof")?;
        let trust = input
            .trust
            .as_ref()
            .map(|trust| {
                SealedTrust::parse(&trust.sealed, "trust").map(|sealed| (trust.revision, sealed))
            })
            .transpose()?;
        Ok(Self {
            actor,
            at,
            proof: digest.sha256(proof.bytes()),
            groups,
            delete,
            trust,
            job,
        })
    }

    /// The caller authenticated by the service.
    pub fn actor(&self) -> UserId {
        self.actor
    }

    /// The time supplied by the caller for the write.
    pub fn at(&self) -> Timestamp {
        self.at
    }

    /// Changed groups, deleted groups, and the parents named in the request, without duplicates.
    pub fn named(&self) -> Vec<GroupId> {
        self.groups
            .iter()
            .flat_map(|group| [Some(group.id), group.parent()].into_iter().flatten())
            .chain(self.delete.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The caller and all accounts listed in any incoming header, without duplicates.
    pub fn accounts(&self) -> Vec<UserId> {
        let mut accounts = BTreeSet::from([self.actor]);
        for group in &self.groups {
            if let Next::Shared(shared) = &group.next {
                for header in shared.first.iter().chain(std::iter::once(&shared.last)) {
                    accounts.extend(header.head.members.keys());
                }
            }
        }
        accounts.into_iter().collect()
    }

    /// Candidate group keys to look up in each group's replaced keys.
    pub fn keys(&self) -> Vec<(GroupId, &Kid)> {
        self.groups
            .iter()
            .map(|group| (group.id, group.kid()))
            .collect()
    }
}

/// Snapshot used for validation. Load it after taking the locks for the request.
#[derive(Default)]
pub struct StoredGroups {
    pub vault: Option<StoredVault>,
    /// The named groups, their direct children, and the current parents of the named groups.
    pub groups: BTreeMap<GroupId, StoredGroup>,
    /// Groups for which the candidate key from [`GroupChanges::keys`] is a retired key.
    pub replaced: BTreeSet<GroupId>,
    /// Accounts from [`GroupChanges::accounts`] with a sharing key and an active account.
    pub active: BTreeSet<UserId>,
    /// Private groups of the caller.
    pub owned: usize,
    /// The caller's accepted memberships as a manager.
    pub managed: usize,
    pub revision: Option<i64>,
}

pub struct StoredVault {
    pub kid: Kid,
    pub epoch: i64,
    pub verifier: Verifier,
    pub server: bool,
}

pub struct StoredGroup {
    pub epoch: i64,
    pub kid: Kid,
    pub parent: Option<GroupId>,
    pub owner: Option<UserId>,
    /// Exact text of the last signed header.
    pub header: Option<String>,
    /// Own memberships, as (manager, accepted).
    pub members: BTreeMap<UserId, (bool, bool)>,
    pub left: BTreeSet<UserId>,
}

name_only_debug!(StoredGroups, StoredVault, StoredGroup);

/// Writes for one transaction under a single group change number.
#[derive(Debug, Default)]
pub struct GroupWrites {
    pub create: Vec<GroupRow>,
    pub change: Vec<GroupRow>,
    pub delete: Vec<GroupId>,
    /// (Group, epoch, signed header), in epoch order per group.
    pub headers: Vec<(GroupId, i64, SignedHeader)>,
    /// Replaced keys by group.
    pub past: Vec<(GroupId, PastKey)>,
    /// Complete set of retained membership rows for the changed groups. The actor is accepted
    /// on both retained and new rows; other accounts keep their status or start invited.
    pub keep: Vec<MemberRow>,
    pub add: Vec<MemberRow>,
    pub gone: Vec<(UserId, GroupId)>,
    pub back: Vec<(UserId, GroupId)>,
    /// The next revision and its sealed trust.
    pub trust: Option<(i64, SealedTrust)>,
}

#[derive(Debug)]
pub struct GroupRow {
    pub id: GroupId,
    pub epoch: i64,
    pub kid: Kid,
    pub parent: Option<GroupId>,
    pub owner: Option<UserId>,
    pub own: Option<SealedOwnSlot>,
    /// None keeps the old slot if the group remains shared and inside a parent.
    pub slot: Option<SealedParentSlot>,
}

#[derive(Debug)]
pub struct MemberRow {
    pub group: GroupId,
    pub user: UserId,
    /// The epoch of the last header. Retained rows keep their original joined epoch.
    pub epoch: i64,
    pub manager: bool,
    /// Retained rows keep their grant when this is absent.
    pub grant: Option<SealedGrant>,
}
