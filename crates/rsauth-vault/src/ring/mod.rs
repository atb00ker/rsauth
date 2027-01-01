mod opening;
mod plan;
mod request;
mod round;
mod snapshot;
mod storage;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Random;
use crate::error::VaultError;
use crate::group::{Caller, GroupHeader, GroupState, KeyName, Member, PastKey, Person, group_key};
use crate::group_slots::{OwnKey, OwnSlot};
use crate::key::Kid;
use crate::keys::Keys;
use crate::memory::Access;
use crate::slot::check_id;
use crate::trust::Trust;

pub use crate::ring::request::{
    Changed, GroupEdit, Operation, People, Plan, Planned, ReplacedKey, SealedTrust, SharingChanges,
};
pub use crate::ring::round::{GroupPage, Round};
pub use crate::ring::snapshot::{
    RecordCheckpoint, RecordCheckpointApproval, RecordRepair, RecordSnapshot, SnapshotRecord,
    SnapshotScope,
};

/// The keys and synchronization state for the groups one account can open on this device.
#[derive(Clone)]
pub struct KeyRing {
    access: Access,
    history: Option<String>,
    position: i64,
    groups: BTreeMap<String, HeldGroup>,
    waiting: BTreeMap<String, Waiting>,
}

/// A group that did not open and is read again on its own.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Waiting {
    /// The epoch to read from, when the group asked for an older one.
    ask: Option<i64>,
    /// Whether the account accepted its place, so that an open invitation never holds anything.
    accepted: bool,
    /// The group it lies in, as its newest header or own slot says. The server refuses a new key for
    /// that group without one for every group inside it, so it waits too.
    parent: Option<String>,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyRing")
            .field("groups", &self.groups.len())
            .field("waiting", &self.waiting.len())
            .finish_non_exhaustive()
    }
}

/// A private group slot sealed under the next account key for a rotation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResealedSlot {
    pub id: String,
    pub kid: String,
    pub sealed: String,
    /// The original parent when this is an inner group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// A checked group and its keys.
#[derive(Clone)]
pub struct HeldGroup {
    keys: Keys,
    past: Vec<PastKey>,
    mark: Option<String>,
    place: Place,
}

impl fmt::Debug for HeldGroup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldGroup")
            .field("parent", &self.parent())
            .field("past", &self.past.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Place {
    Private {
        origin: Kid,
        parent: Option<String>,
    },
    Shared {
        header: Box<GroupHeader>,
        digest: String,
        accepted: bool,
        members: Vec<Person>,
    },
}

impl HeldGroup {
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// The current or an earlier key for reading an existing record.
    pub fn key(&self, kid: &str) -> Result<Keys, VaultError> {
        group_key(&self.keys, &self.past, kid, None)
    }

    fn check_mark(&self) -> Result<(), VaultError> {
        if let Some(mark) = &self.mark {
            self.key(mark).map_err(|_| VaultError::Rollback)?;
        }
        Ok(())
    }

    pub fn header(&self) -> Option<&GroupHeader> {
        match &self.place {
            Place::Private { .. } => None,
            Place::Shared { header, .. } => Some(header),
        }
    }

    pub fn parent(&self) -> Option<&str> {
        match &self.place {
            Place::Private { parent, .. } => parent.as_deref(),
            Place::Shared { header, .. } => {
                header.parent.as_ref().map(|parent| parent.group.as_str())
            }
        }
    }

    pub fn accepted(&self) -> bool {
        match &self.place {
            Place::Private { .. } => true,
            Place::Shared { accepted, .. } => *accepted,
        }
    }

    /// Somebody who is held back ([`Trust::held`]), or for whom the signed header or the server names
    /// another key than the accepted one. With "Stop Sharing When a Key Changes" on, nothing goes to
    /// the group while there is one.
    fn names_another_key(&self, trust: &Trust) -> Option<&str> {
        let other = |account: &str, key| trust.pin(account).is_some_and(|pin| pin.key() != key);
        let listed = self.header().into_iter().flat_map(|head| &head.members);
        let listed = listed
            .filter(|member| trust.held(&member.account) || other(&member.account, member.key()))
            .map(|member| member.account.as_str());
        let reported = self.members().iter();
        let reported = reported
            .filter(|person| other(&person.account, person.key()))
            .map(|person| person.account.as_str());
        listed.chain(reported).next()
    }

    /// Current direct members who are listed in the signed header.
    pub fn members(&self) -> &[Person] {
        match &self.place {
            Place::Private { .. } => &[],
            Place::Shared { members, .. } => members,
        }
    }
}

/// What the accepted groups say about one person's key.
#[derive(Default)]
struct Listed<'a> {
    keys: Vec<&'a Member>,
    /// The key the server reports, `None` for somebody who left every group.
    reported: Option<KeyName<'a>>,
}

impl Listed<'_> {
    fn settle(&self, trust: &mut Trust) {
        let is_reported = |key: &&&Member| self.reported == Some(key.key());
        let mut current = self.keys.iter().filter(is_reported);
        let Some(key) = current.next_back().or(self.keys.last()) else {
            return;
        };
        let agreed = self.keys.iter().all(|other| other.key() == key.key())
            && self.reported.is_none_or(|reported| reported == key.key())
            && trust
                .pin(&key.account)
                .is_none_or(|pin| pin.key() == key.key());
        if trust.stops_on_change() && !agreed {
            trust.hold_listed(key);
        } else if is_reported(&key) {
            trust.accept_listed(key);
        }
    }
}

impl Default for KeyRing {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyRing {
    pub fn new() -> Self {
        Self {
            access: Access::Server,
            history: None,
            position: 0,
            groups: BTreeMap::new(),
            waiting: BTreeMap::new(),
        }
    }

    /// Reseals all private group slots under the next account key, keeping their group keys,
    /// origins, and parents.
    pub fn reseal(
        &self,
        source: &mut dyn Random,
        next: &Keys,
    ) -> Result<Vec<ResealedSlot>, VaultError> {
        self.groups
            .iter()
            .filter_map(|(id, group)| match &group.place {
                Place::Private { origin, parent } => Some((
                    id,
                    OwnKey {
                        keys: group.keys.clone(),
                        origin: *origin,
                        parent: parent.clone(),
                    },
                )),
                Place::Shared { .. } => None,
            })
            .map(|(id, own)| {
                let slot = OwnSlot::seal(source, next, id, &own)?;
                Ok(ResealedSlot {
                    id: id.clone(),
                    kid: slot.kid,
                    sealed: slot.sealed,
                    parent: slot.parent,
                })
            })
            .collect()
    }

    /// Closes the ring to the server. Only groups the account accepted count: an open invitation
    /// trusts nobody and is read again under the account's sealed trust, where it can still be
    /// accepted. Of the keys a group lists, only the one the server reports as a member's current
    /// key is taken. With "Stop Sharing When a Key Changes" on, none is taken for somebody with more
    /// than one key: they are held back until the codes are compared.
    pub(crate) fn close(&self, account: &str, trust: &mut Trust) -> Result<Self, VaultError> {
        if self.waiting.values().any(|waiting| waiting.accepted) {
            return Err(VaultError::invalid(
                "Open every group before the account is closed to the server.",
            ));
        }
        let mut closed = self.clone();
        let mut people = BTreeMap::<&str, Listed<'_>>::new();
        for (id, group) in &self.groups {
            let Place::Shared {
                header,
                digest,
                accepted,
                members,
            } = &group.place
            else {
                continue;
            };
            if !accepted {
                closed.groups.remove(id);
                closed.waiting.insert(
                    id.clone(),
                    Waiting {
                        ask: None,
                        accepted: false,
                        parent: group.parent().map(str::to_owned),
                    },
                );
                continue;
            }
            trust.see(id, header.epoch, digest.clone());
            for member in &header.members {
                if member.account != account {
                    let listed = people.entry(&member.account).or_default();
                    listed.keys.push(member);
                }
            }
            for person in members {
                if let Some(listed) = people.get_mut(person.account.as_str()) {
                    listed.reported = Some(person.key());
                }
            }
        }
        for listed in people.values() {
            listed.settle(trust);
        }
        trust.closed_at(self.position);
        closed.access = Access::EndToEnd;
        Ok(closed)
    }

    /// Starts reading from the last complete position. Closing the account to the server requires
    /// checking all groups again under the account's sealed trust.
    pub fn begin(&mut self, access: Access, trust: &Trust) -> Round {
        if self.access == Access::Server && access == Access::EndToEnd {
            *self = Self::new();
        }
        self.access = access;
        let seen = (access == Access::EndToEnd).then(|| {
            if self.position == 0 {
                trust.position()
            } else {
                self.position
            }
        });
        Round::new(access, self.position, seen, self.history.clone())
    }

    /// Applies a complete round and returns the group IDs and epochs for individual retries.
    pub fn apply(
        &mut self,
        caller: Caller<'_>,
        trust: &mut Trust,
        round: Round,
    ) -> Result<Vec<(String, i64)>, VaultError> {
        self.check_access(caller.access)?;
        round.check(
            self.access,
            self.position,
            self.history.as_deref(),
            caller.keys,
        )?;
        self.recall(trust)?;
        for id in round.gone {
            self.drop_group(&id);
        }
        self.refresh_groups(caller, trust, round.groups.into_values(), false);
        self.history = round.history;
        self.position = round.after.unwrap_or(self.position);
        if caller.access == Access::EndToEnd {
            trust.reached(self.position);
        }
        Ok(self
            .waiting
            .iter()
            .map(|(id, waiting)| {
                let from = if self.access == Access::Server {
                    0
                } else {
                    waiting
                        .ask
                        .or_else(|| trust.epoch(id, self.access))
                        .unwrap_or(0)
                };
                (id.clone(), from)
            })
            .collect())
    }

    /// Applies full group answers from individual reads. A missing answer represents a 404.
    pub fn retry(
        &mut self,
        caller: Caller<'_>,
        trust: &mut Trust,
        answers: Vec<(String, Option<GroupState>)>,
    ) -> Result<BTreeMap<String, VaultError>, VaultError> {
        self.check_access(caller.access)?;
        let mut ids = BTreeSet::new();
        for (id, state) in &answers {
            check_id(id)?;
            if !ids.insert(id) || state.as_ref().is_some_and(|state| &state.id != id) {
                return Err(VaultError::Seal);
            }
        }
        self.recall(trust)?;
        let mut groups = Vec::new();
        for (id, state) in answers {
            match state {
                Some(state) => groups.push(state),
                None => self.drop_group(&id),
            }
        }
        Ok(self.refresh_groups(caller, trust, groups, true))
    }

    pub fn group(&self, id: &str) -> Option<&HeldGroup> {
        self.groups.get(id)
    }

    pub fn groups(&self) -> impl Iterator<Item = (&str, &HeldGroup)> {
        self.groups.iter().map(|(id, group)| (id.as_str(), group))
    }

    /// Every group that lies in another one, after the id of that one, whether it opened or waits.
    pub(crate) fn inner_groups(&self) -> impl Iterator<Item = (&str, &str)> {
        let opened = self
            .groups
            .iter()
            .filter(|(id, _)| !self.waiting.contains_key(*id))
            .map(|(id, group)| (id, group.parent()));
        let waiting = self
            .waiting
            .iter()
            .map(|(id, waiting)| (id, waiting.parent.as_deref()));
        opened
            .chain(waiting)
            .filter_map(|(id, parent)| Some((parent?, id.as_str())))
    }

    /// The current key IDs for groups that opened, captured before reading records.
    pub fn before_records(&self) -> BTreeMap<String, String> {
        self.groups
            .iter()
            .filter(|(id, _)| !self.waiting.contains_key(*id))
            .map(|(id, group)| (id.clone(), group.keys.kid().to_string()))
            .collect()
    }

    /// Advances the marks for groups whose complete records were read using this round's snapshot.
    pub fn after_records(&mut self, before: &BTreeMap<String, String>, read: &[String]) {
        for id in read {
            if self.waiting.contains_key(id) {
                continue;
            }
            let (Some(kid), Some(group)) = (before.get(id), self.groups.get_mut(id)) else {
                continue;
            };
            let mark = group.mark.as_deref();
            if mark == Some(kid.as_str()) {
                continue;
            }
            if let Ok(candidate) = group_key(&group.keys, &group.past, kid, mark)
                && mark.is_none_or(|mark| group_key(&candidate, &group.past, mark, None).is_ok())
            {
                group.mark = Some(kid.clone());
            }
        }
    }

    /// Opens a new or updated record's key if it is at or after the device's mark.
    pub fn admit(&self, group: &str, kid: &str) -> Result<Keys, VaultError> {
        let group = self.group(group).ok_or(VaultError::OtherKey)?;
        group_key(&group.keys, &group.past, kid, group.mark.as_deref())
    }

    /// Keys for writing new records. A private group must originate under the current account key.
    /// With "Stop Sharing When a Key Changes" on, nothing is written to a group with somebody who is
    /// held back ([`Trust::held`]), or for whom the signed header or the server names another key
    /// than the accepted one.
    pub fn writing(&self, account: &Keys, trust: &Trust, id: &str) -> Option<&Keys> {
        let group = self.group(id)?;
        if self.waiting.contains_key(id)
            || matches!(&group.place, Place::Private { origin, .. } if origin != account.kid())
            || self.holds(trust, group)
        {
            return None;
        }
        Some(group.keys())
    }

    fn holds(&self, trust: &Trust, group: &HeldGroup) -> bool {
        if self.access == Access::Server || !trust.stops_on_change() {
            return false;
        }
        std::iter::successors(Some(group), |group| {
            group.parent().and_then(|id| self.group(id))
        })
        .take(3)
        .any(|group| group.names_another_key(trust).is_some())
    }

    fn check_access(&self, access: Access) -> Result<(), VaultError> {
        if self.access != access {
            return Err(VaultError::invalid(
                "the account access changed during the sharing round",
            ));
        }
        Ok(())
    }

    fn recall(&self, trust: &mut Trust) -> Result<(), VaultError> {
        if self.access == Access::Server {
            return Ok(());
        }
        let shared = || {
            self.groups
                .iter()
                .filter_map(|(id, held)| match &held.place {
                    Place::Shared { header, digest, .. } => Some((id, header.epoch, digest)),
                    Place::Private { .. } => None,
                })
        };
        if shared().any(|(id, epoch, digest)| {
            trust
                .seen(id)
                .is_some_and(|seen| seen.epoch == epoch && seen.digest != *digest)
        }) {
            return Err(VaultError::Seal);
        }
        for (id, epoch, digest) in shared() {
            if trust.seen(id).is_none_or(|seen| seen.epoch < epoch) {
                trust.see(id, epoch, digest.clone());
            }
        }
        Ok(())
    }

    fn drop_group(&mut self, id: &str) {
        self.groups.remove(id);
        self.waiting.remove(id);
    }
}
