use std::collections::{BTreeMap, BTreeSet};

use crate::error::VaultError;
use crate::group::{Caller, KeyName, MAX_CHANGES, Member, Person};
use crate::memory::Access;
use crate::ring::plan::{MAX_CHORE_GRANTS, MAX_GRANTS};
use crate::ring::{HeldGroup, KeyRing, Operation, People, Place};
use crate::trust::Trust;

impl KeyRing {
    /// Management of an inner group comes from an accepted manager membership in its parent.
    pub fn manages(&self, account: &str, id: &str) -> bool {
        let Some(group) = self.group(id) else {
            return false;
        };
        if group.header().is_none() {
            return true;
        }
        let mut source = group;
        for _ in 0..2 {
            let Some(parent) = source.parent() else { break };
            let Some(parent) = self.group(parent) else {
                return false;
            };
            source = parent;
        }
        if source.parent().is_some() {
            return false;
        }
        source
            .header()
            .is_some_and(|head| head.manager(account).is_some())
            && source
                .members()
                .iter()
                .any(|member| member.account == account && member.accepted)
    }

    /// Whether a departing member or changed key requires renewal before writing.
    pub fn due(&self, caller: Caller<'_>, trust: &Trust, group: &str) -> Result<bool, VaultError> {
        self.due_with(caller, trust, group, &People::new())
    }

    pub(in crate::ring::plan) fn due_with(
        &self,
        caller: Caller<'_>,
        trust: &Trust,
        id: &str,
        people: &People,
    ) -> Result<bool, VaultError> {
        let Some(group) = self.group(id) else {
            return Ok(false);
        };
        match &group.place {
            Place::Private { origin, .. } => Ok(origin != caller.keys.kid()),
            Place::Shared {
                header, members, ..
            } => {
                let above = group.parent().and_then(|id| self.group(id));
                for member in &header.members {
                    if !member.inherited
                        && !members
                            .iter()
                            .any(|person| person.account == member.account)
                    {
                        return Ok(true);
                    }
                    if key_is_due(caller, trust, member, group, above, people)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    fn above<'a>(&'a self, group: &'a HeldGroup) -> impl Iterator<Item = &'a str> {
        std::iter::successors(group.parent(), |&id| {
            self.group(id).and_then(HeldGroup::parent)
        })
        .take(2)
    }

    /// How many people a group and the groups inside it list in their headers.
    pub(in crate::ring::plan) fn listed(&self, root: &str) -> usize {
        self.groups()
            .filter(|(id, group)| *id == root || self.above(group).any(|parent| parent == root))
            .filter_map(|(_, group)| group.header())
            .map(|header| header.members.len())
            .sum()
    }

    /// A bounded batch of renewals, with shared parents taking care of their children. Leaves out a
    /// group that cannot get a new key now, because it goes to somebody whose changed key waits for
    /// a comparison ([`Trust::stop_on_change`]), also through the group it lies in.
    pub fn chores(&self, caller: Caller<'_>, trust: &Trust) -> Result<Vec<Operation>, VaultError> {
        self.check_access(caller.access)?;
        let mut children = BTreeMap::<_, Vec<_>>::new();
        for (id, group) in self.groups() {
            for ancestor in self.above(group) {
                children.entry(ancestor).or_default().push((id, group));
            }
        }
        let mut waiting_inside = BTreeSet::new();
        for (parent, _) in self
            .inner_groups()
            .filter(|(_, id)| self.waiting.contains_key(*id))
        {
            waiting_inside.insert(parent);
            if let Some(above) = self.group(parent).and_then(HeldGroup::parent) {
                waiting_inside.insert(above);
            }
        }
        let mut ordered: Vec<_> = self.groups().collect();
        ordered.sort_by_key(|(_, group)| self.above(group).count());
        let mut found = Vec::new();
        let mut selected = BTreeSet::new();
        let mut blocked_parents = BTreeSet::new();
        let mut groups = 0;
        let mut grants = 0;
        for (id, group) in ordered {
            let inside = children.get(id).map_or(&[][..], Vec::as_slice);
            if self.waiting.contains_key(id)
                || self.above(group).any(|parent| {
                    selected.contains(parent)
                        || blocked_parents.contains(parent)
                        || self.waiting.contains_key(parent)
                })
                || !self.manages(caller.identity.account(), id)
                || !self.due(caller, trust, id)?
            {
                continue;
            }
            if waiting_inside.contains(id) {
                if group.header().is_some() {
                    blocked_parents.insert(id);
                }
                continue;
            }
            let follows = if group.header().is_some() {
                inside
            } else {
                &[]
            };
            let together = || std::iter::once(group).chain(follows.iter().map(|(_, child)| *child));
            let count = 1 + follows.len();
            let people: usize = together().map(|group| group.members().len()).sum();
            let stopped = caller.access == Access::EndToEnd
                && (together().any(|group| {
                    group.members().iter().any(|person| {
                        person.account != caller.identity.account() && stops(trust, group, person)
                    })
                }) || self
                    .above(group)
                    .filter_map(|id| self.group(id))
                    .any(|parent| closed_to(caller, trust, parent).is_some()));
            if stopped || count > MAX_CHANGES || people > MAX_GRANTS {
                blocked_parents.insert(id);
                continue;
            }
            if !found.is_empty()
                && (groups + count > MAX_CHANGES || grants + people > MAX_CHORE_GRANTS)
            {
                break;
            }
            groups += count;
            grants += people;
            selected.insert(id);
            found.push(Operation::Renew {
                group: id.to_owned(),
            });
        }
        Ok(found)
    }

    /// Accounts whose reported key differs from the accepted key, or from the listed one for
    /// somebody whose key was never accepted here.
    pub fn changed(&self, caller: Caller<'_>, trust: &Trust) -> Vec<String> {
        if caller.access == Access::Server {
            return Vec::new();
        }
        self.groups()
            .filter(|(id, _)| self.manages(caller.identity.account(), id))
            .flat_map(|(_, group)| group.members().iter().map(move |person| (group, person)))
            .filter(|(group, person)| {
                person.account != caller.identity.account() && other_key(trust, group, person)
            })
            .map(|(_, person)| person.account.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// Somebody who keeps the keys of other groups out of `parent`: whoever opens it opens every group
/// inside, so a key goes there only when it could go to each person in it.
pub(in crate::ring::plan) fn closed_to<'a>(
    caller: Caller<'_>,
    trust: &Trust,
    parent: &'a HeldGroup,
) -> Option<&'a str> {
    if caller.access == Access::Server || !trust.stops_on_change() {
        return None;
    }
    parent.names_another_key(trust).or_else(|| {
        let people = parent.members().iter();
        people
            .filter(|person| person.account != caller.identity.account())
            .find(|person| stops(trust, parent, person))
            .map(|person| person.account.as_str())
    })
}

/// Whether no new key may go to `person` until somebody compared the changed one.
fn stops(trust: &Trust, group: &HeldGroup, person: &Person) -> bool {
    trust.held(&person.account) || (trust.stops_on_change() && other_key(trust, group, person))
}

/// Whether the server reports another key for `person` than the accepted one. The signed header of
/// `group` stands in for a key that was never accepted.
fn other_key(trust: &Trust, group: &HeldGroup, person: &Person) -> bool {
    let known = match trust.pin(&person.account) {
        Some(pin) => Some(pin.key()),
        None => group
            .header()
            .and_then(|header| header.member(&person.account))
            .map(Member::key),
    };
    known.is_some_and(|key| key != person.key())
}

fn key_is_due(
    caller: Caller<'_>,
    trust: &Trust,
    member: &Member,
    group: &HeldGroup,
    parent: Option<&HeldGroup>,
    people: &People,
) -> Result<bool, VaultError> {
    let account = &member.account;
    if account == caller.identity.account() {
        let own = caller.identity.public();
        return Ok(own.signing != member.signing || own.fingerprint(account)? != member.fingerprint);
    }
    let asked = people.get(account);
    if asked.is_some_and(Option::is_none) {
        return Ok(true);
    }
    if caller.access == Access::EndToEnd {
        if let Some(pin) = trust.pin(account) {
            return Ok(pin.key() != member.key()
                || (!trust.stops_on_change()
                    && reported_other(group, parent, account, pin.key())));
        }
        if trust.stops_on_change() {
            return Ok(false);
        }
    }
    if let Some(Some(key)) = asked {
        return Ok(key.signing != member.signing || key.fingerprint(account)? != member.fingerprint);
    }
    Ok(reported_other(group, parent, account, member.key()))
}

/// Whether the server reports another key for `account` than `key`.
fn reported_other(
    group: &HeldGroup,
    parent: Option<&HeldGroup>,
    account: &str,
    key: KeyName<'_>,
) -> bool {
    group
        .members()
        .iter()
        .chain(parent.into_iter().flat_map(HeldGroup::members))
        .find(|person| person.account == account)
        .is_some_and(|person| person.key() != key)
}
