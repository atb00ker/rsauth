use std::collections::{BTreeMap, BTreeSet};

use crate::error::VaultError;
use crate::group::{Caller, MAX_CHANGES, Member, Person};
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
        let source = match group.parent() {
            None => group,
            Some(parent) => {
                let Some(parent) = self.group(parent) else {
                    return false;
                };
                parent
            }
        };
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

    /// How many people a group and the groups inside it list in their headers.
    pub(in crate::ring::plan) fn listed(&self, root: &str) -> usize {
        self.groups()
            .filter(|(id, group)| *id == root || group.parent() == Some(root))
            .filter_map(|(_, group)| group.header())
            .map(|header| header.members.len())
            .sum()
    }

    /// A bounded batch of renewals, with shared parents taking care of their children. Leaves out a
    /// group that cannot get a new key now, because it goes to somebody whose changed key waits for
    /// a comparison ([`Trust::stop_on_change`]).
    pub fn chores(&self, caller: Caller<'_>, trust: &Trust) -> Result<Vec<Operation>, VaultError> {
        self.check_access(caller.access)?;
        let mut children = BTreeMap::<_, Vec<_>>::new();
        for (id, group) in self.groups() {
            if let Some(parent) = group.parent() {
                children.entry(parent).or_default().push((id, group));
            }
        }
        let waiting_inside: BTreeSet<_> = self
            .inner_groups()
            .filter(|(_, id)| self.waiting.contains_key(*id))
            .map(|(parent, _)| parent)
            .collect();
        let (inner, roots): (Vec<_>, Vec<_>) = self
            .groups()
            .partition(|(_, group)| group.parent().is_some());
        let mut found = Vec::new();
        let mut selected = BTreeSet::new();
        let mut blocked_parents = BTreeSet::new();
        let mut groups = 0;
        let mut grants = 0;
        for (id, group) in roots.into_iter().chain(inner) {
            let inside = children.get(id).map_or(&[][..], Vec::as_slice);
            if self.waiting.contains_key(id)
                || group.parent().is_some_and(|parent| {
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
                && together().any(|group| {
                    group.members().iter().any(|person| {
                        person.account != caller.identity.account() && stops(trust, group, person)
                    })
                });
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

    /// Accounts whose reported signing key differs from the accepted key, or from the listed one for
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

/// Whether no new key may go to `person` until somebody compared the changed one.
fn stops(trust: &Trust, group: &HeldGroup, person: &Person) -> bool {
    trust.held(&person.account) || (trust.stops_on_change() && other_key(trust, group, person))
}

/// Whether the server reports another key for `person` than the accepted one. The signed header of
/// `group` stands in for a key that was never accepted.
fn other_key(trust: &Trust, group: &HeldGroup, person: &Person) -> bool {
    let known = match trust.pin(&person.account) {
        Some(pin) => Some(&pin.signing),
        None => group
            .header()
            .and_then(|header| header.member(&person.account))
            .map(|member| &member.signing),
    };
    known.is_some_and(|signing| signing != &person.signing)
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
            return Ok(pin.signing != member.signing
                || pin.fingerprint != member.fingerprint
                || (!trust.stops_on_change() && reported(group, parent, account, &pin.signing)));
        }
        if trust.stops_on_change() {
            return Ok(false);
        }
    }
    if let Some(Some(key)) = asked {
        return Ok(key.signing != member.signing || key.fingerprint(account)? != member.fingerprint);
    }
    Ok(reported(group, parent, account, &member.signing))
}

/// Whether the server reports another signing key for `account` than `signing`.
fn reported(group: &HeldGroup, parent: Option<&HeldGroup>, account: &str, signing: &str) -> bool {
    group
        .members()
        .iter()
        .chain(parent.into_iter().flat_map(HeldGroup::members))
        .find(|person| person.account == account)
        .is_some_and(|person| person.signing != signing)
}
