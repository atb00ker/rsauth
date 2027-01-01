mod headers;

use std::collections::{BTreeMap, BTreeSet};

use crate::error::VaultError;
use crate::group::{Caller, GroupHeader, GroupState, PastKey, Person, check, open_grant};
use crate::group_slots::open_parent_slot;
use crate::identity::same_check;
use crate::key::Kid;
use crate::memory::Access;
use crate::ring::opening::headers::{Read, follow};
use crate::ring::{HeldGroup, KeyRing, Place, Waiting};
use crate::slot::check_id;
use crate::trust::Trust;

struct Stop {
    error: VaultError,
    ask: Option<i64>,
}

impl From<VaultError> for Stop {
    fn from(error: VaultError) -> Self {
        Self { error, ask: None }
    }
}

impl KeyRing {
    pub(super) fn refresh_groups(
        &mut self,
        caller: Caller<'_>,
        trust: &mut Trust,
        states: impl IntoIterator<Item = GroupState>,
        retry: bool,
    ) -> BTreeMap<String, VaultError> {
        let mut states: Vec<_> = states.into_iter().collect();
        let parents: BTreeMap<_, _> = states
            .iter()
            .map(|state| (state.id.clone(), self.parent_of(state)))
            .collect();
        states.sort_by_key(|state| {
            std::iter::successors(parents[&state.id].as_ref(), |parent| {
                parents.get(*parent).and_then(Option::as_ref)
            })
            .take(3)
            .count()
        });
        let mut problems = BTreeMap::new();
        for state in states {
            if self.waiting.contains_key(&state.id) && !retry {
                continue;
            }
            let mut result = self.open(caller, trust, &state).and_then(|held| {
                held.check_mark()?;
                Ok(held)
            });
            if caller.access == Access::EndToEnd
                && let Err(Stop {
                    error: VaultError::KeyChanged(signer),
                    ..
                }) = &result
            {
                let before = trust.clone();
                if take_signer(trust, &state, signer) {
                    result = self.open(caller, trust, &state).and_then(|held| {
                        held.check_mark()?;
                        Ok(held)
                    });
                    // A group that does not open changes no accepted key.
                    if result.is_err() {
                        *trust = before;
                    }
                }
            }
            match result {
                Ok(held) => {
                    if caller.access == Access::EndToEnd
                        && let Place::Shared {
                            header,
                            digest,
                            members,
                            ..
                        } = &held.place
                    {
                        trust.see(&state.id, header.epoch, digest.clone());
                        take_listed(trust, caller.identity.account(), header, members);
                    }
                    self.waiting.remove(&state.id);
                    self.groups.insert(state.id, held);
                }
                Err(stop) => {
                    let parent = self.parent_of(&state);
                    self.waiting.insert(
                        state.id.clone(),
                        Waiting {
                            ask: stop.ask,
                            accepted: state.accepted,
                            parent,
                        },
                    );
                    problems.insert(state.id, stop.error);
                }
            }
        }
        problems
    }

    /// The parent that `state`, which did not open, names. An answer without a header or a slot
    /// names none, so the one known before stays.
    fn parent_of(&self, state: &GroupState) -> Option<String> {
        let named = match (&state.own, state.headers.last()) {
            (Some(own), _) => Some(own.parent.clone()),
            (None, Some(signed)) => serde_json::from_str::<GroupHeader>(&signed.header)
                .ok()
                .map(|head| head.parent.map(|parent| parent.group)),
            (None, None) => None,
        };
        named
            .unwrap_or_else(|| match self.waiting.get(&state.id) {
                Some(waiting) => waiting.parent.clone(),
                None => self.group(&state.id)?.parent().map(str::to_owned),
            })
            .filter(|parent| parent != &state.id && check_id(parent).is_ok())
    }

    fn open(
        &self,
        caller: Caller<'_>,
        trust: &Trust,
        state: &GroupState,
    ) -> Result<HeldGroup, Stop> {
        // The answer left out headers or past keys.
        if state.rest.is_some() {
            return Err(VaultError::Unproven.into());
        }
        let old = self.groups.get(&state.id);
        if let Some(own) = &state.own {
            if !state.headers.is_empty() || state.grant.is_some() || state.slot.is_some() {
                return Err(VaultError::Seal.into());
            }
            if caller.access == Access::EndToEnd
                && (trust.seen(&state.id).is_some()
                    || old.is_some_and(|group| group.header().is_some()))
            {
                return Err(VaultError::Rollback.into());
            }
            let own = own.open(caller.keys, &state.id)?;
            if own.parent.as_deref() == Some(state.id.as_str()) {
                return Err(VaultError::Seal.into());
            }
            return Ok(HeldGroup {
                keys: own.keys,
                past: merged_past(old, &state.past),
                mark: old.and_then(|group| group.mark.clone()),
                place: Place::Private {
                    origin: own.origin,
                    parent: own.parent,
                },
            });
        }
        self.open_shared(caller, trust, state, old)
    }

    fn open_shared(
        &self,
        caller: Caller<'_>,
        trust: &Trust,
        state: &GroupState,
        old: Option<&HeldGroup>,
    ) -> Result<HeldGroup, Stop> {
        let last = state.headers.last().ok_or(VaultError::Unproven)?;
        let signed = if caller.access == Access::Server {
            std::slice::from_ref(last)
        } else {
            &state.headers
        };
        let chain = signed
            .iter()
            .map(|one| Read::new(&state.id, one))
            .collect::<Result<Vec<_>, _>>()?;
        let outer = chain
            .last()
            .and_then(|head| head.header.parent.as_ref())
            .map(|parent| parent.group.as_str());
        let ancestry =
            std::iter::successors(outer, |&id| self.groups.get(id).and_then(HeldGroup::parent));
        if ancestry
            .take(3)
            .enumerate()
            .any(|(depth, id)| depth == 2 || id == state.id)
        {
            return Err(VaultError::Seal.into());
        }
        let above = outer.and_then(|id| self.groups.get(id));
        if above.is_some_and(|group| group.header().is_none()) {
            return Err(VaultError::Seal.into());
        }
        let parent_waits = outer.is_some_and(|id| self.waiting.contains_key(id));
        if parent_waits && state.grant.is_none() {
            return Err(VaultError::Seal.into());
        }
        let last = follow(caller, trust, &state.id, &chain, above, old)?;
        let kid = Kid::parse(&last.header.kid)?;
        let parent_slot = outer.zip(above).zip(state.slot.as_deref());
        let keys = match (parent_slot, &state.grant) {
            (Some(((id, above), slot)), _) => {
                open_parent_slot((id, &above.keys), &state.id, &kid, slot)?
            }
            (_, Some(grant)) => open_grant(caller.identity, trust, &last.header, grant)?,
            _ => return Err(VaultError::Unproven.into()),
        };
        if !same_check(&last.header.check, &check(&keys)) {
            return Err(VaultError::Seal.into());
        }
        let members = state
            .members
            .iter()
            .filter(|person| {
                last.header
                    .member(&person.account)
                    .is_some_and(|member| !member.inherited)
            })
            .cloned()
            .collect();
        let place = Place::Shared {
            header: Box::new(last.header.clone()),
            digest: last.digest.clone(),
            accepted: state.accepted,
            members,
        };
        Ok(HeldGroup {
            keys,
            past: merged_past(old, &state.past),
            mark: old.and_then(|group| group.mark.clone()),
            place,
        })
    }
}

fn merged_past(before: Option<&HeldGroup>, received: &[PastKey]) -> Vec<PastKey> {
    let replacements: BTreeSet<_> = received.iter().map(|key| &key.next_kid).collect();
    before
        .into_iter()
        .flat_map(|group| &group.past)
        .filter(|key| !replacements.contains(&key.next_kid))
        .chain(received)
        .cloned()
        .collect()
}

/// The rule for a changed key that a checked header lists: only the key the server reports as the
/// member's current one is taken ([`Trust::take_listed`]). The signed header counts, not
/// only what the server says: any other key in it gives a notice ([`Trust::saw_listed`]).
fn take_listed(trust: &mut Trust, account: &str, header: &GroupHeader, members: &[Person]) {
    for member in header
        .members
        .iter()
        .filter(|member| member.account != account)
    {
        let reported = members
            .iter()
            .find(|person| person.account == member.account);
        if let Some(person) = reported {
            trust.saw_open(&person.account, person.open);
        }
        match reported {
            Some(person) if person.key() == member.key() => {
                trust.take_listed(member, person.vouch.as_deref());
            }
            _ => trust.saw_listed(member),
        }
    }
}

/// Takes the changed key of the signer of the newest header, when the server reports it as the
/// signer's current one and the header carries its signature. Returns whether the key now counts, so that the group can open again.
fn take_signer(trust: &mut Trust, state: &GroupState, signer: &str) -> bool {
    let Some(signed) = state.headers.last() else {
        return false;
    };
    let Ok(header) = serde_json::from_str::<GroupHeader>(&signed.header) else {
        return false;
    };
    let reported = state.members.iter().find(|person| person.account == signer);
    match (header.member(signer), reported) {
        (Some(member), Some(person))
            if member.key() == person.key() && signed.check(&member.signing).is_ok() =>
        {
            trust.take_listed(member, person.vouch.as_deref())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::group::{GROUP_SCHEME, GroupHeader, Member, Person};
    use crate::ring::opening::take_listed;
    use crate::sharing_tests::{ALICE, BOB, GROUP, person};
    use crate::trust::{Familiarity, Trust};

    /// A header may still list a member's earlier key: only the one the server reports as current
    /// replaces the accepted key.
    #[test]
    fn of_two_listed_keys_only_the_current_one_is_taken() {
        let accepted = person(BOB, 1).public();
        let earlier = person(BOB, 2).public();
        let current = person(BOB, 3).public();
        let mut trust = Trust::new();
        trust.accept(BOB, &accepted, false).expect("accepted");
        let reported = [Person {
            account: BOB.into(),
            accepted: true,
            open: false,
            fingerprint: current.fingerprint(BOB).expect("fingerprint"),
            signing: current.signing.clone(),
            vouch: None,
        }];

        for (key, standing) in [
            (&earlier, Familiarity::Changed),
            (&current, Familiarity::Accepted),
        ] {
            let header = GroupHeader {
                scheme: GROUP_SCHEME.into(),
                group: GROUP.into(),
                epoch: 1,
                kid: String::new(),
                check: String::new(),
                previous: None,
                parent: None,
                signer: ALICE.into(),
                members: vec![Member {
                    account: BOB.into(),
                    fingerprint: key.fingerprint(BOB).expect("fingerprint"),
                    signing: key.signing.clone(),
                    manager: false,
                    inherited: false,
                }],
            };
            take_listed(&mut trust, ALICE, &header, &reported);
            assert_eq!(trust.familiarity(BOB, key).expect("familiarity"), standing);
        }
    }
}
