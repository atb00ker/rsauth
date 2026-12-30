mod draft;
mod emit;
mod policy;

use std::collections::{BTreeMap, BTreeSet};

use crate::Random;
use crate::error::VaultError;
use crate::group::{Caller, MAX_CHANGES, MAX_LISTED};
use crate::memory::Access;
use crate::ring::plan::draft::Draft;
use crate::ring::{
    Changed, HeldGroup, KeyRing, Operation, People, Plan, Planned, SealedTrust, SharingChanges,
};
use crate::trust::Trust;

const MAX_GRANTS: usize = 4_000;
const MAX_CHORE_GRANTS: usize = 2_000;

fn too_much() -> VaultError {
    VaultError::invalid("This is too much for one step. Do it in smaller parts.")
}

impl KeyRing {
    /// Plans a batch against the current ring and the revision at which trust was read.
    pub fn plan(
        &self,
        source: &mut dyn Random,
        caller: Caller<'_>,
        (trust, revision): (&Trust, i64),
        operations: &[Operation],
        people: &People,
    ) -> Result<Planned, VaultError> {
        self.check_access(caller.access)?;
        let mut taken = trust.clone();
        if caller.access == Access::EndToEnd {
            for (account, key) in people {
                if let Some(key) = key {
                    taken.take(account, key)?;
                }
            }
        }
        let trust = &taken;
        let draft = Draft::new(self, caller, trust, people, operations)?;
        let mut changed = draft
            .wants
            .iter()
            .filter(|(_, want)| want.changed)
            .collect::<Vec<_>>();
        if changed.is_empty() && draft.delete.is_empty() {
            return Ok(Planned::Nothing);
        }
        if changed.len().saturating_add(draft.delete.len()) > MAX_CHANGES {
            return Err(too_much());
        }

        if draft.over_listed() {
            return Err(VaultError::invalid(format!(
                "a group and the groups inside it list at most {MAX_LISTED} people"
            )));
        }

        let mut missing = BTreeSet::new();
        let mut grants = 0;
        for (id, want) in &changed {
            for account in self.grant_recipients(id, want) {
                grants += 1;
                if account != caller.identity.account() && !people.contains_key(account) {
                    missing.insert(account.to_owned());
                }
            }
        }
        if grants > MAX_GRANTS {
            return Err(too_much());
        }
        if !missing.is_empty() {
            return Ok(Planned::People(missing.into_iter().collect()));
        }

        changed.sort_by_key(|(_, want)| want.shared && want.parent.is_some());
        let mut after = BTreeMap::new();
        let mut edits = Vec::with_capacity(changed.len());
        let mut saved = (caller.access == Access::EndToEnd).then(|| trust.clone());
        let emitter = emit::Emitter::new(self, caller, trust, people);
        for (id, want) in changed {
            let (edit, group) = emitter.emit(source, id, want, &after)?;
            if let Some(trust) = &mut saved
                && let crate::ring::Place::Shared { header, digest, .. } = &group.place
            {
                if let Some(before) = self.group(id).and_then(HeldGroup::header) {
                    let actor = caller.identity.account();
                    for member in header.members.iter().filter(|one| one.account != actor) {
                        if before
                            .member(&member.account)
                            .is_some_and(|old| old.key() != member.key())
                        {
                            trust.gave_other_key(member);
                        }
                    }
                }
                trust.see(id, header.epoch, digest.clone());
            }
            edits.push(edit);
            after.insert(id.clone(), group);
        }
        let sealed = saved
            .as_ref()
            .map(|trust| {
                trust
                    .seal(source, caller.keys, caller.identity.account(), revision)
                    .map(|sealed| SealedTrust { revision, sealed })
            })
            .transpose()?;
        let refresh_members = after.iter().any(|(id, group)| {
            group.members().iter().any(|member| {
                member.account != caller.identity.account()
                    && self.group(id).is_none_or(|before| {
                        before
                            .members()
                            .iter()
                            .all(|person| person.account != member.account)
                    })
            })
        });
        Ok(Planned::Ready(Box::new(Plan {
            request: SharingChanges {
                proof: caller.keys.proof(),
                groups: edits,
                delete: draft.delete.into_iter().collect(),
                trust: sealed,
            },
            groups: after,
            trust: saved,
            refresh_members,
        })))
    }

    /// Takes over the planned state after a successful server response. Keep the read cursor in
    /// place when newly added members need their server access flags refreshed.
    pub fn done(&mut self, trust: &mut Trust, plan: Plan, answer: &Changed) {
        for id in plan.request.delete {
            self.drop_group(&id);
        }
        for (id, mut group) in plan.groups {
            self.waiting.remove(&id);
            group.mark = self.groups.get_mut(&id).and_then(|held| held.mark.take());
            self.groups.insert(id, group);
        }
        if let Some(next) = plan.trust {
            *trust = next;
        }
        if !plan.refresh_members
            && self.history.as_deref() == Some(answer.history.as_str())
            && self.position.checked_add(1) == Some(answer.position)
        {
            self.position = answer.position;
            if self.access == Access::EndToEnd {
                trust.reached(answer.position);
            }
        }
    }

    fn grant_recipients<'a>(
        &'a self,
        id: &str,
        want: &'a draft::Want,
    ) -> impl Iterator<Item = &'a str> {
        let held = self.group(id);
        want.own
            .iter()
            .filter(move |account| {
                want.shared
                    && (want.fresh
                        || held.is_none_or(|group| {
                            !group
                                .members()
                                .iter()
                                .any(|person| person.account == **account)
                        }))
            })
            .map(String::as_str)
    }
}
