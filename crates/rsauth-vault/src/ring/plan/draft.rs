mod renewal;

use std::collections::{BTreeMap, BTreeSet};

use crate::error::VaultError;
use crate::group::{Caller, MAX_LISTED};
use crate::ring::{HeldGroup, KeyRing, Operation, People};
use crate::slot::check_id;
use crate::trust::Trust;

#[derive(Clone)]
pub(super) struct Want {
    pub(super) shared: bool,
    pub(super) parent: Option<String>,
    pub(super) own: BTreeSet<String>,
    pub(super) managers: BTreeSet<String>,
    pub(super) fresh: bool,
    pub(super) changed: bool,
}

impl Want {
    fn new(shared: bool, parent: Option<String>, actor: &str) -> Self {
        let own = if shared {
            BTreeSet::new()
        } else {
            BTreeSet::from([actor.to_owned()])
        };
        Self {
            managers: own.clone(),
            own,
            shared,
            parent,
            fresh: true,
            changed: true,
        }
    }

    fn set_changed(&mut self, fresh: bool) {
        self.changed = true;
        self.fresh |= fresh;
    }
}

pub(super) struct Draft<'a> {
    ring: &'a KeyRing,
    caller: Caller<'a>,
    people: &'a People,
    pub(super) wants: BTreeMap<String, Want>,
    pub(super) delete: BTreeSet<String>,
    children: BTreeMap<String, BTreeSet<String>>,
}

impl<'a> Draft<'a> {
    pub(super) fn new(
        ring: &'a KeyRing,
        caller: Caller<'a>,
        trust: &Trust,
        people: &'a People,
        operations: &[Operation],
    ) -> Result<Self, VaultError> {
        let mut children = BTreeMap::<_, BTreeSet<_>>::new();
        for (parent, id) in ring.inner_groups() {
            children
                .entry(parent.to_owned())
                .or_default()
                .insert(id.to_owned());
        }
        let mut draft = Self {
            ring,
            caller,
            people,
            children,
            wants: BTreeMap::new(),
            delete: BTreeSet::new(),
        };
        for operation in operations {
            draft.apply(operation)?;
        }
        draft.finish(trust)?;
        Ok(draft)
    }

    /// Whether a changed group and the groups around it list more people than before and than one
    /// request can give new keys.
    pub(super) fn over_listed(&self) -> bool {
        let roots: BTreeSet<_> = self
            .wants
            .iter()
            .filter(|(_, want)| want.changed && want.shared)
            .map(|(id, _)| {
                std::iter::successors(Some(id.clone()), |id| {
                    self.current(id).ok().and_then(|want| want.parent)
                })
                .take(3)
                .last()
                .unwrap_or_else(|| id.clone())
            })
            .collect();
        roots.into_iter().any(|root| {
            let after = self.listed(&root)
                + self
                    .children(&root)
                    .flat_map(|child| std::iter::once(child).chain(self.children(child)))
                    .map(|child| self.listed(child))
                    .sum::<usize>();
            after > MAX_LISTED && after > self.ring.listed(&root)
        })
    }

    fn listed(&self, id: &str) -> usize {
        let Some(want) = self.wants.get(id).filter(|want| want.changed) else {
            return self
                .ring
                .group(id)
                .and_then(HeldGroup::header)
                .map_or(0, |header| header.members.len());
        };
        let managers = want
            .parent
            .as_ref()
            .and_then(|parent| self.current(parent).ok())
            .map_or_else(BTreeSet::new, |parent| parent.managers);
        if want.shared {
            want.own.union(&managers).count()
        } else {
            0
        }
    }

    fn actor(&self) -> &str {
        self.caller.identity.account()
    }

    fn inactive(&self, account: &str) -> bool {
        account != self.actor() && self.people.get(account).is_some_and(Option::is_none)
    }

    fn current(&self, id: &str) -> Result<Want, VaultError> {
        if self.delete.contains(id) {
            return Err(VaultError::invalid("the group is deleted in this request"));
        }
        if let Some(want) = self.wants.get(id) {
            return Ok(want.clone());
        }
        let group = self
            .ring
            .group(id)
            .ok_or_else(|| VaultError::invalid("the group is unknown"))?;
        let parent = group.parent().map(str::to_owned);
        let Some(header) = group.header() else {
            let mut want = Want::new(false, parent, self.actor());
            want.fresh = false;
            want.changed = false;
            return Ok(want);
        };
        let own: BTreeSet<_> = group
            .members()
            .iter()
            .filter(|person| !self.inactive(&person.account))
            .map(|person| person.account.clone())
            .collect();
        let managers = header
            .managers()
            .filter(|member| parent.is_some() || own.contains(&member.account))
            .map(|member| member.account.clone())
            .collect();
        Ok(Want {
            own,
            managers,
            parent,
            shared: true,
            fresh: false,
            changed: false,
        })
    }

    fn manage(&self, id: &str) -> Result<(), VaultError> {
        check_id(id)?;
        let want = self.current(id)?;
        if self.ring.group(id).is_some() && !self.ring.manages(self.actor(), id) {
            return Err(VaultError::invalid("the caller does not manage the group"));
        }
        let old_parent = self.ring.group(id).and_then(|group| group.parent());
        if self.ring.waiting.contains_key(id)
            || old_parent.is_some_and(|parent| self.ring.waiting.contains_key(parent))
            || want
                .parent
                .as_ref()
                .is_some_and(|parent| self.ring.waiting.contains_key(parent))
            || self.children.get(id).is_some_and(|children| {
                children
                    .iter()
                    .any(|child| self.ring.waiting.contains_key(child))
            })
        {
            return Err(VaultError::invalid(
                "the group or a related group is waiting",
            ));
        }
        Ok(())
    }

    fn put(&mut self, id: &str, want: Want) {
        let before = self.wants.get(id).map_or_else(
            || self.ring.group(id).and_then(|group| group.parent()),
            |stored| stored.parent.as_deref(),
        );
        let after = want.parent.as_deref();
        if before != after {
            if let Some(children) = before.and_then(|parent| self.children.get_mut(parent)) {
                children.remove(id);
            }
            if let Some(parent) = after {
                self.children
                    .entry(parent.to_owned())
                    .or_default()
                    .insert(id.to_owned());
            }
        }
        self.wants.insert(id.to_owned(), want);
    }

    fn children(&self, id: &str) -> impl Iterator<Item = &String> {
        self.children.get(id).into_iter().flatten()
    }

    pub(super) fn depth(&self, id: &str) -> usize {
        std::iter::successors(
            self.current(id).ok().and_then(|want| want.parent),
            |parent| self.current(parent).ok().and_then(|want| want.parent),
        )
        .take(3)
        .count()
    }

    fn target_shared(&self, id: &str, parent: Option<&str>) -> Result<bool, VaultError> {
        let Some(parent) = parent else {
            return Ok(false);
        };
        self.manage(parent)?;
        let target = self.current(parent)?;
        let mut ancestor = Some(parent.to_owned());
        let mut depth = 1;
        while let Some(above) = ancestor {
            depth += 1;
            if above == id || depth > 3 {
                return Err(VaultError::invalid(
                    "invalid placement or more than three levels",
                ));
            }
            ancestor = self.current(&above)?.parent;
        }
        if (depth == 3 && self.children(id).next().is_some())
            || self
                .children(id)
                .any(|child| self.children(child).next().is_some())
        {
            return Err(VaultError::invalid(
                "only three levels of groups are allowed",
            ));
        }
        Ok(target.shared)
    }

    fn active_people(&self, people: &[String]) -> Result<BTreeSet<String>, VaultError> {
        for account in people {
            check_id(account)?;
            if self.inactive(account) {
                return Err(VaultError::invalid(
                    "somebody has no active sharing account",
                ));
            }
        }
        Ok(people.iter().cloned().collect())
    }

    fn apply(&mut self, operation: &Operation) -> Result<(), VaultError> {
        let (id, people) = match operation {
            Operation::Create { group, parent } => return self.create(group, parent.as_deref()),
            Operation::Share {
                group,
                people,
                inside,
            } => return self.share(group, people, inside),
            Operation::Move { group, parent } => return self.move_group(group, parent.as_deref()),
            Operation::Delete { group } => return self.delete_group(group),
            Operation::Add { group, people }
            | Operation::Remove { group, people }
            | Operation::Managers { group, people } => (group, people.as_slice()),
            Operation::Stop { group } | Operation::Renew { group } => (group, &[][..]),
        };
        self.manage(id)?;
        let mut want = self.current(id)?;
        let actor = self.actor();
        match operation {
            Operation::Add { .. } => {
                require_shared(&want)?;
                let room = self.active_people(people)?;
                if !room.is_subset(&want.own) {
                    want.own.extend(room);
                    want.set_changed(false);
                }
            }
            Operation::Remove { .. } => {
                require_shared(&want)?;
                if want.parent.is_none() && people.iter().any(|person| person == actor) {
                    return Err(VaultError::invalid(
                        "leave a standalone group to remove your own place",
                    ));
                }
                let mut removed = false;
                for account in people {
                    check_id(account)?;
                    removed |= want.own.remove(account)
                        || (self.inactive(account)
                            && self.ring.group(id).is_some_and(|group| {
                                group
                                    .members()
                                    .iter()
                                    .any(|member| &member.account == account)
                            }));
                    want.managers.remove(account);
                }
                if removed {
                    want.set_changed(true);
                }
            }
            Operation::Managers { .. } => {
                require_standalone(&want)?;
                let mut managers = self.active_people(people)?;
                managers.insert(actor.to_owned());
                if !managers.is_subset(&want.own) {
                    return Err(VaultError::invalid(
                        "a manager must have a place in the group",
                    ));
                }
                if managers != want.managers {
                    want.managers = managers;
                    want.set_changed(false);
                }
            }
            Operation::Stop { .. } => {
                require_standalone(&want)?;
                let actor_only = BTreeSet::from([actor.to_owned()]);
                let held_others = self
                    .ring
                    .group(id)
                    .and_then(|group| group.header())
                    .is_some_and(|head| head.members.iter().any(|member| member.account != actor));
                if want.own != actor_only || held_others {
                    want.own.clone_from(&actor_only);
                    want.managers = actor_only;
                    want.set_changed(true);
                }
            }
            Operation::Renew { .. } => {
                if self.ring.group(id).is_some_and(|group| {
                    want.shared
                        || matches!(&group.place, crate::ring::Place::Private { origin, .. }
                        if origin != self.caller.keys.kid())
                }) {
                    want.set_changed(true);
                }
            }
            _ => return Err(VaultError::invalid("unexpected group operation")),
        }
        self.put(id, want);
        Ok(())
    }

    fn create(&mut self, id: &str, parent: Option<&str>) -> Result<(), VaultError> {
        check_id(id)?;
        if self.delete.contains(id) || self.ring.waiting.contains_key(id) {
            return Err(VaultError::invalid("the group is unavailable for creation"));
        }
        if self.ring.group(id).is_some() || self.wants.contains_key(id) {
            return Ok(());
        }
        let shared = self.target_shared(id, parent)?;
        self.put(
            id,
            Want::new(shared, parent.map(str::to_owned), self.actor()),
        );
        Ok(())
    }

    fn share(&mut self, id: &str, people: &[String], inside: &[String]) -> Result<(), VaultError> {
        self.manage(id)?;
        let mut want = self.current(id)?;
        if want.shared {
            return Err(VaultError::invalid("the group is already shared"));
        }
        if let Some(parent) = &want.parent
            && self.current(parent)?.shared
        {
            return Err(VaultError::invalid("the parent is already shared"));
        }
        let children: BTreeSet<String> = self
            .children(id)
            .flat_map(|child| std::iter::once(child).chain(self.children(child)))
            .cloned()
            .collect();
        if inside.iter().collect::<BTreeSet<_>>() != children.iter().collect() {
            return Err(VaultError::Seal);
        }
        let mut own = self.active_people(people)?;
        own.insert(self.actor().to_owned());
        want.shared = true;
        want.parent = None;
        want.own = own;
        want.managers = BTreeSet::from([self.actor().to_owned()]);
        want.set_changed(false);
        self.put(id, want);
        for child in children {
            self.manage(&child)?;
            let mut inside = self.current(&child)?;
            inside.shared = true;
            inside.own.clear();
            inside.managers.clear();
            inside.set_changed(false);
            self.put(&child, inside);
        }
        Ok(())
    }

    fn move_group(&mut self, id: &str, parent: Option<&str>) -> Result<(), VaultError> {
        self.manage(id)?;
        let mut want = self.current(id)?;
        if want.parent.as_deref() == parent {
            return Ok(());
        }
        let target_shared = self.target_shared(id, parent)?;
        if target_shared {
            let fresh = want.shared && want.parent.is_some();
            if want.shared {
                if want.parent.is_none() {
                    want.own.remove(self.actor());
                }
            } else {
                want.own.clear();
            }
            want.shared = true;
            want.parent = parent.map(str::to_owned);
            want.managers.clear();
            want.set_changed(fresh);
        } else if want.shared {
            if want.parent.is_none() {
                return Ok(());
            }
            want.parent = None;
            want.own.insert(self.actor().to_owned());
            want.managers = BTreeSet::from([self.actor().to_owned()]);
            want.set_changed(true);
        } else {
            want.parent = parent.map(str::to_owned);
            want.set_changed(false);
        }
        self.put(id, want);
        Ok(())
    }

    fn delete_group(&mut self, id: &str) -> Result<(), VaultError> {
        if self.delete.contains(id) {
            return Ok(());
        }
        self.manage(id)?;
        if self.children(id).next().is_some() {
            return Err(VaultError::invalid("the group still contains other groups"));
        }
        let mut want = self.current(id)?;
        if want.shared && self.ring.group(id).is_some() {
            let only = BTreeSet::from([self.actor().to_owned()]);
            want.parent = None;
            want.own.clone_from(&only);
            want.managers = only;
            want.set_changed(true);
            self.put(id, want);
        } else {
            if let Some(parent) = want.parent
                && let Some(children) = self.children.get_mut(&parent)
            {
                children.remove(id);
            }
            self.wants.remove(id);
            if self.ring.group(id).is_some() {
                self.delete.insert(id.to_owned());
            }
        }
        Ok(())
    }
}

fn require_shared(want: &Want) -> Result<(), VaultError> {
    if !want.shared {
        return Err(VaultError::invalid("share the group first"));
    }
    Ok(())
}

fn require_standalone(want: &Want) -> Result<(), VaultError> {
    require_shared(want)?;
    if want.parent.is_some() {
        return Err(VaultError::invalid("the group is managed by its parent"));
    }
    Ok(())
}
