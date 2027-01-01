mod checks;
mod writes;

use std::collections::{BTreeMap, BTreeSet};

use crate::entities::{GroupChange, GroupChanges, Head};
use crate::error::{AuthError, AuthResult};
use crate::services::sharing::changes::{StoredGroup, StoredGroups};
use crate::values::{GroupId, Kid, UserId};

struct Snapshot<'a> {
    stored: &'a StoredGroups,
    changes: &'a GroupChanges,
    requested: BTreeMap<GroupId, &'a GroupChange>,
    heads: BTreeMap<GroupId, Head>,
    before_inside: BTreeMap<GroupId, Vec<GroupId>>,
    after_inside: BTreeMap<GroupId, Vec<GroupId>>,
    after_people: BTreeMap<GroupId, BTreeMap<UserId, (bool, bool)>>,
}

impl<'a> Snapshot<'a> {
    fn new(stored: &'a StoredGroups, changes: &'a GroupChanges) -> AuthResult<Self> {
        let mut heads = BTreeMap::new();
        let mut before_inside = BTreeMap::<GroupId, Vec<GroupId>>::new();
        for (&id, row) in &stored.groups {
            if let Some(head) = stored_head(id, row)? {
                heads.insert(id, head);
            }
            if let Some(parent) = row.parent {
                before_inside.entry(parent).or_default().push(id);
            }
        }

        let requested: BTreeMap<_, _> = changes
            .groups
            .iter()
            .map(|change| (change.id, change))
            .collect();
        let mut after_inside = BTreeMap::<GroupId, Vec<GroupId>>::new();
        for (&id, row) in &stored.groups {
            if !requested.contains_key(&id)
                && !changes.delete.contains(&id)
                && let Some(parent) = row.parent
            {
                after_inside.entry(parent).or_default().push(id);
            }
        }
        let mut after_people = BTreeMap::new();
        for change in &changes.groups {
            if let Some(parent) = change.parent() {
                after_inside.entry(parent).or_default().push(change.id);
            }
            if let Some(head) = change.head() {
                let members = head
                    .own_people()
                    .map(|(user, manager)| {
                        let before = stored
                            .groups
                            .get(&change.id)
                            .and_then(|row| row.members.get(&user));
                        // Signing a change accepts one's own place. A job signs without the person,
                        // so it answers no invitation for them.
                        let accepted = before.is_some_and(|&(_, accepted)| accepted)
                            || (user == changes.actor
                                && (changes.job.is_none() || before.is_none()));
                        (user, (manager, accepted))
                    })
                    .collect();
                after_people.insert(change.id, members);
            }
        }

        Ok(Self {
            stored,
            changes,
            requested,
            heads,
            before_inside,
            after_inside,
            after_people,
        })
    }

    fn exists(&self, id: GroupId) -> bool {
        self.requested.contains_key(&id)
            || (self.stored.groups.contains_key(&id) && !self.changes.delete.contains(&id))
    }

    fn head(&self, id: GroupId) -> Option<&Head> {
        match self.requested.get(&id) {
            Some(change) => change.head(),
            None => self.heads.get(&id),
        }
    }

    fn kid(&self, id: GroupId) -> Option<&Kid> {
        self.requested
            .get(&id)
            .map(|change| change.kid())
            .or_else(|| self.stored.groups.get(&id).map(|row| &row.kid))
    }

    fn parent(&self, id: GroupId) -> Option<GroupId> {
        match self.requested.get(&id) {
            Some(change) => change.parent(),
            None => self.stored.groups.get(&id).and_then(|row| row.parent),
        }
    }

    fn people(&self, id: GroupId) -> Option<&BTreeMap<UserId, (bool, bool)>> {
        if self.requested.contains_key(&id) {
            self.after_people.get(&id)
        } else if self.changes.delete.contains(&id) {
            None
        } else {
            self.stored.groups.get(&id).map(|row| &row.members)
        }
    }

    fn inside(&self, id: GroupId) -> &[GroupId] {
        self.after_inside.get(&id).map_or(&[], Vec::as_slice)
    }

    fn ancestors(
        &self,
        parent: Option<GroupId>,
        after: bool,
    ) -> impl Iterator<Item = GroupId> + '_ {
        std::iter::successors(parent, move |&id| {
            if after {
                self.parent(id)
            } else {
                self.stored.groups.get(&id).and_then(|row| row.parent)
            }
        })
        .take(3)
    }

    fn manages(&self, row: &StoredGroup) -> bool {
        if let Some(owner) = row.owner {
            return owner == self.changes.actor;
        }
        let source = if let Some(parent) = self.ancestors(row.parent, false).last() {
            self.stored.groups.get(&parent)
        } else {
            Some(row)
        };
        source.and_then(|row| row.members.get(&self.changes.actor)) == Some(&(true, true))
    }

    fn reader(&self, row: &StoredGroup) -> bool {
        let actor = self.changes.actor;
        if let Some(owner) = row.owner {
            return owner == actor;
        }
        row.members.contains_key(&actor)
            || self.ancestors(row.parent, false).any(|id| {
                self.stored.groups.get(&id).is_some_and(|parent| {
                    parent
                        .members
                        .get(&actor)
                        .is_some_and(|&(_, accepted)| accepted)
                })
            })
    }

    fn sees(&self, id: GroupId, after: bool) -> BTreeSet<UserId> {
        let before = self.stored.groups.get(&id);
        let change = after.then(|| self.requested.get(&id)).flatten();
        if after && self.changes.delete.contains(&id) {
            return BTreeSet::new();
        }
        let owner = match change {
            Some(change) => change.head().is_none().then_some(self.changes.actor),
            None => before.and_then(|row| row.owner),
        };
        if let Some(owner) = owner {
            return BTreeSet::from([owner]);
        }
        let own = if after {
            self.people(id)
        } else {
            before.map(|row| &row.members)
        };
        let parent = match change {
            Some(change) => change.parent(),
            None => before.and_then(|row| row.parent),
        };
        let parent_people = self.ancestors(parent, after).filter_map(|parent| {
            if after {
                self.people(parent)
            } else {
                self.stored.groups.get(&parent).map(|row| &row.members)
            }
        });
        own.into_iter()
            .flat_map(|people| people.keys().copied())
            .chain(parent_people.flat_map(|people| {
                people
                    .iter()
                    .filter_map(|(&user, &(_, accepted))| accepted.then_some(user))
            }))
            .collect()
    }

    fn renewed(&self, change: &GroupChange) -> bool {
        self.stored
            .groups
            .get(&change.id)
            .is_some_and(|row| &row.kid != change.kid())
    }
}

fn stored_head(id: GroupId, row: &StoredGroup) -> AuthResult<Option<Head>> {
    let invalid = |message| AuthError::internal("rsauth.sharing.header.unreadable", message);
    let Some(text) = &row.header else {
        return if row.owner.is_some() {
            Ok(None)
        } else {
            Err(invalid("A shared group has no header."))
        };
    };
    let head = Head::parse(text)
        .map_err(|error| AuthError::internal("rsauth.sharing.header.unreadable", error))?;
    // Deleting an empty parent clears the row's parent_id and preserves the signed history.
    let wrong_parent =
        row.parent.is_some() && head.parent.as_ref().map(|(parent, _)| *parent) != row.parent;
    if head.id != id
        || head.epoch != row.epoch
        || head.kid != row.kid
        || wrong_parent
        || row.owner.is_some()
    {
        return Err(invalid("The header does not match the stored group."));
    }
    Ok(Some(head))
}
