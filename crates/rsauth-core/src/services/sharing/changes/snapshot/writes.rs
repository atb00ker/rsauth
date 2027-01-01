use std::collections::BTreeSet;

use crate::entities::{GroupChange, Next, PastKey, SharedChange};
use crate::services::sharing::changes::snapshot::Snapshot;
use crate::services::sharing::changes::{GroupRow, GroupWrites, MemberRow};
use crate::values::{GroupId, SealedTrust};

impl Snapshot<'_> {
    pub(super) fn writes(&self, trust: Option<(i64, SealedTrust)>) -> GroupWrites {
        let mut writes = GroupWrites {
            delete: self.changes.delete.iter().copied().collect(),
            trust,
            ..GroupWrites::default()
        };
        let mut visibility = BTreeSet::new();
        for change in &self.changes.groups {
            self.write_group(change, &mut writes);
            let id = change.id;
            visibility.insert(id);
            for graph in [&self.before_inside, &self.after_inside] {
                for &child in graph.get(&id).into_iter().flatten() {
                    visibility.insert(child);
                    visibility.extend(graph.get(&child).into_iter().flatten().copied());
                }
            }
        }
        visibility.extend(&writes.delete);
        for id in visibility {
            let before = self.sees(id, false);
            let after = self.sees(id, true);
            writes
                .gone
                .extend(before.difference(&after).map(|&user| (user, id)));
            writes
                .back
                .extend(after.difference(&before).map(|&user| (user, id)));
        }
        writes
    }

    fn write_group(&self, change: &GroupChange, writes: &mut GroupWrites) {
        let id = change.id;
        let (epoch, owner, own, slot) = match &change.next {
            Next::Private { sealed, .. } => {
                (0, Some(self.changes.actor), Some(sealed.clone()), None)
            }
            Next::Shared(shared) => {
                self.write_shared(id, shared, writes);
                (shared.last.head.epoch, None, None, shared.slot.clone())
            }
        };
        let row = GroupRow {
            id,
            epoch,
            kid: change.kid().clone(),
            parent: change.parent(),
            owner,
            own,
            slot,
        };
        if change.new {
            writes.create.push(row);
        } else {
            writes.change.push(row);
        }
        if let Some((old, wrap)) = &change.past {
            writes.past.push((
                id,
                PastKey {
                    kid: old.clone(),
                    next_kid: change.kid().clone(),
                    wrap: wrap.clone(),
                },
            ));
        }
    }

    fn write_shared(&self, id: GroupId, shared: &SharedChange, writes: &mut GroupWrites) {
        let before = self.stored.groups.get(&id);
        let people = self.people(id);
        for header in shared.first.iter().chain(std::iter::once(&shared.last)) {
            writes
                .headers
                .push((id, header.head.epoch, header.signed.clone()));
        }
        let epoch = shared.last.head.epoch;
        for (user, manager) in shared.last.head.own_people() {
            let member = MemberRow {
                group: id,
                user,
                epoch,
                manager,
                accepted: people
                    .and_then(|people| people.get(&user))
                    .is_some_and(|&(_, accepted)| accepted),
                grant: shared.grants.get(&user).cloned(),
            };
            if before.is_some_and(|row| row.members.contains_key(&user)) {
                writes.keep.push(member);
            } else {
                writes.add.push(member);
            }
        }
    }
}
