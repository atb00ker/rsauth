use std::collections::{BTreeMap, BTreeSet};

use crate::entities::{
    GroupChange, GroupChanges, Head, MAX_GROUPS_INSIDE, MAX_INVITATIONS, MAX_INVITATIONS_FROM_ONE,
    MAX_LISTED, MAX_MANAGED_GROUPS, MAX_PRIVATE_GROUPS, Next, SharedChange,
};
use crate::error::{AuthError, AuthResult};
use crate::services::sharing::changes::header::header_error;
use crate::services::sharing::changes::snapshot::Snapshot;
use crate::services::sharing::changes::{GroupWrites, StoredGroup, StoredGroups, StoredVault};
use crate::values::{GroupId, Kid, SealedTrust, UserId, same};

impl Snapshot<'_> {
    fn check_change(&self, change: &GroupChange) -> AuthResult<()> {
        let id = change.id;
        let before = self.stored.groups.get(&id);
        if change.new != before.is_none() {
            return Err(conflict(
                id,
                if before.is_some() {
                    "exists already"
                } else {
                    "the group is gone"
                },
            ));
        }
        if let Some(row) = before
            && !self.manages(row)
        {
            return Err(if self.reader(row) {
                AuthError::forbidden(AuthError::FORBIDDEN)
            } else {
                AuthError::not_found("Group")
            });
        }
        if let Some(parent) = change.parent() {
            self.check_parent(id, before, parent)?;
        }
        match &change.next {
            Next::Private { parent, .. } => self.check_private(change, before, *parent),
            Next::Shared(shared) => self.check_shared(change, before, shared),
        }
    }

    fn check_parent(
        &self,
        id: GroupId,
        before: Option<&StoredGroup>,
        parent: GroupId,
    ) -> AuthResult<()> {
        if !self.exists(parent) {
            return Err(conflict(id, "the parent is gone"));
        }
        let above: Vec<_> = self.ancestors(Some(parent), true).collect();
        if above.contains(&id)
            || above.iter().any(|&ancestor| !self.exists(ancestor))
            || above.len() > 2
            || (above.len() == 2 && !self.inside(id).is_empty())
            || self
                .inside(id)
                .iter()
                .any(|&child| !self.inside(child).is_empty())
        {
            return Err(conflict(id, "invalid placement or more than three levels"));
        }
        if before.and_then(|row| row.parent) != Some(parent)
            && self
                .stored
                .groups
                .get(&parent)
                .is_some_and(|row| !self.manages(row))
        {
            return Err(AuthError::forbidden(AuthError::FORBIDDEN));
        }
        Ok(())
    }

    fn check_private(
        &self,
        change: &GroupChange,
        before: Option<&StoredGroup>,
        parent: Option<GroupId>,
    ) -> AuthResult<()> {
        let id = change.id;
        if before.is_some_and(|row| row.owner.is_none()) {
            return Err(conflict(id, "a shared group never becomes private again"));
        }
        if parent.is_some_and(|parent| self.head(parent).is_some()) {
            return Err(conflict(id, "the parent is shared"));
        }
        if parent.is_some_and(|parent| {
            !self.requested.contains_key(&parent)
                && self.stored.groups.get(&parent).and_then(|row| row.owner)
                    != Some(self.changes.actor)
        }) {
            return Err(conflict(id, "the private parent has another owner"));
        }
        if change.past.is_none() && self.renewed(change) {
            return Err(conflict(id, "has another key now"));
        }
        self.check_past(change, before)
    }

    fn check_shared(
        &self,
        change: &GroupChange,
        before: Option<&StoredGroup>,
        shared: &SharedChange,
    ) -> AuthResult<()> {
        let id = change.id;
        let last = &shared.last.head;
        let first = shared.first.as_ref().map_or(last, |first| &first.head);
        if before.map_or(0, |row| row.epoch).checked_add(1) != Some(first.epoch) {
            return Err(conflict(id, "somebody changed it before"));
        }
        if let Some((parent, kid)) = &last.parent {
            self.check_parent_header(id, last, *parent, kid)?;
        }
        if let Some(before) = before
            && !self.renewed(change)
            && self.loses_reader(change, before)
        {
            return Err(conflict(id, "somebody loses access, so it needs a new key"));
        }
        self.check_past(change, before)?;
        self.check_grants(change, before, shared)?;
        let same_parent = self
            .heads
            .get(&id)
            .is_some_and(|head| head.parent == last.parent);
        let needs_slot = last.parent.is_some() && (!same_parent || self.renewed(change));
        if shared.slot.is_some() != needs_slot {
            return Err(conflict(id, "the slot does not fit"));
        }
        Ok(())
    }

    fn check_parent_header(
        &self,
        id: GroupId,
        last: &Head,
        parent: GroupId,
        kid: &Kid,
    ) -> AuthResult<()> {
        let outer = self
            .head(parent)
            .ok_or_else(|| conflict(id, "the parent is private"))?;
        if self.kid(parent) != Some(kid) {
            return Err(conflict(id, "names another key of the parent"));
        }
        if last.managers().ne(outer.managers()) {
            return Err(conflict(id, "lists other managers than the parent"));
        }
        for ancestor in self.ancestors(Some(parent), true) {
            let people = self.people(ancestor);
            if self.head(ancestor).is_some_and(|head| {
                head.own_people()
                    .any(|(user, _)| !people.is_some_and(|people| people.contains_key(&user)))
            }) {
                return Err(conflict(id, "somebody left an ancestor, renew it first"));
            }
        }
        Ok(())
    }

    fn loses_reader(&self, change: &GroupChange, before: &StoredGroup) -> bool {
        let old_parent = self
            .heads
            .get(&change.id)
            .and_then(|head| head.parent.as_ref());
        if old_parent.is_some() && (before.parent.is_none() || before.parent != change.parent()) {
            return true;
        }
        let before_readers = std::iter::once(change.id)
            .chain(self.ancestors(before.parent, false))
            .flat_map(|id| {
                self.stored
                    .groups
                    .get(&id)
                    .into_iter()
                    .flat_map(|row| row.owner.iter().copied().chain(row.members.keys().copied()))
                    .chain(
                        self.heads
                            .get(&id)
                            .into_iter()
                            .flat_map(|head| head.members.keys().copied()),
                    )
            });
        let after_readers: BTreeSet<_> = std::iter::once(change.id)
            .chain(self.ancestors(change.parent(), true))
            .filter_map(|id| self.people(id))
            .flat_map(|people| people.keys().copied())
            .collect();
        before_readers
            .into_iter()
            .any(|user| !after_readers.contains(&user))
    }

    fn check_past(&self, change: &GroupChange, before: Option<&StoredGroup>) -> AuthResult<()> {
        let renewed = self.renewed(change);
        if change.past.is_some() != renewed
            || change
                .past
                .as_ref()
                .is_some_and(|(kid, _)| before.is_none_or(|row| &row.kid != kid))
        {
            return Err(conflict(change.id, "the past key does not fit"));
        }
        if renewed && self.stored.replaced.contains(&change.id) {
            return Err(conflict(change.id, "that key was replaced"));
        }
        Ok(())
    }

    fn check_grants(
        &self,
        change: &GroupChange,
        before: Option<&StoredGroup>,
        shared: &SharedChange,
    ) -> AuthResult<()> {
        let renewed = self.renewed(change);
        let own = || shared.last.head.own_people().map(|(user, _)| user);
        let is_new = |user: &UserId| before.is_none_or(|row| !row.members.contains_key(user));
        let required = own().filter(|user| renewed || is_new(user));
        if required.ne(shared.grants.keys().copied()) {
            return Err(conflict(change.id, "grants do not match who needs one"));
        }
        if let Some(before) = before
            && own().filter(is_new).any(|user| before.left.contains(&user))
        {
            return Err(AuthError::LeftGroup);
        }
        Ok(())
    }

    fn check_children(&self, change: &GroupChange) -> AuthResult<()> {
        let id = change.id;
        let Some(head) = change.head() else {
            return Ok(());
        };
        let before = self.heads.get(&id);
        let renewed = self.renewed(change);
        if !renewed && before.is_some_and(|before| head.managers().eq(before.managers())) {
            return Ok(());
        }
        for &child in self.before_inside.get(&id).into_iter().flatten() {
            if !self.exists(child) || self.parent(child) != Some(id) {
                continue;
            }
            let changed = self
                .requested
                .get(&child)
                .ok_or_else(|| conflict(child, "an inner group is missing"))?;
            if before.is_some() && renewed && !self.renewed(changed) {
                return Err(conflict(child, "an inner group needs a new key too"));
            }
        }
        Ok(())
    }

    fn check_delete(&self, id: GroupId) -> AuthResult<()> {
        let row = self
            .stored
            .groups
            .get(&id)
            .ok_or_else(|| conflict(id, "the group is gone"))?;
        let owner = row
            .owner
            .ok_or_else(|| conflict(id, "it was shared, so it stays with its last manager"))?;
        if owner != self.changes.actor {
            return Err(AuthError::not_found("Group"));
        }
        if !self.inside(id).is_empty() {
            return Err(conflict(id, "something is inside"));
        }
        Ok(())
    }

    fn check_limits(&self) -> AuthResult<()> {
        let actor = self.changes.actor;
        let mut owned_before = 0;
        let mut owned_after = 0;
        let mut managed_before = 0;
        let mut managed_after = 0;
        let mut parents = BTreeSet::new();
        for id in self.requested.keys().chain(self.changes.delete.iter()) {
            if let Some(before) = self.stored.groups.get(id) {
                owned_before += usize::from(before.owner == Some(actor));
                managed_before += usize::from(before.members.get(&actor) == Some(&(true, true)));
            }
            if let Some(change) = self.requested.get(id) {
                owned_after += usize::from(change.head().is_none());
                managed_after += usize::from(
                    self.people(*id).and_then(|members| members.get(&actor)) == Some(&(true, true)),
                );
                parents.extend(change.parent());
            }
        }
        if grows_over(
            self.stored.owned,
            owned_before,
            owned_after,
            MAX_PRIVATE_GROUPS,
        ) {
            return Err(AuthError::validation(
                "groups",
                format!("You have {MAX_PRIVATE_GROUPS} private groups already."),
            ));
        }
        if grows_over(
            self.stored.managed,
            managed_before,
            managed_after,
            MAX_MANAGED_GROUPS,
        ) {
            return Err(AuthError::validation(
                "groups",
                format!("You manage {MAX_MANAGED_GROUPS} groups already."),
            ));
        }
        if self.over_invited_by_caller() {
            return Err(AuthError::validation(
                "groups",
                format!(
                    "Somebody has {MAX_INVITATIONS_FROM_ONE} open invitations from you. Ask them to answer some first."
                ),
            ));
        }
        if self.over_invited() {
            return Err(AuthError::validation(
                "groups",
                "Somebody has too many open invitations. Ask them to answer some first.",
            ));
        }
        let roots: BTreeSet<_> = parents
            .into_iter()
            .map(|parent| {
                self.ancestors(self.parent(parent), true)
                    .last()
                    .unwrap_or(parent)
            })
            .collect();
        for root in roots {
            let count = |graph: &BTreeMap<GroupId, Vec<GroupId>>| {
                graph
                    .get(&root)
                    .into_iter()
                    .flatten()
                    .map(|child| 1 + graph.get(child).map_or(0, Vec::len))
                    .sum::<usize>()
            };
            let after = count(&self.after_inside);
            if after > MAX_GROUPS_INSIDE && after > count(&self.before_inside) {
                return Err(AuthError::validation(
                    "groups",
                    format!("A group holds at most {MAX_GROUPS_INSIDE} descendants."),
                ));
            }
        }
        if self.over_listed() {
            return Err(AuthError::validation(
                "groups",
                format!("A group and the groups inside it list at most {MAX_LISTED} people."),
            ));
        }
        Ok(())
    }

    fn over_listed(&self) -> bool {
        let roots: BTreeSet<_> = self
            .requested
            .keys()
            .map(|&id| self.ancestors(self.parent(id), true).last().unwrap_or(id))
            .collect();
        roots.into_iter().any(|root| {
            let inside = self
                .before_inside
                .get(&root)
                .into_iter()
                .flatten()
                .flat_map(|child| {
                    std::iter::once(child)
                        .chain(self.before_inside.get(child).into_iter().flatten())
                });
            let before: usize = std::iter::once(&root)
                .chain(inside)
                .filter_map(|id| self.heads.get(id))
                .map(|head| head.members.len())
                .sum();
            let after: usize = std::iter::once(&root)
                .chain(
                    self.inside(root)
                        .iter()
                        .flat_map(|child| std::iter::once(child).chain(self.inside(*child))),
                )
                .filter_map(|&id| self.head(id))
                .map(|head| head.members.len())
                .sum();
            after > before && after > MAX_LISTED
        })
    }

    /// Counts only what the batch adds: a place it takes away may be somebody else's invitation.
    fn over_invited_by_caller(&self) -> bool {
        let mut sent = BTreeMap::<UserId, usize>::new();
        for (id, people) in &self.after_people {
            let before = self.stored.groups.get(id);
            for (&user, &(_, accepted)) in people {
                if !accepted && before.is_none_or(|row| !row.members.contains_key(&user)) {
                    *sent.entry(user).or_default() += 1;
                }
            }
        }
        sent.iter().any(|(user, &added)| {
            let open = self.stored.invited_by_caller.get(user).copied();
            grows_over(open.unwrap_or_default(), 0, added, MAX_INVITATIONS_FROM_ONE)
        })
    }

    fn over_invited(&self) -> bool {
        let mut changed = BTreeMap::<UserId, (usize, usize)>::new();
        for (id, people) in &self.after_people {
            let before = self.stored.groups.get(id).into_iter();
            for (&user, &(_, accepted)) in before.flat_map(|row| &row.members) {
                changed.entry(user).or_default().0 += usize::from(!accepted);
            }
            for (&user, &(_, accepted)) in people {
                changed.entry(user).or_default().1 += usize::from(!accepted);
            }
        }
        changed.iter().any(|(user, &(removed, added))| {
            let open = self.stored.invited.get(user).copied().unwrap_or_default();
            grows_over(open, removed, added, MAX_INVITATIONS)
        })
    }
}

fn grows_over(before: usize, removed: usize, added: usize, limit: usize) -> bool {
    added > removed && before.saturating_add(added - removed) > limit
}

fn conflict(group: GroupId, reason: &'static str) -> AuthError {
    tracing::debug!(group_id = %group, reason, "rsauth.sharing.conflict");
    AuthError::SharingConflict
}

impl GroupChanges {
    /// Validates the request against the locked snapshot and prepares the complete set of writes.
    pub fn check(&self, stored: &StoredGroups) -> AuthResult<GroupWrites> {
        let snapshot = Snapshot::new(stored, self)?;
        self.check_vault(stored.vault.as_ref())?;
        for change in &self.groups {
            snapshot.check_change(change)?;
        }
        for change in &self.groups {
            snapshot.check_children(change)?;
        }
        for &id in &self.delete {
            snapshot.check_delete(id)?;
        }
        self.check_active(&snapshot)?;
        snapshot.check_limits()?;
        let trust = self.check_trust(stored.revision)?;
        Ok(snapshot.writes(trust))
    }

    fn check_vault(&self, stored: Option<&StoredVault>) -> AuthResult<()> {
        let vault = stored.ok_or(AuthError::VaultMissing)?;
        if let Some(job) = &self.job {
            if !vault.server {
                return Err(AuthError::VaultClosed);
            }
            if job.kid != vault.kid || job.epoch != vault.epoch {
                return Err(AuthError::VaultConflict);
            }
        }
        if !same(&self.proof, &vault.verifier.bytes()) {
            tracing::warn!(user_id = %self.actor, "rsauth.vault.proof-invalid");
            return Err(AuthError::ProofInvalid);
        }
        Ok(())
    }

    fn check_active(&self, snapshot: &Snapshot<'_>) -> AuthResult<()> {
        for (&id, people) in &snapshot.after_people {
            let before = snapshot.stored.groups.get(&id);
            if people.keys().any(|user| {
                before.is_none_or(|row| !row.members.contains_key(user))
                    && !snapshot.stored.active.contains(user)
            }) {
                return Err(header_error(
                    "Everybody in the group needs an active account that signed in to the app once.",
                ));
            }
        }
        Ok(())
    }

    fn check_trust(&self, stored: Option<i64>) -> AuthResult<Option<(i64, SealedTrust)>> {
        let Some((revision, sealed)) = &self.trust else {
            return Ok(None);
        };
        if stored == Some(*revision)
            && let Some(next) = revision.checked_add(1)
        {
            return Ok(Some((next, sealed.clone())));
        }
        tracing::debug!(user_id = %self.actor, reason = "trust revision changed", "rsauth.sharing.conflict");
        Err(AuthError::SharingConflict)
    }
}
