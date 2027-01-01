use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;

use crate::entities::{Changed, GroupChanges, Vault};
use crate::error::{AuthError, AuthResult};
use crate::testing::store::{State, StoredGroup, StoredMember};
use crate::values::{GroupId, UserId};
use crate::{GroupRow, GroupWrites, StoredGroup as GroupSnapshot, StoredGroups, StoredVault};

impl State {
    pub(super) fn change_groups(&mut self, changes: &GroupChanges) -> AuthResult<Changed> {
        let actor = changes.actor();
        let account = self.users.get(&actor).ok_or(AuthError::Unauthorized)?;
        if account.is_disabled() {
            return Err(AuthError::Unauthorized);
        }
        if account.is_pending() {
            return Err(AuthError::AccountPending);
        }
        let stored = self.group_snapshot(changes);
        let writes = changes.check(&stored)?;
        let position = self.position.checked_add(1).ok_or_else(|| {
            AuthError::internal(
                "rsauth.sharing.change-groups.failed",
                "sharing position overflow",
            )
        })?;
        let revision = writes.trust.as_ref().map(|(revision, _)| *revision);
        self.apply_batch(writes, actor, changes.at(), position);
        self.position = position;
        Ok(Changed {
            history: self.history,
            position,
            revision,
        })
    }

    fn group_snapshot(&self, changes: &GroupChanges) -> StoredGroups {
        let actor = changes.actor();
        let accounts: BTreeSet<_> = changes.accounts().into_iter().collect();
        let named: BTreeSet<_> = changes.named().into_iter().collect();
        let roots: BTreeSet<_> = named
            .iter()
            .copied()
            .map(|id| {
                self.groups
                    .get(&id)
                    .and_then(|row| self.ancestors(row.parent).last())
                    .map_or(id, |(root, _)| root)
            })
            .collect();
        let groups = self
            .groups
            .iter()
            .filter(|(id, group)| {
                roots.contains(*id)
                    || self
                        .ancestors(group.parent)
                        .any(|(parent, _)| roots.contains(&parent))
            })
            .map(|(&id, group)| (id, group.snapshot(&accounts)))
            .collect();
        let active = accounts
            .into_iter()
            .filter(|user| {
                self.sharing.contains_key(user)
                    && self
                        .users
                        .get(user)
                        .is_some_and(|account| !account.is_disabled() && !account.is_pending())
            })
            .collect();
        let mut invited = BTreeMap::new();
        let mut invited_by_caller = BTreeMap::new();
        for (user, member) in self.groups.values().flat_map(|group| &group.members) {
            if let Some(inviter) = member.invited_by {
                *invited.entry(*user).or_default() += 1;
                if inviter == actor {
                    *invited_by_caller.entry(*user).or_default() += 1;
                }
            }
        }
        let replaced = changes
            .keys()
            .iter()
            .filter_map(|&(id, kid)| {
                let group = self.groups.get(&id)?;
                group
                    .past
                    .iter()
                    .any(|(_, past)| &past.kid == kid)
                    .then_some(id)
            })
            .collect();
        StoredGroups {
            vault: self.vaults.get(&actor).map(|vault| StoredVault {
                kid: vault.kid.clone(),
                epoch: vault.epoch,
                verifier: vault.verifier.clone(),
                server: Vault::server_can_open(vault),
            }),
            groups,
            replaced,
            active,
            invited,
            invited_by_caller,
            owned: self
                .groups
                .values()
                .filter(|group| group.owner == Some(actor))
                .count(),
            managed: self
                .groups
                .values()
                .filter(|group| {
                    group
                        .members
                        .get(&actor)
                        .is_some_and(|member| member.accepted && member.manager)
                })
                .count(),
            revision: self.sharing.get(&actor).map(|key| key.revision),
        }
    }

    fn apply_batch(&mut self, writes: GroupWrites, actor: UserId, at: Timestamp, position: i64) {
        let staying: BTreeSet<_> = writes
            .keep
            .iter()
            .chain(&writes.add)
            .map(|row| (row.group, row.user))
            .collect();
        for row in writes.create {
            self.groups
                .insert(row.id, StoredGroup::from_row(row, position));
        }
        for row in writes.change {
            let id = row.id;
            let group = self
                .groups
                .get_mut(&id)
                .expect("a validated update has a stored group");
            if row.owner.is_none() {
                group
                    .members
                    .retain(|user, _| staying.contains(&(id, *user)));
            }
            group.update_row(row, position);
        }
        for (id, epoch, header) in writes.headers {
            self.batch_group(id).headers.push((epoch, position, header));
        }
        for (id, past) in writes.past {
            self.batch_group(id).past.push((position, past));
        }
        for row in writes.keep {
            let member = self
                .batch_group(row.group)
                .members
                .get_mut(&row.user)
                .expect("a retained membership comes from the same locked state");
            member.manager = row.manager;
            if let Some(grant) = row.grant {
                member.grant = grant;
            }
            if row.accepted && !member.accepted {
                member.accepted = true;
                member.invited_by = None;
                member.position = position;
            }
        }
        for row in writes.add {
            let grant = row
                .grant
                .expect("the validator requires a grant for every new member");
            self.batch_group(row.group).members.insert(
                row.user,
                StoredMember {
                    accepted: row.accepted,
                    invited_by: (!row.accepted).then_some(actor),
                    manager: row.manager,
                    joined: row.epoch,
                    position,
                    grant,
                },
            );
        }
        for id in writes.delete {
            self.groups.remove(&id);
        }
        for lost in writes.gone {
            self.gone.insert(lost, position);
        }
        for found in writes.back {
            self.gone.remove(&found);
        }
        if let Some((revision, trust)) = writes.trust {
            let key = self
                .sharing
                .get_mut(&actor)
                .expect("the validator checked the trust revision");
            key.revision = revision;
            key.trust = trust;
            key.updated_at = at;
        }
    }

    fn batch_group(&mut self, id: GroupId) -> &mut StoredGroup {
        self.groups
            .get_mut(&id)
            .expect("the batch creates group rows before dependent rows")
    }
}

impl StoredGroup {
    fn snapshot(&self, accounts: &BTreeSet<UserId>) -> GroupSnapshot {
        GroupSnapshot {
            epoch: self.epoch,
            kid: self.kid.clone(),
            parent: self.parent,
            owner: self.owner,
            header: self
                .headers
                .last()
                .map(|(_, _, header)| header.header.clone()),
            members: self
                .members
                .iter()
                .map(|(&id, member)| (id, (member.manager, member.accepted)))
                .collect(),
            left: self.left.intersection(accounts).copied().collect(),
        }
    }

    fn from_row(row: GroupRow, position: i64) -> Self {
        Self {
            epoch: row.epoch,
            kid: row.kid,
            position,
            placed: position,
            parent: row.parent,
            owner: row.owner,
            own: row.own,
            slot: row.slot,
            members: BTreeMap::new(),
            headers: Vec::new(),
            past: Vec::new(),
            left: BTreeSet::new(),
        }
    }

    fn update_row(&mut self, row: GroupRow, position: i64) {
        if self.parent != row.parent {
            self.placed = position;
        }
        self.epoch = row.epoch;
        self.position = position;
        self.kid = row.kid;
        self.parent = row.parent;
        self.owner = row.owner;
        self.own = row.own;
        if self.owner.is_none() && self.parent.is_some() {
            if let Some(slot) = row.slot {
                self.slot = Some(slot);
            }
        } else {
            self.slot = None;
        }
    }
}
