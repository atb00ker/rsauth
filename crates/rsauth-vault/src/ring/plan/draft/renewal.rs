use std::collections::BTreeSet;

use crate::error::VaultError;
use crate::ring::plan::draft::{Draft, Want};
use crate::trust::Trust;

impl Draft<'_> {
    pub(super) fn finish(&mut self, trust: &Trust) -> Result<(), VaultError> {
        let parents = self
            .wants
            .values()
            .filter(|want| want.changed && want.shared)
            .filter_map(|want| want.parent.clone())
            .collect::<BTreeSet<_>>();
        for parent in parents {
            if self
                .ring
                .due_with(self.caller, trust, &parent, self.people)?
            {
                self.manage(&parent)?;
                let mut want = self.current(&parent)?;
                want.set_changed(true);
                self.put(&parent, want);
            }
        }
        let roots = self
            .wants
            .iter()
            .filter(|(_, want)| want.changed && (!want.shared || want.parent.is_none()))
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in roots {
            self.finish_root(&id, trust)?;
        }
        let children = self
            .wants
            .iter()
            .filter(|(_, want)| want.changed && want.shared && want.parent.is_some())
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in children {
            let mut want = self.current(&id)?;
            want.fresh = self.needs(&id, &want, trust)?;
            self.put(&id, want);
        }
        Ok(())
    }

    fn finish_root(&mut self, id: &str, trust: &Trust) -> Result<(), VaultError> {
        let mut want = self.current(id)?;
        want.fresh = self.needs(id, &want, trust)?;
        let old = self.ring.group(id).and_then(|group| group.header());
        let manager_change = old.is_some_and(|head| {
            head.managers()
                .map(|member| &member.account)
                .ne(want.managers.iter())
        });
        if want.shared && (old.is_none() || want.fresh || manager_change) {
            let children = self.children(id).cloned().collect::<Vec<_>>();
            for child in children {
                self.manage(&child)?;
                let mut inside = self.current(&child)?;
                inside.set_changed(want.fresh && old.is_some());
                self.put(&child, inside);
            }
        }
        self.put(id, want);
        Ok(())
    }

    fn needs(&self, id: &str, want: &Want, trust: &Trust) -> Result<bool, VaultError> {
        if want.fresh || self.ring.due_with(self.caller, trust, id, self.people)? {
            return Ok(true);
        }
        let Some(held) = self.ring.group(id) else {
            return Ok(false);
        };
        let Some(head) = held.header() else {
            return Ok(false);
        };
        if held.parent().is_some() && held.parent() != want.parent.as_deref() {
            return Ok(true);
        }
        let previous_parent = held.parent().and_then(|id| self.ring.group(id));
        let could =
            held.members()
                .iter()
                .map(|person| person.account.as_str())
                .chain(head.members.iter().map(|member| member.account.as_str()))
                .chain(previous_parent.into_iter().flat_map(|group| {
                    group
                        .members()
                        .iter()
                        .map(|person| person.account.as_str())
                        .chain(group.header().into_iter().flat_map(|head| {
                            head.members.iter().map(|member| member.account.as_str())
                        }))
                }));
        let after_parent = want
            .parent
            .as_ref()
            .map(|parent| self.current(parent))
            .transpose()?;
        Ok(could.into_iter().any(|account| {
            !want.own.contains(account)
                && !after_parent
                    .as_ref()
                    .is_some_and(|parent| parent.own.contains(account))
        }))
    }
}
