use crate::error::VaultError;
use crate::ring::plan::draft::{Draft, Want};
use crate::trust::Trust;

impl Draft<'_> {
    pub(super) fn finish(&mut self, trust: &Trust) -> Result<(), VaultError> {
        let changed: Vec<_> = self
            .wants
            .iter()
            .filter(|(_, want)| want.changed && want.shared)
            .map(|(id, _)| id.clone())
            .collect();
        for id in changed {
            let mut parent = self.current(&id)?.parent;
            while let Some(above) = parent.take() {
                let mut want = self.current(&above)?;
                parent.clone_from(&want.parent);
                if self
                    .ring
                    .due_with(self.caller, trust, &above, self.people)?
                {
                    self.manage(&above)?;
                    want.set_changed(true);
                    self.put(&above, want);
                }
            }
        }
        for depth in 0..3 {
            let level: Vec<_> = self
                .wants
                .iter()
                .filter(|(id, want)| want.changed && self.depth(id) == depth)
                .map(|(id, _)| id.clone())
                .collect();
            for id in level {
                self.finish_group(&id, trust)?;
            }
        }
        Ok(())
    }

    fn finish_group(&mut self, id: &str, trust: &Trust) -> Result<(), VaultError> {
        let mut want = self.current(id)?;
        want.fresh = self.needs(id, &want, trust)?;
        if let Some(parent) = &want.parent {
            want.managers = self.current(parent)?.managers;
        }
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
                if !inside.shared {
                    inside.shared = true;
                    inside.own.clear();
                }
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
        if held.header().is_none() {
            return Ok(false);
        }
        if held.parent().is_some() && held.parent() != want.parent.as_deref() {
            return Ok(true);
        }
        let previous = std::iter::successors(Some(held), |group| {
            group.parent().and_then(|id| self.ring.group(id))
        })
        .take(3);
        let mut audience = want.own.clone();
        let mut parent = want.parent.clone();
        while let Some(id) = parent {
            let above = self.current(&id)?;
            audience.extend(above.own);
            parent = above.parent;
        }
        Ok(previous
            .flat_map(|group| {
                group.members().iter().map(|person| &person.account).chain(
                    group
                        .header()
                        .into_iter()
                        .flat_map(|head| head.members.iter().map(|member| &member.account)),
                )
            })
            .any(|account| !audience.contains(account)))
    }
}
