use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::VaultError;
use crate::group::GroupState;
use crate::key::Kid;
use crate::keys::Keys;
use crate::memory::Access;
use crate::slot::check_id;

/// The data of a response to `GET /auth/sharing/groups`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupPage {
    pub history: String,
    pub kid: String,
    pub position: i64,
    pub revision: i64,
    pub more: bool,
    /// Sent back as `afterGroup`: set while the page ends inside `position`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_group: Option<String>,
    pub groups: Vec<GroupState>,
    pub gone: Vec<String>,
}

/// The pages from one synchronization round, which can be applied after its last page.
pub struct Round {
    access: Access,
    since: i64,
    seen: Option<i64>,
    pub(super) after: Option<i64>,
    after_group: Option<String>,
    pub(super) history: Option<String>,
    revision: i64,
    account: Option<Kid>,
    complete: bool,
    pub(super) groups: BTreeMap<String, GroupState>,
    pub(super) gone: BTreeSet<String>,
}

impl fmt::Debug for Round {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Round")
            .field("since", &self.since)
            .field("after", &self.after)
            .field("groups", &self.groups.len())
            .field("gone", &self.gone.len())
            .finish_non_exhaustive()
    }
}

impl Round {
    pub(super) fn new(
        access: Access,
        since: i64,
        seen: Option<i64>,
        history: Option<String>,
    ) -> Self {
        Self {
            access,
            since,
            seen,
            after: None,
            after_group: None,
            history,
            revision: 0,
            account: None,
            complete: false,
            groups: BTreeMap::new(),
            gone: BTreeSet::new(),
        }
    }

    /// The next page query. The original `since` and `seen` stay fixed across the round.
    pub fn query(&self) -> String {
        let mut query = format!("since={}", self.since);
        if let Some(after) = self.after {
            query.push_str(&format!("&after={after}"));
        }
        if let Some(group) = &self.after_group {
            query.push_str(&format!("&afterGroup={group}"));
        }
        if let Some(seen) = self.seen {
            query.push_str(&format!("&seen={seen}"));
        }
        query
    }

    /// Adds a page and returns whether another page follows.
    pub fn add(&mut self, account: &Keys, page: GroupPage) -> Result<bool, VaultError> {
        if self.complete {
            return Err(VaultError::invalid(
                "the sharing round already has its last page",
            ));
        }
        if page.kid != account.kid().to_string()
            || self.account.is_some_and(|kid| &kid != account.kid())
        {
            return Err(VaultError::OtherKey);
        }
        let from = self.after.unwrap_or(self.since);
        if page.position < from
            || self
                .history
                .as_ref()
                .is_some_and(|history| history != &page.history)
        {
            return Err(VaultError::Restored);
        }
        check_id(&page.history)?;
        // The last page carries the server's position. A device that knows a later one, also
        // one that starts without groups, is talking to a restored database.
        if !page.more && self.seen.is_some_and(|seen| page.position < seen) {
            return Err(VaultError::Restored);
        }
        if page.more && page.position == from && page.after_group == self.after_group {
            return Err(VaultError::Seal);
        }
        for id in page
            .after_group
            .iter()
            .chain(&page.gone)
            .chain(page.groups.iter().map(|group| &group.id))
        {
            check_id(id)?;
        }
        for id in page.gone {
            self.groups.remove(&id);
            self.gone.insert(id);
        }
        for group in page.groups {
            self.gone.remove(&group.id);
            self.groups.insert(group.id.clone(), group);
        }
        self.account = Some(*account.kid());
        self.history = Some(page.history);
        self.after = Some(page.position);
        self.after_group = page.after_group;
        self.revision = page.revision;
        self.complete = !page.more;
        Ok(page.more)
    }

    /// The trust revision reported on the most recent page.
    pub fn revision(&self) -> i64 {
        self.revision
    }

    pub(super) fn check(
        &self,
        access: Access,
        position: i64,
        history: Option<&str>,
        account: &Keys,
    ) -> Result<(), VaultError> {
        if !self.complete {
            return Err(VaultError::invalid(
                "the sharing round still needs another page",
            ));
        }
        if self.account.as_ref() != Some(account.kid()) {
            return Err(VaultError::OtherKey);
        }
        if history.is_some() && self.history.as_deref() != history {
            return Err(VaultError::Restored);
        }
        if self.access != access || self.since != position {
            return Err(VaultError::invalid(
                "the sharing round started from another ring state",
            ));
        }
        Ok(())
    }
}
