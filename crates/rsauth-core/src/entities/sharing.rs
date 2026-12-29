//! Sharing between encrypted accounts (ADR-024): an account's `SharingKey`, and the `Group`s whose
//! members share a key. The server stores what clients made and signed. It can neither open a key
//! nor forge a member.

use jiff::Timestamp;
use uuid::Uuid;

use crate::entities::VaultStatus;
use crate::values::{
    EncryptionKey, GroupId, Kid, RetiredWrap, SealedGrant, SealedIdentity, SealedOwnSlot,
    SealedParentSlot, SealedTrust, Signature, SigningKey, UserId,
};

/// The scheme of the sharing keys this version knows.
pub const SHARING_SCHEME: &str = "rsauth/sharing/v1";
/// The most members one group has.
pub const MAX_MEMBERS: usize = 100;
/// The most groups one account manages when it makes another.
pub const MAX_GROUPS: usize = 1000;
/// The most group changes and deletions in a single request.
pub const MAX_CHANGES: usize = 2_000;
/// The most private groups one account can create.
pub const MAX_PRIVATE_GROUPS: usize = 20_000;
/// The most groups one account can manage through accepted memberships.
pub const MAX_MANAGED_GROUPS: usize = 20_000;
/// The most direct children of one group.
pub const MAX_GROUPS_INSIDE: usize = 1_000;

/// What other accounts need to encrypt for an account and to check its signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey {
    /// Always [`SHARING_SCHEME`].
    pub scheme: String,
    pub encryption: EncryptionKey,
    pub signing: SigningKey,
}

/// An account's sharing key, with its private half and what the account knows about others, both
/// sealed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharingKey {
    pub user_id: UserId,
    /// 1 at first, one more with every save.
    pub revision: i64,
    /// The data key that seals `sealed`: the vault's key when it was saved.
    pub kid: Kid,
    pub public_key: PublicKey,
    pub sealed: SealedIdentity,
    pub trust: SealedTrust,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A group header as its manager signed it: the exact JSON text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedHeader {
    pub header: String,
    pub signature: Signature,
}

/// An earlier key of a group, wrapped under the one that replaced it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PastKey {
    pub kid: Kid,
    pub next_kid: Kid,
    pub wrap: RetiredWrap,
}

/// What a device has already read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Since {
    /// The last complete position. Keep it fixed across the pages of a read.
    pub since: i64,
    /// The position of the previous page.
    pub after: Option<i64>,
    /// The last position at which the device knows the headers.
    pub seen: Option<i64>,
}

/// How the caller gets access to the group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupAccess {
    /// The change position at which the caller's current access began.
    pub began: i64,
    /// Whether the caller has accepted membership in the parent group.
    pub through: bool,
    /// The epoch at which the caller joined this group directly.
    pub joined: Option<i64>,
    pub epoch: i64,
}

impl Since {
    /// The exclusive lower bound. A previous page cannot move it behind `since`.
    pub fn start(&self) -> i64 {
        self.after.unwrap_or(self.since).max(self.since)
    }

    /// A device with new access needs every past key, even on a later page of the round.
    pub fn past_after(&self, began: i64) -> i64 {
        if began <= self.since { self.since } else { 0 }
    }

    /// The first epoch for a single-group view without an explicit starting epoch.
    pub fn first_view_header(joined: Option<i64>, through: bool, newest: i64) -> i64 {
        if through {
            newest
        } else {
            joined.unwrap_or(newest)
        }
    }

    /// The first epoch to send. `known` is the latest header at or before `seen`.
    pub fn first_header(&self, access: &GroupAccess, known: Option<i64>) -> i64 {
        let Some(seen) = self.seen else {
            return access.epoch;
        };
        match known {
            Some(known) if access.began <= seen => known,
            _ => Self::first_view_header(access.joined, access.through, access.epoch),
        }
    }
}

/// One page of a caller's visible group changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupPage {
    /// Identifies the database history to which these positions belong.
    pub history: Uuid,
    /// The key id of the caller's vault.
    pub kid: Kid,
    /// Where the next page or the next round starts.
    pub position: i64,
    /// The revision of the caller's stored trust.
    pub revision: i64,
    /// Whether this snapshot contains a later visible group change.
    pub more: bool,
    pub groups: Vec<GroupItem>,
    pub gone: Vec<GroupId>,
}

/// The committed position and any new trust revision of a group batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Changed {
    pub history: Uuid,
    pub position: i64,
    pub revision: Option<i64>,
}

/// The material this caller can see for a group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupItem {
    pub id: GroupId,
    /// Only for a private group.
    pub own: Option<OwnSlot>,
    /// Oldest first, up to the current header. Empty for a private group.
    pub headers: Vec<SignedHeader>,
    pub grant: Option<SealedGrant>,
    /// Only for somebody who accepted their place in the parent.
    pub slot: Option<SealedParentSlot>,
    pub past: Vec<PastKey>,
    pub accepted: bool,
    /// The group's current own people, sorted by account.
    pub members: Vec<GroupPerson>,
}

/// The sealed key for a private group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnSlot {
    pub kid: Kid,
    pub sealed: SealedOwnSlot,
    pub parent: Option<GroupId>,
}

/// One own member and their current signing key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupPerson {
    pub account: UserId,
    pub accepted: bool,
    /// Whether the server can open this account's vault.
    pub open: bool,
    pub signing: SigningKey,
}

/// Somebody who is in a group now, or invited to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupMember {
    pub user_id: UserId,
    pub manager: bool,
    /// Whether they accepted: until then this is an invitation, which gives no access.
    pub accepted: bool,
}

/// A group as the server decides about it. The members of its last header can be more: some may
/// have left since, or their account is gone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub id: GroupId,
    pub parent: Option<GroupId>,
    pub epoch: i64,
    pub kid: Kid,
    /// The last header.
    pub header: SignedHeader,
    /// Sorted by account.
    pub members: Vec<GroupMember>,
}

impl Group {
    pub fn member(&self, user: UserId) -> Option<GroupMember> {
        self.members
            .iter()
            .find(|member| member.user_id == user)
            .copied()
    }
}

/// One account's place in a group, or its invitation to one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    pub group: GroupId,
    pub kid: Kid,
    pub epoch: i64,
    /// The parent through which the account also has accepted access.
    pub through: Option<GroupId>,
    pub manager: bool,
    /// `false` for an invitation the account has not accepted.
    pub accepted: bool,
}

impl Membership {
    /// For [`crate::admit`]: records of the group are encrypted under its current key.
    pub fn status(&self) -> VaultStatus {
        VaultStatus::new(self.kid.clone(), self.epoch)
    }
}

/// What a [`GroupUpdate`] does to one member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Update {
    /// Not in the group before; gets the key.
    Add(SealedGrant),
    /// In the group already; gets the new key.
    Renew(SealedGrant),
    /// In the group already, under the same key.
    Keep,
}

/// The next state of a group. Members who are not listed are removed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupUpdate {
    pub id: GroupId,
    /// 1 for a new group.
    pub epoch: i64,
    pub kid: Kid,
    pub header: SignedHeader,
    pub members: Vec<(GroupMember, Update)>,
    /// The key that `kid` replaces.
    pub past: Option<PastKey>,
    pub at: Timestamp,
}

#[cfg(test)]
mod tests {
    use crate::entities::{GroupAccess, Since};

    #[test]
    fn a_page_selects_headers_at_the_known_epoch_or_the_start_of_access() {
        let access = GroupAccess {
            began: 8,
            through: false,
            joined: Some(2),
            epoch: 5,
        };
        let cases = [
            (None, false, Some(4), 5),
            (Some(8), false, Some(4), 4),
            (Some(8), true, Some(4), 4),
            (Some(8), false, None, 2),
            (Some(7), false, Some(3), 2),
            (Some(7), true, Some(3), 5),
            (Some(8), true, None, 5),
        ];
        for (seen, through, known, first) in cases {
            let since = Since {
                seen,
                ..Since::default()
            };
            assert_eq!(
                since.first_header(&GroupAccess { through, ..access }, known),
                first
            );
        }
    }

    #[test]
    fn a_page_uses_the_complete_position_for_past_keys() {
        let cursor = Since {
            since: 10,
            after: Some(15),
            seen: None,
        };
        assert_eq!(cursor.start(), 15);
        for (began, after) in [(9, 10), (10, 10), (11, 0), (15, 0)] {
            assert_eq!(cursor.past_after(began), after);
        }
        assert_eq!(
            Since {
                after: Some(9),
                ..cursor
            }
            .start(),
            10
        );
    }
}
