//! Sharing between encrypted accounts (ADR-024): an account's `SharingKey`, and the groups whose
//! members share a key. The server stores what clients made and signed. It can neither open a key
//! nor forge a member.

use jiff::Timestamp;
use uuid::Uuid;

use crate::entities::VaultStatus;
use crate::error::{AuthError, AuthResult};
use crate::values::{
    EncryptionKey, Fingerprint, GroupId, Kid, RetiredWrap, SealedGrant, SealedIdentity,
    SealedOwnSlot, SealedParentSlot, SealedTrust, Signature, SigningKey, UserId,
};

/// The scheme of the sharing keys this version knows.
pub const SHARING_SCHEME: &str = "rsauth/sharing/v1";
/// The most members one group has.
pub const MAX_MEMBERS: usize = 100;
/// The most group changes and deletions in a single request.
pub const MAX_CHANGES: usize = 2_000;
/// The most private groups one account can create.
pub const MAX_PRIVATE_GROUPS: usize = 20_000;
/// The most groups one account can manage through accepted memberships.
pub const MAX_MANAGED_GROUPS: usize = 20_000;
/// The most descendants of one root group.
pub const MAX_GROUPS_INSIDE: usize = 1_000;
/// The most people a shared group and the groups inside it list in their headers together, so that
/// one request can give all of them new keys. A manager of the parent counts in every group.
pub const MAX_LISTED: usize = 3_000;
/// The most invitations an account has open, from everybody together.
pub const MAX_INVITATIONS: usize = 1_000;
/// The most open invitations an account has from one other account, so that nobody takes the room
/// that the invitations of others need.
pub const MAX_INVITATIONS_FROM_ONE: usize = 100;

/// What other accounts need to encrypt for an account and to check its signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey {
    /// Always [`SHARING_SCHEME`].
    pub scheme: String,
    pub encryption: EncryptionKey,
    pub signing: SigningKey,
}

impl PublicKey {
    /// What identifies this key of `user`, as the client library computes it: the hash of the
    /// scheme, the account and both keys, each behind its length.
    pub(crate) fn fingerprint(
        &self,
        user: UserId,
        sha256: impl Fn(&[u8]) -> [u8; 32],
    ) -> Fingerprint {
        let account = user.to_string();
        let parts = [
            self.scheme.as_str(),
            &account,
            self.encryption.as_str(),
            self.signing.as_str(),
        ];
        let mut text = Vec::new();
        for part in parts {
            let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
            text.extend_from_slice(&length.to_be_bytes());
            text.extend_from_slice(part.as_bytes());
        }
        Fingerprint::of(&sha256(&text))
    }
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
    /// The server's own hash of the account and `public_key`, for [`GroupPerson::fingerprint`].
    pub fingerprint: Fingerprint,
    /// The earlier signing key's signature over this key, made on the device when the account
    /// turned on end-to-end encryption. `None` after a fresh start or a replacement.
    pub vouch: Option<Signature>,
    pub sealed: SealedIdentity,
    pub trust: SealedTrust,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// An account's public sharing key as other accounts read it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersonKey {
    pub account: UserId,
    pub public_key: PublicKey,
    /// The earlier key's signature over this one ([`SharingKey::vouch`]).
    pub vouch: Option<Signature>,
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

/// The groups, with the lost ones, in one page of changes.
pub const GROUPS_PAGE: usize = 500;
/// The most bytes of one answer that reads groups, a page of changes or a single group, as JSON.
/// It holds any group without its headers and past keys, and at least one of those.
pub const SHARING_ANSWER_BYTES: usize = 256 * 1024;
/// What of an answer is left for groups: the rest names the page.
pub const SHARING_GROUPS_BYTES: usize = SHARING_ANSWER_BYTES - 512;
/// The accounts in one answer of `SharingService::due`.
pub const MANAGERS_PAGE: u32 = 500;

/// What a device has already read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Since {
    /// The last complete position. Keep it fixed across the pages of a read.
    pub since: i64,
    /// The position of the previous page.
    pub after: Option<i64>,
    /// The last group of the previous page, when that page ended inside its position.
    pub after_group: Option<GroupId>,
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

    /// The exclusive lower bound of `(position, group)`: what comes after it is still to send.
    pub fn cursor(&self) -> (i64, Uuid) {
        let after = self.after.filter(|after| *after >= self.since);
        let group = after.and(self.after_group);
        (
            self.start(),
            group.map_or(Uuid::max(), |group| group.as_uuid()),
        )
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
    /// The next page's `after_group`: set while this page ends inside `position`.
    pub after_group: Option<GroupId>,
    pub groups: Vec<GroupItem>,
    pub gone: Vec<GroupId>,
}

/// One change a page may hold: a group, or `None` for one the caller lost.
#[derive(Clone, Debug)]
pub struct PageEntry {
    pub position: i64,
    pub id: GroupId,
    pub group: Option<GroupItem>,
}

impl GroupPage {
    /// Adds the next page of `entries`, ordered by position and group: at most [`GROUPS_PAGE`]
    /// and [`SHARING_GROUPS_BYTES`], and at least one. `more` says that entries follow these;
    /// the page also says so when it cannot take them all. `position` is the clock's until then.
    pub fn fill(&mut self, entries: impl IntoIterator<Item = PageEntry>, limit: usize, more: bool) {
        let (mut taken, mut bytes) = (0, 0);
        let mut last = None;
        let mut entries = entries.into_iter();
        let full = entries.by_ref().any(|entry| {
            bytes += entry.group.as_ref().map_or(GONE_BYTES, GroupItem::size);
            if taken >= limit || (taken > 0 && bytes > SHARING_GROUPS_BYTES) {
                return true;
            }
            taken += 1;
            last = Some((entry.position, entry.id));
            match entry.group {
                Some(group) => self.groups.push(group),
                None => self.gone.push(entry.id),
            }
            false
        });
        if (full || more)
            && let Some((position, id)) = last
        {
            self.more = true;
            self.position = position;
            self.after_group = Some(id);
        }
    }
}

/// A lost group in an answer: its quoted id and a comma.
const GONE_BYTES: usize = 39;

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
    /// Set while headers or past keys did not fit this answer: where reading the group goes on.
    pub rest: Option<GroupRest>,
}

/// Where the next read of one group starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupRest {
    /// The first header epoch still to send.
    pub from: i64,
    /// The position of the last past key sent, or before the first one still to send.
    pub past: i64,
}

impl GroupItem {
    /// At most how many bytes the group takes in a JSON answer.
    pub fn size(&self) -> usize {
        let own = self
            .own
            .as_ref()
            .map_or(0, |own| own.sealed.as_str().len() + 128);
        let headers: usize = self.headers.iter().map(SignedHeader::size).sum();
        let grant = self
            .grant
            .as_ref()
            .map_or(0, |grant| grant.as_str().len() + 16);
        let slot = self
            .slot
            .as_ref()
            .map_or(0, |slot| slot.as_str().len() + 16);
        let past: usize = self.past.iter().map(PastKey::size).sum();
        let members: usize = self
            .members
            .iter()
            .map(|person| {
                person.signing.as_str().len()
                    + person.fingerprint.as_str().len()
                    + person
                        .vouch
                        .as_ref()
                        .map_or(0, |vouch| vouch.as_str().len() + 12)
                    + 113
            })
            .sum();
        192 + own + headers + grant + slot + past + members
    }

    /// Leaves headers and past keys to reads of this group alone, from `rest` on. A page does this
    /// with a group that does not fit it: part of a header chain does not show the current key.
    pub fn defer(&mut self, rest: GroupRest) {
        self.headers.clear();
        self.past.clear();
        self.rest = Some(rest);
    }
}

impl SignedHeader {
    /// At most how many bytes the header takes in a JSON answer, which escapes its text.
    pub fn size(&self) -> usize {
        let escapes: usize = self
            .header
            .bytes()
            .map(|byte| match byte {
                b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 1,
                0..0x20 => 5,
                _ => 0,
            })
            .sum();
        self.header.len() + escapes + self.signature.as_str().len() + 32
    }
}

impl PastKey {
    /// At most how many bytes the past key takes in a JSON answer.
    pub fn size(&self) -> usize {
        self.wrap.as_str().len() + 96
    }
}

/// The sealed key for a private group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnSlot {
    pub kid: Kid,
    pub sealed: SealedOwnSlot,
    pub parent: Option<GroupId>,
}

/// One own member and their current key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupPerson {
    pub account: UserId,
    pub accepted: bool,
    /// Whether the server can open this account's vault.
    pub open: bool,
    /// Of the current key. A client takes a key that a header lists only when this and `signing`
    /// are both the listed ones.
    pub fingerprint: Fingerprint,
    pub signing: SigningKey,
    /// The earlier key's signature over the current one ([`SharingKey::vouch`]).
    pub vouch: Option<Signature>,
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

/// A member who leaves a group, as the store locked it. Every store checks [`Leaving::check`].
#[derive(Clone, Copy, Debug)]
pub struct Leaving {
    /// The group has no parent.
    pub standalone: bool,
    pub manager: bool,
    pub accepted: bool,
    /// Another accepted manager stays.
    pub successor: bool,
}

impl Leaving {
    /// The only accepted manager of a standalone group cannot leave it (`LastManager`): they
    /// appoint another manager first.
    pub fn check(self) -> AuthResult<()> {
        if self.standalone && self.manager && self.accepted && !self.successor {
            return Err(AuthError::LastManager);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use crate::entities::{
        GROUPS_PAGE, GroupAccess, GroupItem, GroupPage, PageEntry, SHARING_GROUPS_BYTES, Since,
    };
    use crate::values::{GroupId, Kid};

    fn filled(entries: Vec<PageEntry>) -> GroupPage {
        let mut page = GroupPage {
            history: Uuid::nil(),
            kid: Kid::parse("AAAAAAAAAAAAAAAAAAAAAA", "kid").expect("kid"),
            position: 9,
            revision: 1,
            more: false,
            after_group: None,
            groups: Vec::new(),
            gone: Vec::new(),
        };
        page.fill(entries, GROUPS_PAGE, false);
        page
    }

    fn lost(n: usize) -> PageEntry {
        PageEntry {
            position: 3,
            id: GroupId::from(Uuid::from_u128(n as u128)),
            group: None,
        }
    }

    #[test]
    fn a_full_page_names_where_the_next_one_starts() {
        let page = filled((0..GROUPS_PAGE).map(lost).collect());
        assert!(!page.more);
        assert_eq!((page.position, page.after_group), (9, None));
        let page = filled((0..=GROUPS_PAGE).map(lost).collect());
        assert_eq!(page.gone.len(), GROUPS_PAGE);
        assert!(page.more);
        assert_eq!(
            (page.position, page.after_group),
            (3, Some(lost(GROUPS_PAGE - 1).id))
        );
    }

    #[test]
    fn a_group_larger_than_a_page_is_a_page_of_its_own() {
        let large = |n| {
            let mut entry = lost(n);
            entry.group = Some(GroupItem {
                id: entry.id,
                own: None,
                headers: vec![crate::entities::SignedHeader {
                    header: "x".repeat(SHARING_GROUPS_BYTES),
                    signature: crate::values::Signature::parse(&"A".repeat(86), "signature")
                        .expect("signature"),
                }],
                grant: None,
                slot: None,
                past: Vec::new(),
                accepted: true,
                members: Vec::new(),
                rest: None,
            });
            entry
        };
        let page = filled(vec![large(1), large(2)]);
        assert_eq!(page.groups.len(), 1);
        assert_eq!((page.more, page.after_group), (true, Some(lost(1).id)));
    }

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
            after_group: None,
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
