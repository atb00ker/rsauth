//! Sharing between encrypted accounts (ADR-024): an account's `SharingKey`, and the `Group`s whose
//! members share a key. The server stores what clients made and signed. It can neither open a key
//! nor forge a member.

use jiff::Timestamp;

use crate::entities::VaultStatus;
use crate::values::{
    EncryptionKey, GroupId, Kid, RetiredWrap, SealedGrant, SealedIdentity, SealedTrust, Signature,
    SigningKey, UserId,
};

/// The scheme of the sharing keys this version knows.
pub const SHARING_SCHEME: &str = "rsauth/sharing/v1";
/// The most members one group has.
pub const MAX_MEMBERS: usize = 100;
/// The most groups one account manages when it makes another.
pub const MAX_GROUPS: usize = 1000;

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

/// What one member's device needs to open a group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupView {
    pub group: Group,
    /// Oldest first, up to the current one.
    pub headers: Vec<SignedHeader>,
    /// The member's grant of the current key.
    pub grant: SealedGrant,
    pub past: Vec<PastKey>,
    /// The members whose account the server can open (ADR-029), and with it the group. This is
    /// the server's word: a member who can be opened could sign anything here. An app shows it to
    /// members whose own account only their devices can open.
    pub open_to_server: Vec<UserId>,
}

/// One account's place in a group, or its invitation to one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    pub group: GroupId,
    pub kid: Kid,
    pub epoch: i64,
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
