//! `SharingRepository`: the storage of sharing keys and groups (ADR-024). Only `SharingService`
//! uses it, and `VaultService` to compare the sharing key of an account when it rotates.

use async_trait::async_trait;

use crate::entities::GroupChanges;
use crate::entities::{Changed, GroupItem, GroupPage, Membership, PersonKey, SharingKey, Since};
use crate::error::AuthResult;
use crate::values::{GroupId, UserId};

/// Storage for sharing keys (`auth.sharing_keys`) and groups (`auth.sharing_groups` with their
/// headers, members, and past keys). A sharing key goes with its account's vault, and the
/// account's memberships go with the sharing key. Writes are guarded by the revision or epoch.
#[async_trait]
pub trait SharingRepository: Send + Sync {
    async fn find(&self, user: UserId) -> AuthResult<Option<SharingKey>>;

    /// Stores `key` when the stored revision is the one before it and the vault has the data key
    /// it is sealed under; `false` (and nothing changed) otherwise.
    async fn save(&self, key: &SharingKey) -> AuthResult<bool>;

    /// The public keys of those of `users` who have one and whose account is active.
    async fn public_keys(&self, users: &[UserId]) -> AuthResult<Vec<PersonKey>>;

    /// Checks and saves a whole batch under the repository's write lock.
    async fn change_groups(&self, changes: &GroupChanges) -> AuthResult<Changed>;

    /// Reads up to `limit` groups, including any ties at the last change number, in one snapshot.
    /// Returns a validation error for a nonpositive limit. The page is at most
    /// [`SHARING_ANSWER_BYTES`](crate::SHARING_ANSWER_BYTES): a group whose headers and past keys
    /// do not fit it comes without them, with [`GroupItem::rest`] set.
    /// `None` if the caller has no vault with a sharing key.
    async fn page(&self, user: UserId, since: Since, limit: usize)
    -> AuthResult<Option<GroupPage>>;

    /// Reads the current position and up to one manager per due group, with no duplicates.
    /// Include children of changed roots. Prefer active accepted managers with a server slot.
    /// If the accepted managers with server slots are all disabled, return one so the job
    /// keeps its scan position for a later retry. Never choose an account in `except`: it failed,
    /// and another manager of its groups takes its place.
    async fn due(
        &self,
        since: i64,
        after: Option<UserId>,
        except: &[UserId],
    ) -> AuthResult<(i64, Vec<UserId>)>;

    /// The account's place in one group, also while it is only invited.
    async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>>;

    /// A group visible to its owner or members, including accepted members of its parent.
    /// Returns the headers from `from` and the past keys after position `past`, all of them
    /// without it, in one snapshot. Up to
    /// [`SHARING_ANSWER_BYTES`](crate::SHARING_ANSWER_BYTES), headers first and at least one
    /// header or past key; [`GroupItem::rest`] says where the next read goes on.
    async fn view(
        &self,
        id: GroupId,
        user: UserId,
        from: Option<i64>,
        past: Option<i64>,
    ) -> AuthResult<Option<GroupItem>>;

    /// Accepts the invitation of `user`; `false` when they are neither invited nor a member.
    async fn accept(&self, group: GroupId, user: UserId) -> AuthResult<bool>;

    /// Takes `user` out of the group, declining an invitation too, remembers that they left, and
    /// deletes an unmanaged group with its last member. `LastManager` when `user` is the only
    /// accepted manager of a standalone group, `false` when `user` is not in it. Anybody else can always
    /// leave, also a group whose managers' accounts are gone. A group goes when nobody is left who
    /// accepted it or is invited to manage it, and the others who were invited lose it.
    async fn leave(&self, group: GroupId, user: UserId) -> AuthResult<bool>;

    /// Declines every open invitation of `user` in one write, each as [`Self::leave`] does, and
    /// returns how many there were.
    async fn decline_all(&self, user: UserId) -> AuthResult<usize>;

    /// Forgets that `user` left the group, so that a manager may invite them again; `false` when
    /// they did not leave it.
    async fn rejoin(&self, group: GroupId, user: UserId) -> AuthResult<bool>;

    /// Deletes the named groups in one write when all descendants are also named.
    async fn remove(&self, groups: &[GroupId]) -> AuthResult<usize>;
}
