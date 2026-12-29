//! `SharingRepository`: the storage of sharing keys and groups (ADR-024). Only `SharingService`
//! uses it, and `VaultService` to see whether an account still shares.

use async_trait::async_trait;

use crate::entities::{
    Changed, Group, GroupItem, GroupPage, GroupUpdate, Membership, PublicKey, SharingKey, Since,
    VaultStatus,
};
use crate::error::{AuthError, AuthResult};
use crate::services::GroupChanges;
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
    async fn public_keys(&self, users: &[UserId]) -> AuthResult<Vec<(UserId, PublicKey)>>;

    /// Checks and saves a whole batch under the repository's write lock.
    async fn change_groups(&self, changes: &GroupChanges) -> AuthResult<Changed>;

    /// Reads up to `limit` groups, including any ties at the last change number, in one snapshot.
    /// Returns a validation error for a nonpositive limit.
    /// `None` if the caller has no vault with a sharing key.
    async fn page(&self, user: UserId, since: Since, limit: i64) -> AuthResult<Option<GroupPage>>;

    /// Accepted places among the named groups, by id.
    async fn memberships(&self, user: UserId, groups: &[GroupId]) -> AuthResult<Vec<Membership>>;

    /// The account's place in one group, also while it is only invited.
    async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>>;

    async fn group(&self, id: GroupId) -> AuthResult<Option<Group>>;

    /// A group visible to its owner or members, including accepted members of its parent.
    /// Returns all past keys and the headers from `from`, in one snapshot.
    async fn view(
        &self,
        id: GroupId,
        user: UserId,
        from: Option<i64>,
    ) -> AuthResult<Option<GroupItem>>;

    /// Stores a new group; `false` (and nothing stored) when the id is taken or a member has no
    /// sharing key.
    async fn create_group(&self, group: &GroupUpdate) -> AuthResult<bool>;

    /// Creates a group for the validated manager. Check the manager's group limit atomically
    /// with the creation.
    async fn create_managed_group(&self, group: &GroupUpdate, manager: UserId) -> AuthResult<bool>;

    /// Applies `update` in one step while the group is at the epoch before it and everybody it
    /// adds or keeps is outside or inside the group as it says; `false` (and nothing changed)
    /// otherwise. `Add` stores the member as `accepted` says and fails with
    /// [`AuthError::LeftGroup`](crate::AuthError::LeftGroup) if the account left and has not asked
    /// to rejoin. `Renew` and `Keep` leave `accepted` as stored.
    async fn change_group(&self, update: &GroupUpdate) -> AuthResult<bool>;

    /// Creates a group only while the job's account and vault remain eligible, checked
    /// in the same transaction as the manager's group limit and the write. Custom ports without
    /// this support fail closed.
    async fn create_job_group(
        &self,
        _group: &GroupUpdate,
        _user: UserId,
        _vault: &VaultStatus,
    ) -> AuthResult<bool> {
        Err(AuthError::forbidden(
            "This repository does not support server sharing jobs.",
        ))
    }

    /// Changes a group with the same transactional checks and verifies that the job
    /// still manages the group when the change runs.
    async fn change_job_group(
        &self,
        _group: &GroupUpdate,
        _user: UserId,
        _vault: &VaultStatus,
    ) -> AuthResult<bool> {
        Err(AuthError::forbidden(
            "This repository does not support server sharing jobs.",
        ))
    }

    /// Accepts the invitation of `user`; `false` when they are neither invited nor a member.
    async fn accept(&self, group: GroupId, user: UserId) -> AuthResult<bool>;

    /// Takes `user` out of the group, declining an invitation too, remembers that they left, and
    /// deletes an unmanaged group with its last member. `LastManager` when `user` is the only
    /// accepted manager of a standalone group, `false` when `user` is not in it. Anybody else can always
    /// leave, also a group whose managers' accounts are gone.
    async fn leave(&self, group: GroupId, user: UserId) -> AuthResult<bool>;

    /// Forgets that `user` left the group, so that a manager may invite them again; `false` when
    /// they did not leave it.
    async fn rejoin(&self, group: GroupId, user: UserId) -> AuthResult<bool>;

    /// Deletes the named groups in one write when all descendants are also named.
    async fn remove(&self, groups: &[GroupId]) -> AuthResult<usize>;

    /// Deletes a standalone group with everything in it. Returns false when it does not exist.
    async fn delete_group(&self, id: GroupId) -> AuthResult<bool>;
}
