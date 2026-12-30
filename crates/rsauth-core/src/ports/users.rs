//! `UserRepository`: accounts and their lockout state. Password credentials (OPAQUE records)
//! live in `OpaqueRepository`.

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{AcceptedWays, Caller, Lockout, Reservation, Subject, User, UserPatch};
use crate::error::AuthResult;
use crate::values::{Email, Page, UserId, Username};

/// Storage for accounts. Usernames are unique case-insensitively ([`crate::Username::canonical`]);
/// inserting a duplicate fails with `AuthError::UsernameTaken`.
/// The writes of an administrator or a signed-in person take its [`Caller`] and check it in their
/// transaction ([`Caller::admit`]); `None` is a write of the server itself.
#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn get(&self, id: UserId) -> AuthResult<Option<User>>;

    /// The accounts with these ids, in no particular order; missing ids are left out.
    async fn find_many(&self, ids: &[UserId]) -> AuthResult<Vec<User>>;

    /// The account with this username, compared case-insensitively.
    async fn find_by_username(&self, username: &Username) -> AuthResult<Option<User>>;

    /// The account this address is verified for ([`User::verified_email`]). An address that is
    /// stored but not verified never matches: anyone can type one.
    async fn find_by_email(&self, email: &Email) -> AuthResult<Option<User>>;

    /// A page of accounts ordered by lowercase username, plus the total count.
    async fn list(&self, page: Page) -> AuthResult<(Vec<User>, u64)>;

    /// Applies `patch` at `at` and returns the updated user,
    /// in one transaction that loads the row, reads the ways into the account and into those of the
    /// other active administrators, and calls [`User::ensure_admin_remains`] with the `accepted`
    /// ways (`AuthError::LastAdministrator`). Concurrent guard checks must be serialized (the
    /// Postgres adapter takes the same advisory lock as `OpaqueRepository::sign_up`). `NotFound` when missing.
    /// A patch with [`UserPatch::end_access`] ends the access in the same transaction.
    async fn update(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        patch: &UserPatch,
        at: Timestamp,
        accepted: &AcceptedWays,
    ) -> AuthResult<User>;

    /// Deletes the user with its credential and sessions; `false` when missing. Same guard and
    /// serialization as `update`. `UserInUse` when other records still reference the account.
    async fn delete(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        accepted: &AcceptedWays,
    ) -> AuthResult<bool>;

    /// Deletes the user as `delete` does, but only while the account is pending; `false` when
    /// it is not, or is missing. The check and the deletion are one step, so an account
    /// approved meanwhile is never deleted.
    async fn reject(&self, caller: Option<&Caller>, id: UserId) -> AuthResult<bool>;

    /// Approves the account at `at`, but only while it is pending, and deletes its request for
    /// approval in the same transaction: `None` when it is not pending, or is missing. Of two
    /// concurrent decisions one gets the account. Same serialization as `update`.
    async fn approve(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        at: Timestamp,
    ) -> AuthResult<Option<User>>;

    /// First-run setup with a sign-in method that has no password: makes the user an approved
    /// administrator at `at` and deletes its request for approval, in one transaction that takes
    /// the same lock as `OpaqueRepository::sign_up` and checks that no active administrator
    /// ([`User::is_active_administrator`]) exists yet ([`check_setup_open`](crate::check_setup_open)).
    /// `Forbidden` when one does, `NotFound` when the user is missing.
    async fn claim(&self, user: UserId, at: Timestamp) -> AuthResult<User>;

    /// The active administrators ([`User::is_active_administrator`]): approved, enabled
    /// accounts with the `administrator` role. While there is none, first-run setup is open.
    async fn administrators(&self) -> AuthResult<u64>;

    /// Starts a password check for `subject` at `at`: applies [`Lockout::forget`] and
    /// [`Lockout::reserve`] in one
    /// atomic step (concurrent attempts queue on it, so they cannot all pass the threshold
    /// check before any of them is counted) and returns its outcome. `since` is the start of the
    /// failure window. A [`Subject::Name`] or [`Subject::Device`] without stored state starts from the
    /// default state.
    /// `NotFound` for a missing [`Subject::User`].
    async fn reserve(
        &self,
        subject: &Subject,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation>;

    /// Applies [`Lockout::lock`] with `until`, but only while the stored state still
    /// [`Lockout::holds`] `seen` (what the caller's reservation returned), so concurrent
    /// failures lock once and a correct password that finished first is not undone. Returns
    /// whether this call locked; `false` for a missing subject.
    async fn lock(&self, subject: &Subject, seen: Lockout, until: Timestamp) -> AuthResult<bool>;

    /// Resets the state after a correct password, unless the subject is locked at `at` (a lock
    /// that a concurrent failure set during the check wins): then nothing changes and the stored
    /// state is returned. `NotFound` for a missing [`Subject::User`].
    async fn clear(&self, subject: &Subject, at: Timestamp) -> AuthResult<Option<Lockout>>;

    /// Starts the account's [`Lockout::streak`] again after a right password on a known device,
    /// leaving its other counts and its lock as they are.
    async fn forgive(&self, user: UserId) -> AuthResult<()>;

    /// Resets an account's state (an administrator unlock or password reset). `NotFound` when
    /// the user is missing.
    async fn unlock(&self, caller: Option<&Caller>, user: UserId) -> AuthResult<()>;

    /// Sets [`User::access_ended_at`] to `at`, unless a later time is stored. Nothing happens for
    /// a missing user. Services call it after the transaction that ended the access.
    async fn end_access(&self, user: UserId, at: Timestamp) -> AuthResult<()>;

    /// Deletes the stored state of usernames without an account that [`Lockout::is_stale`] at
    /// the window start `since`; returns how many.
    async fn prune(&self, since: Timestamp, at: Timestamp) -> AuthResult<u64>;
}
