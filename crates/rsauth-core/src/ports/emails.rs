//! `EmailRepository`: the storage of email sign-in (challenges and verified addresses). Only
//! `EmailService` and `RecoveryService` use it, and only while `email` is enabled.

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{AcceptedWays, Caller, Challenge, ChallengeKey, NewUser, Purpose, User};
use crate::error::AuthResult;
use crate::values::{Email, TokenHash, UserId};

/// Storage for email challenges (`auth.email_challenges`) and the verified address of accounts
/// (`auth.users.email`).
/// A write that takes a [`Caller`] checks it in its own transaction ([`Caller::admit`]).
#[async_trait]
pub trait EmailRepository: Send + Sync {
    /// Stores `challenge` and marks the open challenges it supersedes (same purpose, and the
    /// same address for sign-in or the same account for a change or a recovery) as consumed, in
    /// one transaction serialized per mailbox (and per account for a challenge of an account).
    /// Stores nothing and returns `false` when `limit` challenges were created after `since` for
    /// the address's mailbox ([`Email::mailbox`], so plus-addressed variants count together),
    /// or, for a challenge of an account, `limit` challenges for the account.
    async fn issue(&self, challenge: &Challenge, since: Timestamp, limit: u32) -> AuthResult<bool>;

    /// Presents a code (its hashes under each accepted secret, `code_hashes`) to the newest
    /// open challenge of `key`, in one transaction that locks it and applies
    /// [`Challenge::attempt`]: a redeemed challenge is consumed and returned; a wrong code is
    /// counted once. `None` for every failure.
    async fn redeem(
        &self,
        key: &ChallengeKey,
        code_hashes: &[TokenHash],
        at: Timestamp,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>>;

    /// Redeems the open challenge of `purpose` whose token hash is one of `token_hashes` (the
    /// token's hashes under each accepted secret): consumes and returns it; `None` when there is
    /// none. A challenge of another purpose never matches. Wrong codes do not close the link (its
    /// token is too long to guess), so a stranger's guesses cannot cancel the person's mail.
    async fn redeem_link(
        &self,
        purpose: Purpose,
        token_hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<Option<Challenge>>;

    /// The account of a first email sign-in: under a lock per address, an account that has
    /// verified `email` by then is returned with `false`; otherwise `user` is inserted (with
    /// `user.role`, pending since `user.created_at` when `pending` is set) with `email` verified
    /// at `user.created_at`. `UsernameTaken` when the username is taken (the service retries).
    async fn enroll(&self, user: NewUser, email: &Email, pending: bool)
    -> AuthResult<(User, bool)>;

    /// Sets the account's email, verified at `at`, and returns the account with the address it
    /// had verified before. In one transaction: checks `caller` ([`Caller::admit`]) and, when
    /// that address was another one, ends the account's access but for the caller's session,
    /// as a password change does (setting [`User::access_ended_at`] to `at`), and spends the
    /// open challenges of the account and of the old address and the account's password
    /// enrollment, which a recovery mail may have opened. `EmailTaken` when another account has
    /// verified `email`; `NotFound` when the account is gone.
    async fn verify(
        &self,
        caller: &Caller,
        email: &Email,
        at: Timestamp,
    ) -> AuthResult<(User, Option<Email>)>;

    /// Removes the account's email, in one transaction: checks `caller` ([`Caller::admit`]),
    /// spends the open challenges of the account and of that address and the account's password
    /// enrollment, as [`EmailRepository::verify`] does, and ends the account's access but for the caller's session, as a password change does, setting
    /// [`User::access_ended_at`] to `at`. Returns the account and the address it had verified.
    /// Refuses to take away the last of the `accepted` ways to sign in
    /// ([`SignInWays::ensure_left`](crate::SignInWays::ensure_left)), checked under a lock on the account.
    async fn remove(
        &self,
        caller: &Caller,
        at: Timestamp,
        accepted: &AcceptedWays,
    ) -> AuthResult<(User, Option<Email>)>;

    /// First-run setup by email: under the registration lock, while no active administrator
    /// exists, the account becomes an approved administrator and its request for approval is deleted;
    /// `Forbidden` otherwise.
    async fn promote(&self, user: UserId, at: Timestamp) -> AuthResult<User>;

    /// Deletes challenges that expired before `before`; returns how many.
    async fn purge(&self, before: Timestamp) -> AuthResult<u64>;
}
