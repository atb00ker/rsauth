//! `OpaqueServer`: the server side of OPAQUE (RFC 9807), and `OpaqueRepository`: the storage of
//! OPAQUE records and of the server's states between round trips. Only `OpaqueService`, the
//! administrator's enrollments, and the vault's password slots (ADR-016) use them, and only while
//! password sign-in is enabled (ADR-011).

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{
    Caller, Ended, NewRecord, NewUser, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState,
    RegisterPolicy, User,
};
use crate::error::AuthResult;
use crate::values::{Email, SessionId, TokenHash, UserId, Username};

/// The OPAQUE protocol on the server (`rsauth-opaque` implements it with opaque-ke). Stateless:
/// every call receives the server setup (`AUTH_OPAQUE_KEY`), and the core stores the states
/// a call returns. The work is a few group operations: the key stretching (Argon2id) runs on
/// the client only.
///
/// Methods that read client messages answer `Ok(None)` (or `false`) for a message that does not
/// parse, and `Err` only for a failure of the server's own data (a setup or record that does
/// not parse).
pub trait OpaqueServer: Send + Sync {
    /// The protocol version and cipher suite records made by this server carry. A record of
    /// another suite is treated as missing, so a later suite can run beside this one.
    fn suite(&self) -> &'static str;

    /// The server's public key in `setup`, which every record made under it carries; `Err`
    /// when the setup does not parse.
    fn public_key(&self, setup: &[u8]) -> AuthResult<Vec<u8>>;

    /// The answer to a client's registration request, with the OPRF key that `identifier`
    /// derives from the setup's seed.
    fn register(
        &self,
        setup: &[u8],
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>>;

    /// The record to store for a client's registration upload; `None` when it does not parse.
    fn record(&self, upload: &[u8]) -> Option<Vec<u8>>;

    /// The server's half of a sign-in: the state to keep for [`OpaqueServer::finish`] and the
    /// credential response for the client. Without a `record` it answers with a fake record
    /// that no password opens, indistinguishable from a real one.
    fn start(
        &self,
        setup: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>>;

    /// The session key both sides share, when the client's credential finalization proves the
    /// password the record was made with: `None` for a wrong password, a fake record, or a
    /// message that does not parse.
    fn finish(&self, state: &[u8], finalization: &[u8]) -> Option<Vec<u8>>;
}

/// Storage for OPAQUE records (`auth.opaque_credentials`), the server's states between round
/// trips (`auth.opaque_states`), and the enrollments administrators hand out
/// (`auth.opaque_enrollments`).
///
/// Every write that changes an account's credentials runs in one transaction that first locks
/// the account's row, so concurrent changes queue. The one that stores a new password
/// (`save`, `enroll`) also starts [`Lockout::streak`](crate::Lockout::streak) again.
#[async_trait]
pub trait OpaqueRepository: Send + Sync {
    /// The account and its OPAQUE record (if any), matched case-insensitively.
    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>>;

    /// The credential identifier of the account's record, random per registration (a sign-up,
    /// a password change, an enrollment, or a rekey), when the record was made with `suite` and
    /// one of the server keys `keys` (base64url) of this server's setups (the current one, and
    /// the previous one during a rotation); `None` while the account has no record or only one
    /// of another suite or setup, which no sign-in accepts. The vault binds password slots to
    /// its digest (ADR-016).
    async fn identifier(
        &self,
        user: UserId,
        suite: &str,
        keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>>;

    /// How many records of `suite` carry the server key `server_key` (base64url): the accounts
    /// still on a setup (ADR-017).
    async fn count(&self, suite: &str, server_key: &str) -> AuthResult<u64>;

    /// Self-registration with an OPAQUE record, in one transaction: take a fixed advisory lock
    /// (the one `UserRepository::update` takes), count the active administrators
    /// ([`User::is_active_administrator`]), call [`RegisterPolicy::decide`] with that count, and
    /// insert the user with the decided role (`user.role` is ignored) plus the record. Because
    /// the decision is made inside the lock, two concurrent first registrations produce exactly
    /// one administrator; the other fails with `SetupRequired` or `RegistrationClosed`, or
    /// becomes a plain user. `UsernameTaken` when the username is in use.
    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User>;

    /// A password change, in one transaction: checks `caller` ([`Caller::admit`]), stores
    /// `record` in place of the caller's record while that still has the credential identifier
    /// `proved` (the password the change proved), deletes a pending enrollment, and ends the
    /// account's access but for the caller's session: its other sessions, open second-step
    /// challenges and ceremonies, and access tokens, and sets [`User::access_ended_at`] to
    /// `record.at`. Deletes the account's sign-in passkeys (ADR-015), and its recovery codes
    /// when no primary factor remains then. The account's devices stay with the old record, except
    /// `device`, the one that made the change. Returns what ended, or `None`, with nothing
    /// stored, when the record changed meanwhile.
    async fn save(
        &self,
        caller: &Caller,
        proved: &[u8],
        record: NewRecord,
        device: Option<&TokenHash>,
    ) -> AuthResult<Option<Ended>>;

    /// Moves the account's record to the current setup after a sign-in under the previous one
    /// (ADR-017): checks `caller` ([`Caller::admit`]) and replaces it with `record` (keeping
    /// `created_at`) only while it is still the record the sign-in proved (of `record.suite`,
    /// with the server key `from` and the credential identifier `proved`), under the account's
    /// row lock; `false` (nothing changed) when the record changed meanwhile or is gone. Pending
    /// enrollments stay, and so do the devices that proved the record. In the same transaction it
    /// marks the account's other sessions as outdated ([`OpaqueRepository::outdated`]).
    async fn rekey(
        &self,
        caller: &Caller,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool>;

    /// Whether another session moved the account's record ([`OpaqueRepository::rekey`]) after
    /// `session` signed in, so its device holds the export key of the record before.
    async fn outdated(&self, session: SessionId) -> AuthResult<bool>;

    /// Creates an account an administrator invites (`caller`, checked with [`Caller::admit`]): no
    /// credential, only `enrollment` (for `user.id`), in one transaction. `UsernameTaken` when the username is in use.
    async fn invite(
        &self,
        caller: &Caller,
        user: NewUser,
        enrollment: &OpaqueEnrollment,
    ) -> AuthResult<User>;

    /// An administrator's reset to an enrollment, in one transaction: checks `caller`
    /// ([`Caller::admit`]), deletes the account's record, stores `enrollment` in place of any
    /// earlier one, and ends the account's access and sign-in passkeys as
    /// [`OpaqueRepository::enroll`] does, at `enrollment.created_at`. `NotFound` when the
    /// account is missing. Refuses the reset if it would clear the account's last MFA factor.
    async fn reset(&self, caller: &Caller, enrollment: &OpaqueEnrollment) -> AuthResult<Ended>;

    /// A password recovery's enrollment: stores `enrollment` in place of any earlier one and
    /// keeps the account's password until the enrollment is used (`enroll`), so a recovery
    /// the person does not finish locks nobody out. Ends the account's access and sign-in
    /// passkeys in the same transaction, as [`OpaqueRepository::reset`] does. `NotFound` when
    /// `email`, which the recovery was mailed to, is no longer the account's verified address.
    /// Refuses recovery if removing sign-in passkeys would clear the last MFA factor.
    async fn offer(&self, enrollment: &OpaqueEnrollment, email: &Email) -> AuthResult<Ended>;

    /// The account and its enrollment stored under `hash`, if it has not expired at `at`.
    async fn enrollment(
        &self,
        hash: &TokenHash,
        at: Timestamp,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>>;

    /// Spends the account's enrollment stored under `hash` (unexpired at `record.at`), stores
    /// the record in place of any credential, and ends the account's access (every session, open
    /// second-step challenge and ceremony, and access token, with
    /// [`User::access_ended_at`] set to `record.at`), in one transaction, together with its
    /// sign-in passkeys (ADR-015, and its recovery codes when no primary factor remains then).
    /// Returns what ended, or `None` (nothing changed) when no such enrollment is left: used,
    /// expired, or replaced by a newer one. Refuses enrollment if removing sign-in passkeys
    /// would clear the last MFA factor, including a factor added after the enrollment was issued.
    async fn enroll(
        &self,
        user: UserId,
        hash: &TokenHash,
        record: NewRecord,
    ) -> AuthResult<Option<Ended>>;

    /// The account that remembers the device token with this hash, and the credential
    /// identifier of the password record it signed in with.
    async fn device(&self, hash: &TokenHash) -> AuthResult<Option<(UserId, Vec<u8>)>>;

    /// Remembers that the device token signed in to `user` with the record `identifier` at
    /// `at`, and keeps at most [`crate::MAX_DEVICES`] tokens of the account, the ones used last.
    /// A token it knows keeps its identifier. `NotFound` when the account is gone.
    async fn remember(
        &self,
        user: UserId,
        hash: &TokenHash,
        identifier: &[u8],
        at: Timestamp,
    ) -> AuthResult<()>;

    /// Stores a state under its token hash.
    async fn start(&self, state: &OpaqueState) -> AuthResult<()>;

    /// Deletes and returns the state stored under `hash` for `purpose`, if it has not expired
    /// at `at`: a state is used once.
    async fn take(
        &self,
        hash: &TokenHash,
        purpose: OpaquePurpose,
        at: Timestamp,
    ) -> AuthResult<Option<OpaqueState>>;

    /// Deletes states and enrollments that expired before `before`; returns how many.
    async fn purge(&self, before: Timestamp) -> AuthResult<u64>;
}
