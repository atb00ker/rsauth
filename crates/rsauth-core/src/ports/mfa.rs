//! `MfaRepository` (authenticators, recovery codes, challenges, second-step lockout) and
//! `MfaCrypto` (the cipher and MACs of two-factor authentication), needed only while `AUTH_MFA`
//! is on (ADR-008).

use async_trait::async_trait;
use jiff::Timestamp;

use crate::entities::{
    AccessTokenChoice, Caller, Enrolling, Factors, Lockout, MfaChallenge, MustRemain, Removal,
    Reservation, TotpFactor,
};
use crate::error::AuthResult;
use crate::values::{AuthMethod, SessionId, TokenHash, UserId};

/// Storage of two-factor authentication. Every step that decides something (a code's time step,
/// a recovery code, a challenge, a failure count) is one atomic statement, so parallel requests
/// with the same code or challenge cannot both pass.
/// A write that takes a [`Caller`] checks it in its own transaction ([`Caller::admit`]).
///
/// Adding or removing a factor ends the account's sessions but the caller's, its open challenges
/// and ceremonies, and with [`AccessTokenChoice::End`] its personal access tokens, in the
/// transaction of the change. That transaction holds the
/// account, so a session stored at the same moment either ends too or comes after the change.
#[async_trait]
pub trait MfaRepository: Send + Sync {
    /// What the account has enrolled: a confirmed authenticator, its security keys (counted
    /// whether or not security keys are on, so turning them off downgrades no account), and its
    /// unused recovery codes.
    async fn factors(&self, user: UserId) -> AuthResult<Factors>;

    /// The account's authenticator, confirmed or not.
    async fn totp(&self, user: UserId) -> AuthResult<Option<TotpFactor>>;

    /// Stores an unconfirmed authenticator, replacing an unconfirmed one. `false` (and nothing
    /// changes) while a confirmed one exists.
    async fn begin(&self, caller: Option<&Caller>, factor: &TotpFactor) -> AuthResult<bool>;

    /// Confirms the unconfirmed authenticator `seen` (still the same sealed secret) at time step
    /// `step`, storing `secret` instead when it is given (sealed again under the current key).
    /// With `challenge`, also consumes (deletes) that challenge while it is open at `at`, in the
    /// same transaction: either both happen or neither does. Returns how many sessions ended;
    /// `None` when the authenticator changed, was confirmed meanwhile, or its last step is not
    /// below `step`, or when the challenge is gone, or (with a challenge) when the account has a
    /// security key by now.
    async fn confirm(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
        at: Timestamp,
        enrolling: &Enrolling<'_>,
    ) -> AuthResult<Option<u64>>;

    /// Moves the confirmed authenticator `seen` (still the same sealed secret) to time step
    /// `step`, storing `secret` when given; `false` when it changed meanwhile or its stored step
    /// is not below `step` (a replayed code).
    async fn advance(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
    ) -> AuthResult<bool>;

    /// Deletes the caller's authenticator, and the recovery codes when no security key remains, in one
    /// transaction. Refuses ([`Removal::Last`]) when what `required` names does not remain.
    async fn remove(
        &self,
        caller: &Caller,
        required: MustRemain,
        tokens: AccessTokenChoice,
    ) -> AuthResult<Removal>;

    /// Replaces every recovery code of the account with `hashes`; `false` (and nothing changes)
    /// without a primary factor (a confirmed authenticator or a security key).
    async fn replace_codes(
        &self,
        caller: &Caller,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool>;

    /// Marks one unused recovery code that matches any of `hashes` used; `false` when none
    /// matches or the account has no primary factor.
    async fn redeem_code(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool>;

    /// Deletes every recovery code of the account; returns how many.
    /// `None`, with nothing deleted, when security keys are off (`keys` is `false`) and the codes
    /// are all that answers the second step a stored key asks for ([`Factors::answered`]).
    async fn delete_codes(&self, user: UserId, keys: bool) -> AuthResult<Option<u64>>;

    /// Stores a sign-in challenge.
    async fn issue(&self, challenge: &MfaChallenge) -> AuthResult<()>;

    /// The challenge with this hash, while it is open at `at`.
    async fn challenge(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<Option<MfaChallenge>>;

    /// Deletes the challenge while it is open at `at`; `false` when another request consumed it
    /// first or it expired.
    async fn consume(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<bool>;

    /// Deletes every challenge of the account, open or not, and its security key ceremonies;
    /// returns how many challenges. Called when the
    /// account's sessions are revoked for security reasons (a password change or reset, an
    /// administrator's change, signing out the other sessions), so a first step that passed
    /// before cannot finish afterwards.
    async fn revoke_challenges(&self, user: UserId) -> AuthResult<u64>;

    /// Reserves a code check of the account as [`Lockout::reserve_factor`] does, in one
    /// atomic step.
    async fn reserve(
        &self,
        user: UserId,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation>;

    /// Locks the second step until `until` while the stored state still holds `seen`
    /// ([`Lockout::holds`]); `false` otherwise.
    async fn lock(&self, user: UserId, seen: Lockout, until: Timestamp) -> AuthResult<bool>;

    /// Clears the failures after a correct code, unless the account is locked at `at`: then
    /// nothing changes and the lock is returned.
    async fn clear(&self, user: UserId, at: Timestamp) -> AuthResult<Option<Lockout>>;

    /// Raises the session to `aal2`, sets its `stepped_up_at` to `at`, and adds `method` to its
    /// methods; `false` when the session of this user does not exist.
    async fn step_up(
        &self,
        user: UserId,
        session: SessionId,
        method: AuthMethod,
        at: Timestamp,
    ) -> AuthResult<bool>;

    /// Deletes challenges and security key ceremonies that expired at or before `expired`, and
    /// unconfirmed authenticators created at or before `stale`; returns how many rows. Failure
    /// records stay: only a correct factor or a reset clears what they count.
    async fn purge(&self, expired: Timestamp, stale: Timestamp) -> AuthResult<u64>;

    /// An administrator's reset of the second factors of `user`, in one transaction: checks
    /// `caller` ([`Caller::admit`]), ends the account's access (every session and access token,
    /// with [`crate::User::access_ended_at`] set to `at`), and then deletes its factors, recovery
    /// codes, open challenges and ceremonies, and second-step failures. Returns how many
    /// authenticators and keys were deleted, and how many sessions ended.
    async fn reset(&self, caller: &Caller, user: UserId, at: Timestamp) -> AuthResult<(u64, u64)>;
}

/// The cryptography of two-factor authentication and of the [`Sealer`](crate::sealer::Sealer),
/// implemented by `MfaCipher` in `rsauth-crypto`. The core holds the keys and decides which one to
/// use; the adapter only computes.
pub trait MfaCrypto: Send + Sync {
    /// Encrypts `plaintext` with XChaCha20-Poly1305 under `key` and a random nonce, binding
    /// `aad`; returns the nonce followed by the ciphertext.
    fn seal(&self, key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8>;

    /// Decrypts what [`MfaCrypto::seal`] returned; `None` for another key, other associated
    /// data, or altered bytes.
    fn open(&self, key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>>;

    /// HMAC-SHA1, the MAC of TOTP (RFC 6238).
    fn hmac_sha1(&self, key: &[u8], message: &[u8]) -> [u8; 20];

    /// HMAC-SHA256, for the recovery code hashes and their key.
    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> [u8; 32];

    /// 32 random bytes from the operating system.
    fn random(&self) -> [u8; 32];
}
