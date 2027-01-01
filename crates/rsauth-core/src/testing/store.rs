//! `MemoryStore`: the repositories over one in-memory state, with the same rules as the Postgres
//! adapter (case-insensitive usernames, registration decided under the lock, the
//! last-administrator guard, cascading deletes, atomic lockout steps for accounts and for
//! usernames without one, and identity links with first-run setup).

mod group_batches;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use jiff::Timestamp;
use serde::Deserialize;
use uuid::Uuid;

use crate::entities::GroupChanges;
use crate::entities::{
    AcceptedWays, AccessToken, AccessTokenChoice, Added, Attempt, Caller, Ceremony,
    CeremonyPurpose, Challenge, ChallengeKey, Changed, Ended, Enrolling, Factors, GroupAccess,
    GroupItem, GroupPage, GroupPerson, Guess, IdentityKey, Leaving, Lockout, MANAGERS_PAGE,
    MAX_DEVICES, MAX_SESSIONS, Membership, MfaChallenge, MustRemain, NewRecord, NewUser,
    OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState, OwnSlot, PageEntry, Passkey,
    PasskeyChallenge, PastKey, PersonKey, Purpose, RETIRED_KEYS_PAGE, RegisterPolicy, Removal,
    Reservation, RetiredKey, STARTED_OVER_PAGE, ServerCopy, Session, SharingKey, SignInWays,
    SignedHeader, SignupRequest, Since, StartedOver, Subject, TotpFactor, User, UserPatch, Vault,
    VaultStatus, Verdict, check_setup_open,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    AccessTokenRepository, EmailRepository, HeldSession, IdentityRepository, OpaqueRepository,
    PasskeyRepository, Replaced, ReplayRepository, RetiredSummary, SessionRepository,
    SharingRepository, SignupRepository, StoredTransfer, TransferVault, UserRepository,
    VaultRepository, VaultTransferOp, VaultTransferReply, VaultTransferSession,
};
use crate::values::{
    AccessTokenId, Assurance, AuthMethod, ChallengeId, Email, GroupId, Kid, Page, PasskeyId, Role,
    SealedGrant, SealedOwnSlot, SealedParentSlot, SessionId, SlotId, TokenHash, UserId, Username,
};

#[derive(Debug, Default)]
struct State {
    /// The vault that takes the stored one's place after the next approval check.
    #[cfg(test)]
    next_vault: Option<Vault>,
    users: HashMap<UserId, User>,
    sessions: HashMap<SessionId, Session>,
    /// Lockout state of usernames without an account, by lowercase username.
    names: HashMap<String, Lockout>,
    /// Provider identities and the accounts they are linked to.
    identities: HashMap<IdentityKey, UserId>,
    /// Email challenges.
    challenges: HashMap<ChallengeId, Challenge>,
    /// Exchanged OpenID Connect ID tokens, by hash, with the end of their record.
    replays: HashMap<TokenHash, Timestamp>,
    /// End-to-end encryption vaults, by account.
    vaults: HashMap<UserId, Vault>,
    /// The server's copies of data keys, by account.
    server_keys: HashMap<UserId, Vec<u8>>,
    /// The keys each account's vaults no longer use, oldest first.
    retired: HashMap<UserId, Vec<RetiredKey>>,
    /// Sharing keys, by account.
    sharing: HashMap<UserId, SharingKey>,
    /// Sharing groups.
    groups: HashMap<GroupId, StoredGroup>,
    position: i64,
    history: Uuid,
    gone: BTreeMap<(UserId, GroupId), i64>,
    /// Authenticators, by account.
    totp: HashMap<UserId, TotpFactor>,
    /// Recovery codes: account, hash, and when it was used.
    codes: Vec<(UserId, TokenHash, Option<Timestamp>)>,
    /// Second-step challenges, by hash.
    mfa_challenges: HashMap<TokenHash, MfaChallenge>,
    /// Second-step lockout state, by account.
    mfa_failures: HashMap<UserId, Lockout>,
    /// Security keys, in the order they were added.
    passkeys: Vec<Passkey>,
    /// Security key ceremonies, by account and purpose.
    ceremonies: HashMap<(UserId, CeremonyPurpose), Ceremony>,
    /// Passkey sign-in ceremonies, by token hash.
    passkey_challenges: HashMap<TokenHash, PasskeyChallenge>,
    /// OPAQUE records, by account.
    records: HashMap<UserId, OpaqueRecord>,
    /// OPAQUE states between round trips, by token hash.
    opaque_states: HashMap<TokenHash, OpaqueState>,
    /// Device tokens by hash: the account, the record's identifier, and the last use.
    devices: HashMap<TokenHash, (UserId, Vec<u8>, Timestamp)>,
    device_lookups: usize,
    /// Sessions from before another session moved the account's OPAQUE record.
    outdated: HashSet<SessionId>,
    planned_rekey: Option<(Caller, String, Vec<u8>, NewRecord)>,
    /// Pending OPAQUE enrollments, by account.
    enrollments: HashMap<UserId, OpaqueEnrollment>,
    /// Requests of pending accounts for approval, by account.
    signups: HashMap<UserId, SignupRequest>,
    /// When each session's person last confirmed themselves.
    proofs: HashMap<SessionId, Timestamp>,
    /// Personal access tokens.
    access_tokens: HashMap<AccessTokenId, AccessToken>,
    /// Vault transfers between two devices of an account.
    transfers: HashMap<Uuid, StoredTransfer>,
}

/// A sharing group with everything in it.
#[derive(Debug)]
struct StoredGroup {
    epoch: i64,
    kid: Kid,
    position: i64,
    placed: i64,
    parent: Option<GroupId>,
    owner: Option<UserId>,
    own: Option<SealedOwnSlot>,
    slot: Option<SealedParentSlot>,
    /// With their epochs and positions, oldest first.
    headers: Vec<(i64, i64, SignedHeader)>,
    members: BTreeMap<UserId, StoredMember>,
    /// Who left and has not asked to rejoin.
    left: BTreeSet<UserId>,
    past: Vec<(i64, PastKey)>,
}

#[derive(Debug)]
struct StoredMember {
    manager: bool,
    accepted: bool,
    /// Who sent an open invitation, `None` once their account is deleted.
    invited_by: Option<UserId>,
    joined: i64,
    grant: SealedGrant,
    position: i64,
}

impl State {
    /// Deletes an account's vault with its sharing key and memberships.
    fn delete_vault(&mut self, user: UserId) {
        let owned = self
            .groups
            .iter()
            .filter_map(|(&id, group)| (group.owner == Some(user)).then_some(id))
            .collect();
        self.remove_groups(&owned);
        self.gone.retain(|(account, _), _| *account != user);
        self.vaults.remove(&user);
        self.sharing.remove(&user);
        for group in self.groups.values_mut() {
            group.members.remove(&user);
        }
        self.server_keys.remove(&user);
    }

    /// Stores the record of a new password, which starts the count of wrong ones again.
    fn store_password(&mut self, record: OpaqueRecord) {
        if let Some(user) = self.users.get_mut(&record.user_id) {
            user.lockout.streak = 0;
        }
        self.records.insert(record.user_id, record);
    }

    /// [`OpaqueRepository::rekey`] on the open state.
    fn rekey(
        &mut self,
        caller: &Caller,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool> {
        self.admit(caller)?;
        let user = caller.user_id;
        let Some(existing) = self.records.get(&user).filter(|existing| {
            existing.suite == record.suite
                && existing.server_key == from
                && existing.identifier == proved
        }) else {
            return Ok(false);
        };
        let created_at = existing.created_at;
        for (owner, identifier, _) in self.devices.values_mut() {
            if *owner == user && identifier == proved {
                identifier.clone_from(&record.identifier);
            }
        }
        self.records
            .insert(user, to_record(user, record, created_at));
        let (kept, others): (Vec<_>, Vec<_>) = self
            .sessions
            .values()
            .filter(|session| session.user_id == user)
            .map(|session| session.id)
            .partition(|id| Some(*id) == caller.session_id);
        self.outdated.extend(others);
        self.outdated.retain(|id| !kept.contains(id));
        Ok(true)
    }

    /// Runs the rekey that [`MemoryStore::rekey_after_read`] planned.
    fn run_planned_rekey(&mut self) -> AuthResult<()> {
        if let Some((caller, from, proved, record)) = self.planned_rekey.take() {
            self.rekey(&caller, &from, &proved, record)?;
        }
        Ok(())
    }

    /// [`Caller::admit`] on the stored account and session, as the Postgres adapter checks it in
    /// the transaction of the write; `None` is a write of the server itself.
    fn admit<'a>(&self, caller: impl Into<Option<&'a Caller>>) -> AuthResult<()> {
        let Some(caller) = caller.into() else {
            return Ok(());
        };
        let role = self
            .users
            .get(&caller.user_id)
            .filter(|user| !user.is_disabled())
            .map(|user| user.role);
        let signed_in = caller.session_id.is_none_or(|id| {
            self.sessions
                .get(&id)
                .is_some_and(|session| session.user_id == caller.user_id)
        });
        caller.admit(role, signed_in)
    }

    /// Ends the account's sessions but `keep`, its open second-step challenges and ceremonies,
    /// and with [`AccessTokenChoice::End`] its access tokens. Returns how many sessions.
    fn end_sessions(
        &mut self,
        user: UserId,
        keep: Option<SessionId>,
        tokens: AccessTokenChoice,
    ) -> u64 {
        if tokens == AccessTokenChoice::End {
            self.access_tokens.retain(|_, token| token.user_id != user);
        }
        let before = self.sessions.len();
        self.sessions
            .retain(|id, session| session.user_id != user || Some(*id) == keep);
        self.mfa_challenges
            .retain(|_, challenge| challenge.user_id != user);
        self.ceremonies.retain(|(owner, _), _| *owner != user);
        (before - self.sessions.len()) as u64
    }

    /// Ends the account's access at `at`: what [`State::end_sessions`] ends, access tokens
    /// included. Returns how many sessions.
    fn end_access(&mut self, user: UserId, keep: Option<SessionId>, at: Timestamp) -> u64 {
        if let Some(stored) = self.users.get_mut(&user) {
            stored.access_ended_at = stored.access_ended_at.max(Some(at));
        }
        self.end_sessions(user, keep, AccessTokenChoice::End)
    }

    /// Deletes the account's sign-in passkeys, and its recovery codes when no primary factor
    /// remains. Returns how many passkeys.
    fn end_passkeys(&mut self, user: UserId) -> u64 {
        let before = self.passkeys.len();
        self.passkeys
            .retain(|key| key.user_id != user || !key.sign_in);
        let ended = (before - self.passkeys.len()) as u64;
        let primary = self.passkeys.iter().any(|key| key.user_id == user)
            || self
                .totp
                .get(&user)
                .is_some_and(|factor| factor.confirmed_at.is_some());
        if ended > 0 && !primary {
            self.codes.retain(|(owner, _, _)| *owner != user);
        }
        ended
    }

    /// Password enrollment must keep an existing second factor in place.
    fn preserve_mfa(&self, user: UserId) -> AuthResult<()> {
        let keys = || self.passkeys.iter().filter(|key| key.user_id == user);
        let totp = self
            .totp
            .get(&user)
            .is_some_and(|factor| factor.confirmed_at.is_some());
        if keys().any(|key| key.sign_in) && !keys().any(|key| !key.sign_in) && !totp {
            return Err(AuthError::enrollment_clears_mfa());
        }
        Ok(())
    }

    /// Ends what a new password ends: the account's access, and its sign-in passkeys.
    fn end_password(&mut self, user: UserId, keep: Option<SessionId>, at: Timestamp) -> Ended {
        for challenge in self.challenges.values_mut() {
            if challenge.user_id == Some(user) && challenge.purpose == Purpose::Recover {
                challenge.consumed_at = challenge.consumed_at.or(Some(at));
            }
        }
        Ended {
            sessions: self.end_access(user, keep, at),
            passkeys: self.end_passkeys(user),
        }
    }

    /// Spends the open email challenges of the account and of `address`, and the account's
    /// password enrollment.
    fn spend_mailed(&mut self, user: UserId, address: &Email, at: Timestamp) {
        self.enrollments.remove(&user);
        for challenge in self.challenges.values_mut() {
            let theirs = challenge.user_id == Some(user)
                || challenge
                    .email
                    .as_str()
                    .eq_ignore_ascii_case(address.as_str());
            if theirs {
                challenge.consumed_at = challenge.consumed_at.or(Some(at));
            }
        }
    }

    fn user(&mut self, id: UserId) -> AuthResult<&mut User> {
        self.users.get_mut(&id).ok_or(AuthError::not_found("User"))
    }

    /// The stored lockout of `subject`, `None` when there is none.
    fn lockout(&mut self, subject: &Subject) -> Option<&mut Lockout> {
        match subject {
            Subject::User(id) => self.users.get_mut(id).map(|user| &mut user.lockout),
            _ => self.names.get_mut(&subject.key()?),
        }
    }

    /// Deletes an account with everything that hangs on it; without the
    /// `accepted` ways to sign in only while it waits for approval.
    fn delete_user(&mut self, id: UserId, accepted: Option<&AcceptedWays>) -> AuthResult<bool> {
        let Some(user) = self.users.get(&id) else {
            return Ok(false);
        };
        match accepted {
            Some(accepted) => self.guard(user, None, accepted)?,
            None if !user.is_pending() => return Ok(false),
            None => (),
        }
        if self
            .groups
            .values()
            .any(|group| group.owner == Some(id) || group.members.contains_key(&id))
        {
            self.account_lost_groups(id);
        }
        self.users.remove(&id);
        for member in self
            .groups
            .values_mut()
            .flat_map(|group| group.members.values_mut())
        {
            member.invited_by = member.invited_by.filter(|&inviter| inviter != id);
        }
        self.sessions.retain(|_, session| session.user_id != id);
        self.access_tokens.retain(|_, token| token.user_id != id);
        self.identities.retain(|_, user| *user != id);
        self.delete_vault(id);
        self.retired.remove(&id);
        self.totp.remove(&id);
        self.codes.retain(|(user, _, _)| *user != id);
        self.mfa_challenges
            .retain(|_, challenge| challenge.user_id != id);
        self.mfa_failures.remove(&id);
        self.passkeys.retain(|key| key.user_id != id);
        self.ceremonies.retain(|(user, _), _| *user != id);
        self.records.remove(&id);
        self.devices.retain(|_, device| device.0 != id);
        self.opaque_states
            .retain(|_, opaque| opaque.user_id != Some(id));
        self.enrollments.remove(&id);
        self.signups.remove(&id);
        Ok(true)
    }

    /// The ways into the account.
    fn ways(&self, id: UserId) -> SignInWays {
        SignInWays {
            password: self
                .records
                .get(&id)
                .map(|record| (record.suite.clone(), record.server_key.clone())),
            email: self
                .users
                .get(&id)
                .is_some_and(|user| user.verified_email().is_some()),
            passkey: self
                .passkeys
                .iter()
                .any(|key| key.user_id == id && key.sign_in),
            links: self
                .identities
                .iter()
                .filter(|(_, user)| **user == id)
                .map(|(key, _)| (key.provider, key.tenant.clone()))
                .collect(),
        }
    }

    /// [`User::ensure_admin_remains`] for changing the account into `next`.
    fn guard(&self, user: &User, next: Option<&User>, accepted: &AcceptedWays) -> AuthResult<()> {
        let others: Vec<SignInWays> = self
            .users
            .values()
            .filter(|other| other.id != user.id && other.is_active_administrator())
            .map(|other| self.ways(other.id))
            .collect();
        user.ensure_admin_remains(next, &self.ways(user.id), &others, accepted)
    }

    /// The account whose verified email is `email`.
    fn verified(&self, email: &Email) -> Option<&User> {
        self.users
            .values()
            .find(|user| user.verified_email() == Some(email))
    }

    fn administrators(&self) -> u64 {
        self.users
            .values()
            .filter(|user| user.is_active_administrator())
            .count() as u64
    }

    /// Adds an account without a credential, pending since its creation when `pending` is set.
    fn add(&mut self, user: NewUser, role: Role, pending: bool) -> AuthResult<User> {
        let canonical = user.username.canonical();
        if self
            .users
            .values()
            .any(|existing| existing.username.canonical() == canonical)
        {
            return Err(AuthError::UsernameTaken);
        }
        let user = User {
            id: user.id,
            username: user.username,
            display_name: user.display_name,
            role,
            disabled_at: None,
            created_at: user.created_at,
            updated_at: user.created_at,
            lockout: Lockout::default(),
            pending_since: pending.then_some(user.created_at),
            email: None,
            email_verified_at: None,
            access_ended_at: None,
        };
        self.users.insert(user.id, user.clone());
        Ok(user)
    }
}

/// Implements `UserRepository` and `SessionRepository` over one shared state, the way the
/// Postgres adapter shares one database. One mutex serializes every call, which stands in for
/// the advisory lock and transactions.
#[derive(Debug)]
pub struct MemoryStore {
    state: Mutex<State>,
    failing: AtomicBool,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                history: UserId::generate().as_uuid(),
                ..State::default()
            }),
            failing: AtomicBool::default(),
        }
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Another session's rekey, saved right after the next read of the record's identifier or of
    /// whether a session is outdated.
    pub fn rekey_after_read(&self, caller: Caller, from: &str, proved: &[u8], record: NewRecord) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.planned_rekey = Some((caller, from.to_owned(), proved.to_vec(), record));
    }

    /// Stores `vault` after the next approval check of a transfer, as a change between that
    /// check and the approval would.
    #[cfg(test)]
    pub(crate) fn replace_vault_after_approval_check(&self, vault: Vault) {
        self.state().next_vault = Some(vault);
    }

    /// While on, every call fails with an internal error, as if the database were down.
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// Every stored session, for assertions.
    pub fn all_sessions(&self) -> Vec<Session> {
        self.state().sessions.values().cloned().collect()
    }

    /// Marks the account's email as unverified, for tests of what an unverified address may
    /// not do.
    pub fn unverify(&self, user: UserId) {
        if let Some(user) = self.state().users.get_mut(&user) {
            user.email_verified_at = None;
        }
    }

    /// Every stored email challenge, for assertions.
    pub fn all_challenges(&self) -> Vec<Challenge> {
        self.state().challenges.values().cloned().collect()
    }

    /// Every stored second-step challenge, for assertions.
    pub fn all_mfa_challenges(&self) -> Vec<MfaChallenge> {
        self.state().mfa_challenges.values().cloned().collect()
    }

    /// Every stored security key, for assertions.
    pub fn all_passkeys(&self) -> Vec<Passkey> {
        self.state().passkeys.clone()
    }

    /// How many device tokens were looked up, for assertions.
    pub fn device_lookups(&self) -> usize {
        self.state().device_lookups
    }

    /// How many failure states are kept apart from accounts (unknown usernames and devices).
    pub fn name_failures(&self) -> usize {
        self.state().names.len()
    }

    /// The account's second-step failures and lock (the default when none was counted), for
    /// assertions.
    pub fn mfa_failures(&self, user: UserId) -> Lockout {
        self.state()
            .mfa_failures
            .get(&user)
            .copied()
            .unwrap_or_default()
    }

    /// Every open or expired security key ceremony, for assertions.
    pub fn all_ceremonies(&self) -> Vec<Ceremony> {
        self.state().ceremonies.values().cloned().collect()
    }

    /// Every stored OPAQUE state, for tests.
    pub fn all_opaque_states(&self) -> Vec<OpaqueState> {
        self.state().opaque_states.values().cloned().collect()
    }

    /// Every pending OPAQUE enrollment, for tests.
    pub fn all_enrollments(&self) -> Vec<OpaqueEnrollment> {
        self.state().enrollments.values().cloned().collect()
    }

    /// Adds an account without a credential (as by an identity provider's sign-in), for tests.
    pub fn create(&self, user: NewUser) -> AuthResult<User> {
        let role = user.role;
        self.open()?.add(user, role, false)
    }

    /// The account's OPAQUE record, for tests.
    pub fn record(&self, user: UserId) -> Option<OpaqueRecord> {
        self.state().records.get(&user).cloned()
    }

    /// Every stored account, for assertions.
    pub fn all_users(&self) -> Vec<User> {
        self.state().users.values().cloned().collect()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Locks the state, or fails while `set_failing(true)` is on.
    fn open(&self) -> AuthResult<MutexGuard<'_, State>> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(AuthError::internal(
                "rsauth.memory.unavailable",
                "the store is set to fail",
            ));
        }
        Ok(self.state())
    }
}

#[async_trait]
impl UserRepository for MemoryStore {
    async fn get(&self, id: UserId) -> AuthResult<Option<User>> {
        Ok(self.open()?.users.get(&id).cloned())
    }

    async fn find_many(&self, ids: &[UserId]) -> AuthResult<Vec<User>> {
        let state = self.open()?;
        let mut users: Vec<User> = state
            .users
            .values()
            .filter(|user| ids.contains(&user.id))
            .cloned()
            .collect();
        users.sort_by_key(|user| user.id);
        Ok(users)
    }

    async fn find_by_username(&self, username: &Username) -> AuthResult<Option<User>> {
        let state = self.open()?;
        let found = state
            .users
            .values()
            .find(|user| user.username.canonical() == username.canonical());
        Ok(found.cloned())
    }

    async fn find_by_email(&self, email: &Email) -> AuthResult<Option<User>> {
        Ok(self.open()?.verified(email).cloned())
    }

    async fn list(&self, page: Page) -> AuthResult<(Vec<User>, u64)> {
        let state = self.open()?;
        let mut users: Vec<User> = state.users.values().cloned().collect();
        users.sort_by_key(|user| (user.username.canonical(), user.id));
        let total = users.len() as u64;
        let items = users
            .into_iter()
            .skip(usize::try_from(page.offset()).unwrap_or(usize::MAX))
            .take(page.limit() as usize)
            .collect();
        Ok((items, total))
    }

    async fn update(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        patch: &UserPatch,
        at: Timestamp,
        accepted: &AcceptedWays,
    ) -> AuthResult<User> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = state.user(id)?.clone();
        let updated = user.patched(patch, at);
        state.guard(&user, Some(&updated), accepted)?;
        let address = user.email.filter(|_| patch.remove_email);
        *state.user(id)? = updated.clone();
        if let Some(address) = address {
            state.spend_mailed(id, &address, at);
        }
        if patch.end_access {
            state.end_access(id, None, at);
        }
        Ok(updated)
    }

    async fn delete(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        accepted: &AcceptedWays,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.admit(caller)?;
        state.delete_user(id, Some(accepted))
    }

    async fn reject(&self, caller: Option<&Caller>, id: UserId) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.admit(caller)?;
        state.delete_user(id, None)
    }

    async fn approve(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        at: Timestamp,
    ) -> AuthResult<Option<User>> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let Some(user) = state.users.get_mut(&id).filter(|user| user.is_pending()) else {
            return Ok(None);
        };
        user.pending_since = None;
        user.updated_at = at;
        let approved = user.clone();
        state.signups.remove(&id);
        Ok(Some(approved))
    }

    async fn claim(&self, user: UserId, at: Timestamp) -> AuthResult<User> {
        let mut state = self.open()?;
        check_setup_open(state.administrators())?;
        let stored = state.user(user)?;
        stored.role = Role::Administrator;
        stored.pending_since = None;
        stored.updated_at = at;
        let claimed = stored.clone();
        state.signups.remove(&user);
        Ok(claimed)
    }

    async fn administrators(&self) -> AuthResult<u64> {
        Ok(self.open()?.administrators())
    }

    /// Also deletes the account's OPAQUE record and pending enrollment, as the Postgres adapter
    /// does in the same transaction.
    async fn reserve(
        &self,
        subject: &Subject,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        let mut state = self.open()?;
        let lockout = match subject {
            Subject::User(id) => &mut state.user(*id)?.lockout,
            _ => state
                .names
                .entry(subject.key().unwrap_or_default())
                .or_default(),
        };
        let reservation = lockout.forget(at).reserve(at, since, threshold);
        if let Reservation::Granted(next) = reservation {
            *lockout = next;
        }
        Ok(reservation)
    }

    async fn lock(&self, subject: &Subject, seen: Lockout, until: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        let Some(lockout) = state.lockout(subject).filter(|stored| stored.holds(&seen)) else {
            return Ok(false);
        };
        *lockout = lockout.lock(until);
        Ok(true)
    }

    async fn clear(&self, subject: &Subject, at: Timestamp) -> AuthResult<Option<Lockout>> {
        let mut state = self.open()?;
        if let Subject::User(id) = subject {
            state.user(*id)?;
        }
        let Some(lockout) = state.lockout(subject) else {
            return Ok(None);
        };
        if lockout.locked(at).is_some() {
            return Ok(Some(*lockout));
        }
        *lockout = Lockout::default();
        if let Some(key) = subject.key() {
            state.names.remove(&key);
        }
        Ok(None)
    }

    async fn forgive(&self, user: UserId) -> AuthResult<()> {
        self.open()?.user(user)?.lockout.streak = 0;
        Ok(())
    }

    async fn unlock(&self, caller: Option<&Caller>, user: UserId) -> AuthResult<()> {
        let mut state = self.open()?;
        state.admit(caller)?;
        state.user(user)?.lockout = Lockout::default();
        let devices: Vec<String> = state
            .devices
            .iter()
            .filter(|(_, device)| device.0 == user)
            .filter_map(|(hash, _)| Subject::Device(user, *hash).key())
            .collect();
        for key in devices {
            state.names.remove(&key);
        }
        Ok(())
    }

    async fn end_access(&self, user: UserId, at: Timestamp) -> AuthResult<()> {
        if let Some(user) = self.open()?.users.get_mut(&user) {
            user.access_ended_at = user.access_ended_at.max(Some(at));
        }
        Ok(())
    }

    async fn prune(&self, since: Timestamp, at: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.names.len();
        state
            .names
            .retain(|_, lockout| !lockout.is_stale(since, at));
        Ok((before - state.names.len()) as u64)
    }
}

fn to_record(user: UserId, record: NewRecord, created_at: Timestamp) -> OpaqueRecord {
    OpaqueRecord {
        user_id: user,
        suite: record.suite,
        server_key: record.server_key,
        identifier: record.identifier,
        record: record.record,
        created_at,
        changed_at: record.at,
    }
}

#[async_trait]
impl SignupRepository for MemoryStore {
    async fn save(&self, request: &SignupRequest) -> AuthResult<bool> {
        let mut state = self.open()?;
        if !state
            .users
            .get(&request.user_id)
            .is_some_and(User::is_pending)
        {
            return Ok(false);
        }
        state.signups.insert(request.user_id, request.clone());
        Ok(true)
    }

    async fn get(&self, user: UserId) -> AuthResult<Option<SignupRequest>> {
        Ok(self.open()?.signups.get(&user).cloned())
    }

    async fn find(
        &self,
        hash: &TokenHash,
        at: Timestamp,
    ) -> AuthResult<Option<(SignupRequest, Verdict)>> {
        let state = self.open()?;
        Ok(state
            .signups
            .values()
            .filter(|request| request.expires_at > at)
            .find_map(|request| {
                if request.approve_hash == *hash {
                    Some((request.clone(), Verdict::Approve))
                } else if request.reject_hash == *hash {
                    Some((request.clone(), Verdict::Reject))
                } else {
                    None
                }
            }))
    }

    async fn administrators(&self) -> AuthResult<Vec<Email>> {
        let state = self.open()?;
        let mut emails: Vec<Email> = state
            .users
            .values()
            .filter(|user| user.is_active_administrator())
            .filter_map(|user| user.verified_email().cloned())
            .collect();
        emails.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(emails)
    }
}

#[async_trait]
impl OpaqueRepository for MemoryStore {
    async fn device(&self, hash: &TokenHash) -> AuthResult<Option<(UserId, Vec<u8>)>> {
        let mut state = self.open()?;
        state.device_lookups += 1;
        Ok(state
            .devices
            .get(hash)
            .map(|(user, identifier, _)| (*user, identifier.clone())))
    }

    async fn remember(
        &self,
        user: UserId,
        hash: &TokenHash,
        identifier: &[u8],
        at: Timestamp,
    ) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(user)?;
        let device = state.devices.entry(*hash);
        device.or_insert_with(|| (user, identifier.to_vec(), at)).2 = at;
        let mut used: Vec<(Timestamp, TokenHash)> = state
            .devices
            .iter()
            .filter(|(_, device)| device.0 == user)
            .map(|(hash, device)| (device.2, *hash))
            .collect();
        used.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        for (_, old) in used.into_iter().skip(MAX_DEVICES as usize) {
            state.devices.remove(&old);
        }
        Ok(())
    }

    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        let state = self.open()?;
        let canonical = username.canonical();
        Ok(state
            .users
            .values()
            .find(|user| user.username.canonical() == canonical)
            .map(|user| (user.clone(), state.records.get(&user.id).cloned())))
    }

    async fn identifier(
        &self,
        user: UserId,
        suite: &str,
        keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>> {
        let mut state = self.open()?;
        let identifier = state
            .records
            .get(&user)
            .filter(|record| record.suite == suite && keys.contains(&record.server_key))
            .map(|record| record.identifier.clone());
        state.run_planned_rekey()?;
        Ok(identifier)
    }

    async fn count(&self, suite: &str, server_key: &str) -> AuthResult<u64> {
        let count = self
            .open()?
            .records
            .values()
            .filter(|record| record.suite == suite && record.server_key == server_key)
            .count();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    async fn rekey(
        &self,
        caller: &Caller,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool> {
        self.open()?.rekey(caller, from, proved, record)
    }

    async fn outdated(&self, session: SessionId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let outdated = !state.sessions.contains_key(&session) || state.outdated.contains(&session);
        state.run_planned_rekey()?;
        Ok(outdated)
    }

    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User> {
        let mut state = self.open()?;
        let admission = policy.decide(state.administrators())?;
        let user = state.add(user, admission.role, admission.pending)?;
        let at = record.at;
        state.store_password(to_record(user.id, record, at));
        Ok(user)
    }

    async fn save(
        &self,
        caller: &Caller,
        proved: &[u8],
        record: NewRecord,
        device: Option<&TokenHash>,
    ) -> AuthResult<Option<Ended>> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = caller.user_id;
        let Some(existing) = state
            .records
            .get(&user)
            .filter(|existing| existing.identifier == proved)
        else {
            return Ok(None);
        };
        let (created_at, at) = (existing.created_at, record.at);
        if let Some((owner, identifier, _)) = device.and_then(|hash| state.devices.get_mut(hash))
            && *owner == user
            && identifier == proved
        {
            identifier.clone_from(&record.identifier);
        }
        state.store_password(to_record(user, record, created_at));
        state.enrollments.remove(&user);
        if let Some(session) = caller.session_id {
            state.outdated.remove(&session);
        }
        Ok(Some(state.end_password(user, caller.session_id, at)))
    }

    async fn invite(
        &self,
        caller: &Caller,
        user: NewUser,
        enrollment: &OpaqueEnrollment,
    ) -> AuthResult<User> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let role = user.role;
        let user = state.add(user, role, false)?;
        state.enrollments.insert(user.id, enrollment.clone());
        Ok(user)
    }

    async fn reset(&self, caller: &Caller, enrollment: &OpaqueEnrollment) -> AuthResult<Ended> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = enrollment.user_id;
        state.user(user)?;
        state.preserve_mfa(user)?;
        state.records.remove(&user);
        state.enrollments.insert(user, enrollment.clone());
        Ok(state.end_password(user, None, enrollment.created_at))
    }

    async fn offer(&self, enrollment: &OpaqueEnrollment, email: &Email) -> AuthResult<Ended> {
        let mut state = self.open()?;
        if state.user(enrollment.user_id)?.verified_email() != Some(email) {
            return Err(AuthError::not_found("User"));
        }
        state.preserve_mfa(enrollment.user_id)?;
        state
            .enrollments
            .insert(enrollment.user_id, enrollment.clone());
        Ok(state.end_password(enrollment.user_id, None, enrollment.created_at))
    }

    async fn enrollment(
        &self,
        hash: &TokenHash,
        at: Timestamp,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        let state = self.open()?;
        Ok(state
            .enrollments
            .values()
            .find(|enrollment| enrollment.token_hash == *hash && enrollment.expires_at > at)
            .and_then(|enrollment| {
                let user = state.users.get(&enrollment.user_id)?;
                Some((user.clone(), enrollment.clone()))
            }))
    }

    async fn enroll(
        &self,
        user: UserId,
        hash: &TokenHash,
        record: NewRecord,
    ) -> AuthResult<Option<Ended>> {
        let mut state = self.open()?;
        let open = state.enrollments.get(&user).is_some_and(|enrollment| {
            enrollment.token_hash == *hash && enrollment.expires_at > record.at
        });
        if !open || !state.users.contains_key(&user) {
            return Ok(None);
        }
        state.preserve_mfa(user)?;
        state.enrollments.remove(&user);
        let at = record.at;
        let created_at = state
            .records
            .get(&user)
            .map_or(record.at, |existing| existing.created_at);
        state.store_password(to_record(user, record, created_at));
        Ok(Some(state.end_password(user, None, at)))
    }

    async fn start(&self, opaque: &OpaqueState) -> AuthResult<()> {
        let mut state = self.open()?;
        if let Some(user) = opaque.user_id {
            state.user(user)?;
        }
        state
            .opaque_states
            .insert(opaque.token_hash, opaque.clone());
        Ok(())
    }

    async fn take(
        &self,
        hash: &TokenHash,
        purpose: OpaquePurpose,
        at: Timestamp,
    ) -> AuthResult<Option<OpaqueState>> {
        let mut state = self.open()?;
        let open = state
            .opaque_states
            .get(hash)
            .is_some_and(|opaque| opaque.purpose == purpose && opaque.expires_at > at);
        Ok(if open {
            state.opaque_states.remove(hash)
        } else {
            None
        })
    }

    async fn purge(&self, before: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.opaque_states.len() + state.enrollments.len();
        state
            .opaque_states
            .retain(|_, opaque| opaque.expires_at >= before);
        state
            .enrollments
            .retain(|_, enrollment| enrollment.expires_at >= before);
        Ok((count - state.opaque_states.len() - state.enrollments.len()) as u64)
    }
}

#[async_trait]
impl AccessTokenRepository for MemoryStore {
    async fn insert(&self, caller: &Caller, token: &AccessToken, max: usize) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let held = state
            .access_tokens
            .values()
            .filter(|existing| {
                existing.user_id == token.user_id && existing.is_active(token.created_at)
            })
            .count();
        if held >= max {
            return Ok(false);
        }
        if state
            .access_tokens
            .values()
            .any(|existing| existing.token_hash == token.token_hash)
        {
            return Err(AuthError::internal(
                "rsauth.access-tokens.insert.failed",
                "duplicate token hash",
            ));
        }
        state.access_tokens.insert(token.id, token.clone());
        Ok(true)
    }

    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(AccessToken, User)>> {
        let state = self.open()?;
        Ok(state
            .access_tokens
            .values()
            .find(|token| token.token_hash == *hash)
            .and_then(|token| {
                state
                    .users
                    .get(&token.user_id)
                    .map(|user| (token.clone(), user.clone()))
            }))
    }

    async fn touch(&self, id: AccessTokenId, at: Timestamp) -> AuthResult<()> {
        if let Some(token) = self.open()?.access_tokens.get_mut(&id) {
            token.last_used_at = Some(at);
        }
        Ok(())
    }

    async fn list(&self, user: UserId) -> AuthResult<Vec<AccessToken>> {
        let state = self.open()?;
        Ok(state
            .access_tokens
            .values()
            .filter(|token| token.user_id == user)
            .cloned()
            .collect())
    }

    async fn delete(&self, user: UserId, id: AccessTokenId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let owned = state
            .access_tokens
            .get(&id)
            .is_some_and(|token| token.user_id == user);
        if owned {
            state.access_tokens.remove(&id);
        }
        Ok(owned)
    }

    async fn purge_expired(&self, before: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.access_tokens.len();
        state
            .access_tokens
            .retain(|_, token| token.expires_at > before);
        Ok((count - state.access_tokens.len()) as u64)
    }
}

#[async_trait]
impl SessionRepository for MemoryStore {
    async fn insert(&self, session: &Session) -> AuthResult<()> {
        let mut state = self.open()?;
        if state
            .sessions
            .values()
            .any(|existing| existing.token_hash == session.token_hash)
        {
            return Err(AuthError::internal(
                "rsauth.sessions.insert.failed",
                "duplicate token hash",
            ));
        }
        state.sessions.insert(session.id, session.clone());
        let mut others: Vec<_> = state
            .sessions
            .values()
            .filter(|other| other.user_id == session.user_id && other.id != session.id)
            .map(|other| (other.last_used_at, other.created_at, other.id))
            .collect();
        others.sort_unstable_by(|a, b| b.cmp(a));
        for (_, _, id) in others.into_iter().skip(MAX_SESSIONS as usize - 1) {
            state.sessions.remove(&id);
        }
        Ok(())
    }

    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        let state = self.open()?;
        Ok(state
            .sessions
            .values()
            .find(|session| session.token_hash == *hash)
            .and_then(|session| {
                state
                    .users
                    .get(&session.user_id)
                    .map(|user| (session.clone(), user.clone()))
            }))
    }

    async fn touch(
        &self,
        id: SessionId,
        last_used_at: Timestamp,
        expires_at: Timestamp,
    ) -> AuthResult<()> {
        let mut state = self.open()?;
        if let Some(session) = state.sessions.get_mut(&id) {
            session.last_used_at = last_used_at;
            session.expires_at = expires_at;
        }
        Ok(())
    }

    async fn list(&self, user: UserId) -> AuthResult<Vec<Session>> {
        let state = self.open()?;
        Ok(state
            .sessions
            .values()
            .filter(|session| session.user_id == user)
            .cloned()
            .collect())
    }

    async fn delete(&self, user: UserId, id: SessionId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let owned = state
            .sessions
            .get(&id)
            .is_some_and(|session| session.user_id == user);
        if owned {
            state.sessions.remove(&id);
        }
        Ok(owned)
    }

    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.sessions.len();
        state
            .sessions
            .retain(|id, session| session.user_id != user || Some(*id) == except);
        Ok((before - state.sessions.len()) as u64)
    }

    async fn purge_expired(&self, before: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.sessions.len();
        state
            .sessions
            .retain(|_, session| session.expires_at > before);
        Ok((count - state.sessions.len()) as u64)
    }

    async fn prove(&self, user: UserId, session: SessionId, at: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        let found = state
            .sessions
            .get(&session)
            .is_some_and(|stored| stored.user_id == user);
        if found {
            state.proofs.insert(session, at);
        }
        Ok(found)
    }

    async fn proven(&self, session: SessionId, since: Timestamp) -> AuthResult<bool> {
        let state = self.open()?;
        Ok(state.sessions.contains_key(&session)
            && state.proofs.get(&session).is_some_and(|at| *at >= since))
    }
}

#[async_trait]
impl IdentityRepository for MemoryStore {
    async fn find(&self, key: &IdentityKey) -> AuthResult<Option<User>> {
        let state = self.open()?;
        Ok(state
            .identities
            .get(key)
            .and_then(|id| state.users.get(id))
            .cloned())
    }

    async fn link(
        &self,
        key: &IdentityKey,
        user: NewUser,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        let mut state = self.open()?;
        if let Some(existing) = state.identities.get(key).and_then(|id| state.users.get(id)) {
            return Ok((existing.clone(), false));
        }
        let role = user.role;
        let user = state.add(user, role, pending)?;
        state.identities.insert(key.clone(), user.id);
        Ok((user, true))
    }
}

/// Whether `challenge` belongs to `key`.
fn key_matches(key: &ChallengeKey, challenge: &Challenge) -> bool {
    match key {
        ChallengeKey::SignIn(email) => {
            challenge.purpose == Purpose::SignIn && challenge.email == *email
        }
        ChallengeKey::Change(user) => {
            challenge.purpose == Purpose::Change && challenge.user_id == Some(*user)
        }
        ChallengeKey::Recover(email) => {
            challenge.purpose == Purpose::Recover && challenge.email == *email
        }
    }
}

#[async_trait]
impl EmailRepository for MemoryStore {
    async fn issue(&self, challenge: &Challenge, since: Timestamp, limit: u32) -> AuthResult<bool> {
        let mut state = self.open()?;
        let mailbox = challenge.email.mailbox();
        let recent = state
            .challenges
            .values()
            .filter(|stored| {
                stored.email.mailbox() == mailbox
                    && stored.device == challenge.device
                    && stored.created_at > since
            })
            .count();
        if recent >= limit as usize {
            return Ok(false);
        }
        if let (Purpose::Change, Some(user)) = (challenge.purpose, challenge.user_id) {
            let key = ChallengeKey::Change(user);
            let changes = || {
                state
                    .challenges
                    .values()
                    .filter(|stored| key_matches(&key, stored))
            };
            if changes().filter(|stored| stored.created_at > since).count() >= limit as usize {
                return Ok(false);
            }
            for stored in state.challenges.values_mut() {
                if stored.consumed_at.is_none() && key_matches(&key, stored) {
                    stored.consumed_at = Some(challenge.created_at);
                }
            }
        }
        state.challenges.insert(challenge.id, challenge.clone());
        Ok(true)
    }

    async fn redeem(
        &self,
        guess: &Guess,
        at: Timestamp,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        let mut state = self.open()?;
        let stored: Vec<Challenge> = state
            .challenges
            .values()
            .filter(|challenge| key_matches(&guess.key, challenge))
            .cloned()
            .collect();
        let attempt = guess.attempt(&stored, at, max_attempts);
        let (Attempt::Redeemed(id) | Attempt::Failed(id)) = attempt else {
            return Ok(None);
        };
        let Some(challenge) = state.challenges.get_mut(&id) else {
            return Ok(None);
        };
        if attempt == Attempt::Redeemed(id) {
            challenge.consumed_at = Some(at);
            return Ok(Some(challenge.clone()));
        }
        challenge.attempts += 1;
        Ok(None)
    }

    async fn redeem_link(
        &self,
        purpose: Purpose,
        token_hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<Option<Challenge>> {
        let mut state = self.open()?;
        let Some(challenge) = state.challenges.values_mut().find(|challenge| {
            challenge.purpose == purpose && token_hashes.contains(&challenge.token_hash)
        }) else {
            return Ok(None);
        };
        // Wrong codes do not close the link: its token is too long to guess.
        if challenge.consumed_at.is_some() || at >= challenge.expires_at {
            return Ok(None);
        }
        challenge.consumed_at = Some(at);
        Ok(Some(challenge.clone()))
    }

    async fn enroll(
        &self,
        user: NewUser,
        email: &Email,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        let mut state = self.open()?;
        if let Some(existing) = state.verified(email) {
            return Ok((existing.clone(), false));
        }
        let role = user.role;
        let created_at = user.created_at;
        let user = state.add(user, role, pending)?;
        let stored = state.user(user.id)?;
        stored.email = Some(email.clone());
        stored.email_verified_at = Some(created_at);
        Ok((stored.clone(), true))
    }

    async fn verify(
        &self,
        caller: &Caller,
        email: &Email,
        at: Timestamp,
    ) -> AuthResult<(User, Option<Email>)> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = caller.user_id;
        if state.verified(email).is_some_and(|other| other.id != user) {
            return Err(AuthError::EmailTaken);
        }
        let previous = state.user(user)?.verified_email().cloned();
        if let Some(old) = previous.as_ref().filter(|old| *old != email) {
            state.spend_mailed(user, old, at);
            state.end_access(user, caller.session_id, at);
        }
        let stored = state.user(user)?;
        stored.email = Some(email.clone());
        stored.email_verified_at = Some(at);
        stored.updated_at = at;
        Ok((stored.clone(), previous))
    }

    async fn remove(
        &self,
        caller: &Caller,
        at: Timestamp,
        accepted: &AcceptedWays,
    ) -> AuthResult<(User, Option<Email>)> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = state.user(caller.user_id)?;
        let removed = user.verified_email().cloned();
        if removed.is_some() {
            let ways = SignInWays {
                email: false,
                ..state.ways(caller.user_id)
            };
            ways.ensure_left(AuthMethod::Email, accepted)?;
        }
        let user = state.user(caller.user_id)?;
        let address = user.email.take();
        user.email_verified_at = None;
        user.updated_at = at;
        if let Some(address) = address {
            state.spend_mailed(caller.user_id, &address, at);
        }
        state.end_access(caller.user_id, caller.session_id, at);
        Ok((state.user(caller.user_id)?.clone(), removed))
    }

    async fn purge(&self, before: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.challenges.len();
        state
            .challenges
            .retain(|_, challenge| challenge.expires_at >= before);
        Ok((count - state.challenges.len()) as u64)
    }
}

#[async_trait]
impl ReplayRepository for MemoryStore {
    async fn take(&self, hash: &TokenHash, until: Timestamp, now: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.replays.get(hash) {
            Some(held) if *held > now => Ok(false),
            _ => {
                state.replays.insert(*hash, until);
                Ok(true)
            }
        }
    }

    async fn release(&self, hash: &TokenHash) -> AuthResult<()> {
        self.open()?.replays.remove(hash);
        Ok(())
    }

    async fn purge(&self, before: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.replays.len();
        state.replays.retain(|_, until| *until >= before);
        Ok((count - state.replays.len()) as u64)
    }
}

impl State {
    fn tick_sharing(&mut self) -> i64 {
        self.position += 1;
        self.position
    }

    fn affected_groups(&self, named: &BTreeSet<GroupId>) -> Vec<GroupId> {
        self.groups
            .iter()
            .filter_map(|(&id, row)| {
                (named.contains(&id)
                    || self
                        .ancestors(row.parent)
                        .any(|(parent, _)| named.contains(&parent)))
                .then_some(id)
            })
            .collect()
    }

    fn stamp_groups(&mut self, groups: &[GroupId], position: i64) {
        for id in groups {
            self.groups.get_mut(id).expect("group is locked").position = position;
        }
    }

    fn stamp_memberships(&mut self, user: UserId, position: i64) {
        let homes = self
            .groups
            .iter()
            .filter_map(|(&id, group)| group.members.contains_key(&user).then_some(id))
            .collect();
        let affected = self.affected_groups(&homes);
        self.stamp_groups(&affected, position);
    }

    fn account_lost_groups(&mut self, user: UserId) {
        let accounts_groups: BTreeSet<_> = self
            .groups
            .iter()
            .filter_map(|(&id, group)| {
                (group.owner == Some(user) || group.members.contains_key(&user)).then_some(id)
            })
            .collect();
        let affected = self.affected_groups(&accounts_groups);
        let position = self.tick_sharing();
        self.stamp_memberships(user, position);
        self.delete_unreachable(&affected, Some(user), position);
    }

    /// Deletes those of `ids` that nobody accepted or is invited to manage, and tells the invited.
    /// The places of `going` are about to disappear, so they do not count.
    fn delete_unreachable(&mut self, ids: &[GroupId], going: Option<UserId>, position: i64) {
        let has_people = |group: &StoredGroup| {
            group
                .members
                .iter()
                .any(|(&user, member)| going != Some(user) && (member.accepted || member.manager))
        };
        let empty: BTreeSet<_> = ids
            .iter()
            .copied()
            .filter(|id| {
                let group = &self.groups[id];
                group.epoch > 0
                    && !has_people(group)
                    && !self
                        .ancestors(group.parent)
                        .any(|(_, parent)| has_people(parent))
            })
            .collect();
        for &id in &empty {
            for &user in self.groups[&id].members.keys() {
                if going != Some(user) {
                    self.gone.insert((user, id), position);
                }
            }
        }
        self.remove_groups(&empty);
    }

    /// Takes `user` out of `left`, which lists groups with a place of theirs.
    fn depart(&mut self, user: UserId, left: &BTreeSet<GroupId>) {
        let affected = self.affected_groups(left);
        let seen: Vec<_> = affected
            .iter()
            .copied()
            .filter(|&id| self.access(id, user).is_some())
            .collect();
        let position = self.tick_sharing();
        for id in left {
            let stored = self.groups.get_mut(id).expect("group is locked");
            stored.members.remove(&user);
            stored.left.insert(user);
            stored.position = position;
        }
        self.stamp_groups(&affected, position);
        for id in seen {
            if self.access(id, user).is_none() {
                self.gone.insert((user, id), position);
            }
        }
        self.delete_unreachable(&affected, None, position);
    }

    fn remove_groups(&mut self, removed: &BTreeSet<GroupId>) {
        if removed.is_empty() {
            return;
        }
        self.groups.retain(|id, group| {
            if group.parent.is_some_and(|parent| removed.contains(&parent)) {
                group.parent = None;
            }
            !removed.contains(id)
        });
    }

    fn ancestors(&self, parent: Option<GroupId>) -> impl Iterator<Item = (GroupId, &StoredGroup)> {
        std::iter::successors(
            parent.and_then(|id| Some((id, self.groups.get(&id)?))),
            |(_, row)| {
                let id = row.parent?;
                Some((id, self.groups.get(&id)?))
            },
        )
        .take(2)
    }

    fn place(&self, id: GroupId, user: UserId) -> Option<Membership> {
        let group = self.groups.get(&id)?;
        let owner = group.owner == Some(user);
        let direct = group.members.get(&user);
        let parent = self
            .ancestors(group.parent)
            .any(|(_, row)| row.members.get(&user).is_some_and(|member| member.accepted));
        if !owner && direct.is_none() && !parent {
            return None;
        }
        let authority = self
            .ancestors(group.parent)
            .last()
            .map_or(group, |(_, root)| root);
        let manager = owner
            || authority
                .members
                .get(&user)
                .is_some_and(|member| member.manager && member.accepted);
        Some(Membership {
            group: id,
            kid: group.kid.clone(),
            epoch: group.epoch,
            through: group.parent.filter(|_| parent),
            manager,
            accepted: owner || parent || direct.is_some_and(|member| member.accepted),
        })
    }

    fn access(&self, id: GroupId, user: UserId) -> Option<(i64, GroupAccess)> {
        let group = self.groups.get(&id)?;
        if let Some(owner) = group.owner {
            return (owner == user).then_some((
                group.position,
                GroupAccess {
                    began: group.position,
                    through: false,
                    joined: None,
                    epoch: group.epoch,
                },
            ));
        }
        let own = group.members.get(&user);
        let mut placed = group.placed;
        let through: Vec<_> = self
            .ancestors(group.parent)
            .filter_map(|(_, ancestor)| {
                let began = ancestor
                    .members
                    .get(&user)
                    .filter(|member| member.accepted)
                    .map(|member| placed.max(member.position));
                placed = placed.max(ancestor.placed);
                began
            })
            .collect();
        let began = own
            .map(|member| member.position)
            .into_iter()
            .chain(through.iter().copied())
            .min()?;
        let latest = through
            .iter()
            .copied()
            .max()
            .map_or(group.position, |number| group.position.max(number));
        Some((
            latest,
            GroupAccess {
                began,
                through: !through.is_empty(),
                joined: own.map(|member| member.joined),
                epoch: group.epoch,
            },
        ))
    }

    fn sharing_page(&self, user: UserId, since: Since, limit: usize) -> Option<GroupPage> {
        let vault = self.vaults.get(&user)?;
        let key = self.sharing.get(&user)?;

        let cursor = since.cursor();
        let mut entries: Vec<_> = self
            .groups
            .keys()
            .filter_map(|&id| {
                let (latest, access) = self.access(id, user)?;
                ((latest, id.as_uuid()) > cursor).then_some((latest, id, Some(access)))
            })
            .collect();
        let visible: BTreeSet<_> = entries.iter().map(|&(_, id, _)| id).collect();
        entries.extend(self.gone.iter().filter_map(|(&(owner, id), &number)| {
            let lost = owner == user
                && number > since.since
                && (number, id.as_uuid()) > cursor
                && !visible.contains(&id);
            lost.then_some((number, id, None))
        }));
        entries.sort_unstable_by_key(|&(position, id, _)| (position, id));
        entries.truncate(limit.saturating_add(1));
        let mut page = GroupPage {
            position: self.position,
            history: self.history,
            kid: vault.kid.clone(),
            revision: key.revision,
            more: false,
            after_group: None,
            groups: Vec::new(),
            gone: Vec::new(),
        };
        let entries = entries.into_iter().map(|(position, id, access)| {
            let group = access.map(|access| {
                let known = since.seen.and_then(|seen| {
                    self.groups[&id]
                        .headers
                        .iter()
                        .rfind(|(_, position, _)| *position <= seen)
                        .map(|row| row.0)
                });
                let first = since.first_header(&access, known);
                self.group_item(
                    id,
                    user,
                    first,
                    since.past_after(access.began),
                    access.through,
                )
            });
            PageEntry {
                position,
                id,
                group,
            }
        });
        page.fill(entries, limit, false);
        Some(page)
    }

    fn group_item(
        &self,
        id: GroupId,
        user: UserId,
        first: i64,
        past_after: i64,
        through: bool,
    ) -> GroupItem {
        let group = &self.groups[&id];
        let own = group.own.as_ref().map(|sealed| OwnSlot {
            kid: group.kid.clone(),
            sealed: sealed.clone(),
            parent: group.parent,
        });
        let seat = group.members.get(&user);
        let (headers, members) = if own.is_some() {
            (Vec::new(), Vec::new())
        } else {
            let headers = group
                .headers
                .iter()
                .filter(|(epoch, ..)| *epoch >= first)
                .map(|(.., header)| header.clone())
                .collect();
            let members = group
                .members
                .iter()
                .filter_map(|(&account, member)| {
                    let key = self.sharing.get(&account)?;
                    Some(GroupPerson {
                        account,
                        accepted: member.accepted,
                        open: self
                            .vaults
                            .get(&account)
                            .is_some_and(Vault::server_can_open),
                        fingerprint: key.fingerprint.clone(),
                        signing: key.public_key.signing.clone(),
                        vouch: key.vouch.clone(),
                    })
                })
                .collect();
            (headers, members)
        };
        GroupItem {
            id,
            own,
            headers,
            grant: seat.map(|member| member.grant.clone()),
            slot: group.slot.clone().filter(|_| through),
            past: group
                .past
                .iter()
                .filter(|(number, _)| *number > past_after)
                .map(|(_, past)| past.clone())
                .collect(),
            accepted: seat.is_none_or(|member| member.accepted),
            members,
            rest: None,
        }
    }
}

#[async_trait]
impl SharingRepository for MemoryStore {
    async fn due(
        &self,
        since: i64,
        after: Option<UserId>,
        except: &[UserId],
    ) -> AuthResult<(i64, Vec<UserId>)> {
        #[derive(Deserialize)]
        struct Listed<'a> {
            account: &'a str,
            signing: Option<&'a str>,
            #[serde(default)]
            inherited: bool,
        }

        #[derive(Deserialize)]
        struct Header<'a> {
            #[serde(default, borrow)]
            members: Vec<Listed<'a>>,
        }

        const FAILED: &str = "rsauth.sharing.due.failed";
        let state = self.open()?;
        let mut roots = BTreeSet::new();
        for (&id, group) in state.groups.iter().filter(|(_, group)| {
            group.position > since
                || state
                    .ancestors(group.parent)
                    .any(|(_, parent)| parent.position > since)
        }) {
            let Some((_, _, signed)) = group.headers.last().filter(|row| row.0 == group.epoch)
            else {
                continue;
            };
            let header: Header<'_> = serde_json::from_str(&signed.header)
                .map_err(|error| AuthError::internal(FAILED, error))?;
            for entry in header.members.into_iter().filter(|entry| !entry.inherited) {
                let account = Uuid::parse_str(entry.account)
                    .map(UserId::from)
                    .map_err(|error| AuthError::internal(FAILED, error))?;
                let key_changed = state
                    .sharing
                    .get(&account)
                    .zip(entry.signing)
                    .is_some_and(|(key, signing)| key.public_key.signing.as_str() != signing);
                if !group.members.contains_key(&account) || key_changed {
                    roots.insert(
                        state
                            .ancestors(group.parent)
                            .last()
                            .map_or(id, |(root, _)| root),
                    );
                    break;
                }
            }
        }
        let managers: BTreeSet<_> = roots
            .into_iter()
            .filter_map(|id| {
                state
                    .groups
                    .get(&id)?
                    .members
                    .iter()
                    .filter_map(|(&user, member)| {
                        let account = state.users.get(&user)?;
                        let open = state.vaults.get(&user).is_some_and(Vault::server_can_open);
                        let eligible = member.manager && member.accepted && !account.is_pending();
                        (eligible && open && !except.contains(&user))
                            .then_some((account.is_disabled(), user))
                    })
                    .min()
                    .map(|(_, user)| user)
            })
            .collect();
        let managers = managers
            .into_iter()
            .filter(|manager| after.is_none_or(|after| *manager > after))
            .take(MANAGERS_PAGE as usize);
        Ok((state.position, managers.collect()))
    }

    async fn change_groups(&self, changes: &GroupChanges) -> AuthResult<Changed> {
        self.open()?.change_groups(changes)
    }

    async fn page(
        &self,
        user: UserId,
        since: Since,
        limit: usize,
    ) -> AuthResult<Option<GroupPage>> {
        if limit == 0 {
            return Err(AuthError::validation("limit", "Must be greater than zero."));
        }
        Ok(self.open()?.sharing_page(user, since, limit))
    }

    async fn find(&self, user: UserId) -> AuthResult<Option<SharingKey>> {
        Ok(self.open()?.sharing.get(&user).cloned())
    }

    async fn save(&self, key: &SharingKey) -> AuthResult<bool> {
        let mut state = self.open()?;
        let stored = state.sharing.get(&key.user_id);
        let kid = state.vaults.get(&key.user_id).map(|vault| &vault.kid);
        if stored.is_none_or(|stored| {
            stored.created_at != key.created_at || stored.revision + 1 != key.revision
        }) || kid != Some(&key.kid)
        {
            return Ok(false);
        }
        if stored.is_some_and(|stored| stored.public_key != key.public_key) {
            let position = state.tick_sharing();
            state.stamp_memberships(key.user_id, position);
        }
        state.sharing.insert(key.user_id, key.clone());
        Ok(true)
    }

    async fn public_keys(&self, users: &[UserId]) -> AuthResult<Vec<PersonKey>> {
        let state = self.open()?;
        let active = |user: &&UserId| state.users.get(user).is_some_and(User::is_active);
        let keys = users.iter().filter(active).filter_map(|user| {
            let key = state.sharing.get(user)?;
            Some(PersonKey {
                account: *user,
                public_key: key.public_key.clone(),
                vouch: key.vouch.clone(),
            })
        });
        Ok(keys.collect())
    }

    async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>> {
        Ok(self.open()?.place(group, user))
    }

    async fn view(
        &self,
        id: GroupId,
        user: UserId,
        from: Option<i64>,
        past: Option<i64>,
    ) -> AuthResult<Option<GroupItem>> {
        let state = self.open()?;
        let Some((_, access)) = state.access(id, user) else {
            return Ok(None);
        };
        let first = from.unwrap_or_else(|| {
            Since::first_view_header(access.joined, access.through, access.epoch)
        });
        Ok(Some(state.group_item(
            id,
            user,
            first,
            past.unwrap_or(i64::MIN),
            access.through,
        )))
    }

    async fn accept(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let Some(member) = state
            .groups
            .get(&group)
            .and_then(|row| row.members.get(&user))
        else {
            return Ok(false);
        };
        if !member.accepted {
            let position = state.tick_sharing();
            let stored = state.groups.get_mut(&group).expect("group is locked");
            let member = stored.members.get_mut(&user).expect("membership is locked");
            member.accepted = true;
            member.invited_by = None;
            member.position = position;
            stored.position = position;
            let affected = state.affected_groups(&BTreeSet::from([group]));
            state.stamp_groups(&affected, position);
            for id in affected {
                state.gone.remove(&(user, id));
            }
        }
        Ok(true)
    }

    async fn rejoin(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let stored = state.groups.get_mut(&group);
        Ok(stored.is_some_and(|stored| stored.left.remove(&user)))
    }

    async fn leave(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let Some(stored) = state.groups.get(&group) else {
            return Ok(false);
        };
        let Some(member) = stored.members.get(&user) else {
            return Ok(false);
        };
        Leaving {
            standalone: stored.parent.is_none(),
            manager: member.manager,
            accepted: member.accepted,
            successor: stored
                .members
                .iter()
                .any(|(id, other)| *id != user && other.manager && other.accepted),
        }
        .check()?;
        state.depart(user, &BTreeSet::from([group]));
        Ok(true)
    }

    async fn decline_all(&self, user: UserId) -> AuthResult<usize> {
        let mut state = self.open()?;
        let open: BTreeSet<_> = state
            .groups
            .iter()
            .filter_map(|(&id, group)| {
                group
                    .members
                    .get(&user)
                    .is_some_and(|member| !member.accepted)
                    .then_some(id)
            })
            .collect();
        if !open.is_empty() {
            state.depart(user, &open);
        }
        Ok(open.len())
    }

    async fn remove(&self, groups: &[GroupId]) -> AuthResult<usize> {
        let mut state = self.open()?;
        let named: BTreeSet<_> = groups.iter().copied().collect();
        if state.groups.iter().any(|(id, group)| {
            group.parent.is_some_and(|parent| named.contains(&parent)) && !named.contains(id)
        }) {
            return Err(AuthError::SharingConflict);
        }
        let affected: Vec<_> = named
            .into_iter()
            .filter_map(|id| state.groups.get(&id).map(|row| (id, row)))
            .collect();
        if affected.is_empty() {
            return Ok(0);
        }
        let gone: Vec<_> = affected
            .iter()
            .flat_map(|&(id, row)| {
                let through = state.ancestors(row.parent).map(|(_, parent)| parent);
                row.owner
                    .into_iter()
                    .chain(row.members.keys().copied())
                    .chain(through.into_iter().flat_map(|parent| {
                        parent
                            .members
                            .iter()
                            .filter(|(_, member)| member.accepted)
                            .map(|(&user, _)| user)
                    }))
                    .map(move |user| (user, id))
            })
            .collect();
        let ids: Vec<_> = affected.into_iter().map(|(id, _)| id).collect();
        let position = state.tick_sharing();
        for lost in gone {
            state.gone.insert(lost, position);
        }
        for id in &ids {
            state.groups.remove(id);
        }
        Ok(ids.len())
    }
}

#[async_trait]
impl VaultRepository for MemoryStore {
    async fn relay_transfer(
        &self,
        caller: VaultTransferSession<'_>,
        operation: VaultTransferOp<'_>,
    ) -> AuthResult<VaultTransferReply> {
        let mut state = self.open()?;
        let user = state
            .users
            .get(&caller.user)
            .ok_or(AuthError::Unauthorized)?;
        if user.is_disabled() {
            return Err(AuthError::Unauthorized);
        }
        if user.is_pending() {
            return Err(AuthError::AccountPending);
        }
        let vault = state
            .vaults
            .get(&caller.user)
            .ok_or(AuthError::VaultMissing)?;
        let vault = TransferVault {
            status: vault.status(),
            server: vault.server_can_open(),
        };
        vault.relayable()?;
        let held = |state: &State, required: &[SessionId]| -> Vec<HeldSession> {
            required
                .iter()
                .filter_map(|id| state.sessions.get(id))
                .filter(|session| session.user_id == caller.user)
                .map(|session| HeldSession {
                    id: session.id,
                    created_at: session.created_at,
                    expires_at: session.expires_at,
                    methods: Some(session.methods.clone()),
                    via_device: false,
                })
                .collect()
        };
        if let VaultTransferOp::Begin(offer) = operation {
            caller.check_offer(&vault, offer)?;
            let required = [caller.session];
            let now = caller.admit(&held(&state, &required), &required)?;
            let transfer = StoredTransfer::begin(offer, caller.session, now)?;
            if let Some(stored) = state
                .transfers
                .values()
                .find(|stored| stored.account == caller.user)
            {
                stored.check_replace(transfer.request_id, caller.session, &vault, now)?;
            }
            state
                .transfers
                .retain(|_, stored| stored.account != caller.user);
            if state.transfers.contains_key(&transfer.request_id) {
                return Err(AuthError::VaultConflict);
            }
            state.transfers.insert(transfer.request_id, transfer);
            return Ok(VaultTransferReply::Stored);
        }
        let id = match operation {
            VaultTransferOp::Offer(id)
            | VaultTransferOp::CheckApproval(id)
            | VaultTransferOp::Collect(id)
            | VaultTransferOp::Approve { request_id: id, .. } => id,
            VaultTransferOp::Begin(_) => return Err(StoredTransfer::missing()),
        };
        let mut transfer = state
            .transfers
            .get(&id)
            .filter(|stored| stored.account == caller.user && stored.origin == caller.origin)
            .cloned()
            .ok_or_else(StoredTransfer::missing)?;
        transfer.check(&vault)?;
        let required = transfer.sessions(caller.session);
        let now = caller.admit(&held(&state, &required), &required)?;
        let reply = transfer.advance(caller.session, now, &operation)?;
        state.transfers.insert(id, transfer);
        #[cfg(test)]
        if matches!(operation, VaultTransferOp::CheckApproval(_))
            && let Some(vault) = state.next_vault.take()
        {
            state.vaults.insert(vault.user_id, vault);
        }
        Ok(reply)
    }

    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>> {
        Ok(self.open()?.vaults.get(&user).cloned())
    }

    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>> {
        Ok(self.open()?.vaults.get(&user).map(Vault::status))
    }

    async fn insert(
        &self,
        vault: &Vault,
        sharing: &SharingKey,
        server_key: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.user(vault.user_id)?;
        if state.vaults.contains_key(&vault.user_id) {
            return Ok(false);
        }
        state.vaults.insert(vault.user_id, vault.clone());
        state.sharing.insert(vault.user_id, sharing.clone());
        if let Some(sealed) = server_key {
            state.server_keys.insert(vault.user_id, sealed.to_vec());
        }
        Ok(true)
    }

    async fn save(
        &self,
        vault: &Vault,
        epoch: i64,
        replaced: Option<Replaced<'_>>,
        server_key: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        if let Some(replaced) = replaced {
            let stored = state.sharing.get(&vault.user_id).map(|key| key.revision);
            if stored != Some(replaced.sharing.revision - 1) {
                return Ok(false);
            }
        }
        let different_key = replaced.as_ref().is_some_and(|replaced| {
            state
                .sharing
                .get(&vault.user_id)
                .is_some_and(|key| key.public_key != replaced.sharing.public_key)
        });
        let state = &mut *state;
        let Some(stored) = state
            .vaults
            .get_mut(&vault.user_id)
            .filter(|stored| stored.epoch == epoch && stored.created_at == vault.created_at)
        else {
            return Ok(false);
        };
        if let Some(replaced) = replaced {
            let slots: BTreeMap<_, _> = replaced.own.iter().map(|(id, slot)| (*id, slot)).collect();
            let mut count = 0;
            for (id, group) in state
                .groups
                .iter()
                .filter(|(_, group)| group.owner == Some(vault.user_id))
            {
                if slots
                    .get(id)
                    .is_none_or(|slot| slot.kid != group.kid || slot.parent != group.parent)
                {
                    return Err(AuthError::SharingConflict);
                }
                count += 1;
            }
            if count != replaced.own.len() {
                return Err(AuthError::SharingConflict);
            }
            for (id, slot) in slots {
                state
                    .groups
                    .get_mut(&id)
                    .expect("checked private group")
                    .own = Some(slot.sealed.clone());
            }
        }
        let different_server_slot = stored.server_can_open() != vault.server_can_open();
        *stored = vault.clone();
        stored.slots.sort_by_key(|slot| slot.id);
        if let Some(Replaced {
            retired, sharing, ..
        }) = replaced
        {
            let keys = state.retired.entry(retired.user_id).or_default();
            keys.push(retired.clone());
            state.sharing.insert(sharing.user_id, sharing.clone());
        }
        if let Some(sealed) = server_key {
            state.server_keys.insert(vault.user_id, sealed.to_vec());
        } else if !vault.server_can_open() {
            state.server_keys.remove(&vault.user_id);
        }
        if different_key || different_server_slot {
            let position = state.tick_sharing();
            state.stamp_memberships(vault.user_id, position);
        }
        Ok(true)
    }

    async fn delete(&self, retired: &RetiredKey, created_at: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        if state
            .vaults
            .get(&retired.user_id)
            .is_some_and(|stored| stored.epoch == retired.epoch && stored.created_at == created_at)
        {
            let user = retired.user_id;
            state.account_lost_groups(user);
            state.delete_vault(user);
            let keys = state.retired.entry(retired.user_id).or_default();
            keys.push(retired.clone());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn started_over(
        &self,
        since: Timestamp,
        after: Option<UserId>,
    ) -> AuthResult<Vec<StartedOver>> {
        let state = self.open()?;
        let ends = state.retired.values().flatten();
        let ends = ends.filter(|end| end.next.is_none() && end.retired_at >= since);
        let mut found: Vec<_> = ends
            .map(|end| StartedOver::new(end.user_id, end.retired_at))
            .collect();
        found.sort_by_key(|account| (account.at, account.user_id));
        found.retain(|account| {
            after.is_none_or(|after| (account.at, account.user_id) > (since, after))
        });
        found.truncate(STARTED_OVER_PAGE as usize);
        Ok(found)
    }

    async fn server_copy(&self, user: UserId) -> AuthResult<Option<ServerCopy>> {
        let state = self.open()?;
        let vault = state.vaults.get(&user).filter(|v| v.server_can_open());
        Ok(vault.map(|vault| {
            let sealed = state.server_keys.get(&user).cloned();
            ServerCopy::new(vault.kid.clone(), vault.verifier.clone(), sealed)
        }))
    }

    async fn restore_server_copy(
        &self,
        user: UserId,
        kid: &Kid,
        sealed: &[u8],
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        let vault = state.vaults.get(&user);
        let current = vault.is_some_and(|vault| vault.server_can_open() && vault.kid == *kid);
        if current {
            state.server_keys.insert(user, sealed.to_vec());
        }
        Ok(current)
    }

    async fn retired_after(&self, user: UserId, after: i64) -> AuthResult<Vec<RetiredKey>> {
        let mut keys = self.open()?.retired.get(&user).cloned().unwrap_or_default();
        keys.retain(|key| key.epoch > after);
        keys.sort_by_key(|key| key.epoch);
        keys.truncate(RETIRED_KEYS_PAGE as usize);
        Ok(keys)
    }

    async fn retired_summary(&self, user: UserId, kid: Option<&Kid>) -> AuthResult<RetiredSummary> {
        let state = self.open()?;
        let keys = state.retired.get(&user).into_iter().flatten();
        Ok(
            keys.fold(RetiredSummary::default(), |found, key| RetiredSummary {
                last_epoch: found.last_epoch.max(key.epoch),
                used: found.used || Some(&key.kid) == kid,
            }),
        )
    }

    async fn touch(&self, user: UserId, slot: SlotId, at: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        let found = state
            .vaults
            .get_mut(&user)
            .and_then(|vault| vault.slots.iter_mut().find(|stored| stored.id == slot));
        match found {
            Some(stored) => {
                stored.last_used_at = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl State {
    fn confirmed(&self, user: UserId) -> bool {
        self.totp
            .get(&user)
            .is_some_and(|factor| factor.confirmed_at.is_some())
    }

    fn passkeys(&self, user: UserId) -> usize {
        self.passkeys
            .iter()
            .filter(|key| key.user_id == user)
            .count()
    }

    /// Whether the account has an unused recovery code.
    fn coded(&self, user: UserId) -> bool {
        let mut codes = self.codes.iter();
        codes.any(|(owner, _, used)| *owner == user && used.is_none())
    }

    /// Whether the account has a primary factor (an authenticator or a security key).
    fn primary(&self, user: UserId) -> bool {
        self.confirmed(user) || self.passkeys(user) > 0
    }
}

#[async_trait]
// Named by path, so the tests' `store.reserve` keeps meaning the user lockout.
impl crate::ports::MfaRepository for MemoryStore {
    async fn factors(&self, user: UserId) -> AuthResult<Factors> {
        let state = self.open()?;
        let recovery_codes = state
            .codes
            .iter()
            .filter(|(owner, _, used)| *owner == user && used.is_none())
            .count();
        Ok(Factors {
            totp: state.confirmed(user),
            recovery_codes: u32::try_from(recovery_codes).unwrap_or(u32::MAX),
            passkeys: u32::try_from(state.passkeys(user)).unwrap_or(u32::MAX),
        })
    }

    async fn totp(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        Ok(self.open()?.totp.get(&user).cloned())
    }

    async fn begin(&self, caller: Option<&Caller>, factor: &TotpFactor) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.admit(caller)?;
        state.user(factor.user_id)?;
        if state.confirmed(factor.user_id) {
            return Ok(false);
        }
        state.totp.insert(factor.user_id, factor.clone());
        Ok(true)
    }

    async fn confirm(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
        at: Timestamp,
        enrolling: &Enrolling<'_>,
    ) -> AuthResult<Option<u64>> {
        let mut state = self.open()?;
        state.admit(enrolling.caller)?;
        let challenge = enrolling.challenge;
        let open = challenge.is_none_or(|hash| {
            state
                .mfa_challenges
                .get(hash)
                .is_some_and(|stored| stored.is_open(at))
        });
        // Through a challenge, a security key enrolled meanwhile wins.
        if !open || (challenge.is_some() && state.passkeys(seen.user_id) > 0) {
            return Ok(None);
        }
        let confirmed = match state.totp.get_mut(&seen.user_id) {
            Some(factor)
                if factor.confirmed_at.is_none()
                    && factor.secret == seen.secret
                    && factor.last_step < step =>
            {
                factor.last_step = step;
                factor.confirmed_at = Some(at);
                if let Some(secret) = secret {
                    factor.secret = secret.to_vec();
                }
                true
            }
            _ => false,
        };
        let keep = enrolling.caller.and_then(|caller| caller.session_id);
        Ok(confirmed.then(|| state.end_sessions(seen.user_id, keep, enrolling.tokens)))
    }

    async fn advance(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.totp.get_mut(&seen.user_id) {
            Some(factor)
                if factor.confirmed_at.is_some()
                    && factor.secret == seen.secret
                    && factor.last_step < step =>
            {
                factor.last_step = step;
                if let Some(secret) = secret {
                    factor.secret = secret.to_vec();
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn remove(
        &self,
        caller: &Caller,
        required: MustRemain,
        tokens: AccessTokenChoice,
    ) -> AuthResult<Removal> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = caller.user_id;
        if !state.totp.contains_key(&user) {
            return Ok(Removal::Missing);
        }
        let others = state.passkeys(user) > 0;
        let refused = match required {
            MustRemain::Nothing => false,
            MustRemain::SecurityKey => !others,
            MustRemain::OtherFactor => true,
            MustRemain::Answer => others && !state.coded(user),
        };
        if refused {
            return Ok(Removal::Last);
        }
        state.totp.remove(&user);
        if !others {
            state.codes.retain(|(owner, _, _)| *owner != user);
        }
        Ok(Removal::Removed {
            sessions: state.end_sessions(user, caller.session_id, tokens),
        })
    }

    async fn replace_codes(
        &self,
        caller: &Caller,
        hashes: &[TokenHash],
        _at: Timestamp,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = caller.user_id;
        if !state.primary(user) {
            return Ok(false);
        }
        state.codes.retain(|(owner, _, _)| *owner != user);
        state
            .codes
            .extend(hashes.iter().map(|hash| (user, *hash, None)));
        Ok(true)
    }

    async fn redeem_code(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: Timestamp,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        if !state.primary(user) {
            return Ok(false);
        }
        let found = state
            .codes
            .iter_mut()
            .find(|(owner, hash, used)| *owner == user && used.is_none() && hashes.contains(hash));
        match found {
            Some(code) => {
                code.2 = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn delete_codes(&self, user: UserId, keys: bool) -> AuthResult<Option<u64>> {
        let mut state = self.open()?;
        if !keys && state.passkeys(user) > 0 && !state.confirmed(user) {
            return Ok(None);
        }
        let before = state.codes.len();
        state.codes.retain(|(owner, _, _)| *owner != user);
        Ok(Some((before - state.codes.len()) as u64))
    }

    async fn issue(&self, challenge: &MfaChallenge) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(challenge.user_id)?;
        state
            .mfa_challenges
            .insert(challenge.token_hash, challenge.clone());
        Ok(())
    }

    async fn challenge(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<Option<MfaChallenge>> {
        Ok(self
            .open()?
            .mfa_challenges
            .get(hash)
            .filter(|challenge| challenge.is_open(at))
            .cloned())
    }

    async fn consume(&self, hash: &TokenHash, at: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.mfa_challenges.get(hash) {
            Some(challenge) if challenge.is_open(at) => {
                state.mfa_challenges.remove(hash);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn revoke_challenges(&self, user: UserId) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.mfa_challenges.len();
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.user_id != user);
        let revoked = (before - state.mfa_challenges.len()) as u64;
        state.ceremonies.retain(|(owner, _), _| *owner != user);
        Ok(revoked)
    }

    async fn reserve(
        &self,
        user: UserId,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        let mut state = self.open()?;
        let lockout = state.mfa_failures.entry(user).or_default();
        let reservation = lockout.reserve_factor(at, since, threshold);
        if let Reservation::Granted(next) = reservation {
            *lockout = next;
        }
        Ok(reservation)
    }

    async fn lock(&self, user: UserId, seen: Lockout, until: Timestamp) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.mfa_failures.get_mut(&user) {
            Some(lockout) if lockout.holds(&seen) => {
                *lockout = lockout.lock(until);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn clear(&self, user: UserId, at: Timestamp) -> AuthResult<Option<Lockout>> {
        let mut state = self.open()?;
        match state.mfa_failures.get(&user) {
            Some(lockout) if lockout.locked(at).is_some() => Ok(Some(*lockout)),
            _ => {
                state.mfa_failures.remove(&user);
                Ok(None)
            }
        }
    }

    async fn step_up(
        &self,
        user: UserId,
        session: SessionId,
        method: AuthMethod,
        at: Timestamp,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.sessions.get_mut(&session) {
            Some(stored) if stored.user_id == user => {
                stored.assurance = Assurance::Aal2;
                stored.stepped_up_at = Some(at);
                if !stored.methods.contains(&method) {
                    stored.methods.push(method);
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn purge(&self, expired: Timestamp, stale: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.mfa_challenges.len() + state.totp.len();
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.expires_at > expired);
        state
            .totp
            .retain(|_, factor| factor.confirmed_at.is_some() || factor.created_at > stale);
        let after = state.mfa_challenges.len() + state.totp.len();
        let ceremonies = state.ceremonies.len();
        state
            .ceremonies
            .retain(|_, ceremony| ceremony.expires_at > expired);
        Ok((before - after + ceremonies - state.ceremonies.len()) as u64)
    }

    async fn reset(&self, caller: &Caller, user: UserId, at: Timestamp) -> AuthResult<(u64, u64)> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let revoked = state.end_access(user, None, at);
        let totp = u64::from(state.totp.remove(&user).is_some());
        let before = state.passkeys.len();
        state.passkeys.retain(|key| key.user_id != user);
        let keys = (before - state.passkeys.len()) as u64;
        state.codes.retain(|(owner, _, _)| *owner != user);
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.user_id != user);
        state.ceremonies.retain(|(owner, _), _| *owner != user);
        state.mfa_failures.remove(&user);
        Ok((totp + keys, revoked))
    }
}

#[async_trait]
impl PasskeyRepository for MemoryStore {
    async fn list(&self, user: UserId) -> AuthResult<Vec<Passkey>> {
        Ok(self
            .open()?
            .passkeys
            .iter()
            .filter(|key| key.user_id == user)
            .cloned()
            .collect())
    }

    async fn add(&self, key: &Passkey, max: usize, enrolling: &Enrolling<'_>) -> AuthResult<Added> {
        let mut state = self.open()?;
        state.admit(enrolling.caller)?;
        state.user(key.user_id)?;
        if let Some(hash) = enrolling.challenge {
            let open = state.mfa_challenges.get(hash).is_some_and(|challenge| {
                challenge.user_id == key.user_id && challenge.is_open(key.created_at)
            });
            if !open {
                return Ok(Added::Spent);
            }
            if state.primary(key.user_id) {
                return Ok(Added::Enrolled);
            }
        }
        if state.passkeys(key.user_id) >= max {
            return Ok(Added::Full);
        }
        if state
            .passkeys
            .iter()
            .any(|stored| stored.credential_id == key.credential_id)
        {
            return Ok(Added::Taken);
        }
        state.passkeys.push(key.clone());
        let keep = enrolling.caller.and_then(|caller| caller.session_id);
        Ok(Added::Added {
            sessions: state.end_sessions(key.user_id, keep, enrolling.tokens),
        })
    }

    async fn rename(&self, user: UserId, id: PasskeyId, label: &str) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state
            .passkeys
            .iter_mut()
            .find(|key| key.user_id == user && key.id == id)
        {
            Some(key) => {
                label.clone_into(&mut key.label);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn remove(
        &self,
        caller: &Caller,
        id: PasskeyId,
        keep: bool,
        tokens: AccessTokenChoice,
        accepted: &AcceptedWays,
    ) -> AuthResult<Removal> {
        let mut state = self.open()?;
        state.admit(caller)?;
        let user = caller.user_id;
        let Some(key) = state
            .passkeys
            .iter()
            .find(|key| key.user_id == user && key.id == id)
        else {
            return Ok(Removal::Missing);
        };
        let sign_in = key.sign_in;
        let others = state.confirmed(user) || state.passkeys(user) > 1;
        if keep && !others {
            return Ok(Removal::Last);
        }
        if sign_in {
            let mut held = state.passkeys.iter();
            let ways = SignInWays {
                passkey: held.any(|key| key.user_id == user && key.sign_in && key.id != id),
                ..state.ways(user)
            };
            ways.ensure_left(AuthMethod::Passkey, accepted)?;
        }
        state
            .passkeys
            .retain(|key| !(key.user_id == user && key.id == id));
        if !others {
            state.codes.retain(|(owner, _, _)| *owner != user);
        }
        Ok(Removal::Removed {
            sessions: state.end_sessions(user, caller.session_id, tokens),
        })
    }

    async fn used(
        &self,
        seen: &Passkey,
        sign_count: u32,
        backup_state: bool,
        at: Timestamp,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state
            .passkeys
            .iter_mut()
            .find(|key| key.id == seen.id && key.sign_count == seen.sign_count)
        {
            Some(key) => {
                key.sign_count = sign_count;
                key.backup_state = backup_state;
                key.last_used_at = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn start(&self, ceremony: &Ceremony) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(ceremony.user_id)?;
        state
            .ceremonies
            .insert((ceremony.user_id, ceremony.purpose), ceremony.clone());
        Ok(())
    }

    async fn take(
        &self,
        user: UserId,
        purpose: CeremonyPurpose,
        binding: &[u8],
        at: Timestamp,
    ) -> AuthResult<Option<Ceremony>> {
        let mut state = self.open()?;
        let matches = state
            .ceremonies
            .get(&(user, purpose))
            .is_some_and(|ceremony| ceremony.binding == binding && ceremony.is_open(at));
        Ok(if matches {
            state.ceremonies.remove(&(user, purpose))
        } else {
            None
        })
    }

    async fn find(&self, credential_id: &[u8]) -> AuthResult<Option<Passkey>> {
        Ok(self
            .open()?
            .passkeys
            .iter()
            .find(|key| key.credential_id == credential_id)
            .cloned())
    }

    async fn issue(&self, challenge: &PasskeyChallenge) -> AuthResult<()> {
        self.open()?
            .passkey_challenges
            .insert(challenge.token_hash, challenge.clone());
        Ok(())
    }

    async fn redeem(
        &self,
        hash: &TokenHash,
        at: Timestamp,
    ) -> AuthResult<Option<PasskeyChallenge>> {
        let mut state = self.open()?;
        Ok(state
            .passkey_challenges
            .remove(hash)
            .filter(|challenge| challenge.is_open(at)))
    }

    async fn purge(&self, before: Timestamp) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.passkey_challenges.len();
        state
            .passkey_challenges
            .retain(|_, challenge| challenge.expires_at > before);
        Ok((count - state.passkey_challenges.len()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Signups;
    use crate::values::DisplayName;

    #[test]
    fn a_reachable_group_remains_when_its_parent_is_removed() {
        let parent = GroupId::from(Uuid::from_u128(1));
        let child = GroupId::from(Uuid::from_u128(2));
        let granted = UserId::generate();
        let make_group = |parent, members| StoredGroup {
            epoch: 1,
            kid: Kid::parse("AQEBAQEBAQEBAQEBAQEBAQ", "kid").expect("kid"),
            position: 1,
            placed: 1,
            parent,
            owner: None,
            own: None,
            slot: None,
            headers: Vec::new(),
            members,
            left: BTreeSet::new(),
            past: Vec::new(),
        };
        let member = StoredMember {
            manager: false,
            accepted: true,
            invited_by: None,
            joined: 1,
            grant: SealedGrant::parse(&crate::values::base64::encode(&[1; 1136]), "grant")
                .expect("grant"),
            position: 1,
        };
        let mut state = State::default();
        state
            .groups
            .insert(parent, make_group(None, BTreeMap::new()));
        state.groups.insert(
            child,
            make_group(Some(parent), BTreeMap::from([(granted, member)])),
        );
        state.delete_unreachable(&[parent, child], Some(UserId::generate()), 2);
        assert!(!state.groups.contains_key(&parent));
        let child = &state.groups[&child];
        assert_eq!(child.parent, None);
        assert!(child.members.contains_key(&granted));
    }

    fn new_user(username: &str) -> NewUser {
        NewUser {
            id: UserId::generate(),
            username: Username::new(username).expect("valid"),
            display_name: DisplayName::new(username).expect("valid"),
            role: Role::Manager,
            created_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn record() -> NewRecord {
        NewRecord {
            suite: "fake-v1".to_owned(),
            server_key: "key".to_owned(),
            identifier: b"identifier".to_vec(),
            record: b"record".to_vec(),
            at: Timestamp::UNIX_EPOCH,
        }
    }

    fn create(store: &MemoryStore, username: &str) -> AuthResult<User> {
        store.create(new_user(username))
    }

    /// What a service decides while it still sees zero users.
    const STALE_FIRST: RegisterPolicy = RegisterPolicy {
        registration: Signups::Off,
        setup_token_ok: true,
    };

    #[tokio::test]
    async fn decides_the_first_administrator_under_its_lock() {
        let store = MemoryStore::new();
        let first = store
            .sign_up(new_user("alice"), record(), STALE_FIRST)
            .await
            .expect("first");
        assert_eq!(first.role, Role::Administrator);
        // A second caller that also saw zero users, with the right setup token, is refused.
        let second = store
            .sign_up(new_user("bob"), record(), STALE_FIRST)
            .await
            .expect_err("closed");
        assert!(matches!(second, AuthError::RegistrationClosed));
        // With open registration it becomes a plain user, never a second administrator.
        let open = RegisterPolicy {
            registration: Signups::Open,
            ..STALE_FIRST
        };
        let third = store
            .sign_up(new_user("carol"), record(), open)
            .await
            .expect("open");
        assert_eq!(third.role, Role::User);
    }

    #[tokio::test]
    async fn compares_usernames_case_insensitively() {
        let store = MemoryStore::new();
        create(&store, "Alice").expect("created");
        let duplicate = create(&store, "aLiCe").expect_err("taken");
        assert!(matches!(duplicate, AuthError::UsernameTaken));
        let username = Username::new("ALICE").expect("valid");
        let (user, record) = OpaqueRepository::find(&store, &username)
            .await
            .expect("found")
            .expect("exists");
        assert_eq!(user.username.as_str(), "Alice");
        assert!(record.is_none(), "an invited account has no record yet");
    }

    #[tokio::test]
    async fn locks_once_for_concurrent_failures() {
        let store = MemoryStore::new();
        let user = create(&store, "alice").expect("created");
        let subject = Subject::User(user.id);
        let at = Timestamp::UNIX_EPOCH;
        let since = at - jiff::SignedDuration::from_mins(15);
        let Reservation::Granted(seen) = store.reserve(&subject, at, since, 1).await.expect("ok")
        else {
            panic!("the first check is granted");
        };
        // The window holds one running check: a second one is refused.
        assert!(matches!(
            store.reserve(&subject, at, since, 1).await.expect("ok"),
            Reservation::Refused(_)
        ));
        let until = at + jiff::SignedDuration::from_mins(15);
        assert!(store.lock(&subject, seen, until).await.expect("locked"));
        // A second failure that saw the same state does not lock again.
        assert!(!store.lock(&subject, seen, until).await.expect("not locked"));
        let stored = UserRepository::get(&store, user.id)
            .await
            .expect("read")
            .expect("exists");
        assert_eq!(stored.lockout.lockouts, 1);
        // A correct password cannot clear it while it lasts.
        let locked = store.clear(&subject, at).await.expect("ok");
        assert_eq!(locked.and_then(|lockout| lockout.locked(at)), Some(until));
    }

    #[tokio::test]
    async fn tracks_usernames_without_an_account_by_lowercase_name() {
        let store = MemoryStore::new();
        let at = Timestamp::UNIX_EPOCH;
        let since = at - jiff::SignedDuration::from_mins(15);
        let lower = Subject::Name(Username::new("ghost").expect("valid"));
        let upper = Subject::Name(Username::new("GHOST").expect("valid"));
        store.reserve(&lower, at, since, 5).await.expect("ok");
        let second = store.reserve(&upper, at, since, 5).await.expect("ok");
        assert!(matches!(
            second,
            Reservation::Granted(Lockout {
                failed_count: 2,
                ..
            })
        ));
        // Still inside the window: kept. Afterwards: pruned.
        assert_eq!(store.prune(since, at).await.expect("pruned"), 0);
        assert_eq!(
            store
                .prune(at + jiff::SignedDuration::from_secs(1), at)
                .await
                .expect("pruned"),
            1
        );
        let missing = store
            .reserve(&Subject::User(UserId::generate()), at, since, 5)
            .await
            .expect_err("missing");
        assert!(matches!(missing, AuthError::NotFound { .. }));
    }

    #[tokio::test]
    async fn fails_while_set_failing() {
        let store = MemoryStore::new();
        store.set_failing(true);
        let error = UserRepository::administrators(&store)
            .await
            .expect_err("failing");
        assert_eq!(error.code(), "INTERNAL_ERROR");
        store.set_failing(false);
        assert_eq!(
            UserRepository::administrators(&store).await.expect("works"),
            0
        );
    }
}
