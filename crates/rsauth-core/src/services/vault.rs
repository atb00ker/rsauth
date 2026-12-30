//! `VaultService`: the encryption vault that every account has (ADR-007, ADR-029). Clients make
//! the data key, wrap it under one key per slot, seal the header, and send only opaque values; this
//! service checks their shape, the slot rules, the epoch, and the proof of key possession, and
//! stores them.
//!
//! With a server slot, the server has the data key too: it stores a copy ([`VaultKeys`]), opens
//! the account for a job ([`VaultService::open_for`]), and gives the key to a new device of the
//! person ([`VaultService::open`]). Without one it can do neither, and nothing here changes that:
//! only a client that proves the data key adds the slot.
//!
//! Password slots (ADR-016) wrap the data key under a key derived from OPAQUE's export key. They
//! exist only while password sign-in is enabled too: only then does the service hold the OPAQUE
//! record storage, which it reads to bind each new password wrap to the account's current
//! record and to tell which password slots are stale.

mod inputs;
#[cfg(test)]
mod tests;
mod transfer;

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use crate::config::AuthConfig;
use crate::entities::{
    KeySlot, MAX_SLOTS, Principal, RetiredKey, SharingInput, SharingKey, StartedOver, Successor,
    Vault, VaultStatus, Vouching,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{
    Clock, Digest, OpaqueRepository, Ports, Replaced, SharingRepository, UserRepository,
    VaultPorts, VaultRepository,
};
use crate::services::opaque_setups::Setups;
use crate::services::shared::approved;
use crate::services::stepup::StepUp;
use crate::services::vault::inputs::Record;
pub use crate::services::vault::inputs::{
    KdfInput, NewVault, RekeyedSlot, Rotation, SlotInput, VaultChange,
};
use crate::values::{
    AuthMethod, Kid, Proof, RetiredWrap, Seal, SlotId, SlotKind, UserId, VaultScheme, Verifier,
    same,
};
use crate::vault_keys::{AccountKey, VaultKeys};

const SERVER_SLOT_STAYS: &str = "Only a new key takes the server's access away.";

/// The OPAQUE records password slots are bound to (ADR-016), and what a record this server's
/// sign-in accepts carries: the suite and the server key of `AUTH_OPAQUE_KEY`, or during a
/// rotation of `AUTH_OPAQUE_KEY_PREVIOUS` (ADR-017). A record of another suite or setup counts
/// as missing, as it does for sign-in.
struct Passwords {
    records: Arc<dyn OpaqueRepository>,
    suite: &'static str,
    keys: Vec<String>,
}

impl Passwords {
    /// Reads the OPAQUE ports and the setup only while password sign-in is enabled.
    fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Option<Self>> {
        if !config.enabled(AuthMethod::Password) {
            return Ok(None);
        }
        let (Some(records), Some(server)) = (ports.opaque_records.clone(), ports.opaque.as_ref())
        else {
            return Ok(None);
        };
        let Some(setups) = Setups::load(server.as_ref(), config)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            records,
            suite: setups.suite(),
            keys: setups.keys(),
        }))
    }

    /// The account's credential identifier, `None` without a usable record.
    async fn identifier(&self, user: UserId) -> AuthResult<Option<Vec<u8>>> {
        self.records.identifier(user, self.suite, &self.keys).await
    }
}

/// An opened server-readable account, scoped to one server job.
#[derive(Debug)]
pub struct JobVault {
    service: Arc<()>,
    user: UserId,
    key: AccountKey,
    status: VaultStatus,
    reason: &'static str,
}

impl JobVault {
    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn key(&self) -> &AccountKey {
        &self.key
    }

    pub(crate) fn status(&self) -> &VaultStatus {
        &self.status
    }

    /// The reason recorded in the job's audit events.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

/// The server side of the accounts' encryption vaults (ADR-007, ADR-029).
pub struct VaultService {
    job_scope: Arc<()>,
    users: Arc<dyn UserRepository>,
    vaults: Arc<dyn VaultRepository>,
    keys: VaultKeys,
    digest: Arc<dyn Digest>,
    sharing: Arc<dyn SharingRepository>,
    /// The OPAQUE records, only while password sign-in is enabled (password slots, ADR-016).
    passwords: Option<Passwords>,
    clock: Arc<dyn Clock>,
    /// How recent the sign-in of a caller who starts over must be.
    recent: SignedDuration,
    /// The step-up check of vault writes while `AUTH_MFA` is on.
    step: StepUp,
    transfer_origin: String,
    session_max: SignedDuration,
    transfer_methods: Vec<AuthMethod>,
    /// New accounts start with end-to-end encryption (`AUTH_END_TO_END_BY_DEFAULT`).
    end_to_end_by_default: bool,
}

name_only_debug!(VaultService);

impl VaultService {
    /// Takes [`Ports::opaque_records`] and [`Ports::opaque`] only while password sign-in is enabled.
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let VaultPorts {
            vaults,
            sharing,
            digest,
            keys,
        } = ports.vault.clone();
        Ok(Self {
            job_scope: Arc::new(()),
            users: ports.users.clone(),
            vaults,
            keys,
            digest,
            sharing,
            passwords: Passwords::new(ports, config)?,
            clock: ports.clock.clone(),
            recent: config.recent_sign_in(),
            step: StepUp::new(ports, config),
            transfer_origin: config.public_url().to_owned(),
            session_max: config.session_max(),
            transfer_methods: config.methods().to_vec(),
            end_to_end_by_default: config.end_to_end_by_default(),
        })
    }

    /// The user's current key id and epoch, `None` while the user has no vault. For
    /// application servers: check every record a client sends with [`crate::admit`].
    pub async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>> {
        self.vaults.status(user).await
    }

    /// The caller's vault, with each password slot marked stale when it no longer opens with
    /// the account's password ([`KeySlot::stale`]). `VaultMissing` when there is none.
    pub async fn get(&self, principal: &Principal) -> AuthResult<Vault> {
        principal.require_sign_in()?;
        approved(principal)?;
        let vault = self
            .vaults
            .find(principal.user_id)
            .await?
            .ok_or(AuthError::VaultMissing)?;
        self.mark(vault).await
    }

    /// The epoch a new vault of the caller starts at: one above the current vault's epoch, or
    /// above the last deleted vault's, so the epoch never goes back for the life of the
    /// account and clients keep their rollback check across a new vault.
    pub async fn next(&self, principal: &Principal) -> AuthResult<i64> {
        principal.require_sign_in()?;
        approved(principal)?;
        let current = self.vaults.status(principal.user_id).await?;
        let retired = self.vaults.retired_summary(principal.user_id, None).await?;
        next(
            current
                .map_or(0, |status| status.epoch)
                .max(retired.last_epoch),
        )
    }

    /// The keys the caller's vaults no longer use, oldest first (ADR-023): the proof that a
    /// holder of each key replaced it, the replaced keys wrapped under the ones after them, and
    /// where the person started over. At most
    /// [`RETIRED_KEYS_PAGE`](crate::RETIRED_KEYS_PAGE): after a full answer ask again with
    /// `after` its last epoch.
    pub async fn retired(
        &self,
        principal: &Principal,
        after: Option<i64>,
    ) -> AuthResult<Vec<RetiredKey>> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.vaults
            .retired_after(principal.user_id, after.unwrap_or(0))
            .await
    }

    /// Creates the caller's vault at `input.epoch` with their sharing key. A client does this at the
    /// first sign-in without a question, so the first vault needs no more than the sign-in. A
    /// later one replaces a vault the person deleted, and needs a recent sign-in (`ReauthRequired`).
    /// `VaultExists` when the caller has a vault; `VaultConflict` when the epoch is not above the
    /// last deleted vault's ([`VaultService::next`]); `Validation` for a bad value or slot set,
    /// when `input.server_key` does not hold this vault's key, or for a first vault with a server
    /// slot while new accounts start with end-to-end encryption (`AUTH_END_TO_END_BY_DEFAULT`).
    /// The setting covers only the first vault: after starting over, the person's client decides.
    pub async fn create(&self, principal: &Principal, input: NewVault) -> AuthResult<Vault> {
        principal.require_sign_in()?;
        approved(principal)?;
        let retired = self.vaults.retired_summary(principal.user_id, None).await?;
        let first = retired.last_epoch == 0;
        if first {
            self.step.assure(principal).await?;
        } else {
            self.fresh(principal)?;
            self.step.check(principal).await?;
        }
        let now = self.clock.now();
        let record = self.record(principal, &input.slots, &[]).await?;
        let mut vault = build(principal.user_id, &input, "", now, &record)?;
        if input.epoch < 1 {
            return Err(AuthError::validation("epoch", "Must be at least 1."));
        }
        if first && self.end_to_end_by_default && vault.server_can_open() {
            return Err(AuthError::validation(
                "slots",
                "New accounts on this server start with end-to-end encryption: leave out the server slot.",
            ));
        }
        let used = self
            .vaults
            .retired_summary(principal.user_id, Some(&vault.kid))
            .await?
            .used;
        unused(used, "kid")?;
        if input.epoch <= retired.last_epoch {
            return Err(AuthError::VaultConflict);
        }
        vault.epoch = input.epoch;
        let proof = Proof::parse(&input.sharing.proof, "sharing.proof")?;
        if !self.proves(&vault.verifier, &proof) {
            return Err(AuthError::ProofInvalid);
        }
        let sharing = sealed_under(
            &input.sharing,
            &vault,
            None,
            Vouching::Refused,
            self.digest.as_ref(),
            now,
        )?;
        let copy = self.copy(&vault, input.server_key.as_deref(), true)?;
        if !self
            .vaults
            .insert(&vault, &sharing, copy.as_deref())
            .await?
        {
            return Err(AuthError::VaultExists);
        }
        tracing::info!(
            user_id = %principal.user_id,
            slots = vault.slots.len(),
            server = vault.server_can_open(),
            "rsauth.vault.created"
        );
        self.mark(vault).await
    }

    /// Refuses a caller who has not signed in within `AUTH_RECENT_SIGNIN_MINUTES`, also one whose
    /// sign-in time is unknown (a Microsoft token without the `auth_time` claim).
    fn fresh(&self, principal: &Principal) -> AuthResult<()> {
        if !principal.signed_in_within(self.recent, self.clock.now()) {
            tracing::info!(user_id = %principal.user_id, "rsauth.vault.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        Ok(())
    }

    /// The server's copy of `vault`'s key from what the client sent, `needed` exactly when `vault`
    /// has a server slot that the server has no copy for.
    fn copy(&self, vault: &Vault, sent: Option<&str>, needed: bool) -> AuthResult<Option<Vec<u8>>> {
        match (needed && vault.server_can_open(), sent) {
            (false, None) => Ok(None),
            (true, Some(sent)) => self
                .keys
                .deposit(vault.user_id, &vault.kid, &vault.verifier, sent)
                .map(Some),
            (true, None) => Err(AuthError::validation(
                "serverKey",
                "A server slot needs the key sealed to the server.",
            )),
            (false, Some(_)) => Err(AuthError::validation(
                "serverKey",
                "Send the key only with a new server slot.",
            )),
        }
    }

    /// Applies one atomic change of the caller's slots. `VaultMissing`; `ProofInvalid` without
    /// the data key's proof; `VaultConflict` when `epoch` is not the stored one; `NotFound`
    /// (`Slot`) for an id to replace or remove that does not exist; `LastSlot` when no slot
    /// would remain; `Validation` for bad values, a slot set over its limits, or a password slot
    /// that would be the only one. A password slot with a new wrap is bound to the account's
    /// current OPAQUE record; one that keeps its wrap keeps its binding. A session that signed in
    /// before another one moved that record to a new setup (ADR-017) makes no new wrap: it only
    /// knows the export key of the record before (`Validation`).
    ///
    /// A new server slot comes with `change.server_key` and lets the server open the account again.
    /// The slot is never replaced or removed here: the server had the key, so only
    /// [`VaultService::rotate`] takes the access away.
    pub async fn change(&self, principal: &Principal, change: VaultChange) -> AuthResult<Vault> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.step.check(principal).await?;
        let current = self
            .unlocked(principal, &change.proof, change.epoch)
            .await?;
        let now = self.clock.now();
        let seal = Seal::parse(&change.seal, "seal")?;
        let inputs: Vec<SlotInput> = change.add.iter().chain(&change.replace).cloned().collect();
        let record = self.record(principal, &inputs, &current.slots).await?;
        let slots = apply(&current.slots, &change, now, &record)?;
        let mut vault = current.clone();
        vault.epoch = next(current.epoch)?;
        vault.seal = seal;
        vault.slots = slots;
        vault.updated_at = now;
        let opened = !current.server_can_open();
        let copy = self.copy(&vault, change.server_key.as_deref(), opened)?;
        self.save(&vault, current.epoch, None, copy.as_deref())
            .await?;
        tracing::info!(
            user_id = %principal.user_id,
            added = change.add.len(),
            replaced = change.replace.len(),
            removed = change.remove.len(),
            server = vault.server_can_open(),
            "rsauth.vault.changed"
        );
        self.mark(vault).await
    }

    /// Replaces the data key: a new key id, verifier, and slot set, proven with the old key.
    /// Errors as for [`VaultService::change`]; a key id the account used before is `Validation`.
    ///
    /// While the server can open the account, every full sign-in gets the old key
    /// ([`VaultService::open`]), so its proof says nothing about the person: the rotation then needs
    /// a recent sign-in too (`ReauthRequired`). [`VaultService::change`] needs none, because the
    /// server slot stays and with it the person's way in.
    ///
    /// The old key joins [`VaultService::retired`].
    ///
    /// `rotation.vault.sharing` is the sharing key sealed under the new key, with the stored revision
    /// (`SharingConflict` otherwise), and both are stored in one step: nothing under the replaced
    /// key stays.
    ///
    /// A slot set without the server slot closes the account to the server, which deletes its copy.
    /// It had the sharing key too, so `rotation.vault.sharing` must then hold another one
    /// (`Validation`). A closed account stays closed: [`VaultService::change`] opens it.
    pub async fn rotate(&self, principal: &Principal, rotation: Rotation) -> AuthResult<Vault> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.step.check(principal).await?;
        let current = self
            .unlocked(principal, &rotation.proof, rotation.epoch)
            .await?;
        if current.server_can_open() {
            self.fresh(principal)?;
        }
        let now = self.clock.now();
        let record = self.record(principal, &rotation.vault.slots, &[]).await?;
        let built = build(principal.user_id, &rotation.vault, "vault.", now, &record)?;
        if built.kid == current.kid {
            return Err(AuthError::validation(
                "vault.kid",
                "A new key needs a new key id.",
            ));
        }
        let earlier = self
            .vaults
            .retired_summary(principal.user_id, Some(&built.kid))
            .await?;
        unused(earlier.used, "vault.kid")?;
        let next_key = Successor {
            kid: built.kid.clone(),
            seal: Seal::parse(&rotation.retired_seal, "retiredSeal")?,
            wrap: RetiredWrap::parse(&rotation.retired_wrap, "retiredWrap")?,
        };
        let retired = RetiredKey::new(&current, Some(next_key), now);
        let stored = self.sharing.find(principal.user_id).await?;
        let stored = stored.ok_or(AuthError::SharingConflict)?;
        let closed = current.server_can_open() && !built.server_can_open();
        let vouching = if closed {
            Vouching::Allowed
        } else {
            Vouching::Refused
        };
        let sharing = sealed_under(
            &rotation.vault.sharing,
            &built,
            Some(&stored),
            vouching,
            self.digest.as_ref(),
            now,
        )?;
        if built.server_can_open() && !current.server_can_open() {
            return Err(AuthError::validation(
                "vault.slots",
                "A new key does not open the account to the server.",
            ));
        }
        if closed
            && (sharing.public_key.encryption == stored.public_key.encryption
                || sharing.public_key.signing == stored.public_key.signing)
        {
            return Err(AuthError::validation(
                "sharing.publicKey",
                "The server had this sharing key. Make a new one.",
            ));
        }
        let copy = self.copy(&built, rotation.vault.server_key.as_deref(), true)?;
        let vault = built.stamped(next(current.epoch)?, current.created_at, now);
        let own = rotation.own_slots()?;
        let replaced = Replaced {
            retired: &retired,
            sharing: &sharing,
            own: &own,
        };
        self.save(&vault, current.epoch, Some(replaced), copy.as_deref())
            .await?;
        tracing::info!(user_id = %principal.user_id, closed, "rsauth.vault.rotated");
        self.mark(vault).await
    }

    /// Deletes everything that the caller's lost key protected, for a person who has no way left to
    /// unlock: the vault `kid`, the sharing key, the caller's place in every group, and the groups
    /// nobody else is in. Records of the application go with the vault when their table references
    /// it with `ON DELETE CASCADE`, or refuse with `VaultInUse`; for files, ask
    /// [`VaultService::started_over`]. The next vault starts above this one's epoch, and devices
    /// with the old key stop and say why.
    ///
    /// Needs a recent sign-in (`ReauthRequired`) and, while `AUTH_MFA` covers the caller, a step-up:
    /// no key proves the caller. `kid` is the key id that the person confirmed (`VaultConflict` when
    /// the vault has another one by now); `VaultMissing` without a vault.
    pub async fn start_over(&self, principal: &Principal, kid: &str) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.fresh(principal)?;
        self.step.check(principal).await?;
        let kid = Kid::parse(kid, "kid")?;
        let current = self.vaults.find(principal.user_id).await?;
        let current = current.ok_or(AuthError::VaultMissing)?;
        if current.kid != kid {
            return Err(AuthError::VaultConflict);
        }
        let retired = RetiredKey::new(&current, None, self.clock.now());
        if !self.vaults.delete(&retired, current.created_at).await? {
            return Err(AuthError::VaultConflict);
        }
        tracing::warn!(user_id = %principal.user_id, "rsauth.vault.started-over");
        Ok(())
    }

    /// The accounts that started over at `since` or later, oldest first, for an application that
    /// keeps content outside of tables that reference the vault, such as files. Delete what an
    /// account stored before `at`, and remember the last `at` for the next call. Ask from a minute
    /// before it: two people who start over at once are not stored in the order of their times.
    /// At most [`STARTED_OVER_PAGE`](crate::STARTED_OVER_PAGE): after a full answer ask again
    /// with the last one's `at` as `since` and its `user_id` as `after`.
    pub async fn started_over(
        &self,
        since: Timestamp,
        after: Option<UserId>,
    ) -> AuthResult<Vec<StartedOver>> {
        self.vaults.started_over(since, after).await
    }

    /// What a device seals the data key to when it gives the server a copy: an X-Wing public key,
    /// base64url. It changes with `AUTH_ENCRYPTION_KEY`, so read it for each use.
    pub fn server_key(&self) -> &str {
        self.keys.public()
    }

    /// Whether the server can open the account; `false` also when it has no vault, or the server
    /// lost its copy of the key.
    pub async fn server_can_open(&self, user: UserId) -> AuthResult<bool> {
        let copy = self.vaults.server_copy(user).await?;
        Ok(copy.is_some_and(|copy| self.keys.opens(user, &copy)))
    }

    /// Gives the caller's device the data key, sealed to `device_key`, which the device made for
    /// this one request. Only a full sign-in gets it: no personal access token (`Unauthorized`), no
    /// pending account (`AccountPending`), and nobody who still owes a second factor
    /// (`StepUpRequired`, `MfaEnrollmentRequired`).
    ///
    /// `VaultMissing` without a vault, `VaultClosed` when only the person's devices can open it,
    /// `ServerKeyLost` when the server lost its copy. Returns the key id and the sealed key.
    pub async fn open(&self, principal: &Principal, device_key: &str) -> AuthResult<(Kid, String)> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.step.assure(principal).await?;
        let key = self.unlock(principal.user_id).await?;
        let sealed = self.keys.hand_over(principal.user_id, &key, device_key)?;
        tracing::info!(user_id = %principal.user_id, "rsauth.vault.opened-for-device");
        Ok((key.kid().clone(), sealed))
    }

    /// Opens the account of `user` for one `job` of the application's server, such as search, an
    /// export, or a reminder, and logs `reason` (`rsauth.vault.opened-for-job`), a fixed text that
    /// says what the job is and nothing about the content. The job owns the key and must not keep
    /// it: the bytes are overwritten when it is dropped.
    ///
    /// Refuses a disabled (`Unauthorized`) or pending account (`AccountPending`), as
    /// [`VaultService::open_for_job`] does; other errors as for [`VaultService::open`]. An account
    /// that only its devices can open is a normal case for a job: leave it out.
    pub async fn open_for<T, E, F>(
        &self,
        user: UserId,
        reason: &'static str,
        job: impl FnOnce(AccountKey) -> F,
    ) -> Result<T, E>
    where
        E: From<AuthError>,
        F: Future<Output = Result<T, E>>,
    {
        self.active_job_account(user).await?;
        let key = self.unlock(user).await?;
        tracing::info!(user_id = %user, reason, "rsauth.vault.opened-for-job");
        job(key).await
    }

    /// Opens an active account for a job that may also share. The borrowed capability and
    /// its key are valid only inside the callback. Use a fixed reason without personal data.
    pub async fn open_for_job<T, E>(
        &self,
        user: UserId,
        reason: &'static str,
        job: impl AsyncFnOnce(&JobVault) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<AuthError>,
    {
        self.active_job_account(user).await?;
        let status = self.status(user).await?.ok_or(AuthError::VaultMissing)?;
        let key = self.unlock(user).await?;
        let access = JobVault {
            service: self.job_scope.clone(),
            user,
            key,
            status,
            reason,
        };
        self.check_job(&access, None).await?;
        tracing::info!(user_id = %user, reason, "rsauth.vault.opened-for-job");
        job(&access).await
    }

    async fn active_job_account(&self, user: UserId) -> AuthResult<()> {
        let user = self.users.get(user).await?.ok_or(AuthError::Unauthorized)?;
        if user.is_disabled() {
            return Err(AuthError::Unauthorized);
        }
        if user.is_pending() {
            return Err(AuthError::AccountPending);
        }
        Ok(())
    }

    pub(crate) fn check_job_scope(&self, job: &JobVault) -> AuthResult<()> {
        if !Arc::ptr_eq(&self.job_scope, &job.service) {
            return Err(AuthError::Unauthorized);
        }
        Ok(())
    }

    /// Returns the key and epoch a transactional storage adapter must recheck for this job.
    pub fn job_status<'a>(&self, job: &'a JobVault) -> AuthResult<&'a VaultStatus> {
        self.check_job_scope(job)?;
        if job.key.kid() != &job.status.kid {
            return Err(AuthError::VaultConflict);
        }
        Ok(job.status())
    }

    pub(crate) async fn check_job(&self, job: &JobVault, proof: Option<&str>) -> AuthResult<()> {
        let expected = self.job_status(job)?;
        self.active_job_account(job.user).await?;
        let vault = self
            .vaults
            .find(job.user)
            .await?
            .ok_or(AuthError::VaultMissing)?;
        if !vault.server_can_open() {
            return Err(AuthError::VaultClosed);
        }
        if vault.kid != expected.kid || vault.epoch != expected.epoch {
            return Err(AuthError::VaultConflict);
        }
        if let Some(proof) = proof {
            self.check_proof(&vault, &Proof::parse(proof, "proof")?)?;
        }
        Ok(())
    }

    async fn unlock(&self, user: UserId) -> AuthResult<AccountKey> {
        let Some(copy) = self.vaults.server_copy(user).await? else {
            return Err(match self.vaults.status(user).await? {
                Some(_) => AuthError::VaultClosed,
                None => AuthError::VaultMissing,
            });
        };
        self.keys.open(user, &copy)
    }

    /// Stores the server's copy of the data key again, sealed to [`VaultService::server_key`], when
    /// the server slot is stale. The header stays as it is, so no other device notices. Needs the
    /// proof of the data key; `VaultClosed` without a server slot, `Validation` when `sealed` does
    /// not hold the vault's key.
    pub async fn restore(
        &self,
        principal: &Principal,
        proof: &str,
        sealed: &str,
    ) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        let vault = self.proven(principal, proof).await?;
        if !vault.server_can_open() {
            return Err(AuthError::VaultClosed);
        }
        let user = principal.user_id;
        let copy = self
            .keys
            .deposit(user, &vault.kid, &vault.verifier, sealed)?;
        if !self
            .vaults
            .restore_server_copy(user, &vault.kid, &copy)
            .await?
        {
            return Err(AuthError::VaultConflict);
        }
        tracing::info!(user_id = %user, "rsauth.vault.server-key-restored");
        Ok(())
    }

    /// Records that the caller unlocked with slot `id` (its `last_used_at`). `NotFound`
    /// (`Slot`) when the caller has no such slot.
    pub async fn used(&self, principal: &Principal, id: &str) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        let id = SlotId::parse(id, "id")?;
        if self
            .vaults
            .touch(principal.user_id, id, self.clock.now())
            .await?
        {
            Ok(())
        } else {
            Err(AuthError::not_found("Slot"))
        }
    }

    /// What the password slots among `inputs`, which follow the slots `current`, are bound to.
    /// Reads the OPAQUE record only when one of them is a password slot and password sign-in is
    /// enabled. Refuses a new wrap from a session that no longer knows the record's export key.
    async fn record(
        &self,
        principal: &Principal,
        inputs: &[SlotInput],
        current: &[KeySlot],
    ) -> AuthResult<Record> {
        if !inputs.iter().any(SlotInput::is_password) {
            return Ok(Record::Off);
        }
        let Some(passwords) = &self.passwords else {
            return Ok(Record::Off);
        };
        // Read before the session's state: a rekey in between is refused below, and a later one
        // makes the slot stale.
        let identifier = passwords.identifier(principal.user_id).await?;
        let wraps = inputs
            .iter()
            .any(|input| input.is_password() && !current.iter().any(|slot| input.keeps_wrap(slot)));
        if wraps
            && let Some(session) = principal.session_id
            && passwords.records.outdated(session).await?
        {
            return Err(AuthError::validation(
                "slots",
                "Your password was set up again on another device. Sign in again to make a password slot.",
            ));
        }
        Ok(match identifier {
            Some(identifier) => Record::Bound(self.digest.sha256(&identifier)),
            None => Record::Missing,
        })
    }

    /// `vault` with [`KeySlot::stale`] worked out. A password slot is stale unless its wrap was made
    /// against the account's current OPAQUE record, and always while password sign-in is off; the
    /// server slot is stale when the server cannot open its copy. Reads the record and the copy
    /// only for a vault with such a slot.
    async fn mark(&self, mut vault: Vault) -> AuthResult<Vault> {
        let has = |kind| vault.slots.iter().any(|slot| slot.kind == kind);
        let lost = if has(SlotKind::Server) {
            let copy = self.vaults.server_copy(vault.user_id).await?;
            // Another key than the one read: the vault changed in between.
            let copy = copy.filter(|copy| copy.kid == vault.kid);
            copy.is_some_and(|copy| !self.keys.opens(vault.user_id, &copy))
        } else {
            false
        };
        let current = match &self.passwords {
            Some(passwords) if has(SlotKind::Password) => passwords
                .identifier(vault.user_id)
                .await?
                .map(|identifier| self.digest.sha256(&identifier).to_vec()),
            _ => None,
        };
        for slot in &mut vault.slots {
            slot.stale = match slot.kind {
                SlotKind::Password => current.is_none() || slot.password_record != current,
                SlotKind::Server => lost,
                _ => false,
            };
        }
        Ok(vault)
    }

    /// The caller's vault after checking the proof, then the epoch.
    async fn unlocked(&self, principal: &Principal, proof: &str, epoch: i64) -> AuthResult<Vault> {
        let vault = self.proven(principal, proof).await?;
        if vault.epoch != epoch {
            return Err(AuthError::VaultConflict);
        }
        Ok(vault)
    }

    /// The caller's vault after checking the proof.
    pub(crate) async fn proven(&self, principal: &Principal, proof: &str) -> AuthResult<Vault> {
        let proof = Proof::parse(proof, "proof")?;
        let vault = self
            .vaults
            .find(principal.user_id)
            .await?
            .ok_or(AuthError::VaultMissing)?;
        self.check_proof(&vault, &proof)?;
        Ok(vault)
    }

    fn check_proof(&self, vault: &Vault, proof: &Proof) -> AuthResult<()> {
        if !self.proves(&vault.verifier, proof) {
            tracing::warn!(user_id = %vault.user_id, "rsauth.vault.proof-invalid");
            return Err(AuthError::ProofInvalid);
        }
        Ok(())
    }

    /// Whether `SHA-256(proof)` is the verifier, compared in constant time.
    fn proves(&self, verifier: &Verifier, proof: &Proof) -> bool {
        let digest = self.digest.sha256(proof.bytes());
        same(&digest, &verifier.bytes())
    }

    async fn save(
        &self,
        vault: &Vault,
        epoch: i64,
        replaced: Option<Replaced<'_>>,
        copy: Option<&[u8]>,
    ) -> AuthResult<()> {
        if self.vaults.save(vault, epoch, replaced, copy).await? {
            Ok(())
        } else {
            Err(AuthError::VaultConflict)
        }
    }
}

fn next(epoch: i64) -> AuthResult<i64> {
    epoch
        .checked_add(1)
        .ok_or_else(|| AuthError::internal("rsauth.vault.epoch-overflow", "epoch overflow"))
}

/// The stored form of `input`, which has to follow `earlier` and be sealed under `vault`'s key.
fn sealed_under(
    input: &SharingInput,
    vault: &Vault,
    earlier: Option<&SharingKey>,
    vouching: Vouching,
    digest: &dyn Digest,
    now: Timestamp,
) -> AuthResult<SharingKey> {
    if Kid::parse(&input.kid, "sharing.kid")? != vault.kid {
        return Err(AuthError::validation(
            "sharing.kid",
            "Must be the vault's new key.",
        ));
    }
    if input.revision != earlier.map_or(0, |key| key.revision) {
        return Err(AuthError::SharingConflict);
    }
    input.stored(
        vault.user_id,
        vault.kid.clone(),
        earlier,
        vouching,
        |data| digest.sha256(data),
        now,
    )
}

/// Refuses a key id the account used before: its retired entry would speak for the new key.
fn unused(used: bool, field: &str) -> AuthResult<()> {
    if used {
        return Err(AuthError::validation(
            field,
            "This key id was used before. Make a new key.",
        ));
    }
    Ok(())
}

/// A new vault from client input; `prefix` goes before every field name (`vault.`). Password
/// slots are bound to `record`.
fn build(
    user: UserId,
    input: &NewVault,
    prefix: &str,
    at: Timestamp,
    record: &Record,
) -> AuthResult<Vault> {
    let scheme = VaultScheme::parse(&input.scheme, &format!("{prefix}scheme"))?;
    let kid = Kid::parse(&input.kid, &format!("{prefix}kid"))?;
    let verifier = Verifier::parse(&input.verifier, &format!("{prefix}verifier"))?;
    let seal = Seal::parse(&input.seal, &format!("{prefix}seal"))?;
    if input.slots.is_empty() {
        return Err(AuthError::validation(
            format!("{prefix}slots"),
            "A vault needs at least one slot.",
        ));
    }
    let slots = input
        .slots
        .iter()
        .enumerate()
        .map(|(index, slot)| slot.parse(&format!("{prefix}slots[{index}]"), at, record))
        .collect::<AuthResult<Vec<_>>>()?;
    check(&slots, &format!("{prefix}slots"))?;
    Ok(Vault::new(user, scheme, kid, verifier, seal, slots, at))
}

/// The slots after `change`: removals, then replacements (same id and kind; timestamps and
/// last use kept, and a password slot's binding while its wrap stays), then additions. New
/// password wraps are bound to `record`.
fn apply(
    current: &[KeySlot],
    change: &VaultChange,
    at: Timestamp,
    record: &Record,
) -> AuthResult<Vec<KeySlot>> {
    if change.add.is_empty() && change.replace.is_empty() && change.remove.is_empty() {
        return Err(AuthError::validation("change", "The change is empty."));
    }
    let mut named = BTreeSet::new();
    let mut slots = current.to_vec();
    for (index, id) in change.remove.iter().enumerate() {
        let field = format!("remove[{index}]");
        let id = SlotId::parse(id, &field)?;
        once(&mut named, id, &field)?;
        let position = slots
            .iter()
            .position(|slot| slot.id == id)
            .ok_or(AuthError::not_found("Slot"))?;
        if slots[position].kind == SlotKind::Server {
            return Err(AuthError::validation(field, SERVER_SLOT_STAYS));
        }
        slots.remove(position);
    }
    for (index, input) in change.replace.iter().enumerate() {
        let field = format!("replace[{index}]");
        let mut slot = input.parse(&field, at, record)?;
        once(&mut named, slot.id, &format!("{field}.id"))?;
        let stored = slots
            .iter_mut()
            .find(|stored| stored.id == slot.id)
            .ok_or(AuthError::not_found("Slot"))?;
        if stored.kind != slot.kind {
            return Err(AuthError::validation(
                format!("{field}.kind"),
                "A slot keeps its kind.",
            ));
        }
        if stored.kind == SlotKind::Server {
            return Err(AuthError::validation(field, SERVER_SLOT_STAYS));
        }
        // A relabel keeps the wrap, which was made against the password the slot is bound to.
        if slot.wrap == stored.wrap {
            slot.password_record.clone_from(&stored.password_record);
        }
        *stored = slot.stamped(stored.last_used_at, stored.created_at, at);
    }
    for (index, input) in change.add.iter().enumerate() {
        let field = format!("add[{index}]");
        let slot = input.parse(&field, at, record)?;
        once(&mut named, slot.id, &format!("{field}.id"))?;
        if slots.iter().any(|stored| stored.id == slot.id) {
            return Err(AuthError::validation(
                format!("{field}.id"),
                "A slot with this id already exists.",
            ));
        }
        slots.push(slot);
    }
    if slots.is_empty() {
        return Err(AuthError::LastSlot);
    }
    check(&slots, "slots")?;
    slots.sort_by_key(|slot| slot.id);
    Ok(slots)
}

/// Each slot id at most once per change.
fn once(named: &mut BTreeSet<SlotId>, id: SlotId, field: &str) -> AuthResult<()> {
    if named.insert(id) {
        Ok(())
    } else {
        Err(AuthError::validation(
            field,
            "Each slot may appear only once in a change.",
        ))
    }
}

/// The rules of a whole slot set: at most [`MAX_SLOTS`], each kind within its limit, unique ids,
/// one slot per security key credential, and never a password slot alone.
fn check(slots: &[KeySlot], field: &str) -> AuthResult<()> {
    if slots.len() > MAX_SLOTS {
        return Err(AuthError::validation(
            field,
            format!("A vault holds at most {MAX_SLOTS} slots."),
        ));
    }
    for kind in SlotKind::ALL {
        let count = slots.iter().filter(|slot| slot.kind == kind).count();
        if count > kind.max() {
            return Err(AuthError::validation(
                field,
                format!("A vault holds at most {} {kind} slots.", kind.max()),
            ));
        }
    }
    let ids: BTreeSet<_> = slots.iter().map(|slot| slot.id).collect();
    if ids.len() != slots.len() {
        return Err(AuthError::validation(field, "Slot ids must be unique."));
    }
    let credentials: Vec<_> = slots
        .iter()
        .filter_map(|slot| slot.credential_id.as_ref())
        .collect();
    let unique: BTreeSet<_> = credentials.iter().map(|id| id.as_str()).collect();
    if unique.len() != credentials.len() {
        return Err(AuthError::validation(
            field,
            "Each security key may have only one slot.",
        ));
    }
    // A password reset (an enrollment) makes the password slot stale for good, so a vault
    // holding nothing else would lose its data key with it (ADR-016).
    if slots.iter().all(|slot| slot.kind == SlotKind::Password) {
        return Err(AuthError::validation(
            field,
            "A password slot cannot be the only slot: add a recovery key or another slot.",
        ));
    }
    Ok(())
}
