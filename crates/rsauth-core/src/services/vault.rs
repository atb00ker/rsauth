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

#[cfg(test)]
mod tests;
mod transfer;

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use crate::config::AuthConfig;
use crate::entities::{
    KeySlot, MAX_PRIVATE_GROUPS, MAX_SLOTS, OwnSlot, Principal, RetiredKey, SharingKey,
    StartedOver, Successor, Vault, VaultStatus,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{
    Clock, Digest, OpaqueRepository, Ports, Replaced, SharingRepository, UserRepository,
    VaultRepository,
};
use crate::services::setups::Setups;
use crate::services::sharing::SharingInput;
use crate::services::stepup::StepUp;
use crate::values::{
    AuthMethod, CredentialId, GroupId, KdfParams, Kid, Label, PrfSalt, Proof, RetiredWrap, RpId,
    Salt, Scheme, Seal, SealedOwnSlot, SlotId, SlotKind, UserId, VaultScheme, Verifier, Wrap, same,
};
use crate::vault_keys::{AccountKey, VaultKeys};

const SERVER_SLOT_STAYS: &str = "Only a new key takes the server's access away.";

/// Argon2id parameters of a passphrase slot, as the client sends them.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KdfInput {
    pub alg: String,
    /// Memory in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    /// base64url.
    pub salt: String,
}

impl KdfInput {
    pub fn new(alg: impl Into<String>, m: u32, t: u32, p: u32, salt: impl Into<String>) -> Self {
        Self {
            alg: alg.into(),
            m,
            t,
            p,
            salt: salt.into(),
        }
    }
}

/// A slot as the client sends it. Binary values are base64url.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SlotInput {
    /// A UUID the client picks, lowercase and hyphenated.
    pub id: String,
    /// `passphrase`, `recovery_key`, `security_key`, `password`, or `server`.
    pub kind: String,
    pub scheme: String,
    pub label: String,
    /// `nonce.ciphertext`; empty for a server slot.
    pub wrap: String,
    /// Required for passphrase slots, refused for the others.
    pub kdf: Option<KdfInput>,
    /// Required for security key slots, refused for the others.
    pub prf_salt: Option<String>,
    /// Required for security key slots, refused for the others.
    pub credential_id: Option<String>,
    /// The relying party id of a security key slot's credential (ADR-012): required for security
    /// key slots, refused for the others.
    pub rp_id: Option<String>,
    /// The HKDF salt of a password slot (ADR-016); required for password slots, refused for the
    /// others.
    pub salt: Option<String>,
}

impl SlotInput {
    pub fn new(
        id: impl Into<String>,
        kind: impl Into<String>,
        scheme: impl Into<String>,
        label: impl Into<String>,
        wrap: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: kind.into(),
            scheme: scheme.into(),
            label: label.into(),
            wrap: wrap.into(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: None,
        }
    }

    /// A server slot (ADR-029): an id and nothing else.
    pub fn server(id: impl Into<String>) -> Self {
        Self::new(id, SlotKind::Server.as_str(), Scheme::RSAUTH_V1, "", "")
    }

    #[must_use]
    pub fn kdf(mut self, kdf: KdfInput) -> Self {
        self.kdf = Some(kdf);
        self
    }

    #[must_use]
    pub fn security_key(
        mut self,
        prf_salt: impl Into<String>,
        credential_id: impl Into<String>,
    ) -> Self {
        self.prf_salt = Some(prf_salt.into());
        self.credential_id = Some(credential_id.into());
        self
    }

    /// The relying party id of the security key's credential.
    #[must_use]
    pub fn rp_id(mut self, rp_id: impl Into<String>) -> Self {
        self.rp_id = Some(rp_id.into());
        self
    }

    /// The HKDF salt of a password slot.
    #[must_use]
    pub fn password(mut self, salt: impl Into<String>) -> Self {
        self.salt = Some(salt.into());
        self
    }

    /// Checks every field (`field` prefixes the names in errors, for example `slots[0]`) and
    /// the fields its kind requires and refuses. A password slot is bound to `record`.
    fn parse(&self, field: &str, at: Timestamp, record: &Record) -> AuthResult<KeySlot> {
        let name = |part: &str| format!("{field}.{part}");
        let kind = SlotKind::parse(&self.kind, &name("kind"))?;
        let server = kind == SlotKind::Server;
        if server && !(self.wrap.is_empty() && self.label.is_empty()) {
            return Err(AuthError::validation(
                name("kind"),
                "A server slot has only an id.",
            ));
        }
        let wrap = (!server)
            .then(|| Wrap::parse(&self.wrap, &name("wrap")))
            .transpose()?;
        let mut slot = KeySlot::new(
            SlotId::parse(&self.id, &name("id"))?,
            kind,
            Scheme::parse(&self.scheme, &name("scheme"))?,
            Label::parse(&self.label, &name("label"))?,
            wrap,
            at,
        );
        let needs_kdf = kind == SlotKind::Passphrase;
        let needs_key = kind == SlotKind::SecurityKey;
        match (&self.kdf, needs_kdf) {
            (Some(kdf), true) => {
                slot = slot.kdf(KdfParams::parse(
                    &kdf.alg,
                    kdf.m,
                    kdf.t,
                    kdf.p,
                    &kdf.salt,
                    &name("kdf"),
                )?);
            }
            (None, true) => {
                return Err(AuthError::validation(
                    name("kdf"),
                    "A passphrase slot needs KDF parameters.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("kdf"),
                    "Only passphrase slots have KDF parameters.",
                ));
            }
            (None, false) => {}
        }
        match (&self.prf_salt, &self.credential_id, needs_key) {
            (Some(salt), Some(credential), true) => {
                slot = slot.security_key(
                    PrfSalt::parse(salt, &name("prfSalt"))?,
                    CredentialId::parse(credential, &name("credentialId"))?,
                );
            }
            (None, _, true) => {
                return Err(AuthError::validation(
                    name("prfSalt"),
                    "A security key slot needs a PRF salt.",
                ));
            }
            (_, None, true) => {
                return Err(AuthError::validation(
                    name("credentialId"),
                    "A security key slot needs a credential id.",
                ));
            }
            (Some(_), _, false) => {
                return Err(AuthError::validation(
                    name("prfSalt"),
                    "Only security key slots have a PRF salt.",
                ));
            }
            (_, Some(_), false) => {
                return Err(AuthError::validation(
                    name("credentialId"),
                    "Only security key slots have a credential id.",
                ));
            }
            (None, None, false) => {}
        }
        match (&self.rp_id, needs_key) {
            (Some(rp_id), true) => slot = slot.rp_id(RpId::parse(rp_id, &name("rpId"))?),
            (None, true) => {
                return Err(AuthError::validation(
                    name("rpId"),
                    "A security key slot needs a relying party id.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("rpId"),
                    "Only security key slots have a relying party id.",
                ));
            }
            (None, false) => {}
        }
        match (&self.salt, kind == SlotKind::Password) {
            (Some(salt), true) => {
                let salt = Salt::parse(salt, &name("salt"))?;
                let bound = match record {
                    Record::Off => {
                        return Err(AuthError::validation(
                            name("kind"),
                            "Password slots need password sign-in.",
                        ));
                    }
                    Record::Missing => {
                        return Err(AuthError::validation(
                            name("kind"),
                            "The account has no password to make a password slot from.",
                        ));
                    }
                    Record::Bound(digest) => digest.to_vec(),
                };
                slot = slot.password(salt, bound);
            }
            (None, true) => {
                return Err(AuthError::validation(
                    name("salt"),
                    "A password slot needs a salt.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("salt"),
                    "Only password slots have a salt.",
                ));
            }
            (None, false) => {}
        }
        Ok(slot)
    }

    fn is_password(&self) -> bool {
        self.kind == SlotKind::Password.as_str()
    }
}

/// What a new password wrap is bound to.
#[derive(Clone, Debug)]
enum Record {
    /// Password sign-in is off: password slots are refused.
    Off,
    /// The account has no OPAQUE record.
    Missing,
    /// SHA-256 of the credential identifier of the account's OPAQUE record.
    Bound([u8; 32]),
}

/// A new vault: scheme, key id, verifier, the seal for its start epoch, at least one slot, and the
/// account's sharing key sealed under it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NewVault {
    /// The header's scheme (`rsauth/v1`, [`VaultScheme`]); unknown schemes are refused.
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<SlotInput>,
    /// The epoch the vault starts at, above the account's retired epoch
    /// ([`VaultService::next`]); 1 unless [`NewVault::epoch`] sets it.
    pub epoch: i64,
    pub sharing: SharingInput,
    /// The data key sealed to [`VaultService::server_key`]; set exactly when `slots` has a server
    /// slot.
    pub server_key: Option<String>,
}

impl NewVault {
    pub fn new(
        scheme: impl Into<String>,
        kid: impl Into<String>,
        verifier: impl Into<String>,
        seal: impl Into<String>,
        slots: Vec<SlotInput>,
        sharing: SharingInput,
    ) -> Self {
        Self {
            scheme: scheme.into(),
            kid: kid.into(),
            verifier: verifier.into(),
            seal: seal.into(),
            slots,
            epoch: 1,
            sharing,
            server_key: None,
        }
    }

    /// The data key sealed to the server, for the server slot.
    #[must_use]
    pub fn server_key(mut self, sealed: impl Into<String>) -> Self {
        self.server_key = Some(sealed.into());
        self
    }

    /// Starts the vault at `epoch` instead of 1.
    pub fn epoch(mut self, epoch: i64) -> Self {
        self.epoch = epoch;
        self
    }
}

/// One atomic change of a vault's slots: remove, then replace, then add. `epoch` is the epoch
/// the client read, `seal` covers the result at `epoch + 1`. `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct VaultChange {
    pub epoch: i64,
    pub proof: String,
    pub seal: String,
    pub add: Vec<SlotInput>,
    /// Slots that exist, with new wraps or labels; the kind stays.
    pub replace: Vec<SlotInput>,
    /// Ids of slots to remove.
    pub remove: Vec<String>,
    /// The data key sealed to [`VaultService::server_key`]; set exactly when `add` has a server
    /// slot.
    pub server_key: Option<String>,
}

impl VaultChange {
    pub fn new(epoch: i64, proof: impl Into<String>, seal: impl Into<String>) -> Self {
        Self {
            epoch,
            proof: proof.into(),
            seal: seal.into(),
            add: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
            server_key: None,
        }
    }

    /// The data key sealed to the server, for a new server slot.
    #[must_use]
    pub fn server_key(mut self, sealed: impl Into<String>) -> Self {
        self.server_key = Some(sealed.into());
        self
    }

    #[must_use]
    pub fn insert(mut self, slot: SlotInput) -> Self {
        self.add.push(slot);
        self
    }

    #[must_use]
    pub fn replace(mut self, slot: SlotInput) -> Self {
        self.replace.push(slot);
        self
    }

    #[must_use]
    pub fn remove(mut self, id: impl Into<String>) -> Self {
        self.remove.push(id.into());
        self
    }
}

/// A new data key: a new key id, verifier, full slot set, and the sharing key sealed under it, with
/// the old key's proof. The seal covers the new vault at `epoch + 1` (`vault.epoch` is not read).
/// `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Rotation {
    pub epoch: i64,
    pub proof: String,
    pub vault: NewVault,
    /// Made with the old key: retires it in favor of the new one (ADR-023).
    pub retired_seal: String,
    /// The old key wrapped under the new one.
    pub retired_wrap: String,
    /// Private group slots sealed under the new vault key. Each entry contains the group ID,
    /// the current key ID, the resealed slot, and the optional parent ID.
    pub own: Vec<(String, String, String, Option<String>)>,
}

impl Rotation {
    pub fn new(
        epoch: i64,
        proof: impl Into<String>,
        vault: NewVault,
        retired_seal: impl Into<String>,
        retired_wrap: impl Into<String>,
        own: Vec<(String, String, String, Option<String>)>,
    ) -> Self {
        Self {
            epoch,
            proof: proof.into(),
            vault,
            retired_seal: retired_seal.into(),
            retired_wrap: retired_wrap.into(),
            own,
        }
    }

    fn own_slots(&self) -> AuthResult<Vec<(GroupId, OwnSlot)>> {
        if self.own.len() > MAX_PRIVATE_GROUPS {
            return Err(AuthError::validation("own", "Too many private groups."));
        }
        let mut ids = BTreeSet::new();
        self.own
            .iter()
            .map(|(id, kid, sealed, parent)| {
                let id = GroupId::parse(id, "own.id")?;
                if !ids.insert(id) {
                    return Err(AuthError::validation("own", "A group was listed twice."));
                }
                Ok((
                    id,
                    OwnSlot {
                        kid: Kid::parse(kid, "own.kid")?,
                        sealed: SealedOwnSlot::parse(sealed, "own.sealed")?,
                        parent: parent
                            .as_deref()
                            .map(|id| GroupId::parse(id, "own.parent"))
                            .transpose()?,
                    },
                ))
            })
            .collect()
    }
}

impl std::fmt::Debug for VaultChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultChange")
            .field("epoch", &self.epoch)
            .field("proof", &"***")
            .field("seal", &self.seal)
            .field("add", &self.add)
            .field("replace", &self.replace)
            .field("remove", &self.remove)
            .finish()
    }
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Rotation")
            .field("epoch", &self.epoch)
            .field("proof", &"***")
            .field("vault", &self.vault)
            .field("retired_seal", &self.retired_seal)
            .field("retired_wrap", &self.retired_wrap)
            .finish()
    }
}

/// The OPAQUE records password slots are bound to (ADR-016), and what a record this server's
/// sign-in accepts carries: the suite and the server key of `AUTH_OPAQUE_SETUP`, or during a
/// rotation of `AUTH_OPAQUE_SETUP_PREVIOUS` (ADR-017). A record of another suite or setup counts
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
    /// Needs [`Ports::vaults`], [`Ports::digest`], [`Ports::sharing`], and [`Ports::vault_keys`];
    /// takes [`Ports::opaque_records`] and [`Ports::opaque`] only while password sign-in is enabled.
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let (Some(vaults), Some(digest), Some(sharing), Some(keys)) = (
            ports.vaults.clone(),
            ports.digest.clone(),
            ports.sharing.clone(),
            ports.vault_keys.clone(),
        ) else {
            return Err(AuthError::internal(
                "rsauth.vault.ports-missing",
                "accounts need Ports::vaults, Ports::digest, Ports::sharing, and Ports::vault_keys",
            ));
        };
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
        let retired = self.vaults.retired(principal.user_id).await?;
        next(current.map_or(0, |status| status.epoch).max(last(&retired)))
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
        let retired = self.vaults.retired(principal.user_id).await?;
        if retired.is_empty() {
            self.step.assure(principal).await?;
        } else {
            self.fresh(principal)?;
            self.step.check(principal).await?;
        }
        let now = self.clock.now();
        let record = self.record(principal.user_id, &input.slots).await?;
        let mut vault = build(principal.user_id, &input, "", now, &record)?;
        if input.epoch < 1 {
            return Err(AuthError::validation("epoch", "Must be at least 1."));
        }
        if retired.is_empty() && self.end_to_end_by_default && vault.server_can_open() {
            return Err(AuthError::validation(
                "slots",
                "New accounts on this server start with end-to-end encryption: leave out the server slot.",
            ));
        }
        unused(&vault.kid, &retired, "kid")?;
        if input.epoch <= last(&retired) {
            return Err(AuthError::VaultConflict);
        }
        vault.epoch = input.epoch;
        let proof = Proof::parse(&input.sharing.proof, "sharing.proof")?;
        if !self.proves(&vault.verifier, &proof) {
            return Err(AuthError::ProofInvalid);
        }
        let sharing = sealed_under(&input.sharing, &vault, 0, now, now)?;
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
    /// current OPAQUE record; one that keeps its wrap keeps its binding.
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
        let record = self.record(principal.user_id, &inputs).await?;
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
        let now = self.clock.now();
        let record = self
            .record(principal.user_id, &rotation.vault.slots)
            .await?;
        let built = build(principal.user_id, &rotation.vault, "vault.", now, &record)?;
        if built.kid == current.kid {
            return Err(AuthError::validation(
                "vault.kid",
                "A new key needs a new key id.",
            ));
        }
        let earlier = self.vaults.retired(principal.user_id).await?;
        unused(&built.kid, &earlier, "vault.kid")?;
        let next_key = Successor {
            kid: built.kid.clone(),
            seal: Seal::parse(&rotation.retired_seal, "retiredSeal")?,
            wrap: RetiredWrap::parse(&rotation.retired_wrap, "retiredWrap")?,
        };
        let retired = RetiredKey::new(&current, Some(next_key), now);
        let stored = self.sharing.find(principal.user_id).await?;
        let stored = stored.ok_or(AuthError::SharingConflict)?;
        let sharing = sealed_under(
            &rotation.vault.sharing,
            &built,
            stored.revision,
            stored.created_at,
            now,
        )?;
        let closed = current.server_can_open() && !built.server_can_open();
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
        Ok(copy.is_some_and(|copy| self.keys.open(user, &copy).is_ok()))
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
    /// Errors as for [`VaultService::open`]. An account that only its devices can open is a normal
    /// case for a job: leave it out.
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

    /// What the password slots among `inputs` are bound to. Reads the OPAQUE record only when
    /// one of them is a password slot and password sign-in is enabled.
    async fn record(&self, user: UserId, inputs: &[SlotInput]) -> AuthResult<Record> {
        if !inputs.iter().any(SlotInput::is_password) {
            return Ok(Record::Off);
        }
        let Some(passwords) = &self.passwords else {
            return Ok(Record::Off);
        };
        Ok(match passwords.identifier(user).await? {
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
            copy.is_some_and(|copy| self.keys.open(vault.user_id, &copy).is_err())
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

/// Refuses pending accounts, which may not set up anything yet.
pub(crate) fn approved(principal: &Principal) -> AuthResult<()> {
    if principal.pending {
        Err(AuthError::AccountPending)
    } else {
        Ok(())
    }
}

fn next(epoch: i64) -> AuthResult<i64> {
    epoch
        .checked_add(1)
        .ok_or_else(|| AuthError::internal("rsauth.vault.epoch-overflow", "epoch overflow"))
}

/// The highest epoch among `retired`, 0 for none.
fn last(retired: &[RetiredKey]) -> i64 {
    retired.iter().map(|key| key.epoch).max().unwrap_or(0)
}

/// The stored form of `input`, which has to follow `revision` and be sealed under `vault`'s key.
fn sealed_under(
    input: &SharingInput,
    vault: &Vault,
    revision: i64,
    created_at: Timestamp,
    now: Timestamp,
) -> AuthResult<SharingKey> {
    if Kid::parse(&input.kid, "sharing.kid")? != vault.kid {
        return Err(AuthError::validation(
            "sharing.kid",
            "Must be the vault's new key.",
        ));
    }
    if input.revision != revision {
        return Err(AuthError::SharingConflict);
    }
    input.stored(vault.user_id, vault.kid.clone(), created_at, now)
}

/// Refuses a key id the account used before: its retired entry would speak for the new key.
fn unused(kid: &Kid, retired: &[RetiredKey], field: &str) -> AuthResult<()> {
    if retired.iter().any(|key| key.kid == *kid) {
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
