//! `SharingService`: sharing between encrypted accounts (ADR-024). Every account keeps a sharing
//! key pair, and a group of accounts shares one key, wrapped for each member. Clients make and
//! sign everything; this service checks who may do what, and that a removed member's key is
//! replaced.
//!
//! Who may open an account is not decided here: an account that the server can open shares like any
//! other, and [`GroupView::open_to_server`] names the members it can open (ADR-029).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::Timestamp;
use serde::Deserialize;

use crate::config::AuthConfig;
use crate::entities::{
    Group, GroupMember, GroupPage, GroupUpdate, GroupView, MAX_GROUPS, MAX_MEMBERS, Membership,
    PastKey, Principal, PublicKey, SHARING_SCHEME, SharingKey, SignedHeader, Since, Update,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, Ports, SharingRepository};
use crate::services::stepup::StepUp;
use crate::services::vault::{JobVault, VaultService, approved};
use crate::values::{
    EncryptionKey, GroupId, Kid, RetiredWrap, SealedGrant, SealedIdentity, SealedTrust, Signature,
    SigningKey, SlotId, UserId,
};

/// The scheme of the group headers this version knows.
const GROUP_SCHEME: &str = "rsauth/group/v1";
/// The longest header text, enough for [`MAX_MEMBERS`].
const HEADER_CHARS: usize = 64 * 1024;
const GROUPS_IN_A_PAGE: i64 = 500;

/// An account's sharing key as the client sends it.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct SharingInput {
    /// The stored revision, 0 for a new vault.
    pub revision: i64,
    /// The proof of the vault's data key, as for every change of the vault.
    pub proof: String,
    pub kid: String,
    pub scheme: String,
    pub encryption: String,
    pub signing: String,
    pub sealed: String,
    pub trust: String,
}

impl SharingInput {
    /// The public key is `(scheme, encryption, signing)`.
    pub fn new(
        revision: i64,
        proof: impl Into<String>,
        kid: impl Into<String>,
        public_key: (String, String, String),
        sealed: impl Into<String>,
        trust: impl Into<String>,
    ) -> Self {
        let (scheme, encryption, signing) = public_key;
        Self {
            revision,
            proof: proof.into(),
            kid: kid.into(),
            scheme,
            encryption,
            signing,
            sealed: sealed.into(),
            trust: trust.into(),
        }
    }
}

impl std::fmt::Debug for SharingInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharingInput")
            .field("revision", &self.revision)
            .field("proof", &"***")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SharingInput {
    /// The stored form of this input: the next revision of `user`'s sharing key under `kid`.
    pub(crate) fn stored(
        &self,
        user: UserId,
        kid: Kid,
        created_at: Timestamp,
        now: Timestamp,
    ) -> AuthResult<SharingKey> {
        if self.scheme != SHARING_SCHEME {
            return Err(AuthError::validation(
                "publicKey.scheme",
                "Must be rsauth/sharing/v1.",
            ));
        }
        Ok(SharingKey {
            user_id: user,
            revision: next(self.revision)?,
            kid,
            public_key: PublicKey {
                scheme: self.scheme.clone(),
                encryption: EncryptionKey::parse(&self.encryption, "publicKey.encryption")?,
                signing: SigningKey::parse(&self.signing, "publicKey.signing")?,
            },
            sealed: SealedIdentity::parse(&self.sealed, "sealed")?,
            trust: SealedTrust::parse(&self.trust, "trust")?,
            created_at,
            updated_at: now,
        })
    }
}

/// A new group, or the next state of one, as a manager's client made it. `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct GroupInput {
    /// The signed JSON text.
    pub header: String,
    pub signature: String,
    /// The proof of the vault's data key, as for every change of the vault.
    pub proof: String,
    /// The group key wrapped for members, by account.
    pub grants: Vec<(String, String)>,
    /// The key before this one, wrapped under the new one.
    pub wrap: Option<String>,
}

impl GroupInput {
    pub fn new(
        header: impl Into<String>,
        signature: impl Into<String>,
        proof: impl Into<String>,
        grants: Vec<(String, String)>,
    ) -> Self {
        Self {
            header: header.into(),
            signature: signature.into(),
            proof: proof.into(),
            grants,
            wrap: None,
        }
    }

    /// The key before this one, wrapped under the new one.
    #[must_use]
    pub fn wrap(mut self, wrap: impl Into<String>) -> Self {
        self.wrap = Some(wrap.into());
        self
    }
}

impl std::fmt::Debug for GroupInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GroupInput")
            .field("header", &self.header)
            .field("proof", &"***")
            .finish_non_exhaustive()
    }
}

/// The parts of a header the server acts on. The rest (`check`, `previous`, the members' keys) is
/// for clients.
#[derive(Deserialize)]
struct Header {
    scheme: String,
    group: String,
    epoch: i64,
    kid: String,
    signer: String,
    members: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    account: String,
    manager: bool,
}

/// A checked header.
struct Parsed {
    id: GroupId,
    epoch: i64,
    kid: Kid,
    signer: UserId,
    members: BTreeMap<UserId, bool>,
}

fn account(text: &str, field: &str) -> AuthResult<UserId> {
    SlotId::parse(text, field).map(|id| UserId::from(id.as_uuid()))
}

fn parse(text: &str) -> AuthResult<Parsed> {
    let refused = |message: &str| AuthError::validation("header", message);
    if text.len() > HEADER_CHARS {
        return Err(refused("The header is too long."));
    }
    let header: Header =
        serde_json::from_str(text).map_err(|_| refused("Must be a group header as JSON."))?;
    if header.scheme != GROUP_SCHEME {
        return Err(refused("The header must be rsauth/group/v1."));
    }
    let mut members = BTreeMap::new();
    for entry in &header.members {
        let user = account(&entry.account, "header")?;
        if members.insert(user, entry.manager).is_some() {
            return Err(refused("A member is listed twice."));
        }
    }
    if members.len() > MAX_MEMBERS {
        return Err(refused(&format!(
            "A group has at most {MAX_MEMBERS} members."
        )));
    }
    Ok(Parsed {
        id: GroupId::parse(&header.group, "header")?,
        epoch: header.epoch,
        kid: Kid::parse(&header.kid, "header")?,
        signer: account(&header.signer, "header")?,
        members,
    })
}

/// Sharing keys and groups of encrypted accounts (ADR-024).
pub struct SharingService {
    sharing: Arc<dyn SharingRepository>,
    vault: Arc<VaultService>,
    clock: Arc<dyn Clock>,
    step: StepUp,
}

name_only_debug!(SharingService);

impl SharingService {
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        vault: Arc<VaultService>,
    ) -> AuthResult<Self> {
        let sharing = ports.sharing.clone().ok_or_else(|| {
            AuthError::internal(
                "rsauth.sharing.ports-missing",
                "sharing needs Ports::sharing",
            )
        })?;
        Ok(Self {
            sharing,
            vault,
            clock: ports.clock.clone(),
            step: StepUp::new(ports, config),
        })
    }

    /// The account's place in a group, `None` when it is not in it or has not accepted. For
    /// application servers: ask on every request that touches what the group shares, and check
    /// each record with [`crate::admit`] and [`Membership::status`].
    pub async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>> {
        let place = self.sharing.membership(group, user).await?;
        Ok(place.filter(|place| place.accepted))
    }

    /// Deletes a group for the application, for example with the collection it belongs to.
    /// `false` when it does not exist.
    pub async fn remove(&self, group: GroupId) -> AuthResult<bool> {
        self.sharing.delete_group(group).await
    }

    /// The caller's own sharing key, which the vault came with. `VaultMissing` when there is none.
    pub async fn get(&self, principal: &Principal) -> AuthResult<SharingKey> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.key_for(principal.user_id).await
    }

    async fn key_for(&self, user: UserId) -> AuthResult<SharingKey> {
        self.sharing
            .find(user)
            .await?
            .ok_or(AuthError::VaultMissing)
    }

    /// Stores the next revision of the caller's sharing key, which the vault was created with,
    /// proven with the vault's data key.
    /// A new public key also needs what every change of the vault needs (a step-up while
    /// `AUTH_MFA` is on). `VaultMissing` without a vault; `VaultConflict` when the key is sealed
    /// under another data key than the current one; `SharingConflict` when `revision` is not the
    /// stored one.
    pub async fn save(&self, principal: &Principal, input: SharingInput) -> AuthResult<SharingKey> {
        principal.require_sign_in()?;
        approved(principal)?;
        let vault = self.vault.proven(principal, &input.proof).await?;
        let kid = Kid::parse(&input.kid, "kid")?;
        if kid != vault.kid {
            return Err(AuthError::VaultConflict);
        }
        let now = self.clock.now();
        let stored = self.sharing.find(principal.user_id).await?;
        let stored = stored.ok_or(AuthError::SharingConflict)?;
        let key = input.stored(principal.user_id, kid, stored.created_at, now)?;
        let known = stored.public_key == key.public_key;
        if !known {
            self.step.check(principal).await?;
        }
        if stored.revision != input.revision {
            return Err(AuthError::SharingConflict);
        }
        if !self.sharing.save(&key).await? {
            return Err(AuthError::SharingConflict);
        }
        if !known {
            tracing::info!(user_id = %principal.user_id, "rsauth.sharing.key-changed");
        }
        Ok(key)
    }

    /// The public key of another account. `NotFound` when it has none, or is not active.
    pub async fn person(&self, principal: &Principal, user: UserId) -> AuthResult<PublicKey> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.public_for(user).await
    }

    /// The public keys of up to [`MAX_MEMBERS`] accounts, sorted by account. Accounts without
    /// an active sharing key are left out.
    pub async fn people(
        &self,
        principal: &Principal,
        accounts: &[String],
    ) -> AuthResult<Vec<(UserId, PublicKey)>> {
        principal.require_sign_in()?;
        approved(principal)?;
        people_limit(accounts.len())?;
        let users = accounts
            .iter()
            .map(|text| account(text, "accounts"))
            .collect::<AuthResult<BTreeSet<_>>>()?;
        self.people_for(users).await
    }

    async fn people_for(&self, users: BTreeSet<UserId>) -> AuthResult<Vec<(UserId, PublicKey)>> {
        let users: Vec<_> = users.into_iter().collect();
        let mut keys = self.sharing.public_keys(&users).await?;
        // Custom repositories need not return their results in account order.
        keys.sort_unstable_by_key(|(id, _)| *id);
        Ok(keys)
    }

    async fn public_for(&self, user: UserId) -> AuthResult<PublicKey> {
        let mut found = self.sharing.public_keys(&[user]).await?;
        found
            .pop()
            .map(|(_, key)| key)
            .ok_or(AuthError::not_found("Sharing key"))
    }

    /// The caller's groups and invitations.
    pub async fn groups(&self, principal: &Principal) -> AuthResult<Vec<Membership>> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.sharing.memberships(principal.user_id).await
    }

    /// A page of groups that changed for the caller, including groups they lost.
    pub async fn page(&self, principal: &Principal, since: Since) -> AuthResult<GroupPage> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.page_for(principal.user_id, since).await
    }

    async fn page_for(&self, user: UserId, since: Since) -> AuthResult<GroupPage> {
        for (field, position) in [
            ("since", Some(since.since)),
            ("after", since.after),
            ("seen", since.seen),
        ] {
            if position.is_some_and(|position| position < 0) {
                return Err(AuthError::validation(field, "Must be zero or greater."));
            }
        }
        self.sharing
            .page(user, since, GROUPS_IN_A_PAGE)
            .await?
            .ok_or(AuthError::VaultMissing)
    }

    /// What the caller's device needs to open a group, with the headers from epoch `from` on, by
    /// default from the one that added the caller. `NotFound` for anybody who is neither in it
    /// nor invited.
    pub async fn group(
        &self,
        principal: &Principal,
        id: GroupId,
        from: Option<i64>,
    ) -> AuthResult<GroupView> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.view_for(principal.user_id, id, from).await
    }

    async fn view_for(
        &self,
        user: UserId,
        id: GroupId,
        from: Option<i64>,
    ) -> AuthResult<GroupView> {
        self.sharing
            .view(id, user, from)
            .await?
            .ok_or(AuthError::not_found("Group"))
    }

    /// Creates a group with the caller as a manager and invites the others, proven with the
    /// caller's vault data key (`ProofInvalid`). `SharingConflict` when the id is taken;
    /// `Validation` when a member has no sharing key or the parts do not fit together.
    pub async fn create(&self, principal: &Principal, input: GroupInput) -> AuthResult<GroupView> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.vault.proven(principal, &input.proof).await?;
        self.create_for(principal.user_id, input, None).await
    }

    async fn create_for(
        &self,
        user: UserId,
        input: GroupInput,
        job: Option<&JobVault>,
    ) -> AuthResult<GroupView> {
        let header = parse(&input.header)?;
        if header.epoch != 1 {
            return Err(AuthError::validation("header", "A new group has epoch 1."));
        }
        let groups = self.sharing.memberships(user).await?;
        let managed = groups
            .iter()
            .filter(|group| group.manager && group.accepted);
        if managed.count() >= MAX_GROUPS {
            return Err(AuthError::validation(
                "header",
                format!("You manage {MAX_GROUPS} groups already."),
            ));
        }
        if input.wrap.is_some() {
            return Err(AuthError::validation(
                "wrap",
                "A new group has no past key.",
            ));
        }
        let update = self.update(user, header, &input, None).await?;
        let created = match job {
            Some(job) => {
                self.sharing
                    .create_job_group(&update, user, job.status())
                    .await?
            }
            None => self.sharing.create_managed_group(&update, user).await?,
        };
        if !created {
            return Err(AuthError::SharingConflict);
        }
        if let Some(job) = job {
            tracing::info!(user_id = %user, group_id = %update.id, reason = job.reason(),
                "rsauth.sharing.job-group-created");
        } else {
            tracing::info!(user_id = %user, group_id = %update.id, members = update.members.len(),
                "rsauth.sharing.group-created");
        }
        self.view_for(user, update.id, Some(1)).await
    }

    /// Replaces the members or the key of a group. Only a manager may (`Forbidden`), and only on
    /// the epoch after the stored one (`SharingConflict`), with the proof of their vault's data
    /// key (`ProofInvalid`). When a member of the last header is
    /// gone, the group needs a new key; everybody who joins, or everybody when the key is new,
    /// needs a grant (`Validation`).
    pub async fn change(
        &self,
        principal: &Principal,
        id: GroupId,
        input: GroupInput,
    ) -> AuthResult<GroupView> {
        principal.require_sign_in()?;
        approved(principal)?;
        let current = self.managed(principal.user_id, id).await?;
        self.vault.proven(principal, &input.proof).await?;
        self.change_for(principal.user_id, current, input, None)
            .await
    }

    async fn change_for(
        &self,
        user: UserId,
        current: Group,
        input: GroupInput,
        job: Option<&JobVault>,
    ) -> AuthResult<GroupView> {
        let id = current.id;
        let header = parse(&input.header)?;
        if header.id != id {
            return Err(AuthError::validation(
                "header",
                "The header belongs to another group.",
            ));
        }
        if header.epoch != next(current.epoch)? {
            return Err(AuthError::SharingConflict);
        }
        let update = self.update(user, header, &input, Some(&current)).await?;
        let changed = match job {
            Some(job) => {
                self.sharing
                    .change_job_group(&update, user, job.status())
                    .await?
            }
            None => self.sharing.change_group(&update).await?,
        };
        if !changed {
            return Err(AuthError::SharingConflict);
        }
        if let Some(job) = job {
            tracing::info!(user_id = %user, group_id = %id, reason = job.reason(),
                "rsauth.sharing.job-group-changed");
        } else {
            tracing::info!(user_id = %user, group_id = %id, members = update.members.len(),
                renewed = update.past.is_some(), "rsauth.sharing.group-changed");
        }
        self.view_for(user, id, Some(update.epoch)).await
    }

    /// Accepts the invitation to a group: from then on the caller is a member. `NotFound` when there is no invitation or membership.
    pub async fn accept(&self, principal: &Principal, id: GroupId) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        if !self.sharing.accept(id, principal.user_id).await? {
            return Err(AuthError::not_found("Group"));
        }
        tracing::info!(user_id = %principal.user_id, group_id = %id, "rsauth.sharing.group-joined");
        Ok(())
    }

    /// Allows a manager to invite the caller again to a group they left. `NotFound` when they did
    /// not leave it.
    pub async fn rejoin(&self, principal: &Principal, id: GroupId) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        if !self.sharing.rejoin(id, principal.user_id).await? {
            return Err(AuthError::not_found("Group"));
        }
        tracing::info!(user_id = %principal.user_id, group_id = %id, "rsauth.sharing.rejoin-asked");
        Ok(())
    }

    /// Takes the caller out of a group or declines its invitation. A group without a manager
    /// is deleted when its last member leaves. Managers must replace the key after a departure.
    /// The only accepted manager of a standalone group gets `LastManager`. A caller who left
    /// can only be invited again after calling [`SharingService::rejoin`].
    pub async fn leave(&self, principal: &Principal, id: GroupId) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        if !self.sharing.leave(id, principal.user_id).await? {
            return Err(AuthError::not_found("Group"));
        }
        tracing::info!(user_id = %principal.user_id, group_id = %id, "rsauth.sharing.group-left");
        Ok(())
    }

    /// Deletes a group. Only a manager may (`Forbidden`), with the proof of their vault's data
    /// key (`ProofInvalid`).
    pub async fn delete(&self, principal: &Principal, id: GroupId, proof: &str) -> AuthResult<()> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.managed(principal.user_id, id).await?;
        self.vault.proven(principal, proof).await?;
        self.sharing.delete_group(id).await?;
        tracing::info!(user_id = %principal.user_id, group_id = %id, "rsauth.sharing.group-deleted");
        Ok(())
    }

    /// The group, when the caller is a manager of it.
    async fn managed(&self, user: UserId, id: GroupId) -> AuthResult<Group> {
        let group = self
            .sharing
            .group(id)
            .await?
            .ok_or(AuthError::not_found("Group"))?;
        match group.member(user) {
            None => Err(AuthError::not_found("Group")),
            Some(member) if !(member.manager && member.accepted) => {
                Err(AuthError::forbidden(AuthError::FORBIDDEN))
            }
            Some(_) => Ok(group),
        }
    }

    /// What `header` and `input` do to `current`, or the new group they make.
    async fn update(
        &self,
        actor: UserId,
        header: Parsed,
        input: &GroupInput,
        current: Option<&Group>,
    ) -> AuthResult<GroupUpdate> {
        if header.signer != actor {
            return Err(AuthError::validation("header", "Sign the header yourself."));
        }
        if header.members.get(&actor) != Some(&true) {
            return Err(AuthError::validation(
                "header",
                "You have to stay in the group as a manager.",
            ));
        }
        let past = match current {
            Some(current) => self.past(current, &header, input).await?,
            None => None,
        };
        let fresh = current.is_none() || past.is_some();
        let mut grants = grants(input)?;
        let mut added = Vec::new();
        let mut members = Vec::with_capacity(header.members.len());
        for (&user_id, &manager) in &header.members {
            let stored = current.and_then(|group| group.member(user_id));
            let inside = stored.is_some();
            // The signer consents by signing; everybody else is invited.
            let accepted = stored.map_or(user_id == actor, |member| member.accepted);
            let grant = grants.remove(&user_id);
            let update = match (inside, fresh, grant) {
                (false, _, Some(grant)) => {
                    added.push(user_id);
                    Update::Add(grant)
                }
                (true, true, Some(grant)) => Update::Renew(grant),
                (true, false, None) => Update::Keep,
                (true, false, Some(_)) => {
                    return Err(AuthError::validation(
                        "grants",
                        "A member has the key already.",
                    ));
                }
                (_, _, None) => {
                    return Err(AuthError::validation("grants", "A member has no grant."));
                }
            };
            let member = GroupMember {
                user_id,
                manager,
                accepted,
            };
            members.push((member, update));
        }
        if !grants.is_empty() {
            return Err(AuthError::validation(
                "grants",
                "A grant is for somebody who is not a member.",
            ));
        }
        if self.sharing.public_keys(&added).await?.len() != added.len() {
            return Err(AuthError::validation(
                "header",
                "Everybody in the group needs an active account that signed in to the app once.",
            ));
        }
        Ok(GroupUpdate {
            id: header.id,
            epoch: header.epoch,
            kid: header.kid,
            header: SignedHeader {
                header: input.header.clone(),
                signature: Signature::parse(&input.signature, "signature")?,
            },
            members,
            past,
            at: self.clock.now(),
        })
    }

    /// The key that `header` replaces, `None` while it keeps it. Somebody who was in the last
    /// header and is not in this one knows the old key, so it cannot stay.
    async fn past(
        &self,
        current: &Group,
        header: &Parsed,
        input: &GroupInput,
    ) -> AuthResult<Option<PastKey>> {
        if header.kid == current.kid {
            let before = parse(&current.header.header)?;
            if before
                .members
                .keys()
                .any(|user| !header.members.contains_key(user))
            {
                return Err(AuthError::validation(
                    "header",
                    "The group needs a new key when a member is gone.",
                ));
            }
            return match input.wrap {
                None => Ok(None),
                Some(_) => Err(AuthError::validation("wrap", "The group keeps its key.")),
            };
        }
        let wrap = input.wrap.as_deref().ok_or_else(|| {
            AuthError::validation("wrap", "A new key needs the one before it, wrapped.")
        })?;
        Ok(Some(PastKey {
            kid: current.kid.clone(),
            next_kid: header.kid.clone(),
            wrap: RetiredWrap::parse(wrap, "wrap")?,
        }))
    }
}

/// Sharing operations authorized by a borrowed server job vault.
#[derive(Debug)]
pub struct JobSharing<'a> {
    service: &'a SharingService,
    job: &'a JobVault,
}

impl SharingService {
    /// Binds sharing to the account opened by the server job.
    pub fn for_job<'a>(&'a self, job: &'a JobVault) -> JobSharing<'a> {
        JobSharing { service: self, job }
    }
}

impl JobSharing<'_> {
    async fn check(&self) -> AuthResult<()> {
        self.service.vault.check_job(self.job, None).await
    }

    pub async fn get(&self) -> AuthResult<SharingKey> {
        self.check().await?;
        let key = self.service.key_for(self.job.user()).await?;
        self.check().await?;
        Ok(key)
    }

    pub async fn person(&self, user: UserId) -> AuthResult<PublicKey> {
        self.check().await?;
        let key = self.service.public_for(user).await?;
        self.check().await?;
        Ok(key)
    }

    /// The public keys of the requested active accounts, sorted by account.
    pub async fn people(&self, users: &[UserId]) -> AuthResult<Vec<(UserId, PublicKey)>> {
        self.check().await?;
        people_limit(users.len())?;
        let keys = self
            .service
            .people_for(users.iter().copied().collect())
            .await?;
        self.check().await?;
        Ok(keys)
    }

    pub async fn groups(&self) -> AuthResult<Vec<Membership>> {
        self.check().await?;
        let groups = self.service.sharing.memberships(self.job.user()).await?;
        self.check().await?;
        Ok(groups)
    }

    /// A page of the job account's changes, while the job remains eligible.
    pub async fn page(&self, since: Since) -> AuthResult<GroupPage> {
        self.check().await?;
        let page = self.service.page_for(self.job.user(), since).await?;
        self.check().await?;
        Ok(page)
    }

    pub async fn group(&self, id: GroupId, from: Option<i64>) -> AuthResult<GroupView> {
        self.check().await?;
        let group = self.service.view_for(self.job.user(), id, from).await?;
        self.check().await?;
        Ok(group)
    }

    pub async fn create(&self, input: GroupInput) -> AuthResult<GroupView> {
        self.service
            .vault
            .check_job(self.job, Some(&input.proof))
            .await?;
        self.service
            .create_for(self.job.user(), input, Some(self.job))
            .await
    }

    pub async fn change(&self, id: GroupId, input: GroupInput) -> AuthResult<GroupView> {
        self.service
            .vault
            .check_job(self.job, Some(&input.proof))
            .await?;
        let current = self.service.managed(self.job.user(), id).await?;
        self.service
            .change_for(self.job.user(), current, input, Some(self.job))
            .await
    }
}

fn people_limit(count: usize) -> AuthResult<()> {
    if !(1..=MAX_MEMBERS).contains(&count) {
        return Err(AuthError::validation(
            "accounts",
            format!("Name 1 to {MAX_MEMBERS} accounts."),
        ));
    }
    Ok(())
}

fn next(count: i64) -> AuthResult<i64> {
    count
        .checked_add(1)
        .ok_or_else(|| AuthError::validation("revision", "Is out of range."))
}

fn grants(input: &GroupInput) -> AuthResult<BTreeMap<UserId, SealedGrant>> {
    let mut grants = BTreeMap::new();
    for (user, sealed) in &input.grants {
        let user = account(user, "grants")?;
        let grant = SealedGrant::parse(sealed, "grants")?;
        if grants.insert(user, grant).is_some() {
            return Err(AuthError::validation("grants", "A member has two grants."));
        }
    }
    Ok(grants)
}
