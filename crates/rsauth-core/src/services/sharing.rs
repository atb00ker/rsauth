//! `SharingService`: sharing between encrypted accounts (ADR-024). Every account keeps a sharing
//! key pair, and a group of accounts shares one key, wrapped for each member. Clients make and
//! sign everything; this service checks who may do what, and that a removed member's key is
//! replaced.
//!
//! Who may open an account is not decided here: an account that the server can open shares like any
//! other, and [`crate::GroupPerson::open`] marks the members it can open (ADR-029).

mod batches;
mod changes;

pub use crate::services::sharing::changes::{
    ChangesInput, GrantInput, GroupChangeInput, GroupChanges, GroupRow, GroupWrites, HeaderInput,
    MemberRow, OwnSlotInput, PastInput, StoredGroup, StoredGroups, StoredVault, TrustInput,
};
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::Timestamp;

use crate::config::AuthConfig;
use crate::entities::{
    GROUPS_PAGE, GroupItem, GroupPage, MAX_MEMBERS, Membership, Principal, PublicKey,
    SHARING_SCHEME, SharingKey, Since,
};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::{Clock, Digest, Ports, SharingRepository};
use crate::services::sharing::changes::header::account;
use crate::services::stepup::StepUp;
use crate::services::vault::{JobVault, VaultService, approved};
use crate::values::{EncryptionKey, GroupId, Kid, SealedIdentity, SealedTrust, SigningKey, UserId};

/// The public half of a sharing key as the client sends it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PublicKeyInput {
    pub scheme: String,
    pub encryption: String,
    pub signing: String,
}

/// An account's sharing key as the client sends it.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct SharingInput {
    /// The stored revision, 0 for a new vault.
    pub revision: i64,
    /// The proof of the vault's data key, as for every change of the vault.
    pub proof: String,
    pub kid: String,
    pub public_key: PublicKeyInput,
    pub sealed: String,
    pub trust: String,
}

impl SharingInput {
    pub fn new(
        revision: i64,
        proof: impl Into<String>,
        kid: impl Into<String>,
        public_key: PublicKeyInput,
        sealed: impl Into<String>,
        trust: impl Into<String>,
    ) -> Self {
        Self {
            revision,
            proof: proof.into(),
            kid: kid.into(),
            public_key,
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
        if self.public_key.scheme != SHARING_SCHEME {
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
                scheme: self.public_key.scheme.clone(),
                encryption: EncryptionKey::parse(
                    &self.public_key.encryption,
                    "publicKey.encryption",
                )?,
                signing: SigningKey::parse(&self.public_key.signing, "publicKey.signing")?,
            },
            sealed: SealedIdentity::parse(&self.sealed, "sealed")?,
            trust: SealedTrust::parse(&self.trust, "trust")?,
            created_at,
            updated_at: now,
        })
    }
}

/// Sharing keys and groups of encrypted accounts (ADR-024).
pub struct SharingService {
    sharing: Arc<dyn SharingRepository>,
    vault: Arc<VaultService>,
    clock: Arc<dyn Clock>,
    digest: Arc<dyn Digest>,
    step: StepUp,
}

name_only_debug!(SharingService);

impl SharingService {
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        vault: Arc<VaultService>,
    ) -> AuthResult<Self> {
        let (Some(sharing), Some(digest)) = (ports.sharing.clone(), ports.digest.clone()) else {
            return Err(AuthError::internal(
                "rsauth.sharing.ports-missing",
                "sharing needs Ports::sharing and Ports::digest",
            ));
        };
        Ok(Self {
            sharing,
            vault,
            clock: ports.clock.clone(),
            digest,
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

    /// Deletes the named groups for the application. Include all their descendants.
    pub async fn remove(&self, groups: &[GroupId]) -> AuthResult<usize> {
        self.sharing.remove(groups).await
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

    /// A page of groups that changed for the caller, including groups they lost.
    pub async fn page(&self, principal: &Principal, since: Since) -> AuthResult<GroupPage> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.page_for(principal.user_id, since).await
    }

    /// Reads the scan position and manager candidates for a server job that renews outdated
    /// groups: [`MANAGERS_PAGE`](crate::MANAGERS_PAGE) at most, ordered by account. After a full
    /// answer ask again with the same `since` and `after` its last account, and keep the
    /// position of the first answer.
    pub async fn due(&self, since: i64, after: Option<UserId>) -> AuthResult<(i64, Vec<UserId>)> {
        if since < 0 {
            return Err(AuthError::validation("since", "Must be zero or greater."));
        }
        self.sharing.due(since, after).await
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
            .page(user, since, GROUPS_PAGE)
            .await?
            .ok_or(AuthError::VaultMissing)
    }

    /// A group visible to the caller, with all past keys and the headers from epoch `from` on.
    /// The caller can read groups they own, were invited to, or can access through a parent.
    pub async fn group(
        &self,
        principal: &Principal,
        id: GroupId,
        from: Option<i64>,
    ) -> AuthResult<GroupItem> {
        principal.require_sign_in()?;
        approved(principal)?;
        self.view_for(principal.user_id, id, from).await
    }

    async fn view_for(
        &self,
        user: UserId,
        id: GroupId,
        from: Option<i64>,
    ) -> AuthResult<GroupItem> {
        if from.is_some_and(|epoch| epoch < 0) {
            return Err(AuthError::validation("from", "Must be zero or greater."));
        }
        self.sharing
            .view(id, user, from)
            .await?
            .ok_or(AuthError::not_found("Group"))
    }

    /// Checks the caller of an invitation or membership change.
    pub fn authorize_member_action(principal: &Principal) -> AuthResult<UserId> {
        principal.require_sign_in()?;
        approved(principal)?;
        Ok(principal.user_id)
    }

    /// Ends a member action: `changed` says whether storage found the place in the group it acts
    /// on. `NotFound` when it did not.
    pub fn member_changed(
        action: MemberAction,
        user: UserId,
        group: GroupId,
        changed: bool,
    ) -> AuthResult<()> {
        if !changed {
            return Err(AuthError::not_found("Group"));
        }
        match action {
            MemberAction::Accept => {
                tracing::info!(user_id = %user, group_id = %group, "rsauth.sharing.group-joined");
            }
            MemberAction::Rejoin => {
                tracing::info!(user_id = %user, group_id = %group, "rsauth.sharing.rejoin-asked");
            }
            MemberAction::Leave => {
                tracing::info!(user_id = %user, group_id = %group, "rsauth.sharing.group-left");
            }
        }
        Ok(())
    }

    /// Accepts the invitation to a group: from then on the caller is a member. `NotFound` when there is no invitation or membership.
    pub async fn accept(&self, principal: &Principal, id: GroupId) -> AuthResult<()> {
        let user = Self::authorize_member_action(principal)?;
        let changed = self.sharing.accept(id, user).await?;
        Self::member_changed(MemberAction::Accept, user, id, changed)
    }

    /// Allows a manager to invite the caller again to a group they left. `NotFound` when they did
    /// not leave it.
    pub async fn rejoin(&self, principal: &Principal, id: GroupId) -> AuthResult<()> {
        let user = Self::authorize_member_action(principal)?;
        let changed = self.sharing.rejoin(id, user).await?;
        Self::member_changed(MemberAction::Rejoin, user, id, changed)
    }

    /// Takes the caller out of a group or declines its invitation. A group without a manager
    /// is deleted when its last member leaves. Managers must replace the key after a departure.
    /// The only accepted manager of a standalone group gets `LastManager`. A caller who left
    /// can only be invited again after calling [`SharingService::rejoin`].
    pub async fn leave(&self, principal: &Principal, id: GroupId) -> AuthResult<()> {
        let user = Self::authorize_member_action(principal)?;
        let changed = self.sharing.leave(id, user).await?;
        Self::member_changed(MemberAction::Leave, user, id, changed)
    }
}

/// What an account does with its own place in a group.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum MemberAction {
    Accept,
    Rejoin,
    Leave,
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

    /// A page of the job account's changes, while the job remains eligible.
    pub async fn page(&self, since: Since) -> AuthResult<GroupPage> {
        self.check().await?;
        let page = self.service.page_for(self.job.user(), since).await?;
        self.check().await?;
        Ok(page)
    }

    pub async fn group(&self, id: GroupId, from: Option<i64>) -> AuthResult<GroupItem> {
        self.check().await?;
        let group = self.service.view_for(self.job.user(), id, from).await?;
        self.check().await?;
        Ok(group)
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
