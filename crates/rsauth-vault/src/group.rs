//! Sharing groups (ADR-024): accounts that share one key, under which they encrypt the records
//! they share. The key is wrapped for each member's sharing key, and a header signed by a manager
//! lists the members.
//!
//! Each header names the hash of the one before it and is signed by somebody the one before it
//! lists as a manager. A device that checked one header can therefore check every later one, and
//! the server can neither add a member nor put a key of its own in place.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::group_slots::OwnSlot;
use crate::identity::{Identity, PublicKey, same_check, signed_by};
use crate::key::{DataKey, KEY_BYTES, Kid, hkdf};
use crate::keys::Keys;
use crate::memory::Access;
use crate::slot::check_id;
use crate::trust::Trust;

/// The scheme of a [`GroupHeader`].
pub const GROUP_SCHEME: &str = "rsauth/group/v1";
/// The most members a group has (the server's limit).
pub const MAX_MEMBERS: usize = 100;

const SIGNATURE: &str = "rsauth/group/signature/v1";
const DIGEST: &str = "rsauth/group/digest/v1";
const CHECK: &str = "rsauth/group/check/v1";
const GRANT: &str = "rsauth/group/grant/v1";
const OPEN_WITH_RING: &str = "a group inside another one opens with the key ring";

/// A member as the header lists it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub account: String,
    /// [`PublicKey::fingerprint`].
    pub fingerprint: String,
    /// [`PublicKey::signing`], which checks the headers this member signs as a manager.
    pub signing: String,
    /// May change the group.
    pub manager: bool,
    /// Belongs to this group solely as a manager of its parent.
    pub inherited: bool,
}

/// The group another group lies in, and its key when this header was signed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Parent {
    pub group: String,
    pub kid: String,
}

/// The content of a header: who is in the group, and which key is current.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupHeader {
    /// `rsauth/group/v1` ([`GROUP_SCHEME`]).
    pub scheme: String,
    pub group: String,
    /// 1 for a new group, one more with every change.
    pub epoch: i64,
    /// The key id of the group key.
    pub kid: String,
    /// Derived from the group key, so no grant can hold another one.
    pub check: String,
    /// The hash of the header before this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Parent>,
    /// The manager who signed.
    pub signer: String,
    /// Sorted by account.
    pub members: Vec<Member>,
}

impl GroupHeader {
    /// The entry of `account`.
    pub fn member(&self, account: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.account == account)
    }

    /// The entries that may change the group.
    pub fn managers(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|member| member.manager)
    }

    /// The group's direct members, including managers with their own place.
    pub fn own_people(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|member| !member.inherited)
    }

    pub(crate) fn manager(&self, account: &str) -> Option<&Member> {
        self.member(account).filter(|member| member.manager)
    }
}

/// A header as it is stored: the exact JSON text that was signed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedHeader {
    /// JSON of a [`GroupHeader`].
    pub header: String,
    /// Ed25519, base64url.
    pub signature: String,
}

impl SignedHeader {
    pub(crate) fn new(header: &GroupHeader, signer: &Identity) -> Result<Self, VaultError> {
        let header = serde_json::to_string(header)
            .map_err(|error| VaultError::invalid(format!("header: {error}")))?;
        let signature = signer.sign(&message(&header));
        Ok(Self { header, signature })
    }

    pub(crate) fn digest(&self) -> String {
        encode(&Sha256::digest(frame(DIGEST, &[self.header.as_bytes()])))
    }

    /// The content for group `group`, before its signature is checked.
    pub(crate) fn read(&self, group: &str) -> Result<GroupHeader, VaultError> {
        let header: GroupHeader =
            serde_json::from_str(&self.header).map_err(|_| VaultError::Seal)?;
        if header.scheme != GROUP_SCHEME {
            return Err(VaultError::UnknownScheme(header.scheme));
        }
        let sorted = header
            .members
            .windows(2)
            .all(|pair| pair[0].account < pair[1].account);
        let invalid_parent = header.parent.as_ref().is_some_and(|parent| {
            parent.group == group
                || check_id(&parent.group).is_err()
                || Kid::parse(&parent.kid).is_err()
        });
        let invalid_member = header
            .members
            .iter()
            .any(|member| member.inherited && (!member.manager || header.parent.is_none()));
        if header.group != group
            || !sorted
            || header.manager(&header.signer).is_none()
            || header.members.len() > MAX_MEMBERS
            || invalid_parent
            || invalid_member
        {
            return Err(VaultError::Seal);
        }
        Ok(header)
    }

    pub(crate) fn check(&self, signing: &str) -> Result<(), VaultError> {
        if signed_by(signing, &message(&self.header), &self.signature) {
            Ok(())
        } else {
            Err(VaultError::Seal)
        }
    }
}

fn message(header: &str) -> Vec<u8> {
    frame(SIGNATURE, &[header.as_bytes()])
}

/// The group key wrapped for one member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Grant {
    pub account: String,
    /// base64url.
    pub sealed: String,
}

/// An earlier key of the group, wrapped under the one that replaced it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PastKey {
    pub kid: String,
    pub next_kid: String,
    pub wrap: String,
}

/// The body of `POST /auth/sharing/groups` and `PUT /auth/sharing/groups/{id}`. Holds the proof
/// of the account's vault: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupChange {
    pub header: String,
    pub signature: String,
    /// The proof of the account's data key.
    pub proof: String,
    /// For everybody when the key is new, otherwise for the members who were added.
    pub grants: Vec<Grant>,
    /// The key before this one, wrapped under the new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
}

impl std::fmt::Debug for GroupChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GroupChange")
            .field("header", &self.header)
            .field("proof", &"***")
            .finish_non_exhaustive()
    }
}

/// `GET /auth/sharing/groups/{id}`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupState {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<OwnSlot>,
    /// Oldest first: from the epoch asked for, or from the one that added the caller.
    pub headers: Vec<SignedHeader>,
    /// The caller's grant of the current key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    pub past: Vec<PastKey>,
    /// Whether the caller has accepted the invitation.
    #[serde(default)]
    pub accepted: bool,
    /// Current members, including outstanding invitations.
    pub members: Vec<Person>,
}

/// A direct member's current account and invitation state, as reported by the server.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Person {
    pub account: String,
    pub accepted: bool,
    /// Whether the server can open this member's account vault.
    pub open: bool,
    pub signing: String,
}

/// Somebody a group should have as a member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seat {
    pub account: String,
    /// From `GET /auth/sharing/people/{id}`; the caller's own from [`Identity::public`].
    pub key: PublicKey,
    pub manager: bool,
}

/// The account that makes or changes a group.
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    pub identity: &'a Identity,
    /// The account's own vault keys, whose proof the server asks for.
    pub keys: &'a Keys,
    /// Who can open the account. While the server can, the keys of the others are accepted without
    /// a question, as not compared.
    pub access: Access,
}

/// An opened group. Its [`Keys`] seal and open records and files like an account's own.
#[derive(Clone, Debug)]
pub struct Group {
    keys: Keys,
    header: GroupHeader,
    digest: String,
    past: Vec<PastKey>,
    active: Vec<String>,
}

/// A [`Group`] as plain values, for a caller that cannot hold the type. A secret.
#[derive(Clone, Deserialize, Serialize)]
pub struct GroupExport {
    /// [`Keys::export`].
    pub keys: Zeroizing<String>,
    pub header: GroupHeader,
    pub digest: String,
    pub past: Vec<PastKey>,
    pub members: Vec<String>,
}

impl std::fmt::Debug for GroupExport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GroupExport")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl Group {
    /// The current group key.
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn header(&self) -> &GroupHeader {
        &self.header
    }

    /// The accounts that are still in the group ([`GroupState::members`]).
    pub fn members(&self) -> &[String] {
        &self.active
    }

    /// The members the header lists who left or whose account is gone. While there are any, a
    /// manager's device should change the group without them, which gives it a new key.
    pub fn departed(&self) -> Vec<&str> {
        let accounts = self.header.members.iter().map(|member| &*member.account);
        accounts
            .filter(|account| !self.active.iter().any(|active| active == account))
            .collect()
    }

    /// Whether the group still lists an earlier key of `identity`. A manager's device should then
    /// renew the group ([`Group::change`]) before anything is written to it: whoever has the
    /// earlier key can read the group, and change it while that key is a manager's.
    pub fn needs_renewal(&self, identity: &Identity) -> Result<bool, VaultError> {
        let own = identity.public().fingerprint(identity.account())?;
        let listed = self.header.member(identity.account());
        Ok(listed.is_none_or(|member| member.fingerprint != own))
    }

    /// The group key with id `kid`, the current one or an earlier one, for a record that was not
    /// encrypted again since. [`VaultError::OtherKey`] when the group never had it.
    pub fn key(&self, kid: &str) -> Result<Keys, VaultError> {
        group_key(&self.keys, &self.past, kid, None)
    }

    pub fn export(&self) -> GroupExport {
        GroupExport {
            keys: self.keys.export(),
            header: self.header.clone(),
            digest: self.digest.clone(),
            past: self.past.clone(),
            members: self.active.clone(),
        }
    }

    /// Reads what [`Group::export`] made, without checking the header again.
    pub fn import(export: GroupExport) -> Result<Self, VaultError> {
        Ok(Self {
            keys: Keys::import(&export.keys)?,
            header: export.header,
            digest: export.digest,
            past: export.past,
            active: export.members,
        })
    }

    /// Changes the group so that `seats` are its members, the caller among them as a manager.
    /// Send the change, and once the server took it, keep the returned group and save `trust`.
    ///
    /// The group gets a new key when somebody is gone, when a member's own key changed, or when
    /// `renew` asks for it (after a device was stolen). Records under the old key stay readable;
    /// encrypt them again as they are next written.
    ///
    /// While only the person's devices can open the account, a key that `trust` never accepted and
    /// no manager listed is [`VaultError::Untrusted`], and one that differs from the accepted key
    /// is [`VaultError::KeyChanged`].
    pub fn change(
        &self,
        source: &mut dyn Random,
        caller: Caller<'_>,
        trust: &mut Trust,
        seats: &[Seat],
        renew: bool,
    ) -> Result<(Self, GroupChange), VaultError> {
        if self.header.parent.is_some() {
            return Err(VaultError::invalid(
                "a group inside another one changes with the key ring",
            ));
        }
        let identity = caller.identity;
        let account = identity.account();
        let own = self
            .header
            .manager(account)
            .ok_or_else(|| VaultError::invalid("only a manager can change the group"))?;
        // The key the last header lists for the caller signs, also after the caller replaced it.
        let signer = trust.own(identity, &own.fingerprint)?;
        let members = seated(caller, trust, seats, Some(&self.header))?;
        let gone = self.header.members.iter().any(|before| {
            !members.iter().any(|member| {
                member.account == before.account && member.fingerprint == before.fingerprint
            })
        });
        let fresh = renew || gone;
        let joined = |member: &&Member| fresh || !self.active.contains(&member.account);
        let grants: Vec<&Member> = members.iter().filter(joined).collect();
        if grants.is_empty() && members == self.header.members {
            return Err(VaultError::invalid("the group already has these members"));
        }
        let keys = if fresh {
            Keys::generate(source)
        } else {
            self.keys.clone()
        };
        let grants = grant(source, &keys, &self.header.group, seats, &grants)?;
        let (wrap, past) = if fresh {
            let wrap = keys.wrap_past(source, &self.keys)?;
            let past = PastKey {
                kid: self.keys.kid().to_string(),
                next_kid: keys.kid().to_string(),
                wrap: wrap.clone(),
            };
            (Some(wrap), Some(past))
        } else {
            (None, None)
        };
        let epoch = self.header.epoch.checked_add(1);
        let header = GroupHeader {
            scheme: GROUP_SCHEME.to_owned(),
            group: self.header.group.clone(),
            epoch: epoch.ok_or_else(|| VaultError::invalid("epoch is out of range"))?,
            kid: keys.kid().to_string(),
            check: encode(check(&keys).as_ref()),
            previous: Some(self.digest.clone()),
            parent: None,
            signer: account.to_owned(),
            members,
        };
        let past = self.past.iter().cloned().chain(past).collect();
        let signer = (&signer, caller.keys);
        finish(trust, signer, keys, header, grants, wrap, past)
    }
}

/// Signs `header` and makes the request and the group it leads to.
fn finish(
    trust: &mut Trust,
    (signer, account_keys): (&Identity, &Keys),
    keys: Keys,
    header: GroupHeader,
    grants: Vec<Grant>,
    wrap: Option<String>,
    past: Vec<PastKey>,
) -> Result<(Group, GroupChange), VaultError> {
    let signed = SignedHeader::new(&header, signer)?;
    let digest = signed.digest();
    trust.see(&header.group, header.epoch, digest.clone());
    let active = header.members.iter().map(|member| member.account.clone());
    let group = Group {
        active: active.collect(),
        keys,
        header,
        digest,
        past,
    };
    let change = GroupChange {
        header: signed.header,
        signature: signed.signature,
        proof: account_keys.proof(),
        grants,
        wrap,
    };
    Ok((group, change))
}

/// The header entries of `seats`, after checking every key against `trust` and `before`.
fn seated(
    caller: Caller<'_>,
    trust: &mut Trust,
    seats: &[Seat],
    before: Option<&GroupHeader>,
) -> Result<Vec<Member>, VaultError> {
    let identity = caller.identity;
    if seats.len() > MAX_MEMBERS {
        return Err(VaultError::invalid(format!(
            "a group has at most {MAX_MEMBERS} members"
        )));
    }
    let mut members = Vec::with_capacity(seats.len());
    for seat in seats {
        let fingerprint = seat.key.fingerprint(&seat.account)?;
        let known = if seat.account == identity.account() {
            Some(identity.public().fingerprint(identity.account())?)
        } else if let Some(pin) = trust.pin(&seat.account) {
            Some(pin.fingerprint.clone())
        } else {
            let listed = before.and_then(|header| header.member(&seat.account));
            listed.map(|member| member.fingerprint.clone())
        };
        match known {
            None if caller.access == Access::Server => {
                trust.accept(&seat.account, &seat.key, false)?;
            }
            Some(known)
                if known != fingerprint
                    && caller.access == Access::Server
                    && seat.account != identity.account() =>
            {
                trust.accept(&seat.account, &seat.key, false)?;
            }
            None => return Err(VaultError::Untrusted(seat.account.clone())),
            Some(known) if known != fingerprint => {
                return Err(VaultError::KeyChanged(seat.account.clone()));
            }
            Some(_) => {}
        }
        members.push(Member {
            account: seat.account.clone(),
            fingerprint,
            signing: seat.key.signing.clone(),
            manager: seat.manager,
            inherited: false,
        });
    }
    members.sort_by(|left, right| left.account.cmp(&right.account));
    if members
        .windows(2)
        .any(|pair| pair[0].account == pair[1].account)
    {
        return Err(VaultError::invalid("a member is listed twice"));
    }
    let own = members
        .iter()
        .find(|member| member.account == identity.account());
    if own.is_some_and(|own| own.manager) {
        Ok(members)
    } else {
        Err(VaultError::invalid(
            "whoever changes a group stays in it as a manager",
        ))
    }
}

/// Wraps the group key for `members`, whose keys are in `seats`.
pub(crate) fn grant(
    source: &mut dyn Random,
    keys: &Keys,
    group: &str,
    seats: &[Seat],
    members: &[&Member],
) -> Result<Vec<Grant>, VaultError> {
    let kid = keys.kid().to_string();
    let mut grants = Vec::with_capacity(members.len());
    for seat in seats {
        if !members.iter().any(|member| member.account == seat.account) {
            continue;
        }
        let fields = [group, &kid, &seat.account].map(str::as_bytes);
        let key = keys.key().bytes();
        let sealed = seat.key.seal(source, &seat.account, GRANT, &fields, key)?;
        grants.push(Grant {
            account: seat.account.clone(),
            sealed: encode(&sealed),
        });
    }
    Ok(grants)
}

pub(crate) fn group_key(
    current: &Keys,
    past: &[PastKey],
    kid: &str,
    mark: Option<&str>,
) -> Result<Keys, VaultError> {
    let mut keys = current.clone();
    for _ in 0..=past.len() {
        let current = keys.kid().to_string();
        if current == kid {
            return Ok(keys);
        }
        if mark == Some(current.as_str()) {
            return Err(VaultError::OtherKey);
        }
        let past = past.iter().find(|past| past.next_kid == current);
        let past = past.ok_or(VaultError::OtherKey)?;
        keys = keys.unwrap_past(&Kid::parse(&past.kid)?, &past.wrap)?;
    }
    Err(VaultError::OtherKey)
}

pub(crate) fn check(keys: &Keys) -> Zeroizing<[u8; KEY_BYTES]> {
    hkdf(keys.key().bytes(), Some(keys.kid().bytes()), CHECK)
}

impl Group {
    /// A new group `group` (a new UUID) with `seats`, the caller among them as a manager. Send the
    /// change, and once the server took it, keep the group and save `trust`. Errors as for
    /// [`Group::change`].
    pub fn create(
        source: &mut dyn Random,
        caller: Caller<'_>,
        trust: &mut Trust,
        group: &str,
        seats: &[Seat],
    ) -> Result<(Self, GroupChange), VaultError> {
        check_id(group)?;
        let members = seated(caller, trust, seats, None)?;
        let keys = Keys::generate(source);
        let everybody: Vec<&Member> = members.iter().collect();
        let grants = grant(source, &keys, group, seats, &everybody)?;
        let header = GroupHeader {
            scheme: GROUP_SCHEME.to_owned(),
            group: group.to_owned(),
            epoch: 1,
            kid: keys.kid().to_string(),
            check: encode(check(&keys).as_ref()),
            previous: None,
            parent: None,
            signer: caller.identity.account().to_owned(),
            members,
        };
        let signer = (caller.identity, caller.keys);
        finish(trust, signer, keys, header, grants, None, Vec::new())
    }
}

impl Identity {
    /// Opens group `group` from the server's answer, after checking every header in it. Ask the
    /// server for the headers from [`Trust::epoch`] on, and save `trust` when it changed.
    ///
    /// While the server can open the account (`access`), the keys of the others are accepted as not
    /// compared, and what this account saw of the group before does not count: nothing here asks or
    /// warns. The rest is for an account that only the person's devices can open.
    ///
    /// The first time, whoever signed the header must be somebody `trust` accepted; otherwise
    /// this is [`VaultError::Untrusted`] or [`VaultError::KeyChanged`] with their account. Show
    /// who it is with their code, accept the key if the person agrees, and try again.
    /// [`VaultError::Seal`], [`VaultError::Rollback`] and [`VaultError::Unproven`] mean that the
    /// server changed, turned back, or withheld something: write nothing to the group.
    pub fn open_group(
        &self,
        trust: &mut Trust,
        group: &str,
        state: &GroupState,
        access: Access,
    ) -> Result<Group, VaultError> {
        let Some(grant) = state.grant.as_deref() else {
            if state
                .headers
                .last()
                .and_then(|signed| signed.read(group).ok())
                .is_some_and(|header| header.parent.is_some())
            {
                return Err(VaultError::invalid(OPEN_WITH_RING));
            }
            return Err(VaultError::Unproven);
        };
        let (header, digest) = self.verify(trust, group, &state.headers, access)?;
        let keys = open_grant(self, trust, &header, grant)?;
        if !same_check(&header.check, &check(&keys)) {
            return Err(VaultError::Seal);
        }
        if access == Access::Server {
            let others = header.members.iter();
            for member in others.filter(|member| member.account != self.account()) {
                trust.accept_listed(member);
            }
        }
        trust.see(group, header.epoch, digest.clone());
        Ok(Group {
            keys,
            header,
            digest,
            past: state.past.clone(),
            active: state
                .members
                .iter()
                .map(|member| member.account.clone())
                .collect(),
        })
    }

    /// The last of `headers` and its hash, after checking the chain from one this account trusts.
    fn verify(
        &self,
        trust: &Trust,
        group: &str,
        headers: &[SignedHeader],
        access: Access,
    ) -> Result<(GroupHeader, String), VaultError> {
        let seen = trust
            .seen(group)
            .filter(|_| access == Access::OnlyMyDevices);
        let mut last: Option<(GroupHeader, String)> = None;
        for signed in headers {
            let header = signed.read(group)?;
            if header.parent.is_some() {
                return Err(VaultError::invalid(OPEN_WITH_RING));
            }
            let digest = signed.digest();
            match (&last, seen) {
                (Some((before, hash)), _) => {
                    let signer = before.manager(&header.signer).ok_or(VaultError::Seal)?;
                    signed.check(&signer.signing)?;
                    if header.epoch.checked_sub(1) != Some(before.epoch)
                        || header.previous.as_ref() != Some(hash)
                    {
                        return Err(VaultError::Seal);
                    }
                }
                // Older than the last one seen: not needed.
                (None, Some(seen)) if header.epoch < seen.epoch => continue,
                (None, Some(seen)) if header.epoch > seen.epoch => {
                    return Err(VaultError::Unproven);
                }
                (None, Some(seen)) if digest != seen.digest => return Err(VaultError::Seal),
                (None, Some(_)) => {}
                (None, None) if access == Access::Server => {
                    let signer = header.manager(&header.signer).ok_or(VaultError::Seal)?;
                    signed.check(&signer.signing)?;
                }
                (None, None) => self.introduce(trust, signed, &header)?,
            }
            last = Some((header, digest));
        }
        last.ok_or(if seen.is_some() {
            VaultError::Rollback
        } else {
            VaultError::Unproven
        })
    }

    /// Checks the first header of a group this account never saw.
    fn introduce(
        &self,
        trust: &Trust,
        signed: &SignedHeader,
        header: &GroupHeader,
    ) -> Result<(), VaultError> {
        let signer = header.manager(&header.signer).ok_or(VaultError::Seal)?;
        // The account itself made the group on another device. An earlier key introduces
        // nothing: it may have been replaced because somebody stole it.
        if signer.account == self.account() {
            let own = self.public();
            if own.fingerprint(self.account())? != signer.fingerprint {
                return Err(VaultError::Seal);
            }
            return signed.check(&own.signing);
        }
        let pin = trust
            .pin(&signer.account)
            .ok_or_else(|| VaultError::Untrusted(signer.account.clone()))?;
        if pin.fingerprint != signer.fingerprint {
            return Err(VaultError::KeyChanged(signer.account.clone()));
        }
        signed.check(&pin.signing)
    }
}

pub(crate) fn open_grant(
    identity: &Identity,
    trust: &Trust,
    header: &GroupHeader,
    grant: &str,
) -> Result<Keys, VaultError> {
    let entry = header
        .member(identity.account())
        .filter(|entry| !entry.inherited)
        .ok_or(VaultError::Seal)?;
    let holder = trust.own(identity, &entry.fingerprint)?;
    let fields = [
        header.group.as_str(),
        header.kid.as_str(),
        identity.account(),
    ]
    .map(str::as_bytes);
    let key = holder.open(GRANT, &fields, &decode(grant, "grant")?)?;
    let key = Zeroizing::new(key.as_slice().try_into().map_err(|_| VaultError::Damaged)?);
    Ok(Keys::new(DataKey::new(*key), Kid::parse(&header.kid)?))
}
