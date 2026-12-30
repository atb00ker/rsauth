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
use crate::identity::{Identity, PublicKey, signed_by};
use crate::key::{DataKey, KEY_BYTES, Kid, hkdf};
use crate::keys::Keys;
use crate::memory::Access;
use crate::slot::check_id;
use crate::trust::Trust;

/// The scheme of a [`GroupHeader`].
pub const GROUP_SCHEME: &str = "rsauth/group/v1";
/// The most members a group has (the server's limit).
pub const MAX_MEMBERS: usize = 100;
/// The most people a shared group and the groups inside it list in their headers together (the
/// server's limit). A manager of the parent counts in every group.
pub const MAX_LISTED: usize = 3_000;
/// The most group changes and deletions in one request (the server's limit).
pub const MAX_CHANGES: usize = 2_000;

const SIGNATURE: &str = "rsauth/group/signature/v1";
const DIGEST: &str = "rsauth/group/digest/v1";
const CHECK: &str = "rsauth/group/check/v1";
const GRANT: &str = "rsauth/group/grant/v1";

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

/// What names a sharing key. Two are the same key only when both parts agree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KeyName<'a> {
    pub(crate) fingerprint: &'a str,
    pub(crate) signing: &'a str,
}

impl Member {
    pub(crate) fn key(&self) -> KeyName<'_> {
        KeyName {
            fingerprint: &self.fingerprint,
            signing: &self.signing,
        }
    }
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
    /// Set while the answer left out headers or past keys: read the group again with `from` and
    /// `past` of it, and add the answer with [`GroupState::extend`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest: Option<GroupRest>,
}

impl GroupState {
    /// Adds the answer to the read that [`GroupState::rest`] asked for. Its headers and past keys
    /// follow these; everything else is its newer state.
    pub fn extend(&mut self, next: Self) {
        let mut headers = std::mem::take(&mut self.headers);
        let mut past = std::mem::take(&mut self.past);
        *self = next;
        headers.append(&mut self.headers);
        past.append(&mut self.past);
        self.headers = headers;
        self.past = past;
    }
}

/// Where the next read of a group starts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupRest {
    pub from: i64,
    pub past: i64,
}

/// A direct member's current account and invitation state, as reported by the server.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Person {
    pub account: String,
    pub accepted: bool,
    /// Whether the server can open this member's account vault.
    pub open: bool,
    /// [`PublicKey::fingerprint`] of the current key.
    pub fingerprint: String,
    pub signing: String,
    /// The member's earlier signing key's signature over their current key, when they turned on
    /// end-to-end encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vouch: Option<String>,
}

impl Person {
    pub(crate) fn key(&self) -> KeyName<'_> {
        KeyName {
            fingerprint: &self.fingerprint,
            signing: &self.signing,
        }
    }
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

pub(crate) struct GrantRecipient {
    pub(crate) account: String,
    pub(crate) key: PublicKey,
}

/// Wraps the group key for the recipients of this change.
pub(crate) fn grant(
    source: &mut dyn Random,
    keys: &Keys,
    group: &str,
    recipients: &[GrantRecipient],
) -> Result<Vec<Grant>, VaultError> {
    let kid = keys.kid().to_string();
    recipients
        .iter()
        .map(|recipient| {
            let account = &recipient.account;
            let fields = [group, &kid, account].map(str::as_bytes);
            let sealed = recipient
                .key
                .seal(source, account, GRANT, &fields, keys.key().bytes())?;
            Ok(Grant {
                account: account.clone(),
                sealed: encode(&sealed),
            })
        })
        .collect()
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

#[cfg(test)]
mod tests {
    use crate::group::{GroupState, PastKey, SignedHeader};

    fn state(header: &str, grant: &str) -> GroupState {
        GroupState {
            id: String::new(),
            own: None,
            headers: vec![SignedHeader {
                header: header.to_owned(),
                signature: String::new(),
            }],
            grant: Some(grant.to_owned()),
            slot: None,
            past: vec![PastKey {
                kid: header.to_owned(),
                next_kid: String::new(),
                wrap: String::new(),
            }],
            accepted: true,
            members: Vec::new(),
            rest: None,
        }
    }

    #[test]
    fn a_next_read_adds_its_headers_and_keeps_its_newer_state() {
        let mut whole = state("first", "old");
        whole.extend(state("second", "new"));
        let headers: Vec<_> = whole.headers.iter().map(|one| &one.header).collect();
        let past: Vec<_> = whole.past.iter().map(|one| &one.kid).collect();
        assert_eq!(headers, ["first", "second"]);
        assert_eq!(past, ["first", "second"]);
        assert_eq!(whole.grant.as_deref(), Some("new"));
    }
}
