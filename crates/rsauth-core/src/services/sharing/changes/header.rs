use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::entities::{MAX_MEMBERS, SignedHeader};
use crate::error::{AuthError, AuthResult};
use crate::values::{GroupId, Kid, Signature, SlotId, UserId};

pub(in crate::services::sharing) const GROUP_SCHEME: &str = "rsauth/group/v1";
const HEADER_BYTES: usize = 64 * 1024;

pub(super) struct ParsedHeader {
    pub(super) signed: SignedHeader,
    pub(super) head: Head,
}

pub(super) struct Head {
    pub(super) id: GroupId,
    pub(super) epoch: i64,
    pub(super) kid: Kid,
    pub(super) parent: Option<(GroupId, Kid)>,
    pub(super) signer: UserId,
    pub(super) members: BTreeMap<UserId, Listed>,
}

#[derive(Eq, PartialEq)]
pub(super) struct Listed {
    pub(super) manager: bool,
    pub(super) inherited: bool,
    fingerprint: String,
    signing: String,
}

impl Head {
    pub(super) fn managers(&self) -> impl Iterator<Item = (UserId, &str, &str)> {
        self.members.iter().filter_map(|(&user, entry)| {
            entry
                .manager
                .then_some((user, entry.fingerprint.as_str(), entry.signing.as_str()))
        })
    }

    pub(super) fn own_people(&self) -> impl Iterator<Item = (UserId, bool)> {
        self.members
            .iter()
            .filter_map(|(&user, entry)| (!entry.inherited).then_some((user, entry.manager)))
    }
}

#[derive(Deserialize)]
struct Header<Entry, Parent> {
    scheme: String,
    group: String,
    epoch: i64,
    kid: String,
    parent: Option<Parent>,
    signer: String,
    members: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmittedHeader {
    scheme: String,
    group: String,
    epoch: i64,
    kid: String,
    #[serde(rename = "check")]
    _check: String,
    #[serde(rename = "previous")]
    _previous: Option<String>,
    parent: Option<Parent>,
    signer: String,
    members: Vec<Entry>,
}

impl From<SubmittedHeader> for Header<Entry, Parent> {
    fn from(header: SubmittedHeader) -> Self {
        Self {
            scheme: header.scheme,
            group: header.group,
            epoch: header.epoch,
            kid: header.kid,
            parent: header.parent,
            signer: header.signer,
            members: header.members,
        }
    }
}

#[derive(Deserialize)]
struct LegacyEntry {
    account: String,
    manager: bool,
    #[serde(default)]
    inherited: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    account: String,
    manager: bool,
    inherited: bool,
    fingerprint: String,
    signing: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parent {
    group: String,
    kid: String,
}

pub(in crate::services::sharing) struct LegacyHeader {
    pub(in crate::services::sharing) id: GroupId,
    pub(in crate::services::sharing) epoch: i64,
    pub(in crate::services::sharing) kid: Kid,
    pub(in crate::services::sharing) signer: UserId,
    pub(in crate::services::sharing) members: BTreeMap<UserId, bool>,
}

pub(in crate::services::sharing) fn account(text: &str, field: &str) -> AuthResult<UserId> {
    SlotId::parse(text, field).map(|id| UserId::from(id.as_uuid()))
}

pub(super) fn header_error(message: impl Into<String>) -> AuthError {
    AuthError::validation("header", message)
}

fn read_header<T: DeserializeOwned>(text: &str) -> AuthResult<T> {
    if text.len() > HEADER_BYTES {
        return Err(header_error("The header is too long."));
    }
    serde_json::from_str(text).map_err(|_| header_error("Must be a group header as JSON."))
}

fn check_scheme(scheme: &str) -> AuthResult<()> {
    if scheme != GROUP_SCHEME {
        return Err(header_error("The header must be rsauth/group/v1."));
    }
    Ok(())
}

fn parse_members<Entry, Member>(
    entries: Vec<Entry>,
    parse: impl Fn(Entry) -> AuthResult<(UserId, Member)>,
) -> AuthResult<BTreeMap<UserId, Member>> {
    if entries.len() > MAX_MEMBERS {
        return Err(header_error(format!(
            "A group has at most {MAX_MEMBERS} members."
        )));
    }
    let mut members = BTreeMap::new();
    for entry in entries {
        let (user, member) = parse(entry)?;
        if members.insert(user, member).is_some() {
            return Err(header_error("A member is listed twice."));
        }
    }
    Ok(members)
}

pub(in crate::services::sharing) fn parse_legacy(text: &str) -> AuthResult<LegacyHeader> {
    let header = read_header::<Header<LegacyEntry, serde::de::IgnoredAny>>(text)?;
    check_scheme(&header.scheme)?;
    if header.parent.is_some() || header.members.iter().any(|entry| entry.inherited) {
        return Err(header_error(
            "A group inside another one is saved with POST /auth/sharing/changes.",
        ));
    }
    let members = parse_members(header.members, |entry| {
        Ok((account(&entry.account, "header")?, entry.manager))
    })?;
    Ok(LegacyHeader {
        id: GroupId::parse(&header.group, "header")?,
        epoch: header.epoch,
        kid: Kid::parse(&header.kid, "header")?,
        signer: account(&header.signer, "header")?,
        members,
    })
}

impl Head {
    pub(super) fn parse(text: &str) -> AuthResult<Self> {
        Self::from_wire(read_header(text)?)
    }

    fn from_wire(header: Header<Entry, Parent>) -> AuthResult<Self> {
        check_scheme(&header.scheme)?;
        let parent = header
            .parent
            .map(|parent| {
                Ok((
                    GroupId::parse(&parent.group, "header")?,
                    Kid::parse(&parent.kid, "header")?,
                ))
            })
            .transpose()?;
        let members = parse_members(header.members, |entry| {
            if entry.inherited && (parent.is_none() || !entry.manager) {
                return Err(header_error("Only managers of a parent can be inherited."));
            }
            Ok((
                account(&entry.account, "header")?,
                Listed {
                    manager: entry.manager,
                    inherited: entry.inherited,
                    fingerprint: entry.fingerprint,
                    signing: entry.signing,
                },
            ))
        })?;
        Ok(Self {
            id: GroupId::parse(&header.group, "header")?,
            epoch: header.epoch,
            kid: Kid::parse(&header.kid, "header")?,
            parent,
            signer: account(&header.signer, "header")?,
            members,
        })
    }
}

impl ParsedHeader {
    pub(super) fn parse(pair: &(String, String), id: GroupId, actor: UserId) -> AuthResult<Self> {
        let (text, signature) = pair;
        let header = read_header::<SubmittedHeader>(text)?;
        if header
            .members
            .windows(2)
            .any(|entries| entries[0].account > entries[1].account)
        {
            return Err(header_error("List members in account order."));
        }
        let head = Head::from_wire(header.into())?;
        if head.id != id || head.signer != actor {
            return Err(header_error(
                "The header must name this group and its caller.",
            ));
        }
        if head
            .parent
            .as_ref()
            .is_some_and(|(parent, _)| *parent == id)
        {
            return Err(AuthError::validation(
                "groups",
                "A group cannot be its own parent.",
            ));
        }
        if !head.members.get(&actor).is_some_and(|entry| entry.manager) {
            return Err(header_error("The signer must be listed as a manager."));
        }
        Ok(Self {
            signed: SignedHeader {
                header: text.clone(),
                signature: Signature::parse(signature, "signature")?,
            },
            head,
        })
    }
}
