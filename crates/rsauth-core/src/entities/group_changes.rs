use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;

use crate::entities::{SignedHeader, VaultStatus};
use crate::name_only_debug::name_only_debug;
use crate::values::{
    GroupId, Kid, RetiredWrap, SealedGrant, SealedOwnSlot, SealedParentSlot, SealedTrust, UserId,
};

/// A parsed batch. The repository loads these inputs and checks them in its write transaction.
pub struct GroupChanges {
    pub(crate) actor: UserId,
    pub(crate) at: Timestamp,
    pub(crate) proof: [u8; 32],
    pub(crate) groups: Vec<GroupChange>,
    pub(crate) delete: BTreeSet<GroupId>,
    pub(crate) trust: Option<(i64, SealedTrust)>,
    pub(crate) job: Option<VaultStatus>,
}

name_only_debug!(GroupChanges);

pub(crate) struct GroupChange {
    pub(crate) id: GroupId,
    pub(crate) new: bool,
    pub(crate) next: Next,
    pub(crate) past: Option<(Kid, RetiredWrap)>,
}

pub(crate) enum Next {
    Private {
        kid: Kid,
        sealed: SealedOwnSlot,
        parent: Option<GroupId>,
    },
    Shared(Box<SharedChange>),
}

pub(crate) struct SharedChange {
    pub(crate) first: Option<ParsedHeader>,
    pub(crate) last: ParsedHeader,
    pub(crate) grants: BTreeMap<UserId, SealedGrant>,
    pub(crate) slot: Option<SealedParentSlot>,
}

pub(crate) struct ParsedHeader {
    pub(crate) signed: SignedHeader,
    pub(crate) head: Head,
}

pub(crate) struct Head {
    pub(crate) id: GroupId,
    pub(crate) epoch: i64,
    pub(crate) kid: Kid,
    pub(crate) parent: Option<(GroupId, Kid)>,
    pub(crate) signer: UserId,
    pub(crate) members: BTreeMap<UserId, Listed>,
}

#[derive(Eq, PartialEq)]
pub(crate) struct Listed {
    pub(crate) manager: bool,
    pub(crate) inherited: bool,
    pub(crate) fingerprint: String,
    pub(crate) signing: String,
}
