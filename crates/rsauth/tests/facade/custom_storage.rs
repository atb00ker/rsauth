//! An application that brings its own storage names everything with paths of `rsauth` alone.
//! This file builds only while it can: both ports with types in their methods that only storage
//! sees, and the rules each implementation calls.

use std::collections::BTreeSet;

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth::ports::SharingRepository;
use rsauth::ports::{
    GroupRow, GroupWrites, HeldSession, Kid, Leaving, MemberAction, MemberRow, PageEntry, Replaced,
    RetiredSummary, ServerCopy, SlotId, StoredGroup, StoredGroups, StoredTransfer, StoredVault,
    TRANSFER_ATTEMPTS, TRANSFER_POLL, TransferVault, VaultRepository, VaultTransferOp,
    VaultTransferReply, VaultTransferSession, check_setup_open,
};
use rsauth::{
    AuthError, AuthResult, Changed, GroupChanges, GroupId, GroupItem, GroupPage, Membership,
    PersonKey, RetiredKey, SharingKey, Since, StartedOver, UserId, Vault, VaultStatus,
};

fn unused<T>() -> AuthResult<T> {
    Err(AuthError::internal("my-app.storage.unused", "not called"))
}

struct Storage;

#[async_trait]
impl VaultRepository for Storage {
    async fn relay_transfer(
        &self,
        session: VaultTransferSession<'_>,
        operation: VaultTransferOp<'_>,
    ) -> AuthResult<VaultTransferReply> {
        let vault = TransferVault {
            status: VaultStatus::new(Kid::parse("AAAAAAAAAAAAAAAAAAAAAA", "kid")?, 1),
            server: false,
        };
        let held: Vec<HeldSession> = Vec::new();
        let now = session.admit(&held, &[session.session])?;
        if let VaultTransferOp::Begin(offer) = operation {
            session.check_offer(&vault, offer)?;
            let transfer = StoredTransfer::begin(offer, session.session, now)?;
            transfer.check_replace(offer.request_id, session.session, &vault, now)?;
            return Ok(VaultTransferReply::Stored);
        }
        let _limits = (TRANSFER_ATTEMPTS, TRANSFER_POLL);
        unused()
    }

    async fn find(&self, _: UserId) -> AuthResult<Option<Vault>> {
        unused()
    }

    async fn status(&self, _: UserId) -> AuthResult<Option<VaultStatus>> {
        unused()
    }

    async fn insert(&self, _: &Vault, _: &SharingKey, _: Option<&[u8]>) -> AuthResult<bool> {
        unused()
    }

    async fn save(
        &self,
        _: &Vault,
        _: i64,
        _: Option<Replaced<'_>>,
        _: Option<&[u8]>,
    ) -> AuthResult<bool> {
        unused()
    }

    async fn server_copy(&self, _: UserId) -> AuthResult<Option<ServerCopy>> {
        unused()
    }

    async fn restore_server_copy(&self, _: UserId, _: &Kid, _: &[u8]) -> AuthResult<bool> {
        unused()
    }

    async fn delete(&self, _: &RetiredKey, _: Timestamp) -> AuthResult<bool> {
        unused()
    }

    async fn started_over(&self, _: Timestamp, _: Option<UserId>) -> AuthResult<Vec<StartedOver>> {
        unused()
    }

    async fn retired_after(&self, _: UserId, _: i64) -> AuthResult<Vec<RetiredKey>> {
        unused()
    }

    async fn retired_summary(&self, _: UserId, _: Option<&Kid>) -> AuthResult<RetiredSummary> {
        unused()
    }

    async fn touch(&self, _: UserId, _: SlotId, _: Timestamp) -> AuthResult<bool> {
        unused()
    }
}

#[async_trait]
impl SharingRepository for Storage {
    async fn find(&self, _: UserId) -> AuthResult<Option<SharingKey>> {
        unused()
    }

    async fn save(&self, _: &SharingKey) -> AuthResult<bool> {
        unused()
    }

    async fn public_keys(&self, _: &[UserId]) -> AuthResult<Vec<PersonKey>> {
        unused()
    }

    async fn change_groups(&self, changes: &GroupChanges) -> AuthResult<Changed> {
        let stored = StoredGroups {
            vault: None::<StoredVault>,
            groups: std::iter::empty::<(GroupId, StoredGroup)>().collect(),
            replaced: BTreeSet::new(),
            active: BTreeSet::new(),
            ..StoredGroups::default()
        };
        let writes: GroupWrites = changes.check(&stored)?;
        let _rows: (&[GroupRow], &[MemberRow]) = (&writes.create, &writes.add);
        unused()
    }

    async fn page(&self, _: UserId, _: Since, limit: usize) -> AuthResult<Option<GroupPage>> {
        let mut page = return_page()?;
        page.fill(Vec::<PageEntry>::new(), limit, false);
        Ok(Some(page))
    }

    async fn due(&self, _: i64, _: Option<UserId>, _: &[UserId]) -> AuthResult<(i64, Vec<UserId>)> {
        unused()
    }

    async fn membership(&self, _: GroupId, _: UserId) -> AuthResult<Option<Membership>> {
        unused()
    }

    async fn view(
        &self,
        _: GroupId,
        _: UserId,
        _: Option<i64>,
        _: Option<i64>,
    ) -> AuthResult<Option<GroupItem>> {
        unused()
    }

    async fn accept(&self, _: GroupId, _: UserId) -> AuthResult<bool> {
        unused()
    }

    async fn decline_all(&self, _: UserId) -> AuthResult<usize> {
        unused()
    }

    async fn leave(&self, _: GroupId, _: UserId) -> AuthResult<bool> {
        Leaving {
            standalone: false,
            manager: false,
            accepted: false,
            successor: false,
        }
        .check()?;
        let _action = MemberAction::Leave;
        unused()
    }

    async fn rejoin(&self, _: GroupId, _: UserId) -> AuthResult<bool> {
        unused()
    }

    async fn remove(&self, _: &[GroupId]) -> AuthResult<usize> {
        unused()
    }
}

fn return_page() -> AuthResult<GroupPage> {
    unused()
}

#[test]
fn custom_storage_implements_the_ports_and_calls_their_rules() {
    let _ports: (&dyn VaultRepository, &dyn SharingRepository) = (&Storage, &Storage);
    check_setup_open(0).expect("no administrator yet");
}

/// Every other name of the core is part of the facade too, so a method that a port gains later
/// cannot take or answer something an application cannot name. What is not, is listed here.
#[test]
fn every_name_of_the_core_is_in_the_facade_or_listed() {
    const NOT_IN_PORTS: [&str; 15] = [
        "BoxError",
        "DEVICE_CODE_SECS",
        "DEVICE_POLL_SECS",
        "DeviceExchange",
        "DeviceGrant",
        "DeviceOffer",
        "LoginGuard",
        "MAX_CHANGES",
        "MAX_DEVICES",
        "MAX_PRIVATE_GROUPS",
        "MAX_SLOTS",
        "MAX_TRUST_BYTES",
        "PUBLIC_KEY",
        "code_tag",
        "read_tagged_code",
    ];
    let exported = |source: &str| {
        let code: String = source
            .lines()
            .map(|line| line.split("//").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        let mut names = BTreeSet::new();
        for item in code.split("pub use ").skip(1) {
            let item = item.split(';').next().unwrap_or_default();
            let list = match item.split_once('{') {
                Some((_, list)) => list.trim_end().trim_end_matches('}'),
                None => item.rsplit("::").next().unwrap_or_default(),
            };
            for name in list.split(',') {
                if let Some(name) = name.split_whitespace().last() {
                    names.insert(name.to_owned());
                }
            }
        }
        names
    };
    let core = exported(include_str!("../../../rsauth-core/src/lib.rs"));
    let facade = exported(include_str!("../../src/lib.rs"));
    let missing: Vec<&String> = core
        .difference(&facade)
        .filter(|name| !NOT_IN_PORTS.contains(&name.as_str()))
        .collect();
    assert!(missing.is_empty(), "export from the facade: {missing:?}");
}
