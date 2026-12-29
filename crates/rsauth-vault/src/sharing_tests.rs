//! Sharing keys, trust, and groups (ADR-024), against a server that is honest and one that is not.

use serde_json::{Value, json};

use crate::encoding::{decode, encode};
use crate::group::{GroupHeader, GroupState, PastKey, Person as GroupPerson, SignedHeader};
use crate::tests::stream;
use crate::{
    Access, Caller, Familiarity, Group, GroupChange, GroupPage, Identity, KeyRing, Keys, OwnKey,
    OwnSlot, Parent, PublicKey, SaveSharing, Seat, Sharing, Trust, VaultError, open_parent_slot,
    seal_parent_slot,
};

pub(crate) const ALICE: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000000a";
pub(crate) const BOB: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000000b";
const CAROL: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000000c";
pub(crate) const GROUP: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000f1";
pub(crate) const OTHER: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000f2";
const LABEL: &str = "my-app/record/v1";

/// The vault keys whose proof goes with a group change.
fn account() -> Keys {
    Keys::generate(&mut stream(200))
}

pub(crate) struct Person {
    pub(crate) identity: Identity,
    pub(crate) trust: Trust,
    pub(crate) access: Access,
}

pub(crate) fn person(account: &str, seed: u8) -> Person {
    Person {
        identity: Identity::generate(&mut stream(seed), account).expect("identity"),
        trust: Trust::new(),
        access: Access::OnlyMyDevices,
    }
}

impl Person {
    pub(crate) fn public(&self) -> PublicKey {
        self.identity.public()
    }

    pub(crate) fn accept(&mut self, other: &Self) {
        let account = other.identity.account();
        self.trust
            .accept(account, &other.public(), true)
            .expect("accepted");
    }

    pub(crate) fn open(&mut self, state: &GroupState) -> Result<Group, VaultError> {
        self.identity
            .open_group(&mut self.trust, GROUP, state, self.access)
    }

    pub(crate) fn create(
        &mut self,
        seed: u8,
        group: &str,
        seats: &[Seat],
    ) -> Result<(Group, GroupChange), VaultError> {
        let caller = Caller {
            identity: &self.identity,
            keys: &account(),
            access: self.access,
        };
        Group::create(&mut stream(seed), caller, &mut self.trust, group, seats)
    }

    pub(crate) fn change(
        &mut self,
        seed: u8,
        group: &Group,
        seats: &[Seat],
        renew: bool,
    ) -> Result<(Group, GroupChange), VaultError> {
        let caller = Caller {
            identity: &self.identity,
            keys: &account(),
            access: self.access,
        };
        group.change(&mut stream(seed), caller, &mut self.trust, seats, renew)
    }
}

pub(crate) fn seat(person: &Person, manager: bool) -> Seat {
    Seat {
        account: person.identity.account().to_owned(),
        key: person.public(),
        manager,
    }
}

/// What the server keeps, and what it answers to each member.
#[derive(Clone, Default)]
pub(crate) struct Server {
    pub(crate) headers: Vec<SignedHeader>,
    grants: Vec<(String, String)>,
    past: Vec<PastKey>,
    members: Vec<GroupPerson>,
}

impl Server {
    pub(crate) fn take(&mut self, change: &GroupChange) {
        let header: GroupHeader = serde_json::from_str(&change.header).expect("header");
        if let Some(wrap) = &change.wrap {
            let before: GroupHeader =
                serde_json::from_str(&self.headers.last().expect("before").header).expect("header");
            self.past.push(PastKey {
                kid: before.kid,
                next_kid: header.kid.clone(),
                wrap: wrap.clone(),
            });
            self.grants.clear();
        }
        self.members = header
            .members
            .into_iter()
            .map(|one| GroupPerson {
                account: one.account,
                accepted: true,
                open: false,
                signing: one.signing,
            })
            .collect();
        for grant in &change.grants {
            self.grants
                .push((grant.account.clone(), grant.sealed.clone()));
        }
        self.headers.push(SignedHeader {
            header: change.header.clone(),
            signature: change.signature.clone(),
        });
    }

    pub(crate) fn state(&self, account: &str, from: usize) -> GroupState {
        let grant = self.grants.iter().rev().find(|(name, _)| name == account);
        let id = self
            .headers
            .last()
            .map(|header| {
                serde_json::from_str::<GroupHeader>(&header.header)
                    .expect("header")
                    .group
            })
            .unwrap_or_default();
        GroupState {
            id,
            own: None,
            headers: self.headers[from - 1..].to_vec(),
            slot: None,
            accepted: true,
            grant: grant.map(|(_, sealed)| sealed.clone()),
            past: self.past.clone(),
            members: self.members.clone(),
        }
    }
}

/// Alice made a group with Bob.
struct Shared {
    alice: Person,
    bob: Person,
    server: Server,
    group: Group,
}

fn shared() -> Shared {
    let mut alice = person(ALICE, 1);
    let mut bob = person(BOB, 2);
    alice.accept(&bob);
    bob.accept(&alice);
    let seats = [seat(&bob, false), seat(&alice, true)];
    let (group, change) = alice.create(3, GROUP, &seats).expect("created");
    let mut server = Server::default();
    server.take(&change);
    Shared {
        alice,
        bob,
        server,
        group,
    }
}

fn changed(shared: &mut Shared, seats: &[Seat], renew: bool) -> Result<GroupChange, VaultError> {
    let alice = &mut shared.alice;
    let (group, change) = alice.change(50, &shared.group, seats, renew)?;
    shared.server.take(&change);
    shared.group = group;
    Ok(change)
}

#[test]
fn two_accounts_share_a_record() {
    let mut shared = shared();
    let note = shared
        .group
        .keys()
        .seal_value(&mut stream(9), LABEL, "note", "1", &json!({"text": "hi"}))
        .expect("sealed");
    let bob = shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    let read: Value = bob
        .keys()
        .open_value(LABEL, "note", "1", &note)
        .expect("read");
    assert_eq!(read, json!({"text": "hi"}));
    assert!(bob.departed().is_empty());
    assert_eq!(
        shared.bob.trust.epoch(GROUP, Access::OnlyMyDevices),
        Some(1)
    );
    // Alice opens it on another device, with or without the trust she saved.
    for mut trust in [shared.alice.trust.clone(), Trust::new()] {
        let state = shared.server.state(ALICE, 1);
        let opened = shared
            .alice
            .identity
            .open_group(&mut trust, GROUP, &state, Access::OnlyMyDevices)
            .expect("opened");
        assert_eq!(opened.keys().kid(), shared.group.keys().kid());
    }
    // Carol's key opens neither grant.
    let mut carol = person(CAROL, 4);
    carol.accept(&shared.alice);
    assert_eq!(
        carol.open(&shared.server.state(BOB, 1)).unwrap_err(),
        VaultError::Seal
    );
}

#[test]
fn a_new_member_reads_what_was_there() {
    let mut shared = shared();
    let mut carol = person(CAROL, 4);
    carol.accept(&shared.alice);
    shared.alice.accept(&carol);
    let seats = [
        seat(&shared.alice, true),
        seat(&shared.bob, false),
        seat(&carol, true),
    ];
    let kid = *shared.group.keys().kid();
    let change = changed(&mut shared, &seats, false).expect("changed");
    assert_eq!(change.grants.len(), 1, "only Carol needs the key");
    assert!(change.wrap.is_none());
    // The server gives a new member the headers from the one that added them.
    let opened = carol.open(&shared.server.state(CAROL, 2)).expect("opened");
    assert_eq!(*opened.keys().kid(), kid);
    // Bob goes on from the header he saw, also when Carol, whom he never met, signs the next one.
    shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    let seats = [
        seat(&shared.alice, true),
        seat(&shared.bob, true),
        seat(&carol, true),
    ];
    // Carol knows Bob only from the header Alice signed.
    let (_, change) = carol.change(60, &opened, &seats, false).expect("changed");
    assert!(change.grants.is_empty(), "only a role changed");
    shared.server.take(&change);
    let bob = shared
        .bob
        .open(&shared.server.state(BOB, 2))
        .expect("opened");
    assert!(bob.header().member(BOB).expect("member").manager);
}

#[test]
fn a_removed_member_cannot_read_what_comes_after() {
    let mut shared = shared();
    let old = shared
        .group
        .keys()
        .seal_value(&mut stream(9), LABEL, "note", "1", &json!("old"))
        .expect("sealed");
    let bob = shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    let mut carol = person(CAROL, 4);
    carol.accept(&shared.alice);
    shared.alice.accept(&carol);
    let seats = [seat(&shared.alice, true), seat(&carol, false)];
    let change = changed(&mut shared, &seats, false).expect("changed");
    assert_eq!(change.grants.len(), 2, "everybody gets the new key");
    let new = shared
        .group
        .keys()
        .seal_value(&mut stream(10), LABEL, "note", "2", &json!("new"))
        .expect("sealed");
    assert_eq!(
        bob.keys().open_value::<Value>(LABEL, "note", "2", &new),
        Err(VaultError::OtherKey)
    );
    assert!(bob.key(&new.kid).is_err());
    // Even when the server hands him everything it has.
    assert!(shared.bob.open(&shared.server.state(CAROL, 1)).is_err());
    let carol = carol.open(&shared.server.state(CAROL, 2)).expect("opened");
    for (envelope, id, text) in [(&old, "1", "old"), (&new, "2", "new")] {
        let keys = carol.key(&envelope.kid).expect("key");
        let read: Value = keys
            .open_value(LABEL, "note", id, envelope)
            .expect("readable");
        assert_eq!(read, json!(text));
    }
}

#[test]
fn whoever_left_is_replaced_by_a_new_key() {
    let mut shared = shared();
    shared.server.members.retain(|member| member.account != BOB);
    let state = shared.server.state(ALICE, 1);
    shared.group = shared.alice.open(&state).expect("opened");
    assert_eq!(shared.group.departed(), [BOB]);
    let kid = *shared.group.keys().kid();
    let seats = [seat(&shared.alice, true)];
    changed(&mut shared, &seats, false).expect("changed");
    assert_ne!(*shared.group.keys().kid(), kid);
    // Coming back needs a grant again, and no new key.
    let kid = *shared.group.keys().kid();
    let seats = [seat(&shared.alice, true), seat(&shared.bob, false)];
    let change = changed(&mut shared, &seats, false).expect("changed");
    assert_eq!(change.grants.len(), 1);
    assert_eq!(*shared.group.keys().kid(), kid);
}

#[test]
fn a_key_is_used_only_once_it_is_accepted() {
    let mut alice = person(ALICE, 1);
    let mut bob = person(BOB, 2);
    let seats = [seat(&alice, true), seat(&bob, false)];
    let create = |alice: &mut Person, seats: &[Seat]| alice.create(3, GROUP, seats);
    let refused = create(&mut alice, &seats).unwrap_err();
    assert_eq!(refused, VaultError::Untrusted(BOB.to_owned()));
    let known = |trust: &Trust, key: &PublicKey| trust.familiarity(BOB, key).expect("valid");
    assert_eq!(known(&alice.trust, &bob.public()), Familiarity::New);
    alice
        .trust
        .accept(BOB, &bob.public(), false)
        .expect("accepted");
    assert_eq!(known(&alice.trust, &bob.public()), Familiarity::Accepted);
    alice.accept(&bob);
    assert_eq!(known(&alice.trust, &bob.public()), Familiarity::Verified);
    let (_, change) = create(&mut alice, &seats).expect("created");
    let mut server = Server::default();
    server.take(&change);
    // Bob has to know who invites him.
    assert_eq!(
        bob.open(&server.state(BOB, 1)).unwrap_err(),
        VaultError::Untrusted(ALICE.to_owned())
    );
    let impostor = person(ALICE, 77);
    bob.accept(&impostor);
    assert_eq!(
        bob.open(&server.state(BOB, 1)).unwrap_err(),
        VaultError::KeyChanged(ALICE.to_owned())
    );
    bob.accept(&alice);
    bob.open(&server.state(BOB, 1)).expect("opened");
    // The server hands out another key for Bob.
    let fake = person(BOB, 99);
    assert_eq!(known(&alice.trust, &fake.public()), Familiarity::Changed);
    let seats = [seat(&alice, true), seat(&fake, false)];
    assert_eq!(
        create(&mut alice, &seats).unwrap_err(),
        VaultError::KeyChanged(BOB.to_owned())
    );
}

#[test]
fn the_server_cannot_forge_a_group() {
    // The server makes a group of its own in Alice's name.
    let mut shared = shared();
    let mut mallory = person(ALICE, 66);
    mallory.accept(&shared.bob);
    let seats = [seat(&mallory, true), seat(&shared.bob, false)];
    let (_, change) = mallory.create(3, GROUP, &seats).expect("created");
    let mut fake = Server::default();
    fake.take(&change);
    assert_eq!(
        shared.bob.open(&fake.state(BOB, 1)).unwrap_err(),
        VaultError::KeyChanged(ALICE.to_owned())
    );
    // It lists Alice's real key and signs with its own.
    let real = serde_json::to_string(shared.group.header()).expect("json");
    let mut forged = fake.clone();
    forged.headers[0].header = real;
    assert_eq!(
        shared.bob.open(&forged.state(BOB, 1)).unwrap_err(),
        VaultError::Seal
    );
    // It serves a grant of its own key under the real header.
    let mut swapped = shared.server.clone();
    let kid = shared.group.header().kid.clone();
    let fields = [GROUP, &kid, BOB].map(str::as_bytes);
    let sealed = shared
        .bob
        .public()
        .seal(
            &mut stream(5),
            BOB,
            "rsauth/group/grant/v1",
            &fields,
            &[7; 32],
        )
        .expect("sealed");
    swapped.grants = vec![(BOB.to_owned(), encode(&sealed))];
    assert_eq!(
        shared.bob.open(&swapped.state(BOB, 1)).unwrap_err(),
        VaultError::Seal
    );
    shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("the real one opens");
}

#[test]
fn the_server_cannot_hide_or_undo_a_change() {
    let mut shared = shared();
    let mut carol = person(CAROL, 4);
    shared.alice.accept(&carol);
    carol.accept(&shared.alice);
    let first = shared.server.clone();
    let everybody = [
        seat(&shared.alice, true),
        seat(&shared.bob, true),
        seat(&carol, false),
    ];
    changed(&mut shared, &everybody, false).expect("changed");
    shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    assert_eq!(
        shared.bob.open(&first.state(BOB, 1)).unwrap_err(),
        VaultError::Rollback
    );
    changed(&mut shared, &everybody, true).expect("renewed");
    changed(&mut shared, &everybody, true).expect("renewed");
    let mut state = shared.server.state(BOB, 2);
    state.headers.remove(0);
    assert_eq!(shared.bob.open(&state).unwrap_err(), VaultError::Unproven);
    let mut state = shared.server.state(BOB, 2);
    state.headers.remove(1);
    assert_eq!(shared.bob.open(&state).unwrap_err(), VaultError::Seal);
    let empty = GroupState {
        headers: Vec::new(),
        ..shared.server.state(BOB, 2)
    };
    assert_eq!(shared.bob.open(&empty).unwrap_err(), VaultError::Rollback);
    shared
        .bob
        .open(&shared.server.state(BOB, 2))
        .expect("opened");

    // Carol is no manager, so a header she signs counts for nobody, whatever it says about her.
    let mut header = shared.group.header().clone();
    header.epoch += 1;
    header.signer = CAROL.to_owned();
    header.members[2].manager = true;
    header.previous = Some(shared.group.export().digest);
    let text = serde_json::to_string(&header).expect("json");
    let framed = crate::frame::frame("rsauth/group/signature/v1", &[text.as_bytes()]);
    let mut forged = shared.server.state(BOB, 4);
    forged.headers.push(SignedHeader {
        signature: carol.identity.sign(&framed),
        header: text,
    });
    assert_eq!(shared.bob.open(&forged).unwrap_err(), VaultError::Seal);
}

#[test]
fn every_change_to_a_signed_header_shows() {
    let mut shared = shared();
    let honest = shared.server.state(BOB, 1);
    let text = &honest.headers[0].header;
    let header: Value = serde_json::from_str(text).expect("json");
    let mut edits = vec![format!(" {text}"), format!("{text} ")];
    for name in ["scheme", "group", "epoch", "kid", "check", "signer"] {
        let mut edited = header.clone();
        edited[name] = if name == "epoch" {
            json!(2)
        } else {
            json!(CAROL)
        };
        edits.push(edited.to_string());
    }
    let mut promoted = header;
    promoted["members"][1]["manager"] = json!(true);
    edits.push(promoted.to_string());
    for edit in edits {
        let mut state = honest.clone();
        state.headers[0].header.clone_from(&edit);
        assert!(shared.bob.open(&state).is_err(), "{edit}");
    }
    shared.bob.open(&honest).expect("opened");
}

#[test]
fn a_replaced_key_keeps_the_groups() {
    let mut shared = shared();
    shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    let old = shared.alice.public();
    shared.alice.identity = shared
        .alice
        .trust
        .replace(&mut stream(120), &shared.alice.identity)
        .expect("replaced");
    assert_ne!(shared.alice.public(), old);
    // Until the group is changed, it opens with the old key.
    let state = shared.server.state(ALICE, 1);
    shared.group = shared.alice.open(&state).expect("opened");
    let kid = *shared.group.keys().kid();
    let seats = [seat(&shared.alice, true), seat(&shared.bob, false)];
    changed(&mut shared, &seats, false).expect("changed");
    assert_ne!(*shared.group.keys().kid(), kid, "a new key for the group");
    let state = shared.server.state(ALICE, 2);
    shared.alice.open(&state).expect("opened with the new key");
    let bob = shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    assert_eq!(shared.bob.trust.changed(bob.header()), [ALICE]);
    let known = shared.bob.trust.familiarity(ALICE, &shared.alice.public());
    assert_eq!(known, Ok(Familiarity::Changed));
}

#[test]
fn changes_have_to_make_sense() {
    let mut shared = shared();
    let same = [seat(&shared.alice, true), seat(&shared.bob, false)];
    let without = [seat(&shared.bob, true)];
    let demoted = [seat(&shared.alice, false), seat(&shared.bob, true)];
    let twice = [
        seat(&shared.alice, true),
        seat(&shared.bob, false),
        seat(&shared.bob, false),
    ];
    let crowd = vec![seat(&shared.alice, true); 101];
    for seats in [&same[..], &without, &demoted, &twice, &crowd] {
        let refused = changed(&mut shared, seats, false);
        assert!(matches!(refused, Err(VaultError::Invalid(_))));
    }
    let bob = shared
        .bob
        .open(&shared.server.state(BOB, 1))
        .expect("opened");
    let refused = shared.bob.change(8, &bob, &same, true);
    assert!(matches!(refused, Err(VaultError::Invalid(_))));
}

#[test]
fn the_sharing_key_is_stored_sealed() {
    let shared = shared();
    let keys = Keys::generate(&mut stream(20));
    let Person {
        identity, trust, ..
    } = &shared.alice;
    let body = identity
        .save(&mut stream(30), &keys, trust, 4)
        .expect("saved");
    assert!(!format!("{body:?}").contains(&body.proof));
    let stored = Sharing {
        revision: 5,
        kid: body.kid.clone(),
        public_key: body.public_key.clone(),
        sealed: body.sealed.clone(),
        trust: body.trust,
    };
    let (opened, book) = stored
        .open(&keys, ALICE, 5, Access::OnlyMyDevices)
        .expect("opened");
    assert_eq!(opened.export(), identity.export());
    assert_eq!(&book, trust);
    assert_eq!(
        stored
            .open(&keys, ALICE, 6, Access::OnlyMyDevices)
            .unwrap_err(),
        VaultError::Rollback
    );
    assert!(stored.open(&keys, BOB, 5, Access::OnlyMyDevices).is_err());
    let other = Keys::generate(&mut stream(21));
    assert_eq!(
        stored
            .open(&other, ALICE, 5, Access::OnlyMyDevices)
            .unwrap_err(),
        VaultError::OtherKey
    );
    let mut relabeled = stored.clone();
    relabeled.revision = 7;
    assert!(
        relabeled
            .open(&keys, ALICE, 5, Access::OnlyMyDevices)
            .is_err()
    );
    let mut swapped = stored;
    swapped.public_key = shared.bob.public();
    assert!(
        swapped
            .open(&keys, ALICE, 5, Access::OnlyMyDevices)
            .is_err()
    );
    let import = Identity::import(&identity.export()).expect("imported");
    assert_eq!(import.public(), identity.public());
}

#[test]
fn a_value_for_one_account_opens_only_there() {
    let bob = person(BOB, 2);
    let fields: [&[u8]; 2] = [b"message", b"1"];
    let sealed = bob
        .public()
        .seal(&mut stream(5), BOB, "my-app/box/v1", &fields, b"hello")
        .expect("sealed");
    let open = |person: &Person, label: &str, sealed: &[u8]| {
        person
            .identity
            .open(label, &fields, sealed)
            .map(|m| m.to_vec())
    };
    assert_eq!(open(&bob, "my-app/box/v1", &sealed), Ok(b"hello".to_vec()));
    assert!(open(&bob, "my-app/box/v2", &sealed).is_err());
    assert!(open(&person(CAROL, 4), "my-app/box/v1", &sealed).is_err());
    assert_eq!(
        open(&bob, "my-app/box/v1", &[9]),
        Err(VaultError::UnknownAlgorithm(9))
    );
    for index in [1, 40, 1100, 1125, sealed.len() - 1] {
        let mut damaged = sealed.clone();
        damaged[index] ^= 1;
        assert!(open(&bob, "my-app/box/v1", &damaged).is_err(), "{index}");
    }
    assert!(open(&bob, "my-app/box/v1", &sealed[..500]).is_err());
}

#[test]
fn codes_and_fingerprints_belong_to_an_account() {
    let bob = person(BOB, 2).public();
    let code = bob.code(BOB).expect("code");
    let groups: Vec<_> = code.split(' ').collect();
    assert_eq!(groups.len(), 6);
    assert!(
        groups
            .iter()
            .all(|group| group.len() == 5 && group.bytes().all(|digit| digit.is_ascii_digit()))
    );
    assert_ne!(bob.code(CAROL).expect("code"), code);
    let mut other = bob.clone();
    other.scheme = "rsauth/sharing/v2".to_owned();
    assert!(matches!(other.code(BOB), Err(VaultError::UnknownScheme(_))));
    let mut short = bob;
    short.encryption.truncate(100);
    assert!(short.code(BOB).is_err());
}

#[test]
fn an_exported_group_goes_on() {
    let shared = shared();
    let export = shared.group.export();
    assert!(!format!("{export:?}").contains(&*export.keys));
    let text = serde_json::to_string(&export).expect("json");
    let again = Group::import(serde_json::from_str(&text).expect("json")).expect("imported");
    assert_eq!(again.header(), shared.group.header());
    assert_eq!(again.keys().kid(), shared.group.keys().kid());
}

#[test]
fn a_group_without_a_grant_cannot_be_opened() {
    let mut shared = shared();
    let mut state = shared.server.state(BOB, 1);
    state.grant = None;
    assert_eq!(shared.bob.open(&state).unwrap_err(), VaultError::Unproven);
}

#[test]
fn an_own_slot_opens_only_for_its_group_and_account_key() {
    let account = account();
    let other = Keys::generate(&mut stream(21));
    let own = OwnKey {
        keys: Keys::generate(&mut stream(22)),
        origin: *other.kid(),
        parent: None,
    };
    let mut slot = OwnSlot::seal(&mut stream(23), &account, GROUP, &own).expect("slot");
    let opened = slot.open(&account, GROUP).expect("opened");
    assert_eq!(opened.keys.export(), own.keys.export());
    assert_eq!(opened.origin, own.origin);
    assert_eq!(opened.parent, None);

    assert_eq!(slot.open(&account, OTHER).err(), Some(VaultError::Damaged));
    assert_eq!(slot.open(&other, GROUP).err(), Some(VaultError::Damaged));
    slot.kid = other.kid().to_string();
    assert_eq!(slot.open(&account, GROUP).err(), Some(VaultError::Damaged));
}

#[test]
fn an_own_slot_with_another_parent_beside_it_is_refused() {
    let account = account();
    let own = OwnKey {
        keys: Keys::generate(&mut stream(22)),
        origin: *account.kid(),
        parent: Some(OTHER.to_owned()),
    };
    let mut slot = OwnSlot::seal(&mut stream(23), &account, GROUP, &own).expect("slot");
    assert_eq!(
        slot.open(&account, GROUP).expect("opened").parent,
        own.parent
    );
    for parent in [Some(GROUP.to_owned()), None] {
        slot.parent = parent;
        assert_eq!(slot.open(&account, GROUP).err(), Some(VaultError::Seal));
    }
}

#[test]
fn a_parent_slot_opens_only_with_the_parent_and_its_key() {
    let parent = Keys::generate(&mut stream(20));
    let group = Keys::generate(&mut stream(21));
    let sealed =
        seal_parent_slot(&mut stream(22), (OTHER, &parent), (GROUP, &group)).expect("slot");
    let opened = open_parent_slot((OTHER, &parent), GROUP, group.kid(), &sealed).expect("opened");
    assert_eq!(opened.export(), group.export());
    let relabeled = Keys::new(parent.key().clone(), *group.kid());
    for (parent, group, kid) in [
        ((CAROL, &parent), GROUP, group.kid()),
        ((OTHER, &group), GROUP, group.kid()),
        ((OTHER, &relabeled), GROUP, group.kid()),
        ((OTHER, &parent), CAROL, group.kid()),
        ((OTHER, &parent), GROUP, parent.kid()),
    ] {
        assert_eq!(
            open_parent_slot(parent, group, kid, &sealed).err(),
            Some(VaultError::Damaged)
        );
    }
}

#[test]
fn slots_have_the_documented_sizes() {
    let account = account();
    let parent = Keys::generate(&mut stream(21));
    let own = OwnKey {
        keys: Keys::generate(&mut stream(22)),
        origin: *account.kid(),
        parent: Some(OTHER.to_owned()),
    };
    let slot = OwnSlot::seal(&mut stream(23), &account, GROUP, &own).expect("slot");
    assert_eq!(
        decode(&slot.sealed, "own slot").expect("decoded").len(),
        105
    );
    assert_eq!(slot.sealed.len(), 140);
    let sealed =
        seal_parent_slot(&mut stream(24), (OTHER, &parent), (GROUP, &own.keys)).expect("slot");
    assert_eq!(decode(&sealed, "parent slot").expect("decoded").len(), 73);
    assert_eq!(sealed.len(), 98);
}

#[test]
fn slots_refuse_authenticated_plaintext_of_the_wrong_size() {
    let account = account();
    let kid = account.kid().to_string();
    for size in [63, 65] {
        let fields = [GROUP, &kid].map(str::as_bytes);
        let sealed = account
            .encrypt(
                &mut stream(20),
                "rsauth/group/own-slot/v1",
                &fields,
                &vec![0; size],
            )
            .expect("encrypted");
        let slot = OwnSlot {
            kid: kid.clone(),
            sealed: encode(&sealed),
            parent: None,
        };
        assert_eq!(slot.open(&account, GROUP).err(), Some(VaultError::Damaged));
    }
    for size in [31, 33] {
        let fields = [OTHER, &kid, GROUP, &kid].map(str::as_bytes);
        let sealed = account
            .encrypt(
                &mut stream(21),
                "rsauth/group/parent-slot/v1",
                &fields,
                &vec![0; size],
            )
            .expect("encrypted");
        assert_eq!(
            open_parent_slot((OTHER, &account), GROUP, account.kid(), &encode(&sealed)).err(),
            Some(VaultError::Damaged)
        );
    }
}

#[test]
fn inherited_needs_a_parent_and_a_manager() {
    let shared = shared();
    let mut header = shared.group.header().clone();
    let sign =
        |header: &GroupHeader| SignedHeader::new(header, &shared.alice.identity).expect("signed");
    header.members[0].inherited = true;
    assert_eq!(sign(&header).read(GROUP), Err(VaultError::Seal));

    header.parent = Some(Parent {
        group: OTHER.to_owned(),
        kid: account().kid().to_string(),
    });
    header.members[1].inherited = true;
    assert_eq!(sign(&header).read(GROUP), Err(VaultError::Seal));
    header.members[1].inherited = false;
    let signed = sign(&header);
    let checked = signed.read(GROUP).expect("valid");
    assert_eq!(
        checked
            .managers()
            .map(|member| member.account.as_str())
            .collect::<Vec<_>>(),
        [ALICE]
    );
    assert_eq!(
        checked
            .own_people()
            .map(|member| member.account.as_str())
            .collect::<Vec<_>>(),
        [BOB]
    );

    let mut export = shared.group.export();
    export.header = checked;
    let group = Group::import(export).expect("imported nested group");
    let mut alice = shared.alice;
    assert_eq!(
        alice.change(25, &group, &[], false).err(),
        Some(VaultError::invalid(
            "a group inside another one changes with the key ring"
        ))
    );

    let mut state = shared.server.state(BOB, 1);
    state.headers = vec![signed];
    let mut bob = shared.bob;
    assert_eq!(
        bob.open(&state).err(),
        Some(VaultError::invalid(
            "a group inside another one opens with the key ring"
        ))
    );
    state.grant = None;
    assert_eq!(
        bob.open(&state).err(),
        Some(VaultError::invalid(
            "a group inside another one opens with the key ring"
        ))
    );
}

#[test]
fn a_header_rejects_an_invalid_parent_and_an_oversized_member_list() {
    let shared = shared();
    let mut header = shared.group.header().clone();
    let sign =
        |header: &GroupHeader| SignedHeader::new(header, &shared.alice.identity).expect("signed");
    let kid = account().kid().to_string();
    for (group, kid) in [
        (GROUP, kid.as_str()),
        ("invalid", kid.as_str()),
        (OTHER, "invalid"),
    ] {
        header.parent = Some(Parent {
            group: group.to_owned(),
            kid: kid.to_owned(),
        });
        assert_eq!(sign(&header).read(GROUP), Err(VaultError::Seal));
    }
    header.parent = None;
    for number in header.members.len()..=crate::MAX_MEMBERS {
        let mut member = header.members[1].clone();
        member.account = format!("0196a2b4-7c1d-7e3f-8a9b-{number:012x}");
        if header.members.len() == crate::MAX_MEMBERS {
            assert!(sign(&header).read(GROUP).is_ok());
        }
        header.members.push(member);
    }
    assert_eq!(sign(&header).read(GROUP), Err(VaultError::Seal));
}

#[test]
fn a_header_without_inherited_is_refused() {
    let shared = shared();
    let mut signed = shared.server.headers[0].clone();
    signed.header = signed.header.replace(",\"inherited\":false", "");
    assert_eq!(signed.read(GROUP), Err(VaultError::Seal));
}

#[test]
fn the_trust_position_starts_at_zero_and_only_advances() {
    let mut trust: Trust = serde_json::from_value(json!({
        "people": {}, "groups": {}, "earlier": [],
    }))
    .expect("earlier trust format");
    assert_eq!(trust.position(), 0);
    trust.reached(-1);
    assert_eq!(trust.position(), 0);
    trust.reached(25);
    trust.reached(12);
    assert_eq!(trust.position(), 25);
    assert_eq!(serde_json::to_value(trust).expect("trust")["position"], 25);
}

/// Fixed inputs and every sharing format they produce (`sharing-vectors.json`), which the
/// TypeScript package checks as well. Run with `RSAUTH_VAULT_VECTORS=write` to write the file
/// after a deliberate format change.
#[test]
fn matches_the_sharing_vectors() {
    let mut shared = shared();
    let mut carol = person(CAROL, 4);
    shared.alice.accept(&carol);
    carol.accept(&shared.alice);
    let first = shared.group.keys().clone();
    let record = first
        .seal_json(&mut stream(9), LABEL, "note", "1", r#"{"text":"hi"}"#)
        .expect("sealed");
    let seats = [seat(&shared.alice, true), seat(&carol, false)];
    changed(&mut shared, &seats, false).expect("changed");
    let keys = Keys::generate(&mut stream(20));
    let body = carol
        .identity
        .save(&mut stream(30), &keys, &carol.trust, 0)
        .expect("saved");
    let sealed = carol
        .public()
        .seal(
            &mut stream(5),
            CAROL,
            "my-app/box/v1",
            &[b"message", b"1"],
            b"hello",
        )
        .expect("sealed");
    let parent_seed = 24;
    let parent = Keys::generate(&mut stream(parent_seed));
    let mut own = OwnKey {
        keys: first.clone(),
        origin: *keys.kid(),
        parent: None,
    };
    let own_slot = OwnSlot::seal(&mut stream(25), &keys, GROUP, &own).expect("own slot");
    own.parent = Some(OTHER.to_owned());
    let nested_own_slot = OwnSlot::seal(&mut stream(26), &keys, GROUP, &own).expect("own slot");
    let parent_slot =
        seal_parent_slot(&mut stream(27), (OTHER, &parent), (GROUP, &first)).expect("parent slot");
    let mut nested = shared.group.header().clone();
    nested.parent = Some(Parent {
        group: OTHER.to_owned(),
        kid: parent.kid().to_string(),
    });
    nested.members[0].inherited = true;
    let nested_header = SignedHeader::new(&nested, &shared.alice.identity).expect("signed");
    let state = shared.server.state(CAROL, 2);
    let mut ring = KeyRing::new();
    let mut ring_trust = carol.trust.clone();
    let mut round = ring.begin(carol.access, &ring_trust);
    round
        .add(
            &keys,
            GroupPage {
                history: "0195a2b4-7c1d-7e3f-8a9b-0000000000e1".to_owned(),
                kid: keys.kid().to_string(),
                position: 2,
                revision: 1,
                groups: vec![state.clone()],
                more: false,
                gone: Vec::new(),
            },
        )
        .expect("group page");
    let caller = Caller {
        identity: &carol.identity,
        keys: &keys,
        access: carol.access,
    };
    assert!(
        ring.apply(caller, &mut ring_trust, round)
            .expect("applied")
            .is_empty()
    );
    let before = ring.before_records();
    ring.after_records(&before, &[GROUP.to_owned()]);
    let sealed_ring = ring
        .seal(&mut stream(28), &keys, CAROL)
        .expect("sealed ring");
    let actual = json!({
        "comment": "rsauth-vault sharing test vectors (ADR-024 and ADR-031). Random bytes come from a counter stream.",
        "account": CAROL,
        "keys": *keys.export(),
        "identity": *carol.identity.export(),
        "code": carol.public().code(CAROL).expect("code"),
        "fingerprint": carol.public().fingerprint(CAROL).expect("fingerprint"),
        "sharing": {
            "revision": 1,
            "kid": body.kid,
            "publicKey": body.public_key,
            "sealed": body.sealed,
            "trust": body.trust,
        },
        "group": GROUP,
        "ring": sealed_ring,
        "parent": OTHER,
        "parentSeed": parent_seed,
        "ownSlot": own_slot,
        "nestedOwnSlot": nested_own_slot,
        "parentSlot": parent_slot,
        "nestedHeader": nested_header,
        "state": {
            "headers": state.headers,
            "grant": state.grant,
            "past": state.past,
            "members": state.members,
        },
        "groupKeys": *shared.group.keys().export(),
        "record": { "label": LABEL, "kind": "note", "id": "1", "json": "{\"text\":\"hi\"}", "envelope": record },
        "box": {
            "label": "my-app/box/v1",
            "fields": ["message", "1"],
            "plaintext": encode(b"hello"),
            "sealed": encode(&sealed),
        },
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/sharing-vectors.json");
    if std::env::var("RSAUTH_VAULT_VECTORS").as_deref() == Ok("write") {
        let text = serde_json::to_string_pretty(&actual).expect("json") + "\n";
        std::fs::write(path, text).expect("written");
    }
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("json");
    assert_eq!(actual, expected);
    let ring = KeyRing::unseal(&keys, CAROL, expected["ring"].as_str().expect("ring"))
        .expect("opened ring");
    let current = shared.group.keys();
    let opened = ring
        .admit(GROUP, &current.kid().to_string())
        .expect("current key");
    assert_eq!(opened.export(), current.export());
    assert_eq!(
        ring.admit(GROUP, &first.kid().to_string()).unwrap_err(),
        VaultError::OtherKey
    );
    let parent_id = expected["parent"].as_str().expect("parent id");
    for (field, parent) in [("ownSlot", None), ("nestedOwnSlot", Some(parent_id))] {
        let slot: OwnSlot = serde_json::from_value(expected[field].clone()).expect("own slot");
        let opened = slot.open(&keys, GROUP).expect("opened");
        assert_eq!(opened.keys.export(), first.export());
        assert_eq!(opened.origin, *keys.kid());
        assert_eq!(opened.parent.as_deref(), parent);
    }
    let parent_seed =
        u8::try_from(expected["parentSeed"].as_u64().expect("parent seed")).expect("a byte");
    let parent = Keys::generate(&mut stream(parent_seed));
    let slot = expected["parentSlot"].as_str().expect("parent slot");
    let opened = open_parent_slot((parent_id, &parent), GROUP, first.kid(), slot).expect("opened");
    assert_eq!(opened.export(), first.export());

    let signed: SignedHeader =
        serde_json::from_value(expected["nestedHeader"].clone()).expect("signed header");
    let header = signed.read(GROUP).expect("read");
    signed
        .check(&shared.alice.public().signing)
        .expect("signature");
    assert_eq!(header, nested);
    assert!(
        header
            .member(&header.signer)
            .is_some_and(|member| member.inherited && member.manager)
    );
    let stored: Sharing = serde_json::from_value(expected["sharing"].clone()).expect("sharing");
    let (identity, mut trust) = stored
        .open(&keys, CAROL, 0, Access::OnlyMyDevices)
        .expect("opened");
    let state: GroupState = serde_json::from_value(expected["state"].clone()).expect("state");
    let group = identity
        .open_group(&mut trust, GROUP, &state, Access::OnlyMyDevices)
        .expect("opened");
    let old = group.key(first.kid().to_string().as_str()).expect("past");
    assert_eq!(old.export(), first.export());
    let boxed = decode(expected["box"]["sealed"].as_str().expect("text"), "box").expect("text");
    let opened = identity
        .open("my-app/box/v1", &[b"message", b"1"], &boxed)
        .expect("opened");
    assert_eq!(&*opened, b"hello");
}

/// A server keeps what the client sent.
fn stored(body: SaveSharing) -> Sharing {
    Sharing {
        revision: body.revision + 1,
        kid: body.kid,
        public_key: body.public_key,
        sealed: body.sealed,
        trust: body.trust,
    }
}

#[test]
fn a_replaced_data_key_writes_no_state() {
    let shared = shared();
    let identity = &shared.alice.identity;
    let old = Keys::generate(&mut stream(20));
    let fresh = Keys::generate(&mut stream(21));
    let save = |keys: &Keys, trust: &Trust, revision| {
        let body = identity.save(&mut stream(30), keys, trust, revision);
        stored(body.expect("saved"))
    };
    // The rotation stored the state under the new key, revision 6.
    let current = save(&fresh, &shared.alice.trust, 5);
    current
        .open(&fresh, ALICE, 6, Access::OnlyMyDevices)
        .expect("opened");

    // The holder of the old key puts a key of their own in Bob's place, with a higher revision.
    let mut trust = shared.alice.trust.clone();
    let mallory = person(BOB, 77);
    trust
        .accept(BOB, &mallory.public(), true)
        .expect("forged pin");
    let forged = save(&old, &trust, 6);
    assert_eq!(
        forged.open(&fresh, ALICE, 6, Access::OnlyMyDevices).err(),
        Some(VaultError::OtherKey)
    );
    let relabelled = Sharing {
        kid: fresh.kid().to_string(),
        ..forged.clone()
    };
    assert_eq!(
        relabelled
            .open(&fresh, ALICE, 6, Access::OnlyMyDevices)
            .err(),
        Some(VaultError::Damaged)
    );
    // They also know the sharing key, which the person did not replace: the genuine seal of it
    // beside their list of accepted keys does not open either.
    let mixed = Sharing {
        trust: forged.trust,
        revision: forged.revision,
        ..current
    };
    assert_eq!(
        mixed.open(&fresh, ALICE, 6, Access::OnlyMyDevices).err(),
        Some(VaultError::Damaged)
    );
}

#[test]
fn a_replaced_sharing_key_introduces_no_group() {
    let mut shared = shared();
    let old = shared.alice.identity.clone();
    shared.alice.identity = shared
        .alice
        .trust
        .replace(&mut stream(120), &old)
        .expect("replaced");
    // A group the account knows still opens.
    shared
        .alice
        .open(&shared.server.state(ALICE, 1))
        .expect("known");

    let mut thief = Person {
        identity: old.clone(),
        trust: Trust::new(),
        access: Access::OnlyMyDevices,
    };
    thief.accept(&shared.bob);
    let seats = [
        Seat {
            account: ALICE.to_owned(),
            key: old.public(),
            manager: true,
        },
        seat(&shared.bob, true),
    ];
    let (_, change) = thief.create(130, OTHER, &seats).expect("created");
    let mut server = Server::default();
    server.take(&change);
    let alice = &mut shared.alice;
    let opened = alice.identity.open_group(
        &mut alice.trust,
        OTHER,
        &server.state(ALICE, 1),
        Access::OnlyMyDevices,
    );
    assert_eq!(opened.err(), Some(VaultError::Seal));
}
