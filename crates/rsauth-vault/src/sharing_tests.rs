//! Sharing keys, trust, and groups (ADR-024), against a server that is honest and one that is not.

use serde_json::{Value, json};

use crate::encoding::{decode, encode};
use crate::group::{GroupHeader, GroupState, PastKey, Person as GroupPerson, SignedHeader};
use crate::tests::stream;
use crate::{
    Access, Caller, Changed, Envelope, GroupEdit, HeldGroup, Identity, KeyChange, KeyRing, Keys,
    Operation, OwnKey, OwnSlot, Parent, People, Planned, PublicKey, SaveSharing, Sharing,
    SharingChanges, Trust, VaultError, open_parent_slot, seal_parent_slot,
};

pub(crate) const ALICE: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000000a";
pub(crate) const BOB: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000000b";
pub(crate) const CAROL: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000000c";
pub(crate) const GROUP: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000f1";
pub(crate) const OTHER: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000f2";
pub(crate) const HISTORY: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000e1";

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
        access: Access::EndToEnd,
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

    pub(crate) fn ring(&self) -> KeyRing {
        let mut ring = KeyRing::new();
        ring.begin(self.access, &self.trust);
        ring
    }

    pub(crate) fn plan(
        &mut self,
        ring: &mut KeyRing,
        keys: &Keys,
        seed: u8,
        operations: &[Operation],
        people: &People,
    ) -> Result<SharingChanges, VaultError> {
        let caller = Caller {
            identity: &self.identity,
            keys,
            access: self.access,
        };
        let plan = ring.plan(
            &mut stream(seed),
            caller,
            (&self.trust, 1),
            operations,
            people,
        )?;
        let Planned::Ready(plan) = plan else {
            panic!("the fixture supplies every requested key and expects a change");
        };
        let changes = plan.request().clone();
        ring.done(
            &mut self.trust,
            *plan,
            &Changed {
                history: HISTORY.to_owned(),
                position: 1,
                revision: None,
            },
        );
        Ok(changes)
    }
}

pub(crate) fn people<'a>(members: impl IntoIterator<Item = &'a Person>) -> People {
    members
        .into_iter()
        .map(|person| (person.identity.account().to_owned(), Some(person.public())))
        .collect()
}

pub(crate) fn share(group: &str, members: Vec<String>) -> [Operation; 2] {
    [
        Operation::Create {
            group: group.to_owned(),
            parent: None,
        },
        Operation::Share {
            group: group.to_owned(),
            people: members,
            inside: Vec::new(),
        },
    ]
}

/// What the server keeps, and what it answers to each member.
#[derive(Clone, Default)]
pub(crate) struct Server {
    pub(crate) headers: Vec<SignedHeader>,
    grants: Vec<(String, String)>,
    past: Vec<PastKey>,
    members: Vec<GroupPerson>,
    slot: Option<String>,
}

impl Server {
    pub(crate) fn take_edit(&mut self, edit: &GroupEdit) {
        let head = edit
            .headers
            .last()
            .expect("header")
            .read(&edit.id)
            .expect("valid header");
        if let Some(past) = &edit.past {
            self.past.push(PastKey {
                kid: past.kid.clone(),
                next_kid: head.kid.clone(),
                wrap: past.wrap.clone(),
            });
            self.grants.clear();
        }
        self.members = head
            .own_people()
            .map(|member| GroupPerson {
                account: member.account.clone(),
                accepted: true,
                open: false,
                fingerprint: member.fingerprint.clone(),
                signing: member.signing.clone(),
                vouch: None,
            })
            .collect();
        self.grants.extend(
            edit.grants
                .iter()
                .map(|one| (one.account.clone(), one.sealed.clone())),
        );
        if let Some(slot) = &edit.slot {
            self.slot = Some(slot.clone());
        } else if head.parent.is_none() {
            self.slot = None;
        }
        self.headers.extend_from_slice(&edit.headers);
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
            slot: self.slot.clone(),
            accepted: true,
            grant: grant.map(|(_, sealed)| sealed.clone()),
            past: self.past.clone(),
            members: self.members.clone(),
            rest: None,
        }
    }
}

struct Shared {
    alice: Person,
    bob: Person,
    server: Server,
    group: HeldGroup,
}

fn shared() -> Shared {
    let mut alice = person(ALICE, 1);
    let mut bob = person(BOB, 2);
    alice.accept(&bob);
    bob.accept(&alice);
    let mut writer = alice.ring();
    let request = alice
        .plan(
            &mut writer,
            &account(),
            3,
            &share(GROUP, vec![BOB.to_owned()]),
            &people([&bob]),
        )
        .unwrap();
    let group = writer.group(GROUP).unwrap().clone();
    let mut server = Server::default();
    server.take_edit(&request.groups[0]);
    Shared {
        alice,
        bob,
        server,
        group,
    }
}

fn read_group(
    reader: &mut Person,
    ring: &mut KeyRing,
    keys: &Keys,
    state: GroupState,
) -> Result<(), VaultError> {
    let caller = Caller {
        identity: &reader.identity,
        keys,
        access: reader.access,
    };
    let results = ring.retry(
        caller,
        &mut reader.trust,
        vec![(state.id.clone(), Some(state))],
    )?;
    if let Some((_, error)) = results.into_iter().next() {
        return Err(error);
    }
    Ok(())
}

#[test]
fn a_sharing_key_is_used_only_once_accepted() {
    let mut alice = person(ALICE, 1);
    let bob = person(BOB, 2);
    let mut ring = alice.ring();
    let operations = share(GROUP, vec![BOB.to_owned()]);
    let keys = account();
    let candidates = people([&bob]);
    assert_eq!(
        alice
            .plan(&mut ring, &keys, 3, &operations, &candidates)
            .unwrap_err(),
        VaultError::Untrusted(BOB.to_owned())
    );
    assert!(ring.group(GROUP).is_none());
    alice.accept(&bob);
    assert!(
        alice
            .plan(&mut ring, &keys, 3, &operations, &candidates)
            .is_ok()
    );
    assert!(ring.group(GROUP).is_some());
}

#[test]
fn a_signed_header_requires_the_exact_text_and_signing_key() {
    let shared = shared();
    let signed = &shared.server.headers[0];
    assert!(signed.check(&shared.alice.public().signing).is_ok());
    assert_eq!(
        signed.check(&shared.bob.public().signing),
        Err(VaultError::Seal)
    );
    let mut changed = signed.clone();
    changed.header.push(' ');
    assert_eq!(
        changed.check(&shared.alice.public().signing),
        Err(VaultError::Seal)
    );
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
    assert!(!format!("{body:?}").contains(body.proof.as_str()));
    let stored = Sharing {
        revision: 5,
        kid: body.kid.clone(),
        public_key: body.public_key.clone(),
        sealed: body.sealed.clone(),
        trust: body.trust,
    };
    let (opened, book) = stored
        .open(&keys, ALICE, 5, Access::EndToEnd)
        .expect("opened");
    assert_eq!(opened.export(), identity.export());
    assert_eq!(&book, trust);
    assert_eq!(
        stored.open(&keys, ALICE, 6, Access::EndToEnd).unwrap_err(),
        VaultError::Rollback
    );
    assert!(stored.open(&keys, BOB, 5, Access::EndToEnd).is_err());
    let other = Keys::generate(&mut stream(21));
    assert_eq!(
        stored.open(&other, ALICE, 5, Access::EndToEnd).unwrap_err(),
        VaultError::OtherKey
    );
    let mut relabeled = stored.clone();
    relabeled.revision = 7;
    assert!(relabeled.open(&keys, ALICE, 5, Access::EndToEnd).is_err());
    let mut swapped = stored;
    swapped.public_key = shared.bob.public();
    assert!(swapped.open(&keys, ALICE, 5, Access::EndToEnd).is_err());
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
fn a_group_without_a_grant_cannot_be_opened() {
    let mut shared = shared();
    let mut ring = shared.bob.ring();
    let mut state = shared.server.state(BOB, 1);
    state.grant = None;
    assert_eq!(
        read_group(&mut shared.bob, &mut ring, &account(), state),
        Err(VaultError::Unproven)
    );
    assert!(ring.group(GROUP).is_none());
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
    let mut header = shared.group.header().unwrap().clone();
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
}

#[test]
fn a_header_rejects_an_invalid_parent_and_an_oversized_member_list() {
    let shared = shared();
    let mut header = shared.group.header().unwrap().clone();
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

#[test]
fn matches_the_sharing_vectors() {
    let expected: Value =
        serde_json::from_str(include_str!("../sharing-vectors.json")).expect("vectors");
    let keys = Keys::import(expected["keys"].as_str().expect("keys")).expect("vault keys");
    let stored: Sharing = serde_json::from_value(expected["sharing"].clone()).expect("sharing");
    let (identity, trust) = stored
        .open(&keys, CAROL, 0, Access::EndToEnd)
        .expect("opened");
    assert_eq!(
        identity.export().as_str(),
        expected["identity"].as_str().unwrap()
    );
    assert_eq!(identity.public().code(CAROL).unwrap(), expected["code"]);
    assert_eq!(
        identity.public().fingerprint(CAROL).unwrap(),
        expected["fingerprint"]
    );
    let mut carol = Person {
        identity,
        trust,
        access: Access::EndToEnd,
    };
    let mut state: GroupState = serde_json::from_value(expected["state"].clone()).expect("state");
    state.id = GROUP.to_owned();
    state.accepted = true;
    let mut ring = carol.ring();
    read_group(&mut carol, &mut ring, &keys, state).expect("opened group");
    let group = ring.group(GROUP).unwrap();
    let current = group.keys();
    assert_eq!(
        current.export().as_str(),
        expected["groupKeys"].as_str().unwrap()
    );
    let record = &expected["record"];
    let envelope: Envelope =
        serde_json::from_value(record["envelope"].clone()).expect("record envelope");
    let latest = current.kid().to_string();
    let first = group.key(&envelope.kid).expect("past key");
    let read: Value = first
        .open_value(
            record["label"].as_str().unwrap(),
            record["kind"].as_str().unwrap(),
            record["id"].as_str().unwrap(),
            &envelope,
        )
        .expect("old record");
    assert_eq!(
        read,
        serde_json::from_str::<Value>(record["json"].as_str().unwrap()).unwrap()
    );

    let ring =
        KeyRing::unseal(&keys, CAROL, expected["ring"].as_str().unwrap()).expect("opened ring");
    assert_eq!(
        ring.admit(GROUP, &latest).unwrap().export(),
        current.export()
    );
    assert_eq!(
        ring.admit(GROUP, &envelope.kid).unwrap_err(),
        VaultError::OtherKey
    );
    assert_eq!(
        ring.group(GROUP)
            .unwrap()
            .key(&envelope.kid)
            .unwrap()
            .export(),
        first.export()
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
    let slot = expected["parentSlot"].as_str().unwrap();
    assert_eq!(
        open_parent_slot((parent_id, &parent), GROUP, first.kid(), slot)
            .unwrap()
            .export(),
        first.export()
    );

    let signed: SignedHeader =
        serde_json::from_value(expected["nestedHeader"].clone()).expect("signed header");
    let header = signed.read(GROUP).expect("read");
    signed
        .check(&person(ALICE, 1).public().signing)
        .expect("signature");
    assert_eq!(header.parent.as_ref().unwrap().group, parent_id);
    assert!(
        header
            .member(&header.signer)
            .is_some_and(|member| member.inherited && member.manager)
    );
    let boxed = decode(expected["box"]["sealed"].as_str().unwrap(), "box").unwrap();
    let opened = carol
        .identity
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
        .open(&fresh, ALICE, 6, Access::EndToEnd)
        .expect("opened");

    // The holder of the old key puts a key of their own in Bob's place, with a higher revision.
    let mut trust = shared.alice.trust.clone();
    let mallory = person(BOB, 77);
    trust
        .accept(BOB, &mallory.public(), true)
        .expect("forged pin");
    let forged = save(&old, &trust, 6);
    assert_eq!(
        forged.open(&fresh, ALICE, 6, Access::EndToEnd).err(),
        Some(VaultError::OtherKey)
    );
    let relabelled = Sharing {
        kid: fresh.kid().to_string(),
        ..forged.clone()
    };
    assert_eq!(
        relabelled.open(&fresh, ALICE, 6, Access::EndToEnd).err(),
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
        mixed.open(&fresh, ALICE, 6, Access::EndToEnd).err(),
        Some(VaultError::Damaged)
    );
}

#[test]
fn a_replaced_sharing_key_reads_known_groups_only() {
    let mut alice = person(ALICE, 1);
    let old = alice.identity.clone();
    let keys = account();
    let candidates = People::new();
    let mut writer = alice.ring();
    let known = alice
        .plan(
            &mut writer,
            &keys,
            3,
            &share(GROUP, Vec::new()),
            &candidates,
        )
        .unwrap();
    let seen = alice.trust.clone();
    let unseen = alice
        .plan(
            &mut writer,
            &keys,
            5,
            &share(OTHER, Vec::new()),
            &candidates,
        )
        .unwrap();
    alice.trust = seen;
    alice.identity = alice
        .trust
        .replace(&mut stream(120), &old)
        .expect("replaced");
    let mut device = alice.ring();
    let mut server = Server::default();
    server.take_edit(&known.groups[0]);
    read_group(&mut alice, &mut device, &keys, server.state(ALICE, 1)).expect("known group");
    let mut server = Server::default();
    server.take_edit(&unseen.groups[0]);
    assert_eq!(
        read_group(&mut alice, &mut device, &keys, server.state(ALICE, 1)),
        Err(VaultError::Seal)
    );
    assert!(device.group(OTHER).is_none());
}

#[test]
fn turning_off_end_to_end_encryption_gives_a_notice() {
    let mut bob = person(BOB, 2);
    let alice = person(ALICE, 1);
    bob.accept(&alice);
    bob.trust.saw_open(ALICE, true);
    assert_eq!(bob.trust.notices().count(), 0, "first sight only remembers");
    bob.trust.saw_open(ALICE, false);
    assert_eq!(bob.trust.notices().count(), 0);
    bob.trust.saw_open(ALICE, true);
    let notices: Vec<_> = bob.trust.notices().collect();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].1.change, KeyChange::ServerCanOpen);
    assert!(!bob.trust.held(ALICE));
    bob.trust.dismiss(ALICE);
    assert_eq!(bob.trust.notices().count(), 0);
}

#[test]
fn the_switch_covers_a_change_whose_notice_is_open() {
    let mut alice = person(ALICE, 1);
    let (bob, next) = (person(BOB, 2), person(BOB, 90));
    alice.accept(&bob);
    assert!(alice.trust.take(BOB, &next.public()).unwrap());
    assert!(!alice.trust.held(BOB));

    alice.trust.stop_on_change(true);
    assert!(alice.trust.held(BOB));
    assert!(!alice.trust.take(BOB, &next.public()).unwrap());
    alice.trust.dismiss(BOB);
    alice.trust.accept(BOB, &next.public(), false).unwrap();
    assert!(alice.trust.held(BOB), "nobody compared the codes");
    let mut ring = alice.ring();
    let operations = share(GROUP, vec![BOB.to_owned()]);
    let planned = alice.plan(&mut ring, &account(), 3, &operations, &people([&next]));
    assert_eq!(planned.unwrap_err(), VaultError::KeyChanged(BOB.to_owned()));

    alice.accept(&next);
    assert!(!alice.trust.held(BOB));
    assert_eq!(alice.trust.notices().count(), 0);
    let planned = alice.plan(&mut ring, &account(), 3, &operations, &people([&next]));
    assert!(planned.is_ok());
}

#[test]
fn turning_the_switch_off_lets_sharing_go_on() {
    let mut alice = person(ALICE, 1);
    let next = person(BOB, 90);
    alice.accept(&person(BOB, 2));
    alice.trust.stop_on_change(true);
    assert!(!alice.trust.take(BOB, &next.public()).unwrap());
    assert!(alice.trust.held(BOB));
    alice.trust.stop_on_change(false);
    assert!(!alice.trust.held(BOB));
    assert!(alice.trust.take(BOB, &next.public()).unwrap());
}

#[test]
fn a_person_keeps_a_bounded_number_of_replaced_keys() {
    let mut alice = person(ALICE, 1);
    let keys: Vec<_> = (100..115).map(|seed| person(BOB, seed)).collect();
    for key in &keys {
        alice.accept(key);
    }
    let replaced = |trust: &Trust| {
        let json = serde_json::to_value(trust).unwrap();
        json["people"][BOB]["replaced"]
            .as_array()
            .map_or(0, Vec::len)
    };
    assert_eq!(replaced(&alice.trust), 8);
    alice.accept(&keys[10]);
    assert_eq!(replaced(&alice.trust), 4, "the later keys did not hold");
}

/// `next` with `signer`'s signature, as the server hands it out.
fn signed(signer: &Person, next: &Person) -> PublicKey {
    let mut key = next.public();
    key.vouch = Some(signer.identity.vouch_for(&key).unwrap());
    key
}

fn changes(trust: &Trust) -> Vec<(KeyChange, String)> {
    let notices = trust.notices();
    notices
        .map(|(_, notice)| (notice.change, notice.code().unwrap()))
        .collect()
}

#[test]
fn a_key_signed_by_the_accepted_one_is_confirmed() {
    let (bob, next, last) = (person(BOB, 2), person(BOB, 90), person(BOB, 91));
    for stop in [true, false] {
        let mut alice = person(ALICE, 1);
        alice.accept(&bob);
        alice.trust.stop_on_change(stop);
        alice.trust.take(BOB, &signed(&bob, &next)).unwrap();
        let code = next.public().code(BOB).unwrap();
        assert_eq!(changes(&alice.trust), [(KeyChange::EndToEnd, code)]);
        assert_eq!(alice.trust.held(BOB), stop);
    }
    // The signed key confirms the one after it.
    let mut alice = person(ALICE, 1);
    alice.accept(&bob);
    assert!(alice.trust.take(BOB, &signed(&bob, &next)).unwrap());
    assert!(alice.trust.take(BOB, &signed(&next, &last)).unwrap());
    let code = last.public().code(BOB).unwrap();
    assert_eq!(changes(&alice.trust), [(KeyChange::EndToEnd, code)]);
}

#[test]
fn a_signature_counts_only_for_its_key_and_its_signer() {
    let (bob, next, other) = (person(BOB, 2), person(BOB, 90), person(BOB, 91));
    let mut moved = other.public();
    moved.vouch = signed(&bob, &next).vouch;
    for key in [moved, signed(&next, &other), signed(&other, &other)] {
        let mut alice = person(ALICE, 1);
        alice.accept(&bob);
        assert!(alice.trust.take(BOB, &key).unwrap());
        let code = other.public().code(BOB).unwrap();
        assert_eq!(changes(&alice.trust), [(KeyChange::NotConfirmed, code)]);
    }
}

#[test]
fn a_change_that_is_not_confirmed_stays_so() {
    let (bob, next, last) = (person(BOB, 2), person(BOB, 90), person(BOB, 91));
    let code = |who: &Person| who.public().code(BOB).unwrap();
    for stop in [true, false] {
        for dismissed in [true, false] {
            let mut alice = person(ALICE, 1);
            alice.accept(&bob);
            alice.trust.stop_on_change(stop);
            alice.trust.take(BOB, &next.public()).unwrap();
            if dismissed {
                alice.trust.dismiss(BOB);
            }
            alice.trust.take(BOB, &signed(&next, &last)).unwrap();
            assert_eq!(
                changes(&alice.trust),
                [(KeyChange::NotConfirmed, code(&last))]
            );
            assert_eq!(alice.trust.held(BOB), stop, "sharing goes on by default");
        }
    }
    // Also while the accepted key signs yet another one and the person has not seen the first.
    let mut alice = person(ALICE, 1);
    alice.accept(&bob);
    alice.trust.stop_on_change(true);
    alice.trust.take(BOB, &next.public()).unwrap();
    alice.trust.take(BOB, &signed(&bob, &last)).unwrap();
    assert_eq!(
        changes(&alice.trust),
        [(KeyChange::NotConfirmed, code(&last))]
    );
    // Once the person accepted the key, it confirms the next one.
    let mut alice = person(ALICE, 1);
    alice.accept(&bob);
    alice.trust.take(BOB, &next.public()).unwrap();
    alice.accept(&next);
    alice.trust.take(BOB, &signed(&next, &last)).unwrap();
    assert_eq!(changes(&alice.trust), [(KeyChange::EndToEnd, code(&last))]);
}

#[test]
fn who_can_open_an_account_is_a_notice_of_its_own() {
    let (bob, next) = (person(BOB, 2), person(BOB, 90));
    for stop in [true, false] {
        let mut alice = person(ALICE, 1);
        alice.accept(&bob);
        alice.trust.stop_on_change(stop);
        alice.trust.saw_open(BOB, false);
        alice.trust.take(BOB, &next.public()).unwrap();
        alice.trust.saw_open(BOB, true);
        let shown: Vec<_> = changes(&alice.trust).into_iter().map(|one| one.0).collect();
        assert_eq!(shown, [KeyChange::NotConfirmed, KeyChange::ServerCanOpen]);
        assert_eq!(alice.trust.held(BOB), stop);
        alice.trust.dismiss(BOB);
        assert_eq!(alice.trust.notices().count(), usize::from(stop));
        assert_eq!(alice.trust.held(BOB), stop);
        alice.accept(&next);
        assert_eq!(alice.trust.notices().count(), 0);
    }
}
