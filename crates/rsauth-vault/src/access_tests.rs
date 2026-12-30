//! Who can open an account (ADR-029), against a server that is honest and one that lies.
//!
//! [`World`] is everything the server stores, so a lying server here has what a real one has: the
//! data key and the sharing key of every account it could ever open.

mod transfer;

use serde_json::json;

use crate::sharing_tests::{ALICE, BOB, GROUP, HISTORY, Person, Server, people, person, share};
use crate::tests::stream;
use crate::{
    Access, Caller, Current, DeviceKey, Familiarity, GroupPage, GroupState, Header, Identity,
    KeyRing, Keys, Kid, Memory, Operation, RecoveryKey, RetiredKey, Rotation, Secret, ServerKey,
    Slot, SlotKind, Standing, State, Trust, VaultError, hand_over, new_id, standing, unlock,
};

const LABEL: &str = "my-app/record/v1";

fn server() -> ServerKey {
    ServerKey::new(&[4; 32])
}

fn recovery() -> RecoveryKey {
    RecoveryKey::new([5; 32])
}

fn recovery_slot(keys: &Keys, seed: u8) -> Slot {
    let mut random = stream(seed);
    let id = new_id(&mut random);
    keys.recovery(&mut random, &id, "Recovery key", &recovery())
        .expect("slot")
}

fn open_personal(header: &Header) -> Result<Keys, VaultError> {
    let slot = header.slots.iter();
    let slot = slot.clone().find(|slot| slot.kind == SlotKind::RecoveryKey);
    let id = &slot.ok_or(VaultError::MissingSlot)?.id;
    unlock(header, id, &Secret::RecoveryKey(&recovery()), None)
}

/// What the server stores of one account.
#[derive(Clone)]
struct World {
    header: Option<Header>,
    retired: Vec<RetiredKey>,
    /// Every data key it was ever given.
    known: Vec<Keys>,
}

impl World {
    fn header(&self) -> &Header {
        self.header.as_ref().expect("a vault")
    }

    /// Answers `POST /auth/vault/open` with the last key it was given.
    fn hand_over(&self, device: &DeviceKey) -> String {
        let keys = self.known.last().expect("a key");
        hand_over(&mut stream(77), device.public(), ALICE, keys).expect("sealed")
    }

    fn take(&mut self, rotation: &Rotation, header: Header) {
        self.retired.push(RetiredKey {
            kid: self.header().kid.clone(),
            epoch: rotation.epoch,
            next_kid: Some(rotation.kid.clone()),
            seal: Some(rotation.retired_seal.clone()),
            wrap: Some(rotation.retired_wrap.clone()),
        });
        self.header = Some(header);
    }

    fn start_over(&mut self) {
        let header = self.header.take().expect("a vault");
        self.retired.push(RetiredKey {
            kid: header.kid,
            epoch: header.epoch,
            next_kid: None,
            seal: None,
            wrap: None,
        });
    }
}

#[derive(Clone)]
struct Device {
    keys: Option<Keys>,
    memory: Memory,
}

impl Device {
    fn new() -> Self {
        Self {
            keys: None,
            memory: Memory::new(),
        }
    }

    /// Reads the vault, and does what an application does without asking the person.
    fn sync(&mut self, world: &World) -> Result<Standing, VaultError> {
        let ask = |device: &Self| {
            let header = world.header.as_ref();
            standing(device.keys.as_ref(), &device.memory, header, &world.retired)
        };
        let mut state = ask(self)?;
        if state == Standing::AskServer {
            let request = DeviceKey::new(&[6; 32]);
            let sealed = world.hand_over(&request);
            self.keys = Some(request.open(&self.memory, world.header(), ALICE, &sealed)?);
            state = ask(self)?;
        }
        if let Standing::Ready(memory) = &state {
            self.memory = memory.clone();
        }
        Ok(state)
    }

    fn unlock(&mut self, world: &World) -> Result<Standing, VaultError> {
        self.keys = Some(open_personal(world.header())?);
        self.sync(world)
    }

    fn keys(&self) -> &Keys {
        self.keys.as_ref().expect("a key")
    }
}

fn ready(state: Result<Standing, VaultError>) -> Access {
    match state.expect("a standing") {
        Standing::Ready(memory) => memory.access().expect("known"),
        other => panic!("not ready: {other:?}"),
    }
}

/// A new account that the server can open, on the device that made it.
fn opened() -> (World, Device, Identity) {
    let mut random = stream(10);
    let keys = Keys::generate(&mut random);
    let identity = Identity::generate(&mut random, ALICE).expect("identity");
    let body = keys
        .create(&mut random, &identity, vec![], Some(server().public()), 1)
        .expect("created");
    let kid = Kid::parse(&body.kid).expect("kid");
    let deposit = body.server_key.as_deref().expect("a deposit");
    let known = server().receive(ALICE, &kid, deposit).expect("received");
    assert_eq!(known.verifier(), body.verifier, "the server checks this");
    let world = World {
        header: Some(Header {
            scheme: body.scheme,
            kid: body.kid,
            epoch: body.epoch,
            verifier: body.verifier,
            seal: body.seal,
            slots: body.slots,
        }),
        retired: Vec::new(),
        known: vec![known],
    };
    let mut device = Device {
        keys: Some(keys),
        memory: Memory::new(),
    };
    assert_eq!(ready(device.sync(&world)), Access::Server);
    (world, device, identity)
}

/// Turns on end-to-end encryption; the server keeps every key it had.
fn close(world: &mut World, device: &mut Device, identity: &Identity) -> Identity {
    let fresh = Keys::generate(&mut stream(60));
    let slot = recovery_slot(&fresh, 70);
    let current = Current {
        keys: device.keys(),
        header: world.header(),
        seen: device.memory.seen(),
    };
    let state = State {
        identity,
        trust: &Trust::new(),
        revision: 1,
    };
    let closing = fresh
        .enable_end_to_end(&mut stream(90), current, vec![slot], state, &KeyRing::new())
        .expect("closed");
    assert!(closing.rotation.server_key.is_none());
    assert_ne!(closing.identity.public(), identity.public());
    world.take(&closing.rotation, closing.header);
    device.keys = Some(fresh);
    assert_eq!(ready(device.sync(world)), Access::EndToEnd);
    closing.identity
}

/// One rotation of a closed account by `device`, under the key of `seed`.
fn replace_key(world: &mut World, device: &Device, identity: &Identity, seed: u8) -> Keys {
    let fresh = Keys::generate(&mut stream(seed));
    let current = Current {
        keys: device.keys(),
        header: world.header(),
        seen: device.memory.seen(),
    };
    let state = State {
        identity,
        trust: &Trust::new(),
        revision: 2,
    };
    let slot = recovery_slot(&fresh, 70);
    let (rotation, header) = fresh
        .rotate(
            &mut stream(90),
            current,
            vec![slot],
            state,
            &KeyRing::new(),
            None,
        )
        .expect("rotated");
    world.take(&rotation, header);
    fresh
}

#[test]
fn nothing_asks_while_the_server_can_open_the_account() {
    assert_eq!(
        standing(None, &Memory::new(), None, &[]),
        Ok(Standing::Create)
    );
    let (world, first, _) = opened();
    assert_eq!(world.header().slots.len(), 1, "no other slot is needed");
    let mut second = Device::new();
    assert_eq!(ready(second.sync(&world)), Access::Server);
    assert_eq!(second.keys().key(), first.keys().key());
    assert_eq!(second.memory.seen(), None);

    // The database is restored to an older vault, and to a time before there was one.
    let mut later = world.clone();
    let keys = second.keys().clone();
    let (_, header) = keys
        .change(world.header(), None)
        .insert(recovery_slot(&keys, 70))
        .finish()
        .expect("a personal slot");
    later.header = Some(header);
    assert_eq!(ready(second.sync(&later)), Access::Server);
    assert_eq!(second.memory.epoch(), 2);
    assert_eq!(ready(second.sync(&world)), Access::Server);
    let mut before = world.clone();
    before.header = None;
    assert_eq!(second.sync(&before), Ok(Standing::Create));

    // Another device replaced the key.
    let fresh = Keys::generate(&mut stream(61));
    let current = Current {
        keys: &keys,
        header: world.header(),
        seen: None,
    };
    let identity = Identity::generate(&mut stream(1), ALICE).expect("identity");
    let state = State {
        identity: &identity,
        trust: &Trust::new(),
        revision: 1,
    };
    let (rotation, header) = fresh
        .rotate(
            &mut stream(90),
            current,
            vec![],
            state,
            &KeyRing::new(),
            Some(server().public()),
        )
        .expect("rotated");
    let mut replaced = world.clone();
    replaced.take(&rotation, header);
    replaced.known.push(fresh);
    assert_eq!(ready(second.sync(&replaced)), Access::Server);
}

#[test]
fn both_devices_follow_a_switch_and_back() {
    let (mut world, mut first, identity) = opened();
    let mut second = Device::new();
    second.sync(&world).expect("ready");
    let record = second
        .keys()
        .seal_value(&mut stream(1), LABEL, "note", "1", &json!("before"))
        .expect("sealed");
    close(&mut world, &mut first, &identity);
    assert_eq!(second.sync(&world), Ok(Standing::Locked));
    assert_eq!(ready(second.unlock(&world)), Access::EndToEnd);
    // Nothing is lost: the old key is within reach until the record is encrypted again.
    let old = second
        .keys()
        .open_retired(&world.retired[0])
        .expect("old key");
    let text: String = old
        .open_value(LABEL, "note", "1", &record)
        .expect("readable");
    assert_eq!(text, "before");

    // Back again: the key stays, so nothing is encrypted again.
    let (change, header) = first
        .keys()
        .change(world.header(), first.memory.seen())
        .open_to_server(&mut stream(33), server().public(), ALICE)
        .expect("deposit")
        .finish()
        .expect("change");
    let kid = Kid::parse(&header.kid).expect("kid");
    let deposit = change.server_key.expect("a deposit");
    world
        .known
        .push(server().receive(ALICE, &kid, &deposit).expect("received"));
    world.header = Some(header);
    assert_eq!(ready(first.sync(&world)), Access::Server);
    assert_eq!(ready(second.sync(&world)), Access::Server);
    assert_eq!(ready(Device::new().sync(&world)), Access::Server);
}

/// The server had the data key before the switch, so it can make headers, wraps and retired keys
/// with it. A device that saw the account closed believes none of them.
#[test]
fn a_closed_account_does_not_open_on_the_servers_word() {
    let (mut world, mut device, identity) = opened();
    let before = world.clone();
    close(&mut world, &mut device, &identity);
    let mut signed_out = device.clone();
    signed_out.keys = None;
    let old = &world.known[0];

    // The real vault from before the switch, and one it made with the key it kept.
    let mut offered = before.clone();
    assert_eq!(device.sync(&offered), Err(VaultError::Rollback));
    assert_eq!(signed_out.sync(&offered), Err(VaultError::Rollback));
    let slots = before.header().slots.clone();
    offered.header = Some(old.header(slots.clone(), 9).expect("header"));
    assert_eq!(device.sync(&offered), Err(VaultError::Unproven));
    assert_eq!(signed_out.sync(&offered), Err(VaultError::Unproven));

    // It adds an end of the closed key that it cannot sign.
    let kid = world.header().kid.clone();
    offered.retired = world.retired.clone();
    offered.retired.push(RetiredKey {
        kid: kid.clone(),
        epoch: 5,
        next_kid: Some(offered.header().kid.clone()),
        seal: Some(crate::encoding::encode(&[1; 32])),
        wrap: Some(
            old.wrap_past(
                &mut stream(3),
                &Keys::new(crate::DataKey::new([8; 32]), Kid::parse(&kid).expect("kid")),
            )
            .expect("wrapped"),
        ),
    });
    assert_eq!(device.sync(&offered), Err(VaultError::Unproven));
    // A signed-out device cannot check that yet. It does not ask the server, and whatever opens
    // that vault does not lead back to the key it remembers.
    assert_eq!(signed_out.sync(&offered), Ok(Standing::Locked));
    let request = DeviceKey::new(&[6; 32]);
    let sealed = offered.hand_over(&request);
    assert_eq!(
        request
            .open(&signed_out.memory, offered.header(), ALICE, &sealed)
            .unwrap_err(),
        VaultError::EndToEnd
    );
    signed_out.keys = Some(old.clone());
    assert_eq!(signed_out.sync(&offered), Err(VaultError::Unproven));

    // The key id of the closed vault under a key of its own.
    let kid = Kid::parse(&world.header().kid).expect("kid");
    let fake = Keys::new(crate::DataKey::new([8; 32]), kid);
    let mut renamed = world.clone();
    renamed.header = Some(fake.header(slots.clone(), 9).expect("header"));
    assert_eq!(device.sync(&renamed), Err(VaultError::Seal));
    signed_out.keys = Some(fake);
    assert_eq!(signed_out.sync(&renamed), Err(VaultError::Unproven));
    signed_out.keys = None;

    // A server slot written into the real header.
    let mut opened = world.clone();
    let header = opened.header.as_mut().expect("a vault");
    header.slots.extend(slots);
    assert_eq!(device.sync(&opened), Err(VaultError::Seal));
    assert_eq!(signed_out.sync(&opened), Ok(Standing::Locked));
    assert_eq!(open_personal(opened.header()).err(), Some(VaultError::Seal));

    // No vault at all, with and without a story.
    let mut hidden = world.clone();
    hidden.header = None;
    for device in [&mut device, &mut signed_out] {
        assert_eq!(device.sync(&hidden), Err(VaultError::Unproven));
    }
    hidden.retired.clear();
    for device in [&mut device, &mut signed_out] {
        assert_eq!(device.sync(&hidden), Err(VaultError::Unproven));
    }

    // The device still opens the real one.
    assert_eq!(ready(device.sync(&world)), Access::EndToEnd);
    assert_eq!(ready(signed_out.unlock(&world)), Access::EndToEnd);
}

#[test]
fn a_closed_account_can_replace_its_key_again() {
    let (mut world, mut first, identity) = opened();
    let identity = close(&mut world, &mut first, &identity);
    let mut second = first.clone();
    let mut away = first.clone();
    away.keys = None;
    for seed in [130, 170] {
        let fresh = Keys::generate(&mut stream(seed));
        let slot = recovery_slot(&fresh, 70);
        let current = Current {
            keys: first.keys(),
            header: world.header(),
            seen: first.memory.seen(),
        };
        let state = State {
            identity: &identity,
            trust: &Trust::new(),
            revision: 2,
        };
        let refused = fresh.rotate(
            &mut stream(90),
            current,
            vec![slot.clone()],
            state,
            &KeyRing::new(),
            Some(server().public()),
        );
        assert!(refused.is_err(), "a new key does not open the account");
        let (rotation, header) = fresh
            .rotate(
                &mut stream(90),
                current,
                vec![slot],
                state,
                &KeyRing::new(),
                None,
            )
            .expect("rotated");
        world.take(&rotation, header);
        first.keys = Some(fresh);
        assert_eq!(ready(first.sync(&world)), Access::EndToEnd);
    }
    // Two keys behind, with the old key and without one.
    for device in [&mut second, &mut away] {
        assert_eq!(device.sync(&world), Ok(Standing::Locked));
        assert_eq!(ready(device.unlock(&world)), Access::EndToEnd);
    }
}

#[test]
fn a_deposit_opens_only_for_its_account_and_key() {
    let (world, device, _) = opened();
    let keys = device.keys();
    let kid = keys.kid();
    let sealed = keys
        .deposit(&mut stream(1), server().public(), ALICE)
        .expect("sealed");
    assert!(server().receive(ALICE, kid, &sealed).is_ok());
    let other = Kid::generate(&mut stream(2));
    assert!(server().receive(BOB, kid, &sealed).is_err());
    assert!(server().receive(ALICE, &other, &sealed).is_err());
    let changed = ServerKey::new(&[5; 32]);
    assert!(changed.receive(ALICE, kid, &sealed).is_err());

    // What the server hands over opens only with the device's own key, in its own direction.
    let request = DeviceKey::new(&[4; 32]);
    assert_ne!(request.public(), server().public());
    let answer = world.hand_over(&request);
    let open = |request: &DeviceKey, account: &str, sealed: &str| {
        request.open(&Memory::new(), world.header(), account, sealed)
    };
    assert!(open(&request, ALICE, &answer).is_ok());
    assert!(open(&request, BOB, &answer).is_err());
    assert!(open(&request, ALICE, &sealed).is_err());
    assert!(open(&DeviceKey::new(&[7; 32]), ALICE, &answer).is_err());
    // Another key than the vault's.
    let wrong = Keys::new(crate::DataKey::new([1; 32]), *kid);
    let wrong = hand_over(&mut stream(1), request.public(), ALICE, &wrong).expect("sealed");
    assert_eq!(open(&request, ALICE, &wrong).unwrap_err(), VaultError::Seal);
    assert!(!format!("{request:?}{:?}", server()).contains(request.public()));
}

#[test]
fn a_server_that_lost_its_copy_gets_it_again() {
    let (world, device, _) = opened();
    let renewed = ServerKey::new(&[44; 32]);
    let repair = device
        .keys()
        .repair(&mut stream(1), world.header(), renewed.public(), ALICE)
        .expect("repair");
    assert!(!format!("{repair:?}").contains(repair.proof.as_str()));
    let kid = device.keys().kid();
    let received = renewed
        .receive(ALICE, kid, &repair.server_key)
        .expect("received");
    assert_eq!(received.key(), device.keys().key());
    // The header did not change, so no other device notices.
    device.keys().check(world.header()).expect("same vault");

    let (mut closed, mut device, identity) = opened();
    close(&mut closed, &mut device, &identity);
    assert_eq!(
        device
            .keys()
            .repair(&mut stream(1), closed.header(), renewed.public(), ALICE)
            .err(),
        Some(VaultError::MissingSlot)
    );
}

#[test]
fn only_the_library_touches_the_server_slot() {
    let (world, device, identity) = opened();
    let keys = device.keys();
    let header = world.header();
    let slot = header.slots[0].clone();
    let id = new_id(&mut stream(9));
    for changes in [
        keys.change(header, None)
            .insert(recovery_slot(keys, 70))
            .remove(&slot.id),
        keys.change(header, None).replace(slot.clone()),
        keys.change(header, None).insert(Slot::server(&id)),
        keys.change(header, None)
            .open_to_server(&mut stream(1), server().public(), ALICE)
            .expect("deposit"),
    ] {
        assert!(matches!(changes.finish(), Err(VaultError::Invalid(_))));
    }
    let refused = keys.create(&mut stream(1), &identity, vec![slot.clone()], None, 1);
    assert!(refused.is_err());
    let mut labeled = slot.clone();
    "Server".clone_into(&mut labeled.label);
    let mut wrapped = slot;
    "a.b".clone_into(&mut wrapped.wrap);
    for slot in [labeled, wrapped] {
        assert!(keys.header(vec![slot], 1).is_err());
    }
}

#[test]
fn starting_over_stops_the_other_devices() {
    let (mut world, first, _) = opened();
    let mut second = first;
    let mut new = Device::new();
    world.start_over();
    assert_eq!(second.sync(&world), Err(VaultError::StartedOver));
    assert_eq!(new.sync(&world), Ok(Standing::Create));
    // The next vault starts above the deleted one.
    let fresh = Keys::generate(&mut stream(61));
    let slot = Slot::server(&new_id(&mut stream(62)));
    world.header = Some(fresh.header(vec![slot], 2).expect("header"));
    world.known.push(fresh);
    assert_eq!(second.sync(&world), Err(VaultError::StartedOver));
    assert_eq!(ready(new.sync(&world)), Access::Server);

    // The same for a closed account, also when the key was replaced in between.
    let (mut world, mut device, identity) = opened();
    let mut behind = device.clone();
    close(&mut world, &mut device, &identity);
    world.start_over();
    let mut signed_out = device.clone();
    signed_out.keys = None;
    for device in [&mut device, &mut behind, &mut signed_out] {
        assert_eq!(device.sync(&world), Err(VaultError::StartedOver));
    }
    // The person says on this device that it was them.
    assert_eq!(Device::new().sync(&world), Ok(Standing::Create));
}

#[test]
fn a_memory_belongs_to_what_was_typed() {
    let place = Memory::place("https://example.com", "ada@example.com");
    assert_eq!(
        Memory::place("https://Example.com/", " Ada@example.com "),
        place
    );
    assert_ne!(
        Memory::place("https://example.org", "ada@example.com"),
        place
    );
    assert_ne!(Memory::place("https://example.com", "microsoft"), place);
    let (world, _, _) = opened();
    let memory = Memory::of(world.header());
    let text = serde_json::to_string(&memory).expect("json");
    assert_eq!(serde_json::from_str::<Memory>(&text).expect("read"), memory);
    assert_eq!(
        serde_json::from_str::<Memory>("null").expect("read"),
        Memory::new()
    );
}

#[test]
fn two_accounts_of_one_method_keep_their_own_memory() {
    let places = ["google", "google:work"].map(|name| Memory::place("https://example.com", name));
    assert_ne!(places[0], places[1]);
    let mut stored = std::collections::HashMap::new();
    let places_of_work = places[1].clone();
    let accounts = places.map(|place| {
        let (mut world, mut device, identity) = opened();
        let identity = close(&mut world, &mut device, &identity);
        if place == places_of_work {
            // Each account has a key of its own: this one replaced it once more.
            device.keys = Some(replace_key(&mut world, &device, &identity, 130));
        }
        stored.insert(place.clone(), device.memory.clone());
        (place, world, device.keys)
    });
    for (place, world, keys) in accounts {
        let mut device = Device {
            keys,
            memory: stored[&place].clone(),
        };
        assert_eq!(ready(device.sync(&world)), Access::EndToEnd);
    }
}

fn open_to_server(account: &str, seed: u8) -> Person {
    let mut device = person(account, seed);
    device.access = Access::Server;
    device
}

fn read_group(
    reader: &mut Person,
    ring: &mut KeyRing,
    keys: &Keys,
    state: GroupState,
    position: i64,
) -> bool {
    let mut round = ring.begin(reader.access, &reader.trust);
    round
        .add(
            keys,
            GroupPage {
                history: HISTORY.to_owned(),
                kid: keys.kid().to_string(),
                position,
                revision: 1,
                more: false,
                after_group: None,
                groups: vec![state],
                gone: Vec::new(),
            },
        )
        .unwrap();
    let caller = Caller {
        identity: &reader.identity,
        keys,
        access: reader.access,
    };
    ring.apply(caller, &mut reader.trust, round)
        .unwrap()
        .is_empty()
}

#[test]
fn two_new_accounts_share_without_a_question() {
    let mut alice = open_to_server(ALICE, 1);
    let mut bob = open_to_server(BOB, 2);
    let keys = Keys::generate(&mut stream(20));
    let mut writer = alice.ring();
    let request = alice
        .plan(
            &mut writer,
            &keys,
            3,
            &share(GROUP, vec![BOB.to_owned()]),
            &people([&bob]),
        )
        .unwrap();
    let mut server = Server::default();
    server.take_edit(&request.groups[0]);
    let mut ring = bob.ring();
    assert!(read_group(
        &mut bob,
        &mut ring,
        &keys,
        server.state(BOB, 1),
        1
    ));
    assert_eq!(
        ring.group(GROUP).unwrap().keys().kid(),
        writer.group(GROUP).unwrap().keys().kid()
    );
    assert_eq!(
        bob.trust.familiarity(ALICE, &alice.public()).unwrap(),
        Familiarity::New
    );
    assert_eq!(
        alice.trust.familiarity(BOB, &bob.public()).unwrap(),
        Familiarity::New
    );
}

/// The server had Alice's sharing key and every grant. After the switch and the renewal it reads
/// nothing of the group.
#[test]
fn a_renewed_group_is_closed_to_the_server() {
    let (mut world, mut device, _) = opened();
    let mut alice = open_to_server(ALICE, 1);
    let mut bob = person(BOB, 2);
    bob.accept(&alice);
    let mut writer = alice.ring();
    let request = alice
        .plan(
            &mut writer,
            device.keys(),
            3,
            &share(GROUP, vec![BOB.to_owned()]),
            &people([&bob]),
        )
        .unwrap();
    let original = writer.group(GROUP).unwrap().keys().clone();
    let mut server = Server::default();
    server.take_edit(&request.groups[0]);
    let mut former = Person {
        identity: alice.identity.clone(),
        trust: alice.trust.clone(),
        access: Access::Server,
    };
    let mut former_ring = former.ring();
    assert!(read_group(
        &mut former,
        &mut former_ring,
        device.keys(),
        server.state(ALICE, 1),
        1
    ));

    let fresh = Keys::generate(&mut stream(60));
    let slot = recovery_slot(&fresh, 70);
    let current = Current {
        keys: device.keys(),
        header: world.header(),
        seen: None,
    };
    let mut ring = alice.ring();
    assert!(read_group(
        &mut alice,
        &mut ring,
        device.keys(),
        server.state(ALICE, 1),
        1
    ));
    let state = State {
        identity: &alice.identity,
        trust: &alice.trust,
        revision: 1,
    };
    let closing = fresh
        .enable_end_to_end(&mut stream(90), current, vec![slot], state, &ring)
        .expect("closed");
    assert_eq!(closing.trust.epoch(GROUP, Access::EndToEnd), Some(1));
    assert_eq!(closing.trust.position(), 1);
    assert!(closing.ring.group(GROUP).is_some());
    world.take(&closing.rotation, closing.header);
    device.keys = Some(fresh);
    alice = Person {
        identity: closing.identity,
        trust: closing.trust,
        access: Access::EndToEnd,
    };
    assert_eq!(
        alice.trust.uncompared(),
        [BOB],
        "the server could have written that he was compared"
    );
    let mut ring = closing.ring;
    let caller = Caller {
        identity: &alice.identity,
        keys: device.keys(),
        access: alice.access,
    };
    assert!(ring.due(caller, &alice.trust, GROUP).unwrap());
    let renew = [Operation::Renew {
        group: GROUP.to_owned(),
    }];
    let request = alice
        .plan(&mut ring, device.keys(), 50, &renew, &people([&bob]))
        .unwrap();
    server.take_edit(&request.groups[0]);
    let renewed = ring.group(GROUP).unwrap();
    assert_ne!(renewed.keys().kid(), original.kid());
    assert!(!read_group(
        &mut former,
        &mut former_ring,
        &world.known[0],
        server.state(ALICE, 2),
        2
    ));
    let note = renewed
        .keys()
        .seal_value(&mut stream(5), LABEL, "note", "1", &json!("after"))
        .expect("sealed");
    assert!(
        original
            .open_value::<String>(LABEL, "note", "1", &note)
            .is_err()
    );
    // Its own records: neither the kept data key nor anything wrapped for it opens the new one.
    let old = &world.known[0];
    let mine = device
        .keys()
        .seal_value(&mut stream(6), LABEL, "note", "2", &json!("mine"))
        .expect("sealed");
    assert!(old.open_value::<String>(LABEL, "note", "2", &mine).is_err());
    assert!(old.open_retired(&world.retired[0]).is_err());
    assert!(
        closing.rotation.sharing.sealed.len() > 32
            && old.kid().to_string() != closing.rotation.sharing.kid
    );
}

#[test]
fn a_locked_device_hears_of_a_start_over_after_a_rotation() {
    let (mut world, mut device, identity) = opened();
    let identity = close(&mut world, &mut device, &identity);
    let mut away = device.clone();
    away.keys = None;
    device.keys = Some(replace_key(&mut world, &device, &identity, 130));
    world.start_over();
    let fresh = Keys::generate(&mut stream(61));
    let slot = recovery_slot(&fresh, 71);
    world.header = Some(fresh.header(vec![slot], 9).expect("header"));
    assert_eq!(away.sync(&world), Err(VaultError::StartedOver));
}
