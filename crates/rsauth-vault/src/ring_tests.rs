mod record_checkpoint;
mod record_snapshot;

use std::collections::BTreeMap;

use crate::group::{GroupHeader, GroupState, PastKey, Person as GroupPerson, SignedHeader};
use crate::sharing_tests::{
    ALICE, BOB, CAROL, GROUP, HISTORY, OTHER, Person, Server, people, person, share,
};
use crate::tests::stream;
use crate::{
    Access, Caller, Changed, Familiarity, GroupPage, Identity, KeyChange, KeyRing, Keys, Operation,
    OwnKey, OwnSlot, Planned, Round, VaultError,
};

const BACKUP: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000e2";

struct Shared {
    alice: Person,
    bob: Person,
    writer: KeyRing,
    server: Server,
    account: Keys,
}

impl Shared {
    fn new() -> Self {
        let mut alice = person(ALICE, 1);
        let mut bob = person(BOB, 2);
        alice.accept(&bob);
        bob.accept(&alice);
        let account = Keys::generate(&mut stream(200));
        let mut writer = alice.ring();
        let request = alice
            .plan(
                &mut writer,
                &account,
                3,
                &share(GROUP, vec![BOB.to_owned()]),
                &people([&bob]),
            )
            .unwrap();
        let mut server = Server::default();
        server.take_edit(&request.groups[0]);
        Self {
            alice,
            bob,
            writer,
            server,
            account,
        }
    }

    fn keys(&self) -> &Keys {
        self.writer.group(GROUP).unwrap().keys()
    }

    fn state(&self) -> GroupState {
        self.server.state(BOB, 1)
    }

    fn renew(&mut self) -> GroupState {
        let request = self
            .alice
            .plan(
                &mut self.writer,
                &self.account,
                8,
                &[Operation::Renew {
                    group: GROUP.to_owned(),
                }],
                &people([&self.bob]),
            )
            .unwrap();
        self.server.take_edit(&request.groups[0]);
        self.state()
    }
}

fn page(account: &Keys, position: i64, groups: Vec<GroupState>) -> GroupPage {
    GroupPage {
        history: HISTORY.to_owned(),
        kid: account.kid().to_string(),
        position,
        revision: 1,
        more: false,
        after_group: None,
        groups,
        gone: Vec::new(),
    }
}

fn read_round(ring: &mut KeyRing, reader: &Person, account: &Keys, page: GroupPage) -> Round {
    let mut round = ring.begin(reader.access, &reader.trust);
    assert!(!round.add(account, page).unwrap());
    round
}

fn read(
    ring: &mut KeyRing,
    reader: &mut Person,
    account: &Keys,
    position: i64,
    states: Vec<GroupState>,
) -> Vec<(String, i64)> {
    let round = read_round(ring, reader, account, page(account, position, states));
    let caller = Caller {
        identity: &reader.identity,
        keys: account,
        access: reader.access,
    };
    ring.apply(caller, &mut reader.trust, round).unwrap()
}

fn retry(
    ring: &mut KeyRing,
    reader: &mut Person,
    account: &Keys,
    states: Vec<(&str, Option<GroupState>)>,
) -> BTreeMap<String, VaultError> {
    let caller = Caller {
        identity: &reader.identity,
        keys: account,
        access: reader.access,
    };
    let states = states
        .into_iter()
        .map(|(id, state)| (id.to_owned(), state))
        .collect();
    ring.retry(caller, &mut reader.trust, states).unwrap()
}

fn private(
    account: &Keys,
    id: &str,
    keys: &Keys,
    origin: &Keys,
    parent: Option<&str>,
) -> GroupState {
    let own = OwnKey {
        keys: keys.clone(),
        origin: *origin.kid(),
        parent: parent.map(str::to_owned),
    };
    GroupState {
        id: id.to_owned(),
        own: Some(OwnSlot::seal(&mut stream(61), account, id, &own).unwrap()),
        headers: Vec::new(),
        grant: None,
        slot: None,
        past: Vec::new(),
        accepted: true,
        members: Vec::new(),
        rest: None,
    }
}

fn resign(state: &mut GroupState, signer: &Identity, update: impl FnOnce(&mut GroupHeader)) {
    let last = state.headers.last_mut().unwrap();
    let mut header = last.read(&state.id).unwrap();
    update(&mut header);
    *last = SignedHeader::new(&header, signer).unwrap();
}

fn child(shared: &mut Shared, direct: bool) -> GroupState {
    let mut operations = vec![Operation::Create {
        group: OTHER.to_owned(),
        parent: Some(GROUP.to_owned()),
    }];
    if direct {
        operations.push(Operation::Add {
            group: OTHER.to_owned(),
            people: vec![BOB.to_owned()],
        });
    }
    let request = shared
        .alice
        .plan(
            &mut shared.writer,
            &shared.account,
            7,
            &operations,
            &people([&shared.bob]),
        )
        .unwrap();
    let mut server = Server::default();
    server.take_edit(request.groups.iter().find(|edit| edit.id == OTHER).unwrap());
    server.state(BOB, 1)
}

#[test]
fn a_private_group_opens_with_its_parent() {
    let Shared { account, .. } = Shared::new();
    let mut alice = person(ALICE, 1);
    let outer = Keys::generate(&mut stream(11));
    let inner = Keys::generate(&mut stream(12));
    let parent = private(&account, GROUP, &outer, &account, None);
    let child = private(&account, OTHER, &inner, &account, Some(GROUP));
    let mut ring = KeyRing::new();
    assert!(read(&mut ring, &mut alice, &account, 1, vec![child, parent]).is_empty());
    let held = ring.group(OTHER).unwrap();
    assert_eq!(held.parent(), Some(GROUP));
    assert_eq!(held.keys().kid(), inner.kid());
    assert!(held.header().is_none());
    assert!(held.accepted());
}

#[test]
fn a_group_that_was_shared_is_never_private_again() {
    let mut shared = Shared::new();
    let state = shared.state();
    let mut ring = KeyRing::new();
    assert!(read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]).is_empty());
    let group = private(&shared.account, GROUP, shared.keys(), &shared.account, None);
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        2,
        vec![group.clone()],
    );
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(group))],
    );
    assert_eq!(problems[GROUP], VaultError::Rollback);
    assert!(ring.group(GROUP).unwrap().header().is_some());
}

#[test]
fn a_first_share_comes_from_the_own_key() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let own = private(&shared.account, GROUP, shared.keys(), &shared.account, None);
    let mut reader = person(ALICE, 1);
    read(&mut ring, &mut reader, &shared.account, 1, vec![own]);
    let first = shared.server.state(ALICE, 1);
    let mut invalid = first.clone();
    resign(&mut invalid, &shared.alice.identity, |header| {
        header.epoch = 2;
    });
    assert_eq!(
        read(&mut ring, &mut reader, &shared.account, 2, vec![invalid]),
        [(GROUP.to_owned(), 1)]
    );
    assert!(
        retry(
            &mut ring,
            &mut reader,
            &shared.account,
            vec![(GROUP, Some(first))]
        )
        .is_empty()
    );
    assert_eq!(ring.group(GROUP).unwrap().header().unwrap().epoch, 1);

    let own = private(&shared.account, GROUP, shared.keys(), &shared.account, None);
    let mut ring = KeyRing::new();
    let mut reader = person(ALICE, 1);
    read(&mut ring, &mut reader, &shared.account, 1, vec![own]);
    let mut writer = shared.bob.ring();
    let request = shared
        .bob
        .plan(
            &mut writer,
            &shared.account,
            15,
            &share(GROUP, Vec::new()),
            &BTreeMap::new(),
        )
        .unwrap();
    let mut server = Server::default();
    server.take_edit(&request.groups[0]);
    let problems = retry(
        &mut ring,
        &mut reader,
        &shared.account,
        vec![(GROUP, Some(server.state(ALICE, 1)))],
    );
    assert_eq!(problems[GROUP], VaultError::Seal);
}

#[test]
fn an_older_state_is_refused() {
    let mut shared = Shared::new();
    let older = shared.state();
    let newest = shared.renew();
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 1, vec![newest]);
    assert_eq!(
        read(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            2,
            vec![older.clone()]
        ),
        [(GROUP.to_owned(), 2)]
    );
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(older))],
    );
    assert_eq!(problems[GROUP], VaultError::Rollback);
    assert_eq!(ring.group(GROUP).unwrap().header().unwrap().epoch, 2);
}

#[test]
fn older_headers_are_skipped() {
    let mut shared = Shared::new();
    let newest = shared.renew();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![newest.clone()],
    );
    let mut chain = newest;
    chain.headers[0].signature.clear();
    assert!(read(&mut ring, &mut shared.bob, &shared.account, 2, vec![chain]).is_empty());
}

#[test]
fn a_gap_is_asked_for_from_the_known_epoch() {
    let mut shared = Shared::new();
    let initial = shared.state();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![initial],
    );
    let newest = shared.renew();
    let mut gap = newest.clone();
    gap.headers.remove(0);
    assert_eq!(
        read(&mut ring, &mut shared.bob, &shared.account, 2, vec![gap]),
        [(GROUP.to_owned(), 1)]
    );
    assert!(
        retry(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            vec![(GROUP, Some(newest))]
        )
        .is_empty()
    );
    assert_eq!(ring.group(GROUP).unwrap().header().unwrap().epoch, 2);
}

#[test]
fn another_header_with_the_same_number_is_refused() {
    let mut shared = Shared::new();
    let state = shared.state();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![state.clone()],
    );
    let mut rewritten = state;
    resign(&mut rewritten, &shared.alice.identity, |header| {
        header.previous = Some("different".to_owned());
    });
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(rewritten))],
    );
    assert_eq!(problems[GROUP], VaultError::Seal);
}

/// A renewal whose header the right manager signed, read by a device that knows the header
/// before it, after `update` changed the new header.
fn a_changed_renewal(update: impl FnOnce(&mut GroupHeader)) -> VaultError {
    let mut shared = Shared::new();
    let initial = shared.state();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![initial],
    );
    let mut renewed = shared.renew();
    assert_eq!(renewed.headers.len(), 2);
    resign(&mut renewed, &shared.alice.identity, update);
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(renewed))],
    );
    problems[GROUP].clone()
}

#[test]
fn a_header_must_name_the_digest_of_the_one_before() {
    assert_eq!(
        a_changed_renewal(|header| header.previous = Some("another history".to_owned())),
        VaultError::Seal
    );
}

#[test]
fn a_header_must_have_the_next_number() {
    assert_eq!(
        a_changed_renewal(|header| header.epoch += 1),
        VaultError::Seal
    );
}

#[test]
fn the_newest_header_with_an_accepted_key_introduces_a_group() {
    let mut shared = Shared::new();
    let state = shared.renew();
    let replacement = person(ALICE, 44);
    shared.bob.accept(&replacement);
    let mut state = state;
    let key = replacement.public();
    resign(&mut state, &replacement.identity, |header| {
        let manager = &mut header.members[0];
        manager.fingerprint = key.fingerprint(ALICE).unwrap();
        manager.signing = key.signing;
    });
    let mut ring = KeyRing::new();
    assert!(read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]).is_empty());
    assert_eq!(ring.group(GROUP).unwrap().header().unwrap().epoch, 2);
}

#[test]
fn an_unknown_manager_is_untrusted() {
    let shared = Shared::new();
    let state = shared.state();
    let mut reader = person(BOB, 2);
    let mut ring = KeyRing::new();
    assert_eq!(
        read(
            &mut ring,
            &mut reader,
            &shared.account,
            1,
            vec![state.clone()]
        ),
        [(GROUP.to_owned(), 1)]
    );
    let problems = retry(
        &mut ring,
        &mut reader,
        &shared.account,
        vec![(GROUP, Some(state))],
    );
    assert_eq!(problems[GROUP], VaultError::Untrusted(ALICE.to_owned()));
}

#[test]
fn another_key_of_a_known_manager_is_key_changed_when_the_switch_is_on() {
    let mut shared = Shared::new();
    shared.bob.accept(&person(ALICE, 49));
    shared.bob.trust.stop_on_change(true);
    let state = shared.state();
    let mut ring = KeyRing::new();
    ring.begin(shared.bob.access, &shared.bob.trust);
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(state))],
    );
    assert_eq!(problems[GROUP], VaultError::KeyChanged(ALICE.to_owned()));
}

/// The key of a manager changes with a group that they signed, so a header without their signature
/// replaces no accepted key and leaves no notice, whatever the server reports.
#[test]
fn a_header_that_nobody_signed_replaces_no_accepted_key() {
    for stop in [false, true] {
        for signed in [false, true] {
            let mut shared = Shared::new();
            shared.bob.trust.stop_on_change(stop);
            let other = person(ALICE, 77);
            let key = other.public();
            let fingerprint = key.fingerprint(ALICE).unwrap();
            let mut state = shared.state();
            resign(&mut state, &other.identity, |header| {
                for member in header.members.iter_mut().filter(|one| one.account == ALICE) {
                    member.signing.clone_from(&key.signing);
                    member.fingerprint.clone_from(&fingerprint);
                }
            });
            if signed {
                // Signed, but the grant does not open.
                state.grant = Some("AA".to_owned());
            } else {
                state.headers[0].signature = "AA".to_owned();
            }
            for member in state.members.iter_mut().filter(|one| one.account == ALICE) {
                member.signing.clone_from(&key.signing);
                member.fingerprint.clone_from(&fingerprint);
            }
            let mut ring = KeyRing::new();
            let waiting = read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]);
            assert_eq!(waiting.len(), 1);
            let known = shared.bob.trust.familiarity(ALICE, &shared.alice.public());
            assert_eq!(known.unwrap(), Familiarity::Verified);
            // With the switch on, a signed one asks for a comparison before it is opened.
            let notices = usize::from(stop && signed);
            assert_eq!(shared.bob.trust.notices().count(), notices);
        }
    }
}

#[test]
fn another_key_of_a_known_manager_opens_with_a_notice() {
    let mut shared = Shared::new();
    shared.bob.accept(&person(ALICE, 49));
    let state = shared.state();
    let mut ring = KeyRing::new();
    ring.begin(shared.bob.access, &shared.bob.trust);
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(state))],
    );
    assert!(problems.is_empty());
    assert!(ring.group(GROUP).is_some());
    let notices: Vec<_> = shared.bob.trust.notices().collect();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].0, ALICE);
    assert_eq!(notices[0].1.change, KeyChange::NotConfirmed);
    assert_eq!(
        notices[0].1.code().unwrap(),
        shared.alice.public().code(ALICE).unwrap()
    );
}

/// A list of Alice's that names `listed` as Carol's key, read by Bob, who compared Carol's `accepted`
/// key. `tell` changes what the server reports.
fn list_naming_another_key(stop: bool, tell: fn(&mut Vec<GroupPerson>)) -> (Shared, KeyRing) {
    let mut shared = Shared::new();
    shared.bob.accept(&person(CAROL, 3));
    shared.bob.trust.stop_on_change(stop);
    let listed = person(CAROL, 77);
    shared.alice.accept(&listed);
    let request = shared
        .alice
        .plan(
            &mut shared.writer,
            &shared.account,
            40,
            &[Operation::Add {
                group: GROUP.to_owned(),
                people: vec![CAROL.to_owned()],
            }],
            &people([&listed]),
        )
        .unwrap();
    shared.server.take_edit(&request.groups[0]);
    let mut state = shared.state();
    tell(&mut state.members);
    let mut ring = KeyRing::new();
    assert!(read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]).is_empty());
    (shared, ring)
}

fn report_listed(_: &mut Vec<GroupPerson>) {}

fn report_accepted(members: &mut Vec<GroupPerson>) {
    leave_out(members);
    let accepted = person(CAROL, 3).public();
    members.push(GroupPerson {
        account: CAROL.to_owned(),
        accepted: true,
        open: false,
        fingerprint: accepted.fingerprint(CAROL).unwrap(),
        signing: accepted.signing,
        vouch: None,
    });
}

fn leave_out(members: &mut Vec<GroupPerson>) {
    members.retain(|one| one.account != CAROL);
}

#[test]
fn a_listed_key_that_was_not_accepted_gives_a_notice() {
    let listed = person(CAROL, 77).public().code(CAROL).unwrap();
    for tell in [report_listed, report_accepted, leave_out] {
        for stop in [true, false] {
            let (shared, ring) = list_naming_another_key(stop, tell);
            let notices: Vec<_> = shared.bob.trust.notices().collect();
            assert_eq!(notices.len(), 1);
            assert_eq!(notices[0].0, CAROL);
            assert_eq!(notices[0].1.change, KeyChange::NotConfirmed);
            assert_eq!(notices[0].1.code().unwrap(), listed);
            let writing = ring.writing(&shared.account, &shared.bob.trust, GROUP);
            assert_eq!(writing.is_none(), stop);
        }
    }
}

#[test]
fn only_the_list_with_the_other_key_is_held_back() {
    let (mut shared, ring) = list_naming_another_key(true, report_accepted);
    let carol = person(CAROL, 3);
    let trust = &mut shared.bob.trust;
    trust.accept(CAROL, &carol.public(), true).unwrap();
    assert_eq!(trust.notices().count(), 0);
    assert!(!trust.held(CAROL));
    assert!(ring.writing(&shared.account, trust, GROUP).is_none());
    let mut own = shared.bob.ring();
    let operations = share(OTHER, vec![CAROL.to_owned()]);
    let shared_list = shared.bob.plan(
        &mut own,
        &shared.account,
        41,
        &operations,
        &people([&carol]),
    );
    assert!(shared_list.is_ok());
}

#[test]
fn a_list_with_an_unknown_key_makes_a_confirmed_change_unconfirmed() {
    let (listing, _) = list_naming_another_key(false, report_listed);
    let (carol, next) = (person(CAROL, 3), person(CAROL, 4));
    let mut signed = next.public();
    signed.vouch = Some(carol.identity.vouch_for(&signed).unwrap());
    let mut bob = Shared::new().bob;
    bob.accept(&carol);
    bob.trust.take(CAROL, &signed).unwrap();
    let mut state = listing.state();
    leave_out(&mut state.members);
    let mut ring = KeyRing::new();
    assert!(read(&mut ring, &mut bob, &listing.account, 1, vec![state]).is_empty());
    let notices: Vec<_> = bob.trust.notices().collect();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].1.change, KeyChange::NotConfirmed);
    let code = next.public().code(CAROL).unwrap();
    assert_eq!(notices[0].1.code().unwrap(), code);
}

#[test]
fn a_list_that_still_names_a_replaced_key_gives_no_notice() {
    for stop in [true, false] {
        let mut shared = Shared::new();
        let newer = person(CAROL, 4);
        shared.bob.accept(&person(CAROL, 77));
        shared.bob.accept(&newer);
        let (listing, _) = list_naming_another_key(stop, leave_out);
        shared.bob.trust.stop_on_change(stop);
        let mut state = listing.state();
        let carol = state.members.iter_mut().find(|one| one.account == CAROL);
        carol.unwrap().signing = newer.public().signing;
        let mut ring = KeyRing::new();
        assert!(read(&mut ring, &mut shared.bob, &listing.account, 1, vec![state]).is_empty());
        assert_eq!(shared.bob.trust.notices().count(), 0);
        let known = shared.bob.trust.familiarity(CAROL, &newer.public());
        assert_eq!(known.unwrap(), Familiarity::Verified);
        // The replaced key still opens the list.
        let writing = ring.writing(&listing.account, &shared.bob.trust, GROUP);
        assert_eq!(writing.is_none(), stop);
    }
}

#[test]
fn an_inner_group_opens_through_its_parent() {
    let mut shared = Shared::new();
    let child = child(&mut shared, false);
    let parent = shared.state();
    let mut ring = KeyRing::new();
    assert!(
        read(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            1,
            vec![child, parent]
        )
        .is_empty()
    );
    assert_eq!(ring.group(OTHER).unwrap().parent(), Some(GROUP));
    assert!(ring.group(OTHER).unwrap().members().is_empty());
}

#[test]
fn a_stranger_cannot_hang_a_group_into_a_parent() {
    let mut shared = Shared::new();
    let mut child = child(&mut shared, true);
    let parent = shared.state();
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 1, vec![parent]);
    resign(&mut child, &shared.bob.identity, |header| {
        header.signer = BOB.to_owned();
        header.members[1].manager = true;
    });
    let mut with_grant_only = child.clone();
    with_grant_only.slot = None;
    for response in [child, with_grant_only] {
        let problems = retry(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            vec![(OTHER, Some(response))],
        );
        assert_eq!(problems[OTHER], VaultError::Seal);
        assert!(ring.group(OTHER).is_none());
    }
}

#[test]
fn an_inner_group_with_an_old_key_of_the_parent_waits() {
    let mut shared = Shared::new();
    let child = child(&mut shared, true);
    let newer = shared.renew();
    let mut ring = KeyRing::new();
    assert_eq!(
        read(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            1,
            vec![child, newer]
        ),
        [(OTHER.to_owned(), 0)]
    );
    assert!(ring.group(OTHER).is_none());
}

#[test]
fn an_inner_group_waits_for_its_parent() {
    let mut shared = Shared::new();
    let child = child(&mut shared, false);
    let valid = shared.state();
    let mut broken = valid.clone();
    broken.grant = None;
    let mut ring = KeyRing::new();
    let ask = read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![child.clone(), broken],
    );
    assert_eq!(ask, [(GROUP.to_owned(), 0), (OTHER.to_owned(), 0)]);
    assert!(
        retry(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            vec![(OTHER, Some(child)), (GROUP, Some(valid))]
        )
        .is_empty()
    );
    assert_eq!(ring.group(OTHER).unwrap().parent(), Some(GROUP));
}

#[test]
fn a_waiting_group_is_not_opened_from_a_page() {
    let shared = Shared::new();
    let state = shared.state();
    let mut reader = person(BOB, 2);
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut reader,
        &shared.account,
        1,
        vec![state.clone()],
    );
    reader.accept(&shared.alice);
    assert_eq!(
        read(&mut ring, &mut reader, &shared.account, 2, vec![state]),
        [(GROUP.to_owned(), 1)]
    );
    assert!(ring.group(GROUP).is_none());
}

#[test]
fn a_waiting_group_opens_after_it_was_read_alone() {
    let shared = Shared::new();
    let state = shared.state();
    let mut reader = person(BOB, 2);
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut reader,
        &shared.account,
        1,
        vec![state.clone()],
    );
    reader.accept(&shared.alice);
    assert!(
        retry(
            &mut ring,
            &mut reader,
            &shared.account,
            vec![(GROUP, Some(state))]
        )
        .is_empty()
    );
    assert!(ring.group(GROUP).is_some());
}

#[test]
fn a_group_the_server_does_not_know_is_dropped() {
    let mut shared = Shared::new();
    let state = shared.state();
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]);
    assert!(
        retry(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            vec![(GROUP, None)]
        )
        .is_empty()
    );
    assert!(ring.group(GROUP).is_none());
}

#[test]
fn an_account_the_server_can_open_remembers_nothing() {
    let shared = Shared::new();
    let mut reader = person(BOB, 2);
    reader.access = Access::Server;
    let saved = reader.trust.clone();
    let mut ring = KeyRing::new();
    assert!(
        read(
            &mut ring,
            &mut reader,
            &shared.account,
            1,
            vec![shared.state()]
        )
        .is_empty()
    );
    assert!(ring.group(GROUP).is_some());
    assert_eq!(reader.trust, saved);
    assert_eq!(ring.begin(reader.access, &reader.trust).query(), "since=1");
}

#[test]
fn a_ring_from_before_the_switch_is_emptied() {
    let shared = Shared::new();
    let mut reader = person(BOB, 2);
    reader.access = Access::Server;
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut reader,
        &shared.account,
        4,
        vec![shared.state()],
    );
    let round = ring.begin(Access::EndToEnd, &reader.trust);
    assert!(ring.group(GROUP).is_none());
    assert_eq!(round.query(), "since=0&seen=0");
}

#[test]
fn a_group_that_comes_back_in_the_same_round_stays() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let mut first = page(&shared.account, 1, Vec::new());
    first.gone.push(GROUP.to_owned());
    first.more = true;
    let mut round = ring.begin(shared.bob.access, &shared.bob.trust);
    assert!(round.add(&shared.account, first).unwrap());
    assert_eq!(round.query(), "since=0&after=1&seen=0");
    assert!(
        !round
            .add(
                &shared.account,
                page(&shared.account, 2, vec![shared.state()])
            )
            .unwrap()
    );
    let caller = Caller {
        identity: &shared.bob.identity,
        keys: &shared.account,
        access: shared.bob.access,
    };
    assert!(
        ring.apply(caller, &mut shared.bob.trust, round)
            .unwrap()
            .is_empty()
    );
    assert!(ring.group(GROUP).is_some());
}

#[test]
fn a_page_that_does_not_move_is_refused() {
    let shared = Shared::new();
    let mut round = KeyRing::new().begin(shared.bob.access, &shared.bob.trust);
    let mut stuck = page(&shared.account, 0, Vec::new());
    stuck.more = true;
    assert_eq!(round.add(&shared.account, stuck), Err(VaultError::Seal));
}

#[test]
fn another_history_is_restored() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 4, Vec::new());
    let mut round = ring.begin(shared.bob.access, &shared.bob.trust);
    let mut restored = page(&shared.account, 5, Vec::new());
    restored.history = BACKUP.to_owned();
    assert_eq!(
        round.add(&shared.account, restored),
        Err(VaultError::Restored)
    );
}

#[test]
fn an_invalid_history_is_refused_before_it_can_be_saved() {
    let shared = Shared::new();
    let mut round = KeyRing::new().begin(shared.bob.access, &shared.bob.trust);
    let mut bad = page(&shared.account, 1, Vec::new());
    bad.history = "not-a-uuid".to_owned();
    assert!(matches!(
        round.add(&shared.account, bad),
        Err(VaultError::Invalid(_))
    ));
    assert_eq!(
        round.add(&shared.account, page(&shared.account, 1, Vec::new())),
        Ok(false)
    );
}

#[test]
fn a_lower_position_is_restored() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 4, Vec::new());
    let mut round = ring.begin(shared.bob.access, &shared.bob.trust);
    assert_eq!(
        round.add(&shared.account, page(&shared.account, 3, Vec::new())),
        Err(VaultError::Restored)
    );
}

#[test]
fn a_confirmed_restore_reads_from_the_start() {
    let mut shared = Shared::new();
    let state = shared.state();
    let mut ring = KeyRing::new();
    let states = vec![state.clone()];
    read(&mut ring, &mut shared.bob, &shared.account, 900, states);
    let saved = shared.bob.trust.clone();
    let honest = page(&shared.account, 3, vec![state.clone()]);
    let mut round = KeyRing::new().begin(shared.bob.access, &saved);
    assert_eq!(
        round.add(&shared.account, honest),
        Err(VaultError::Restored)
    );

    shared.bob.trust.accept_restore();
    assert!(shared.bob.trust.worth_saving(&saved));
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 3, vec![state]);
    assert!(ring.group(GROUP).is_some());
    assert_eq!(shared.bob.trust.position(), 3);
    assert_eq!(shared.bob.trust.epoch(GROUP, Access::EndToEnd), Some(1));
}

#[test]
fn another_account_key_stops_the_round() {
    let shared = Shared::new();
    let mut round = KeyRing::new().begin(shared.bob.access, &shared.bob.trust);
    let another = Keys::generate(&mut stream(51));
    assert_eq!(
        round.add(&shared.account, page(&another, 1, Vec::new())),
        Err(VaultError::OtherKey)
    );
}

#[test]
fn a_loaded_trust_learns_what_the_ring_saw() {
    let mut shared = Shared::new();
    let state = shared.state();
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]);
    let saved = crate::Trust::new();
    shared.bob.trust = saved.clone();
    read(&mut ring, &mut shared.bob, &shared.account, 2, Vec::new());
    assert_eq!(shared.bob.trust.epoch(GROUP, Access::EndToEnd), Some(1));
    assert_eq!(shared.bob.trust.position(), 2);
    assert!(shared.bob.trust.worth_saving(&saved));
    let saved = shared.bob.trust.clone();
    read(&mut ring, &mut shared.bob, &shared.account, 3, Vec::new());
    assert!(!shared.bob.trust.worth_saving(&saved));
}

#[test]
fn writing_needs_a_current_key() {
    let Shared { account, .. } = Shared::new();
    let mut alice = person(ALICE, 1);
    let origin = Keys::generate(&mut stream(51));
    let keys = Keys::generate(&mut stream(52));
    let old = private(&account, GROUP, &keys, &origin, None);
    let current = private(&account, OTHER, &keys, &account, None);
    let mut ring = KeyRing::new();
    assert!(ring.writing(&account, &alice.trust, GROUP).is_none());
    read(&mut ring, &mut alice, &account, 1, vec![old, current]);
    assert!(ring.writing(&account, &alice.trust, GROUP).is_none());
    assert_eq!(ring.group(GROUP).unwrap().keys().kid(), keys.kid());
    assert_eq!(
        ring.writing(&account, &alice.trust, OTHER).unwrap().kid(),
        keys.kid()
    );

    let mut invalid = private(&account, OTHER, &keys, &account, None);
    invalid.own.as_mut().unwrap().sealed = "AA".to_owned();
    read(&mut ring, &mut alice, &account, 2, vec![invalid]);
    assert!(ring.writing(&account, &alice.trust, OTHER).is_none());
    assert!(ring.group(OTHER).is_some());
}

#[test]
fn a_retained_waiting_parent_requires_a_grant_and_checks_a_supplied_slot() {
    let mut shared = Shared::new();
    let direct = child(&mut shared, true);
    let parent = shared.state();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![parent.clone()],
    );
    let mut broken = parent;
    broken.grant = None;
    read(&mut ring, &mut shared.bob, &shared.account, 2, vec![broken]);
    assert!(ring.group(GROUP).is_some());
    let mut slot_only = direct.clone();
    slot_only.grant = None;
    let ask = read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        3,
        vec![slot_only],
    );
    assert!(ask.contains(&(OTHER.to_owned(), 0)));

    let mut broken_slot = direct.clone();
    broken_slot.slot = Some("AA".to_owned());
    let errors = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(OTHER, Some(broken_slot))],
    );
    assert!(errors.contains_key(OTHER));
    assert!(ring.group(OTHER).is_none());

    let mut broken_grant = direct.clone();
    broken_grant.grant = Some("AA".to_owned());
    let mut slot_ring = ring.clone();
    assert!(
        retry(
            &mut slot_ring,
            &mut shared.bob,
            &shared.account,
            vec![(OTHER, Some(broken_grant))]
        )
        .is_empty()
    );
    assert!(slot_ring.group(OTHER).is_some());

    let mut grant_only = direct;
    grant_only.slot = None;
    assert!(
        retry(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            vec![(OTHER, Some(grant_only))]
        )
        .is_empty()
    );
    assert!(ring.group(OTHER).is_some());
}

#[test]
fn a_partial_page_preserves_the_past_keys_already_held() {
    let mut shared = Shared::new();
    let original = shared.keys().kid().to_string();
    let renewed = shared.renew();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![renewed.clone()],
    );
    let mut page_entry = renewed;
    page_entry.past.clear();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        2,
        vec![page_entry],
    );
    let earlier = ring.group(GROUP).unwrap().key(&original).unwrap();
    assert_eq!(earlier.kid().to_string(), original);
}

#[test]
fn an_incomplete_round_cannot_advance_trust() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let mut round = ring.begin(shared.bob.access, &shared.bob.trust);
    let mut first = page(&shared.account, 1, vec![shared.state()]);
    first.more = true;
    assert!(round.add(&shared.account, first).unwrap());
    let caller = Caller {
        identity: &shared.bob.identity,
        keys: &shared.account,
        access: shared.bob.access,
    };
    assert!(matches!(
        ring.apply(caller, &mut shared.bob.trust, round),
        Err(VaultError::Invalid(_))
    ));
    assert!(ring.group(GROUP).is_none());
    assert_eq!(shared.bob.trust.position(), 0);
}

#[test]
fn a_loaded_trust_cannot_disagree_at_the_held_epoch() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let state = shared.state();
    read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]);
    shared.bob.trust.see(GROUP, 1, "different".to_owned());
    let round = read_round(
        &mut ring,
        &shared.bob,
        &shared.account,
        page(&shared.account, 2, Vec::new()),
    );
    let caller = Caller {
        identity: &shared.bob.identity,
        keys: &shared.account,
        access: shared.bob.access,
    };
    assert_eq!(
        ring.apply(caller, &mut shared.bob.trust, round),
        Err(VaultError::Seal)
    );
    assert_eq!(shared.bob.trust.position(), 1);
    assert!(ring.group(GROUP).is_some());
}

#[test]
fn resealing_keeps_private_group_keys_origins_and_parents() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let root = Keys::generate(&mut stream(20));
    let nested = Keys::generate(&mut stream(21));
    let next = Keys::generate(&mut stream(22));
    let account = &shared.account;
    let states = vec![
        private(account, HISTORY, &root, account, None),
        private(account, BACKUP, &nested, account, Some(HISTORY)),
        shared.state(),
    ];
    assert!(read(&mut ring, &mut shared.bob, account, 1, states).is_empty());
    let slots = ring.reseal(&mut stream(23), &next).unwrap();
    assert_eq!(slots.len(), 2);
    for (group, keys, parent) in [(HISTORY, root, None), (BACKUP, nested, Some(HISTORY))] {
        let resealed = slots.iter().find(|slot| slot.id == group).unwrap();
        let slot = OwnSlot {
            kid: resealed.kid.clone(),
            sealed: resealed.sealed.clone(),
            parent: resealed.parent.clone(),
        };
        let opened = slot.open(&next, group).unwrap();
        assert_eq!(opened.keys.export(), keys.export());
        assert_eq!(opened.origin, *account.kid());
        assert_eq!(opened.parent.as_deref(), parent);
        assert!(slot.open(account, group).is_err());
    }
}

#[test]
fn closing_the_account_remembers_every_shared_group() {
    let mut shared = Shared::new();
    shared.bob.access = Access::Server;
    let mut ring = KeyRing::new();
    let inner = child(&mut shared, false);
    let initial = shared.state();
    let renewed = shared.renew();
    assert!(
        read(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            2,
            vec![initial.clone(), inner]
        )
        .is_empty()
    );
    assert!(
        read(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            3,
            vec![renewed]
        )
        .is_empty()
    );
    shared.bob.trust.reached(9);
    shared.bob.trust.see(GROUP, 10, "newer".into());
    let closed = ring.close(BOB, &mut shared.bob.trust).unwrap();
    assert_eq!(shared.bob.trust.position(), 3);
    assert_eq!(shared.bob.trust.epoch(GROUP, Access::EndToEnd), Some(2));
    assert_eq!(shared.bob.trust.epoch(OTHER, Access::EndToEnd), Some(1));
    assert_eq!(closed.group(OTHER).unwrap().parent(), Some(GROUP));
    assert!(closed.group(GROUP).is_some());
    let manager = closed
        .group(GROUP)
        .unwrap()
        .header()
        .unwrap()
        .manager(ALICE)
        .unwrap();
    let pin = shared.bob.trust.pin(ALICE).unwrap();
    assert_eq!(pin.key(), manager.key());

    shared.bob.access = Access::EndToEnd;
    let mut other_device = KeyRing::new();
    other_device.begin(shared.bob.access, &shared.bob.trust);
    let problems = retry(
        &mut other_device,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(initial))],
    );
    assert_eq!(problems.get(GROUP), Some(&VaultError::Rollback));
}

#[test]
fn closing_waits_for_every_group() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let child = child(&mut shared, false);
    let waiting = read(&mut ring, &mut shared.bob, &shared.account, 1, vec![child]);
    assert_eq!(waiting.len(), 1);
    assert_eq!(
        ring.close(BOB, &mut shared.bob.trust).unwrap_err(),
        VaultError::invalid("Open every group before the account is closed to the server.")
    );
}

#[test]
fn the_other_device_reads_again_after_the_account_was_closed() {
    let mut shared = Shared::new();
    shared.bob.access = Access::Server;
    let mut ring = KeyRing::new();
    let state = shared.state();
    assert!(
        read(
            &mut ring,
            &mut shared.bob,
            &shared.account,
            8,
            vec![state.clone()]
        )
        .is_empty()
    );
    let mut other = ring.clone();
    let closed = ring.close(BOB, &mut shared.bob.trust).unwrap();
    shared.bob.access = Access::EndToEnd;
    let round = other.begin(shared.bob.access, &shared.bob.trust);
    assert_eq!(round.query(), "since=0&seen=8");
    assert!(other.group(GROUP).is_none());
    assert!(closed.group(GROUP).is_some());
    assert!(read(&mut other, &mut shared.bob, &shared.account, 8, vec![state]).is_empty());
    assert!(other.group(GROUP).is_some());
}

#[test]
fn a_sealed_ring_opens_only_with_its_account_and_key() {
    let keys = Keys::generate(&mut stream(10));
    let other = Keys::generate(&mut stream(11));
    let sealed = KeyRing::new().seal(&mut stream(12), &keys, ALICE).unwrap();
    assert!(KeyRing::unseal(&keys, ALICE, &sealed).is_ok());
    assert_eq!(
        KeyRing::unseal(&other, ALICE, &sealed).unwrap_err(),
        VaultError::OtherKey
    );
    assert_eq!(
        KeyRing::unseal(&keys, BOB, &sealed).unwrap_err(),
        VaultError::Damaged
    );
}

#[test]
fn a_ring_survives_being_stored() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let inner = child(&mut shared, false);
    let initial = shared.keys().kid().to_string();
    let keys = Keys::generate(&mut stream(15));
    let own = private(&shared.account, BACKUP, &keys, &shared.account, None);
    let mut waiting = shared.state();
    waiting.id = HISTORY.to_owned();
    waiting.headers.clear();
    waiting.grant = None;
    let state = shared.state();
    let asks = read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![state, inner, own, waiting],
    );
    assert_eq!(asks.len(), 1);
    let renewed = shared.renew();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        2,
        vec![renewed],
    );
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    let sealed = ring.seal(&mut stream(16), &shared.account, BOB).unwrap();
    let mut opened = KeyRing::unseal(&shared.account, BOB, &sealed).unwrap();
    assert_eq!(
        opened.seal(&mut stream(16), &shared.account, BOB).unwrap(),
        sealed
    );
    assert_eq!(opened.group(BACKUP).unwrap().keys().export(), keys.export());
    assert!(opened.group(BACKUP).unwrap().header().is_none());
    assert!(opened.group(GROUP).unwrap().header().is_some());
    assert_eq!(opened.group(OTHER).unwrap().parent(), Some(GROUP));
    assert_eq!(
        opened.admit(GROUP, &initial).unwrap_err(),
        VaultError::OtherKey
    );
    assert_eq!(
        read(&mut opened, &mut shared.bob, &shared.account, 2, vec![]),
        asks
    );
}

/// A new key for a parent needs one for every group inside it, so a ring never forgets where a group
/// that waits belongs.
#[test]
fn a_waiting_group_keeps_its_parent() {
    let mut shared = Shared::new();
    let account = shared.account.clone();
    let inside = [(GROUP, OTHER)];
    let shared_state = shared.state();

    // A header that does not open.
    let mut inner = child(&mut shared, false);
    inner.slot = None;
    let mut ring = KeyRing::new();
    let states = vec![shared_state.clone(), inner.clone()];
    assert_eq!(
        read(&mut ring, &mut shared.bob, &account, 1, states).len(),
        1
    );
    assert_eq!(ring.inner_groups().collect::<Vec<_>>(), inside);

    // A stored ring, and an answer without headers.
    let sealed = ring.seal(&mut stream(16), &account, BOB).unwrap();
    let mut ring = KeyRing::unseal(&account, BOB, &sealed).unwrap();
    inner.headers.clear();
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &account,
        vec![(OTHER, Some(inner))],
    );
    assert_eq!(problems.len(), 1);
    assert_eq!(ring.inner_groups().collect::<Vec<_>>(), inside);

    // An own slot that does not open.
    let keys = Keys::generate(&mut stream(12));
    let mut own = private(&account, OTHER, &keys, &account, Some(GROUP));
    own.own.as_mut().unwrap().sealed = "AA".to_owned();
    let mut ring = KeyRing::new();
    assert_eq!(
        read(&mut ring, &mut shared.bob, &account, 1, vec![own]).len(),
        1
    );
    assert_eq!(ring.inner_groups().collect::<Vec<_>>(), inside);

    // An open invitation, when the account is closed to the server.
    shared.bob.access = Access::Server;
    let mut shared = Shared {
        alice: shared.alice,
        bob: shared.bob,
        ..Shared::new()
    };
    let mut invited = child(&mut shared, true);
    invited.accepted = false;
    let mut ring = KeyRing::new();
    let states = vec![shared_state, invited];
    assert!(read(&mut ring, &mut shared.bob, &account, 1, states).is_empty());
    let closed = ring.close(BOB, &mut shared.bob.trust).unwrap();
    assert!(closed.group(OTHER).is_none());
    assert_eq!(closed.inner_groups().collect::<Vec<_>>(), inside);
}

fn before_rotation() -> (Shared, KeyRing, String) {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let state = shared.state();
    read(&mut ring, &mut shared.bob, &shared.account, 1, vec![state]);
    let initial = shared.keys().kid().to_string();
    (shared, ring, initial)
}

fn renew_in_ring(shared: &mut Shared, ring: &mut KeyRing) {
    let state = shared.renew();
    read(ring, &mut shared.bob, &shared.account, 2, vec![state]);
}

#[test]
fn a_record_before_the_mark_is_refused() {
    let (mut shared, mut ring, initial) = before_rotation();
    renew_in_ring(&mut shared, &mut ring);
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    assert_eq!(
        ring.admit(GROUP, &initial).unwrap_err(),
        VaultError::OtherKey
    );
}

#[test]
fn a_record_under_the_key_of_the_mark_is_taken() {
    let (mut shared, mut ring, initial) = before_rotation();
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    renew_in_ring(&mut shared, &mut ring);
    assert!(ring.admit(GROUP, &initial).is_ok());
}

#[test]
fn a_key_replaced_during_the_round_is_not_the_mark() {
    let (mut shared, mut ring, initial) = before_rotation();
    let before = ring.before_records();
    renew_in_ring(&mut shared, &mut ring);
    ring.after_records(&before, &[GROUP.to_owned()]);
    assert!(ring.admit(GROUP, &initial).is_ok());
}

#[test]
fn a_group_that_comes_back_has_no_mark() {
    let (mut shared, mut ring, initial) = before_rotation();
    renew_in_ring(&mut shared, &mut ring);
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    assert_eq!(
        ring.admit(GROUP, &initial).unwrap_err(),
        VaultError::OtherKey
    );
    retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, None)],
    );
    assert!(ring.group(GROUP).is_none());
    let state = shared.state();
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(state))],
    );
    assert!(problems.is_empty(), "{problems:?}");
    assert!(ring.admit(GROUP, &initial).is_ok());
}

#[test]
fn a_mark_never_goes_back() {
    let (mut shared, mut ring, initial) = before_rotation();
    let older = ring.before_records();
    renew_in_ring(&mut shared, &mut ring);
    let newer = ring.before_records();
    ring.after_records(&newer, &[GROUP.to_owned()]);
    ring.after_records(&older, &[GROUP.to_owned()]);
    assert_eq!(
        ring.admit(GROUP, &initial).unwrap_err(),
        VaultError::OtherKey
    );
}

#[test]
fn a_committed_plan_preserves_the_record_mark() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let first = shared.server.state(ALICE, 1);
    read(
        &mut ring,
        &mut shared.alice,
        &shared.account,
        1,
        vec![first],
    );
    let older = ring.group(GROUP).unwrap().keys().kid().to_string();
    shared.renew();
    let current = shared.server.state(ALICE, 1);
    read(
        &mut ring,
        &mut shared.alice,
        &shared.account,
        2,
        vec![current],
    );
    let mark = ring.group(GROUP).unwrap().keys().kid().to_string();

    let caller = Caller {
        identity: &shared.alice.identity,
        keys: &shared.account,
        access: shared.alice.access,
    };
    let operations = [Operation::Renew {
        group: GROUP.to_owned(),
    }];
    let people = BTreeMap::from([(BOB.to_owned(), Some(shared.bob.public()))]);
    let Planned::Ready(plan) = ring
        .plan(
            &mut stream(22),
            caller,
            (&shared.alice.trust, 1),
            &operations,
            &people,
        )
        .unwrap()
    else {
        panic!("a new group key was expected");
    };
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    let answer = Changed {
        history: HISTORY.to_owned(),
        position: 3,
        revision: Some(2),
    };
    ring.done(&mut shared.alice.trust, *plan, &answer);

    assert_eq!(ring.admit(GROUP, &older).unwrap_err(), VaultError::OtherKey);
    assert!(ring.admit(GROUP, &mark).is_ok());
    assert!(ring.group(GROUP).unwrap().key(&older).is_ok());
}

#[test]
fn a_collection_that_is_read_again_opens_with_every_key() {
    let (mut shared, mut ring, initial) = before_rotation();
    renew_in_ring(&mut shared, &mut ring);
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    let held = ring.group(GROUP).unwrap();
    assert_eq!(held.key(&initial).unwrap().kid().to_string(), initial);
    let current = held.keys().kid().to_string();
    assert_eq!(held.key(&current).unwrap().kid().to_string(), current);
}

#[test]
fn a_large_private_ring_fits_device_storage() {
    let mut shared = Shared::new();
    let mut source = stream(18);
    let mut ring = KeyRing::new();
    let states = (0..20_000)
        .map(|index| {
            let id = format!("0195a2b4-7c1d-7e3f-8a9b-{index:012x}");
            let key = Keys::generate(&mut source);
            let own = OwnKey {
                keys: key,
                origin: *shared.account.kid(),
                parent: None,
            };
            let mut nonce = |bytes: &mut [u8]| {
                bytes.fill(0);
                bytes[..4].copy_from_slice(&u32::try_from(index).unwrap().to_le_bytes());
            };
            GroupState {
                own: Some(OwnSlot::seal(&mut nonce, &shared.account, &id, &own).unwrap()),
                id,
                headers: Vec::new(),
                grant: None,
                slot: None,
                past: Vec::new(),
                accepted: true,
                members: Vec::new(),
                rest: None,
            }
        })
        .collect();
    assert!(read(&mut ring, &mut shared.bob, &shared.account, 1, states).is_empty());
    assert_eq!(ring.groups().count(), 20_000);
    let text = ring.seal(&mut source, &shared.account, BOB).unwrap();
    assert!(
        text.len() < 8_000_000,
        "20,000 sealed private groups use {} bytes",
        text.len()
    );
}

#[test]
fn a_waiting_group_keeps_its_record_mark() {
    let (mut shared, mut ring, initial) = before_rotation();
    renew_in_ring(&mut shared, &mut ring);
    let before = ring.before_records();
    let mut waiting = shared.state();
    waiting.headers.clear();
    let asks = read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        3,
        vec![waiting],
    );
    assert_eq!(asks.len(), 1);
    assert!(!ring.before_records().contains_key(GROUP));
    ring.after_records(&before, &[GROUP.to_owned()]);
    assert!(ring.admit(GROUP, &initial).is_ok());
}

#[test]
fn a_private_group_refuses_records_before_its_mark() {
    let mut shared = Shared::new();
    let mut ring = KeyRing::new();
    let first = Keys::generate(&mut stream(20));
    let current = Keys::generate(&mut stream(21));
    let account = &shared.account;
    let initial = private(account, GROUP, &first, account, None);
    assert!(
        read(
            &mut ring,
            &mut shared.bob,
            account,
            1,
            vec![initial.clone()]
        )
        .is_empty()
    );
    let mut state = private(account, GROUP, &current, account, None);
    let old = first.kid().to_string();
    state.past.push(PastKey {
        kid: old.clone(),
        next_kid: current.kid().to_string(),
        wrap: current.wrap_past(&mut stream(22), &first).unwrap(),
    });
    assert!(read(&mut ring, &mut shared.bob, account, 2, vec![state]).is_empty());
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    assert_eq!(ring.admit(GROUP, &old).unwrap_err(), VaultError::OtherKey);

    let sealed = ring.seal(&mut stream(23), account, BOB).unwrap();
    let mut ring = KeyRing::unseal(account, BOB, &sealed).unwrap();
    assert_eq!(
        read(&mut ring, &mut shared.bob, account, 3, vec![initial]),
        [(GROUP.to_owned(), 0)]
    );
    assert_eq!(ring.admit(GROUP, &old).unwrap_err(), VaultError::OtherKey);
    assert_eq!(ring.group(GROUP).unwrap().keys().kid(), current.kid());
    assert_eq!(
        ring.group(GROUP).unwrap().key(&old).unwrap().export(),
        first.export()
    );
}

#[test]
fn a_device_without_groups_notices_a_lower_position() {
    let mut shared = Shared::new();
    assert_eq!(shared.bob.access, Access::EndToEnd);
    let mut ring = KeyRing::new();
    read(&mut ring, &mut shared.bob, &shared.account, 4, Vec::new());
    assert_eq!(shared.bob.trust.position(), 4);

    // Another device of the same account starts without a list of groups.
    let fresh = KeyRing::new();
    let mut round = fresh.clone().begin(shared.bob.access, &shared.bob.trust);
    assert_eq!(
        round.add(&shared.account, page(&shared.account, 3, Vec::new())),
        Err(VaultError::Restored)
    );
    // A page before the last one may end below the known position.
    let mut round = fresh.clone().begin(shared.bob.access, &shared.bob.trust);
    let mut first = page(&shared.account, 2, Vec::new());
    first.more = true;
    first.after_group = Some(GROUP.to_owned());
    assert_eq!(round.add(&shared.account, first), Ok(true));
    assert_eq!(
        round.add(&shared.account, page(&shared.account, 5, Vec::new())),
        Ok(false)
    );
}

#[test]
fn a_group_waits_until_its_whole_answer_is_there() {
    let mut shared = Shared::new();
    let keys = Keys::generate(&mut stream(77));
    let whole = private(&shared.account, OTHER, &keys, &shared.account, None);
    let mut state = whole.clone();
    state.rest = Some(crate::GroupRest { from: 0, past: 0 });
    let mut ring = KeyRing::new();
    let alice = &mut shared.alice;
    let waiting = read(&mut ring, alice, &shared.account, 5, vec![state.clone()]);
    assert_eq!(waiting, [(OTHER.to_owned(), 0)]);
    assert!(ring.group(OTHER).is_none());

    let problems = retry(
        &mut ring,
        alice,
        &shared.account,
        vec![(OTHER, Some(state.clone()))],
    );
    assert_eq!(problems.get(OTHER), Some(&VaultError::Unproven));
    state.extend(whole);
    let problems = retry(
        &mut ring,
        alice,
        &shared.account,
        vec![(OTHER, Some(state))],
    );
    assert!(problems.is_empty());
    assert!(ring.group(OTHER).is_some());
}

#[test]
fn a_new_header_is_signed_by_a_manager_of_the_one_before() {
    let mut shared = Shared::new();
    let initial = shared.state();
    let mut ring = KeyRing::new();
    read(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        1,
        vec![initial],
    );
    let mut renewed = shared.renew();
    let carol = person(CAROL, 3);
    // Carol is a manager in the new header only; its number and the digest before it are right.
    resign(&mut renewed, &carol.identity, |header| {
        let key = carol.public();
        let mut member = header.members[0].clone();
        member.account = CAROL.to_owned();
        member.fingerprint = key.fingerprint(CAROL).unwrap();
        member.signing = key.signing;
        member.manager = true;
        header.members.push(member);
        header.members.sort_by(|a, b| a.account.cmp(&b.account));
        header.signer = CAROL.to_owned();
    });
    let problems = retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, Some(renewed))],
    );
    assert_eq!(problems.get(GROUP), Some(&VaultError::Seal));
}
