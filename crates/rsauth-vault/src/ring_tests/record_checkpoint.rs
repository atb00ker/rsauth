mod approval;

use crate::ring_tests::BACKUP;
use crate::sharing_tests::{ALICE, BOB, GROUP, OTHER};
use crate::tests::stream;
use crate::{Envelope, SnapshotRecord, SnapshotScope, VaultError};

const LABEL: &str = "rs-test/task/v1";

fn scope(boundary: &str) -> SnapshotScope<'_> {
    SnapshotScope {
        account: BOB,
        group: GROUP,
        feed: "goals",
        boundary,
    }
}

fn task<'a>(id: &'a str, envelope: &'a Envelope) -> SnapshotRecord<'a> {
    SnapshotRecord {
        group: GROUP,
        kind: "task",
        id,
        version: "7",
        envelope,
    }
}

#[test]
fn an_approved_checkpoint_bootstraps_a_fresh_device_after_member_removal() {
    use crate::ring_tests::{page, read, read_round};
    use crate::sharing_tests::{CAROL, Server, people, person, share};
    use crate::{Caller, KeyRing, Keys, Operation};

    let mut alice = person(ALICE, 1);
    let mut bob = person(BOB, 2);
    let carol = person(CAROL, 3);
    let alice_keys = Keys::generate(&mut stream(21));
    let bob_keys = Keys::generate(&mut stream(22));
    alice.accept(&bob);
    alice.accept(&carol);
    bob.accept(&alice);
    let mut source = alice.ring();
    let mut server = Server::default();
    let created = alice
        .plan(
            &mut source,
            &alice_keys,
            23,
            &share(GROUP, vec![BOB.to_owned(), CAROL.to_owned()]),
            &people([&bob, &carol]),
        )
        .unwrap();
    server.take_edit(&created.groups[0]);
    let owner = server.state(ALICE, 1);
    assert!(read(&mut source, &mut alice, &alice_keys, 1, vec![owner]).is_empty());
    let mut random = stream(24);
    let first_key = source.group(GROUP).unwrap().keys().clone();
    let first = first_key
        .seal_json(&mut random, LABEL, "task", "one", "1")
        .unwrap();
    let second = first_key
        .seal_json(&mut random, LABEL, "task", "two", "2")
        .unwrap();
    let snapshot = source
        .record_snapshot(
            SnapshotScope {
                account: ALICE,
                ..scope("18")
            },
            None,
            [task("one", &first), task("two", &second)],
        )
        .unwrap();

    let removal = alice
        .plan(
            &mut source,
            &alice_keys,
            25,
            &[Operation::Remove {
                group: GROUP.to_owned(),
                people: vec![CAROL.to_owned()],
            }],
            &people([&bob]),
        )
        .unwrap();
    server.take_edit(&removal.groups[0]);
    let owner = server.state(ALICE, 1);
    assert!(read(&mut source, &mut alice, &alice_keys, 2, vec![owner]).is_empty());
    alice.trust.stop_on_change(true);
    alice.accept(&person(BOB, 27));
    assert!(source.writing(&alice_keys, &alice.trust, GROUP).is_none());
    assert!(
        snapshot
            .seal_checkpoint(&source, &alice.trust, &mut random)
            .is_err()
    );
    alice.accept(&bob);
    let (checkpoint, approval) = snapshot
        .approve_checkpoint(
            &source,
            Caller {
                identity: &alice.identity,
                keys: &alice_keys,
                access: alice.access,
            },
            &alice.trust,
            &mut random,
        )
        .unwrap();

    let state = server.state(BOB, 1);
    assert_ne!(
        state.headers.last().unwrap().read(GROUP).unwrap().kid,
        first.kid
    );
    assert!(state.members.iter().all(|member| member.account != CAROL));
    let mut reader = KeyRing::new();
    assert!(read(&mut reader, &mut bob, &bob_keys, 1, vec![state.clone()]).is_empty());
    let open = |ring: &KeyRing| {
        ring.open_record_checkpoint(
            scope("18"),
            &checkpoint.fingerprint,
            Some(&checkpoint.sealed),
        )
    };
    assert_eq!(open(&reader).unwrap_err(), VaultError::Restored);
    assert!(read(&mut reader, &mut bob, &bob_keys, 2, vec![state.clone()]).is_empty());

    for wrong in [
        SnapshotScope {
            feed: "other",
            ..scope("18")
        },
        SnapshotScope {
            group: OTHER,
            ..scope("18")
        },
        scope("17"),
    ] {
        assert_eq!(
            reader
                .open_record_checkpoint(wrong, &checkpoint.fingerprint, Some(&checkpoint.sealed))
                .unwrap_err(),
            VaultError::Restored
        );
    }
    for unverified in [None, Some("unverified evidence")] {
        assert_eq!(
            reader
                .open_record_checkpoint(scope("18"), &checkpoint.fingerprint, unverified)
                .unwrap_err(),
            VaultError::Restored
        );
    }
    let mut pending = KeyRing::new();
    let mut invited = state.clone();
    invited.accepted = false;
    assert!(read(&mut pending, &mut bob, &bob_keys, 2, vec![invited]).is_empty());
    assert_eq!(open(&pending).unwrap_err(), VaultError::Restored);
    let mut other_history = KeyRing::new();
    let mut other_page = page(&bob_keys, 2, vec![state]);
    other_page.history = BACKUP.to_owned();
    let mut other_reader = person(BOB, 2);
    other_reader.accept(&alice);
    let round = read_round(&mut other_history, &other_reader, &bob_keys, other_page);
    let caller = Caller {
        identity: &other_reader.identity,
        keys: &bob_keys,
        access: other_reader.access,
    };
    other_history
        .apply(caller, &mut other_reader.trust, round)
        .unwrap();
    assert_eq!(open(&other_history).unwrap_err(), VaultError::Restored);
    assert_eq!(
        reader
            .record_snapshot(scope("18"), None, [task("one", &first)])
            .unwrap_err(),
        VaultError::OtherKey
    );

    let snapshot = reader
        .open_approved_record_checkpoint(
            scope("18"),
            &bob.trust,
            &approval,
            Some(&checkpoint.sealed),
        )
        .unwrap();
    let changed = first_key
        .seal_json(&mut random, LABEL, "task", "one", "different")
        .unwrap();
    for record in [
        task("unknown", &first),
        task("one", &changed),
        SnapshotRecord {
            version: "8",
            ..task("one", &first)
        },
        SnapshotRecord {
            group: OTHER,
            ..task("one", &first)
        },
    ] {
        let mut repair = snapshot.repair(&reader).unwrap();
        assert_eq!(repair.accept(record).unwrap_err(), VaultError::Restored);
        assert_eq!(repair.finish(), Err(VaultError::Restored));
    }

    let before = reader.before_records();
    let saved_ring = reader.seal(&mut stream(26), &bob_keys, BOB).unwrap();
    let mut partial = snapshot.repair(&reader).unwrap();
    partial.accept(task("one", &first)).unwrap();
    assert_eq!(partial.finish(), Ok(false));
    assert_eq!(
        reader.seal(&mut stream(26), &bob_keys, BOB).unwrap(),
        saved_ring
    );

    let mut complete = snapshot.repair(&reader).unwrap();
    for (id, envelope, expected) in [("one", &first, "1"), ("two", &second, "2")] {
        let key = complete.accept(task(id, envelope)).unwrap();
        assert_eq!(
            key.open_json(LABEL, "task", id, envelope).unwrap().as_str(),
            expected
        );
    }
    assert_eq!(complete.finish(), Ok(true));
    reader.after_records(&before, &[GROUP.to_owned()]);
    assert_eq!(
        reader.admit(GROUP, &first.kid).unwrap_err(),
        VaultError::OtherKey
    );
    let edited = reader
        .writing(&bob_keys, &bob.trust, GROUP)
        .unwrap()
        .seal_json(&mut random, LABEL, "task", "one", "3")
        .unwrap();
    assert_ne!(edited.kid, first.kid);
    assert!(reader.admit(GROUP, &edited.kid).is_ok());
    assert!(
        reader
            .record_snapshot(
                scope("19"),
                Some(&snapshot),
                [
                    SnapshotRecord {
                        version: "8",
                        ..task("one", &edited)
                    },
                    task("two", &second),
                ]
            )
            .is_ok()
    );

    let local = snapshot.seal(&mut random, &bob_keys).unwrap();
    assert!(
        reader
            .open_record_snapshot(&bob_keys, scope("18"), Some(&local))
            .is_ok()
    );
}
