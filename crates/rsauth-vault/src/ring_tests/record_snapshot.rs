use crate::ring_tests::{BACKUP, before_rotation, renew_in_ring, retry};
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
fn record_snapshot_repairs_exact_history_without_advancing_admission() {
    let (mut shared, mut ring, initial) = before_rotation();
    let mut random = stream(81);
    let first = shared
        .keys()
        .seal_json(&mut random, LABEL, "task", "one", "1")
        .unwrap();
    let second = shared
        .keys()
        .seal_json(&mut random, LABEL, "task", "two", "2")
        .unwrap();
    let saved = ring
        .record_snapshot(
            scope("18"),
            None,
            [task("one", &first), task("two", &second)],
        )
        .unwrap();
    let sealed = saved.seal(&mut random, &shared.account).unwrap();
    renew_in_ring(&mut shared, &mut ring);
    ring.after_records(&ring.before_records(), &[GROUP.to_owned()]);
    assert_eq!(
        ring.admit(GROUP, &initial).unwrap_err(),
        VaultError::OtherKey
    );

    let kept = ring.seal(&mut random, &shared.account, BOB).unwrap();
    let ring = crate::KeyRing::unseal(&shared.account, BOB, &kept).unwrap();
    let saved = ring
        .open_record_snapshot(&shared.account, scope("18"), Some(&sealed))
        .unwrap();
    let mut repair = saved.repair(&ring).unwrap();
    assert!(repair.retain(task("one", &first)));
    assert_eq!(repair.missing().collect::<Vec<_>>(), [("task", "two")]);
    assert!(!repair.finish().unwrap());

    let mut repair = saved.repair(&ring).unwrap();
    assert!(repair.retain(task("one", &first)));
    let keys = repair.accept(task("two", &second)).unwrap();
    assert_eq!(
        keys.open_json(LABEL, "task", "two", &second)
            .unwrap()
            .as_str(),
        "2"
    );
    assert!(repair.finish().unwrap());
    assert_eq!(
        ring.admit(GROUP, &initial).unwrap_err(),
        VaultError::OtherKey
    );
    assert!(
        ring.record_snapshot(scope("19"), Some(&saved), [task("two", &second)])
            .is_ok()
    );
    assert_eq!(
        ring.record_snapshot(scope("19"), None, [task("two", &second)])
            .unwrap_err(),
        VaultError::OtherKey
    );
}

#[test]
fn record_snapshot_requires_the_same_group_version_and_ciphertext() {
    let (mut shared, mut ring, _) = before_rotation();
    let mut random = stream(82);
    let original = shared
        .keys()
        .seal_json(&mut random, LABEL, "task", "one", "1")
        .unwrap();
    let other_version = shared
        .keys()
        .seal_json(&mut random, LABEL, "task", "one", "2")
        .unwrap();
    let saved = ring
        .record_snapshot(scope("18"), None, [task("one", &original)])
        .unwrap();
    renew_in_ring(&mut shared, &mut ring);

    for record in [
        task("two", &original),
        SnapshotRecord {
            version: "8",
            ..task("one", &original)
        },
        SnapshotRecord {
            group: OTHER,
            ..task("one", &original)
        },
        task("one", &other_version),
    ] {
        let mut repair = saved.repair(&ring).unwrap();
        assert_eq!(repair.accept(record).unwrap_err(), VaultError::Restored);
        assert_eq!(repair.finish(), Err(VaultError::Restored));
    }
}

#[test]
fn record_snapshot_requires_local_evidence_and_current_group_access() {
    let (mut shared, mut ring, _) = before_rotation();
    let mut random = stream(83);
    let saved = ring.record_snapshot(scope("18"), None, []).unwrap();
    let sealed = saved.seal(&mut random, &shared.account).unwrap();
    for invalid in [
        SnapshotScope {
            account: ALICE,
            ..scope("18")
        },
        SnapshotScope {
            group: OTHER,
            ..scope("18")
        },
        SnapshotScope {
            feed: "other",
            ..scope("18")
        },
        scope("17"),
    ] {
        assert_eq!(
            ring.open_record_snapshot(&shared.account, invalid, Some(&sealed))
                .unwrap_err(),
            VaultError::Restored
        );
    }
    assert_eq!(
        ring.open_record_snapshot(&shared.account, scope("18"), None)
            .unwrap_err(),
        VaultError::Restored
    );
    assert_eq!(
        ring.open_record_snapshot(&shared.account, scope("18"), Some("damaged"))
            .unwrap_err(),
        VaultError::Restored
    );

    let next_account = crate::Keys::generate(&mut random);
    assert_eq!(
        ring.open_record_snapshot(&next_account, scope("18"), Some(&sealed))
            .unwrap_err(),
        VaultError::OtherKey
    );
    let reopened = ring
        .open_record_snapshot(&shared.account, scope("18"), Some(&sealed))
        .unwrap();
    let renewed = reopened.seal(&mut random, &next_account).unwrap();
    assert!(
        ring.open_record_snapshot(&next_account, scope("18"), Some(&renewed))
            .is_ok()
    );

    let mut another_history = crate::KeyRing::new();
    let state = shared.state();
    let mut page = crate::ring_tests::page(&shared.account, 1, vec![state]);
    page.history = BACKUP.to_owned();
    let round =
        crate::ring_tests::read_round(&mut another_history, &shared.bob, &shared.account, page);
    let caller = crate::Caller {
        identity: &shared.bob.identity,
        keys: &shared.account,
        access: shared.bob.access,
    };
    another_history
        .apply(caller, &mut shared.bob.trust, round)
        .unwrap();
    assert_eq!(
        saved.repair(&another_history).unwrap_err(),
        VaultError::Restored
    );

    retry(
        &mut ring,
        &mut shared.bob,
        &shared.account,
        vec![(GROUP, None)],
    );
    assert_eq!(saved.repair(&ring).unwrap_err(), VaultError::Restored);
}
