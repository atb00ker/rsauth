use crate::ring_tests::record_checkpoint::scope;
use crate::ring_tests::{BACKUP, Shared, child, page, read, read_round};
use crate::sharing_tests::{ALICE, BOB, OTHER};
use crate::tests::stream;
use crate::{Caller, KeyRing, RecordCheckpointApproval, SnapshotScope, Trust, VaultError};

#[test]
fn checkpoint_approval_binds_the_scope_and_requires_current_manager_authority() {
    let mut shared = Shared::new();
    let owner = shared.server.state(ALICE, 1);
    assert!(
        read(
            &mut shared.writer,
            &mut shared.alice,
            &shared.account,
            1,
            vec![owner]
        )
        .is_empty()
    );
    let snapshot = shared
        .writer
        .record_snapshot(
            SnapshotScope {
                account: ALICE,
                ..scope("18")
            },
            None,
            [],
        )
        .unwrap();
    let mut random = stream(77);
    let publisher = Caller {
        identity: &shared.alice.identity,
        keys: &shared.account,
        access: shared.alice.access,
    };
    let (checkpoint, mut approval) = snapshot
        .approve_checkpoint(&shared.writer, publisher, &shared.alice.trust, &mut random)
        .unwrap();
    assert_eq!(approval.publisher, ALICE);
    let transport = serde_json::to_string(&approval).unwrap();
    assert_eq!(
        serde_json::from_str::<RecordCheckpointApproval>(&transport).unwrap(),
        approval
    );

    let mut reader = KeyRing::new();
    let group = shared.state();
    assert!(
        read(
            &mut reader,
            &mut shared.bob,
            &shared.account,
            1,
            vec![group.clone()]
        )
        .is_empty()
    );
    let open = |ring: &KeyRing, trust: &Trust, expected, approval: &RecordCheckpointApproval| {
        ring.open_approved_record_checkpoint(expected, trust, approval, Some(&checkpoint.sealed))
    };
    assert!(open(&reader, &shared.bob.trust, scope("18"), &approval).is_ok());
    for wrong in [
        SnapshotScope {
            group: OTHER,
            ..scope("18")
        },
        SnapshotScope {
            feed: "another history",
            ..scope("18")
        },
        scope("19"),
    ] {
        assert_eq!(
            open(&reader, &shared.bob.trust, wrong, &approval).unwrap_err(),
            VaultError::Restored
        );
    }

    let mut another_history = KeyRing::new();
    let mut other_page = page(&shared.account, 1, vec![group]);
    other_page.history = BACKUP.to_owned();
    let round = read_round(
        &mut another_history,
        &shared.bob,
        &shared.account,
        other_page,
    );
    let member = Caller {
        identity: &shared.bob.identity,
        keys: &shared.account,
        access: shared.bob.access,
    };
    another_history
        .apply(member, &mut shared.bob.trust.clone(), round)
        .unwrap();
    assert_eq!(
        open(&another_history, &shared.bob.trust, scope("18"), &approval).unwrap_err(),
        VaultError::Restored
    );

    let local = reader.record_snapshot(scope("18"), None, []).unwrap();
    assert_eq!(
        local
            .approve_checkpoint(&reader, member, &shared.bob.trust, &mut random)
            .unwrap_err(),
        VaultError::Restored
    );
    let altered_fingerprint = crate::encoding::encode(&[0; 32]);
    let fingerprint = std::mem::replace(&mut approval.fingerprint, altered_fingerprint);
    assert_eq!(
        open(&reader, &shared.bob.trust, scope("18"), &approval).unwrap_err(),
        VaultError::Restored
    );
    approval.fingerprint = fingerprint;
    approval.publisher = BOB.to_owned();
    assert_eq!(
        open(&reader, &shared.bob.trust, scope("18"), &approval).unwrap_err(),
        VaultError::Restored
    );
    approval.publisher = ALICE.to_owned();
    approval.position = 0;
    assert_eq!(
        open(&reader, &shared.bob.trust, scope("18"), &approval).unwrap_err(),
        VaultError::Restored
    );
    approval.position = 1;

    let cached = reader.seal(&mut random, &shared.account, BOB).unwrap();
    let next = shared.renew();
    assert!(read(&mut reader, &mut shared.bob, &shared.account, 2, vec![next]).is_empty());
    let cached = KeyRing::unseal(&shared.account, BOB, &cached).unwrap();
    assert_eq!(
        open(&cached, &shared.bob.trust, scope("18"), &approval).unwrap_err(),
        VaultError::Restored
    );
    assert_eq!(
        open(&reader, &shared.bob.trust, scope("18"), &approval).unwrap_err(),
        VaultError::Restored
    );
    assert!(
        reader
            .open_record_checkpoint(
                scope("18"),
                &checkpoint.fingerprint,
                Some(&checkpoint.sealed)
            )
            .is_ok()
    );
}

#[test]
fn a_nested_checkpoint_requires_the_checked_governing_group() {
    let mut shared = Shared::new();
    let owner = shared.server.state(ALICE, 1);
    assert!(
        read(
            &mut shared.writer,
            &mut shared.alice,
            &shared.account,
            1,
            vec![owner]
        )
        .is_empty()
    );
    let root = shared.state();
    let inner = child(&mut shared, true);
    let expected = SnapshotScope {
        group: OTHER,
        ..scope("18")
    };
    let snapshot = shared
        .writer
        .record_snapshot(
            SnapshotScope {
                account: ALICE,
                ..expected
            },
            None,
            [],
        )
        .unwrap();
    let caller = Caller {
        identity: &shared.alice.identity,
        keys: &shared.account,
        access: shared.alice.access,
    };
    let (checkpoint, approval) = snapshot
        .approve_checkpoint(&shared.writer, caller, &shared.alice.trust, &mut stream(49))
        .unwrap();

    let mut reader = KeyRing::new();
    assert!(
        read(
            &mut reader,
            &mut shared.bob,
            &shared.account,
            1,
            vec![inner.clone()]
        )
        .is_empty()
    );
    assert!(reader.group(OTHER).is_some());
    assert_eq!(
        reader
            .open_approved_record_checkpoint(
                expected,
                &shared.bob.trust,
                &approval,
                Some(&checkpoint.sealed)
            )
            .unwrap_err(),
        VaultError::Restored
    );
    assert!(
        read(
            &mut reader,
            &mut shared.bob,
            &shared.account,
            2,
            vec![root, inner]
        )
        .is_empty()
    );
    assert!(
        reader
            .open_approved_record_checkpoint(
                expected,
                &shared.bob.trust,
                &approval,
                Some(&checkpoint.sealed)
            )
            .is_ok()
    );
}
