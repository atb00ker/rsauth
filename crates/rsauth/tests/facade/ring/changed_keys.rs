//! A changed key of somebody the account shares with: a notice by default, and nothing more for
//! them while "Stop Sharing When a Key Changes" is on.
use rsauth::vault::{
    Access, Familiarity, Identity, KeyChange, Operation, OsRandom, People, PublicKey, Trust,
    VaultError, to_sharing,
};

use crate::ring::device::{Device, Team, group_id};
use crate::ring::rotation::rotate_with;
use crate::ring::{
    CHILD, OTHER, ROOT, add, create, kid, make_shared, move_group, remove, renew, share,
};

fn notices(device: &Device) -> Vec<(String, KeyChange, String)> {
    device
        .trust
        .notices()
        .map(|(account, notice)| (account.to_owned(), notice.change, notice.code().unwrap()))
        .collect()
}

fn listed_signing(device: &Device, group: &str, account: &str) -> String {
    let group = device.ring.group(group).unwrap();
    group
        .header()
        .unwrap()
        .member(account)
        .unwrap()
        .signing
        .clone()
}

async fn chores(auth: &rsauth::RsAuth, device: &mut Device) {
    let chores = device.ring.chores(device.caller(), &device.trust).unwrap();
    if !chores.is_empty() {
        device.act(auth, &chores).await;
    }
}

#[tokio::test]
async fn a_changed_key_gives_a_notice_and_sharing_goes_on() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    assert!(b.read(&auth).await.is_empty());
    let before = kid(&a, ROOT);
    let new_key = b.replace_sharing_key(&auth).await;

    assert!(a.read(&auth).await.is_empty());
    chores(&auth, &mut a).await;
    assert_ne!(kid(&a, ROOT), before);
    assert_eq!(listed_signing(&a, ROOT, &b.id()), new_key.signing);
    assert_eq!(
        notices(&a),
        [(
            b.id(),
            KeyChange::NotConfirmed,
            new_key.code(&b.id()).unwrap()
        )]
    );
    assert_eq!(a.trust.uncompared(), [b.id()]);
    assert!(a.ring.writing(&a.keys, &a.trust, ROOT).is_some());

    assert!(b.read(&auth).await.is_empty());
    assert_eq!(kid(&b, ROOT), kid(&a, ROOT));

    a.trust.dismiss(&b.id());
    assert!(notices(&a).is_empty());
}

#[tokio::test]
async fn a_list_signed_with_the_new_key_opens_with_a_notice() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    assert!(b.read(&auth).await.is_empty());
    a.replace_sharing_key(&auth).await;
    assert!(a.read(&auth).await.is_empty());
    chores(&auth, &mut a).await;

    assert!(b.read(&auth).await.is_empty());
    assert_eq!(kid(&b, ROOT), kid(&a, ROOT));
    assert_eq!(notices(&b).len(), 1);
    assert_eq!(notices(&b)[0].1, KeyChange::NotConfirmed);
}

#[tokio::test]
async fn with_the_switch_on_nothing_more_goes_to_them() {
    let Team {
        auth,
        mut a,
        mut b,
        mut c,
        ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    a.save(&auth).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    make_shared(&auth, &mut c, OTHER, vec![a.id(), b.id()]).await;
    a.accept(&auth, OTHER).await;
    b.accept(&auth, OTHER).await;
    assert!(a.read(&auth).await.is_empty());
    let mut second = a.clone();
    let before = kid(&a, ROOT);
    let new_key = b.replace_sharing_key(&auth).await;

    // The list the account manages is not renewed, and nothing is written to either list.
    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.chores(a.caller(), &a.trust).unwrap().is_empty());
    assert!(a.ring.writing(&a.keys, &a.trust, ROOT).is_none());
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_none());
    let plan = a.prepare(&auth, &[renew(ROOT)], &mut People::new()).await;
    assert!(matches!(plan, Err(VaultError::KeyChanged(id)) if id == b.id()));
    assert_eq!(kid(&a, ROOT), before);

    // Another device of the account knows the switch from the saved trust.
    second.reload_trust(&auth).await;
    assert!(second.trust.stops_on_change());
    assert!(second.read(&auth).await.is_empty());
    assert!(
        second
            .ring
            .writing(&second.keys, &second.trust, OTHER)
            .is_none()
    );

    // The manager of the other list takes the key; this account still holds back.
    c.read(&auth).await;
    chores(&auth, &mut c).await;
    assert_eq!(listed_signing(&c, OTHER, &b.id()), new_key.signing);
    assert!(a.read(&auth).await.is_empty());
    assert_eq!(notices(&a).len(), 1);
    assert!(a.trust.held(&b.id()));
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_none());

    // After comparing the codes.
    a.trust.accept(&b.id(), &new_key, true).unwrap();
    assert!(notices(&a).is_empty());
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_some());
    chores(&auth, &mut a).await;
    assert_ne!(kid(&a, ROOT), before);
    assert!(a.ring.writing(&a.keys, &a.trust, ROOT).is_some());
}

#[tokio::test]
async fn a_group_that_waits_for_a_comparison_stops_no_other_renewal() {
    let Team {
        auth,
        mut a,
        mut b,
        c,
        ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    make_shared(&auth, &mut a, ROOT, vec![b.id(), c.id()]).await;
    make_shared(&auth, &mut a, OTHER, vec![c.id()]).await;
    let new_key = b.replace_sharing_key(&auth).await;
    for group in [ROOT, OTHER] {
        auth.sharing()
            .leave(&c.principal, group_id(group))
            .await
            .unwrap();
    }
    assert!(a.read(&auth).await.is_empty());
    let before = [kid(&a, ROOT), kid(&a, OTHER)];
    let due = |a: &Device| a.ring.chores(a.caller(), &a.trust).unwrap();
    assert_eq!(due(&a), [renew(OTHER)]);
    chores(&auth, &mut a).await;
    assert_eq!(kid(&a, ROOT), before[0]);
    assert_ne!(kid(&a, OTHER), before[1]);
    assert!(due(&a).is_empty());

    a.trust.accept(&b.id(), &new_key, true).unwrap();
    assert_eq!(due(&a), [renew(ROOT)]);
    chores(&auth, &mut a).await;
    assert_ne!(kid(&a, ROOT), before[0]);
}

#[tokio::test]
async fn a_list_of_another_manager_with_another_key_is_held_back() {
    let Team {
        auth,
        mut a,
        b,
        mut c,
        ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    a.save(&auth).await;
    make_shared(&auth, &mut c, OTHER, vec![a.id(), b.id()]).await;
    a.accept(&auth, OTHER).await;
    b.accept(&auth, OTHER).await;
    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_some());
    c.read(&auth).await;
    let other = Identity::generate(&mut OsRandom, &b.id()).unwrap().public();
    let mut people = People::from([(b.id(), Some(other.clone()))]);
    let plan = c.prepare(&auth, &[renew(OTHER)], &mut people).await;
    c.send(&auth, *plan.unwrap().unwrap()).await.unwrap();

    // The signed list decides, not what the server says about its members.
    assert!(a.read(&auth).await.is_empty());
    assert_eq!(listed_signing(&a, OTHER, &b.id()), other.signing);
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_none());
    assert_eq!(
        notices(&a),
        [(
            b.id(),
            KeyChange::NotConfirmed,
            other.code(&b.id()).unwrap()
        )]
    );
}

#[tokio::test]
async fn comparing_the_newest_key_ends_the_hold() {
    let Team {
        auth,
        mut a,
        mut b,
        mut c,
        ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    a.save(&auth).await;
    make_shared(&auth, &mut c, OTHER, vec![a.id(), b.id()]).await;
    a.accept(&auth, OTHER).await;
    b.accept(&auth, OTHER).await;
    assert!(a.read(&auth).await.is_empty());
    b.replace_sharing_key(&auth).await;
    c.read(&auth).await;
    chores(&auth, &mut c).await;
    assert!(a.read(&auth).await.is_empty());
    assert!(a.trust.held(&b.id()));

    let newest = b.replace_sharing_key(&auth).await;
    a.trust.accept(&b.id(), &newest, true).unwrap();
    assert!(notices(&a).is_empty());
    assert!(!a.trust.held(&b.id()));
    a.save(&auth).await;
    // The list opens with the key before until its manager renews it.
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_none());
    c.read(&auth).await;
    chores(&auth, &mut c).await;
    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_some());
    assert!(notices(&a).is_empty());
}

#[tokio::test]
async fn an_older_copy_cannot_turn_the_switch_off() {
    let Team { auth, mut a, .. } = Team::new(Access::EndToEnd).await;
    let older = auth.sharing().get(&a.principal).await.unwrap();
    a.trust.stop_on_change(true);
    a.save(&auth).await;
    let opened = to_sharing(&older).open(&a.keys, &a.id(), a.revision, Access::EndToEnd);
    assert!(matches!(opened, Err(VaultError::Rollback)));
}

#[tokio::test]
async fn turning_on_end_to_end_encryption_gives_the_confirmed_notice() {
    let access = [
        Access::EndToEnd,
        Access::Server,
        Access::EndToEnd,
        Access::EndToEnd,
    ];
    let Team {
        auth, mut a, mut b, ..
    } = Team::with_source(access, &mut OsRandom).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    assert!(b.read(&auth).await.is_empty());
    let before = kid(&a, ROOT);

    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    let new_key = b.identity.public();

    assert!(a.read(&auth).await.is_empty());
    chores(&auth, &mut a).await;
    assert_eq!(
        notices(&a),
        [(b.id(), KeyChange::EndToEnd, new_key.code(&b.id()).unwrap())]
    );
    assert_eq!(listed_signing(&a, ROOT, &b.id()), new_key.signing);
    assert_ne!(kid(&a, ROOT), before);
}

#[tokio::test]
async fn a_signed_key_is_still_held_with_the_switch_on() {
    let access = [
        Access::EndToEnd,
        Access::Server,
        Access::EndToEnd,
        Access::EndToEnd,
    ];
    let Team {
        auth,
        mut a,
        mut b,
        mut c,
        ..
    } = Team::with_source(access, &mut OsRandom).await;
    a.trust.stop_on_change(true);
    a.save(&auth).await;
    make_shared(&auth, &mut c, OTHER, vec![a.id(), b.id()]).await;
    a.accept(&auth, OTHER).await;
    b.accept(&auth, OTHER).await;
    assert!(a.read(&auth).await.is_empty());
    assert!(b.read(&auth).await.is_empty());
    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    let new_key = b.identity.public();

    // The list another account manages names the new key with the earlier key's signature.
    c.read(&auth).await;
    chores(&auth, &mut c).await;
    assert_eq!(listed_signing(&c, OTHER, &b.id()), new_key.signing);
    assert!(a.read(&auth).await.is_empty());
    assert_eq!(
        notices(&a),
        [(b.id(), KeyChange::EndToEnd, new_key.code(&b.id()).unwrap())]
    );
    assert!(a.trust.held(&b.id()));
    assert!(a.ring.writing(&a.keys, &a.trust, OTHER).is_none());
}

#[tokio::test]
async fn an_honest_second_change_stops_no_sharing_by_default() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    assert!(b.read(&auth).await.is_empty());
    for _ in 0..2 {
        let new_key = b.replace_sharing_key(&auth).await;
        assert!(a.read(&auth).await.is_empty());
        chores(&auth, &mut a).await;
        assert!(b.read(&auth).await.is_empty());
        assert_eq!(listed_signing(&a, ROOT, &b.id()), new_key.signing);
        assert!(a.ring.writing(&a.keys, &a.trust, ROOT).is_some());
        let code = new_key.code(&b.id()).unwrap();
        assert_eq!(notices(&a), [(b.id(), KeyChange::NotConfirmed, code)]);
    }
}

/// B is only in the child, whose list names A as a manager of the parent.
#[tokio::test]
async fn a_dismissed_notice_about_a_listed_key_stays_away_while_the_switch_is_off() {
    let Team {
        auth,
        mut a,
        mut b,
        c,
        d,
    } = Team::new(Access::EndToEnd).await;
    let operations = [
        create(ROOT, None),
        create(CHILD, Some(ROOT)),
        share(ROOT, vec![c.id()], &[CHILD]),
        add(CHILD, vec![b.id()]),
    ];
    a.act(&auth, &operations).await;
    b.accept(&auth, CHILD).await;
    assert!(b.read(&auth).await.is_empty());
    let new_key = a.replace_sharing_key(&auth).await;
    a.read(&auth).await;
    chores(&auth, &mut a).await;
    let expected = [(
        a.id(),
        KeyChange::NotConfirmed,
        new_key.code(&a.id()).unwrap(),
    )];
    assert!(b.read(&auth).await.is_empty());
    assert_eq!(notices(&b), expected);
    b.trust.dismiss(&a.id());
    b.save(&auth).await;
    b.reload_trust(&auth).await;

    a.act(&auth, &[add(CHILD, vec![d.id()])]).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(notices(&b).is_empty());
    assert!(b.ring.writing(&b.keys, &b.trust, CHILD).is_some());

    // The switch holds the list all the same, and its next change says why.
    b.trust.stop_on_change(true);
    assert!(b.ring.writing(&b.keys, &b.trust, CHILD).is_none());
    a.act(&auth, &[renew(CHILD)]).await;
    assert!(b.read(&auth).await.is_empty());
    assert_eq!(notices(&b), expected);
    assert!(b.ring.writing(&b.keys, &b.trust, CHILD).is_none());
    b.trust.dismiss(&a.id());
    assert!(b.ring.writing(&b.keys, &b.trust, CHILD).is_none());
}

/// Carol, who manages [`ROOT`] with Root, added Dana, whose key Root never accepted and who then
/// changed it. Bob is in [`ROOT`] and in [`OTHER`], which Root alone manages.
async fn a_changed_stranger(stop: bool) -> (Team, PublicKey) {
    let mut team = Team::new(Access::EndToEnd).await;
    let Team { auth, a, b, c, d } = &mut team;
    a.trust = Trust::new();
    for friend in [&*b, c] {
        let key = friend.identity.public();
        a.trust.accept(&friend.id(), &key, true).unwrap();
    }
    a.trust.stop_on_change(stop);
    a.save(auth).await;
    make_shared(auth, a, ROOT, vec![b.id(), c.id()]).await;
    make_shared(auth, a, OTHER, vec![b.id()]).await;
    for (device, group) in [(&*b, ROOT), (c, ROOT), (b, OTHER)] {
        device.accept(auth, group).await;
    }
    let managers = Operation::Managers {
        group: ROOT.to_owned(),
        people: vec![c.id()],
    };
    a.act(auth, &[managers]).await;
    c.act(auth, &[add(ROOT, vec![d.id()])]).await;
    d.accept(auth, ROOT).await;
    assert!(a.read(auth).await.is_empty());
    assert!(d.read(auth).await.is_empty());
    let new_key = d.replace_sharing_key(auth).await;
    assert!(a.read(auth).await.is_empty());
    assert_eq!(a.ring.changed(a.caller(), &a.trust), [d.id()]);
    (team, new_key)
}

#[tokio::test]
async fn a_list_goes_on_with_the_changed_key_of_somebody_never_accepted() {
    for removes in [false, true] {
        let (team, new_key) = a_changed_stranger(false).await;
        let Team {
            auth, mut a, b, d, ..
        } = team;
        assert!(a.ring.due(a.caller(), &a.trust, ROOT).unwrap());
        let operations = if removes {
            vec![remove(ROOT, vec![b.id()])]
        } else {
            a.ring.chores(a.caller(), &a.trust).unwrap()
        };
        assert_eq!(operations.len(), 1);
        a.act(&auth, &operations).await;
        assert_eq!(listed_signing(&a, ROOT, &d.id()), new_key.signing);
        let code = new_key.code(&d.id()).unwrap();
        assert_eq!(notices(&a), [(d.id(), KeyChange::NotConfirmed, code)]);

        // The key is not accepted by that, so nothing new is shared with them.
        let known = a.trust.familiarity(&d.id(), &new_key).unwrap();
        assert_eq!(known, Familiarity::New);
        let plan = a
            .prepare(&auth, &[add(OTHER, vec![d.id()])], &mut People::new())
            .await;
        assert!(matches!(plan, Err(VaultError::Untrusted(id)) if id == d.id()));
        a.trust.dismiss(&d.id());
        assert!(a.read(&auth).await.is_empty());
        assert!(notices(&a).is_empty());
    }
}

#[tokio::test]
async fn with_the_switch_on_the_changed_key_of_somebody_never_accepted_waits() {
    let (team, new_key) = a_changed_stranger(true).await;
    let Team {
        auth, mut a, b, d, ..
    } = team;
    for group in [ROOT, OTHER] {
        auth.sharing()
            .leave(&b.principal, group_id(group))
            .await
            .unwrap();
    }
    assert!(a.read(&auth).await.is_empty());
    let due = |a: &Device| a.ring.chores(a.caller(), &a.trust).unwrap();
    assert_eq!(due(&a), [renew(OTHER)]);
    chores(&auth, &mut a).await;
    let plan = a.prepare(&auth, &[renew(ROOT)], &mut People::new()).await;
    assert!(matches!(plan, Err(VaultError::KeyChanged(id)) if id == d.id()));

    a.trust.accept(&d.id(), &new_key, true).unwrap();
    assert_eq!(due(&a), [renew(ROOT)]);
    chores(&auth, &mut a).await;
    assert_eq!(listed_signing(&a, ROOT, &d.id()), new_key.signing);
}

/// Carol's list [`OTHER`] names Root and Bob, whose entry agrees with the reported key in one of its
/// two parts only.
async fn a_mixed_entry(auth: &rsauth::RsAuth, a: &Device, b: &Device, c: &mut Device) {
    let other = Identity::generate(&mut OsRandom, &b.id()).unwrap().public();
    let mixed = PublicKey {
        encryption: other.encryption,
        ..b.identity.public()
    };
    c.read(auth).await;
    c.trust.take(&b.id(), &b.identity.public()).unwrap();
    let operations = [create(OTHER, None), share(OTHER, vec![a.id(), b.id()], &[])];
    let mut people = People::from([(b.id(), Some(mixed))]);
    let plan = c.prepare(auth, &operations, &mut people).await;
    c.send(auth, *plan.unwrap().unwrap()).await.unwrap();
}

#[tokio::test]
async fn a_listed_key_counts_only_when_its_fingerprint_is_the_reported_one() {
    for stop in [false, true] {
        for changed in [false, true] {
            let Team {
                auth,
                mut a,
                mut b,
                mut c,
                ..
            } = Team::new(Access::EndToEnd).await;
            a.trust.stop_on_change(stop);
            a.save(&auth).await;
            make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
            b.accept(&auth, ROOT).await;
            assert!(a.read(&auth).await.is_empty());
            let accepted = b.identity.public();
            if changed {
                b.replace_sharing_key(&auth).await;
            }
            a_mixed_entry(&auth, &a, &b, &mut c).await;
            assert!(a.read(&auth).await.is_empty());

            assert_eq!(notices(&a).len(), 1);
            let of = |a: &Device, key| a.trust.familiarity(&b.id(), key).unwrap();
            if changed && !stop {
                // The real new key came with the list that names the old one, if any key did.
                assert_ne!(of(&a, &b.identity.public()), Familiarity::Verified);
                chores(&auth, &mut a).await;
                assert_eq!(
                    listed_signing(&a, ROOT, &b.id()),
                    b.identity.public().signing
                );
                assert!(!b.read(&auth).await.contains_key(ROOT));
                assert_eq!(kid(&b, ROOT), kid(&a, ROOT));
            } else {
                assert_eq!(of(&a, &accepted), Familiarity::Verified);
            }
            if !changed {
                // The entry holds back its own list alone.
                assert!(!a.trust.held(&b.id()));
                assert!(a.ring.chores(a.caller(), &a.trust).unwrap().is_empty());
                assert!(a.ring.writing(&a.keys, &a.trust, ROOT).is_some());
            }
        }
    }
}

#[tokio::test]
async fn closing_the_account_takes_the_reported_key_of_two_with_one_signing_key() {
    let Team {
        auth,
        mut a,
        b,
        mut c,
        ..
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    a_mixed_entry(&auth, &a, &b, &mut c).await;
    a.accept(&auth, OTHER).await;
    assert!(a.read(&auth).await.is_empty());
    rotate_with(&auth, &mut a, true, &mut OsRandom)
        .await
        .unwrap();
    let known = a.trust.familiarity(&b.id(), &b.identity.public()).unwrap();
    assert_eq!(known, Familiarity::Accepted);
}

/// The server's fingerprint of a key is the one the client library computes.
#[tokio::test]
async fn the_server_reports_the_fingerprint_that_clients_compute() {
    let Team { auth, mut a, b, .. } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let group = auth
        .sharing()
        .group(&a.principal, group_id(ROOT), None, None)
        .await
        .unwrap();
    assert_eq!(group.members.len(), 2);
    for device in [&a, &b] {
        let reported = group
            .members
            .iter()
            .find(|person| person.account.to_string() == device.id())
            .unwrap();
        assert_eq!(
            reported.fingerprint.as_str(),
            device.identity.public().fingerprint(&device.id()).unwrap()
        );
    }
}

/// Root has the switch on and shares [`ROOT`] with Bob and Carol; [`OTHER`] is private.
async fn a_careful_manager() -> Team {
    let mut team = Team::new(Access::EndToEnd).await;
    let Team { auth, a, b, c, .. } = &mut team;
    a.trust.stop_on_change(true);
    a.save(auth).await;
    make_shared(auth, a, ROOT, vec![b.id(), c.id()]).await;
    for device in [&mut *b, c] {
        device.accept(auth, ROOT).await;
        assert!(device.read(auth).await.is_empty());
    }
    assert!(a.read(auth).await.is_empty());
    a.act(auth, &[create(OTHER, None)]).await;
    team
}

#[tokio::test]
async fn with_the_switch_on_no_group_moves_to_somebody_held_back() {
    let Team {
        auth, mut a, mut b, ..
    } = a_careful_manager().await;
    let new_key = b.replace_sharing_key(&auth).await;
    assert!(a.read(&auth).await.is_empty());
    let into = [
        vec![move_group(OTHER, Some(ROOT))],
        vec![create(CHILD, Some(ROOT))],
    ];
    let refused = async |a: &Device| {
        for operations in &into {
            let plan = a.prepare(&auth, operations, &mut People::new()).await;
            assert!(matches!(plan, Err(VaultError::KeyChanged(id)) if id == b.id()));
        }
    };
    refused(&a).await;
    // Also once the app took the reported change, and so the notice.
    assert!(!a.trust.take(&b.id(), &new_key).unwrap());
    assert!(a.trust.held(&b.id()));
    refused(&a).await;

    // After comparing the codes, the list gets its new key first, in the same request.
    a.trust.accept(&b.id(), &new_key, true).unwrap();
    let before = kid(&a, ROOT);
    a.save(&auth).await;
    a.act(&auth, &into[0]).await;
    assert_ne!(kid(&a, ROOT), before);
    assert_eq!(listed_signing(&a, ROOT, &b.id()), new_key.signing);
    assert!(b.read(&auth).await.is_empty());
    assert_eq!(kid(&b, OTHER), kid(&a, OTHER));
}

#[tokio::test]
async fn with_the_switch_on_a_group_moves_once_the_person_is_removed() {
    let Team {
        auth, mut a, mut b, ..
    } = a_careful_manager().await;
    b.replace_sharing_key(&auth).await;
    assert!(a.read(&auth).await.is_empty());
    let operations = [remove(ROOT, vec![b.id()]), move_group(OTHER, Some(ROOT))];
    a.act(&auth, &operations).await;
    b.read(&auth).await;
    assert!(b.ring.group(OTHER).is_none());
    assert_eq!(a.ring.group(OTHER).unwrap().parent(), Some(ROOT));
}

#[tokio::test]
async fn with_the_switch_on_an_inner_group_waits_for_the_people_of_its_parent() {
    let Team {
        auth,
        mut a,
        mut b,
        d,
        ..
    } = a_careful_manager().await;
    a.act(
        &auth,
        &[create(CHILD, Some(ROOT)), add(CHILD, vec![d.id()])],
    )
    .await;
    make_shared(&auth, &mut a, OTHER, vec![d.id()]).await;
    let before = kid(&a, CHILD);
    let new_key = b.replace_sharing_key(&auth).await;
    for group in [CHILD, OTHER] {
        auth.sharing()
            .leave(&d.principal, group_id(group))
            .await
            .unwrap();
    }
    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.due(a.caller(), &a.trust, CHILD).unwrap());
    let due = |a: &Device| a.ring.chores(a.caller(), &a.trust).unwrap();
    assert_eq!(due(&a), [renew(OTHER)]);
    chores(&auth, &mut a).await;
    let plan = a.prepare(&auth, &[renew(CHILD)], &mut People::new()).await;
    assert!(matches!(plan, Err(VaultError::KeyChanged(id)) if id == b.id()));
    assert_eq!(kid(&a, CHILD), before);

    a.trust.accept(&b.id(), &new_key, true).unwrap();
    a.save(&auth).await;
    assert_eq!(due(&a), [renew(ROOT)]);
    chores(&auth, &mut a).await;
    assert_ne!(kid(&a, CHILD), before);
    assert!(b.read(&auth).await.is_empty());
    assert_eq!(kid(&b, CHILD), kid(&a, CHILD));
}
