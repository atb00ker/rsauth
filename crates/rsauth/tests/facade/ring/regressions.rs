use rsauth::RsAuth;
use rsauth::vault::{Access, Caller, OsRandom, People, VaultError, group_of, page_of};

use crate::ring::device::{Device, Team, group_id, query};
use crate::ring::{CHILD, OTHER, ROOT, add, create, make_shared, move_group, nested, renew};

async fn apply_page(device: &mut Device, auth: &RsAuth) -> Vec<(String, i64)> {
    let mut round = device.ring.begin(device.access, &device.trust);
    loop {
        let page = auth
            .sharing()
            .page(&device.principal, query(&round.query()))
            .await
            .unwrap();
        if !round.add(&device.keys, page_of(&page)).unwrap() {
            break;
        }
    }
    let caller = Caller {
        identity: &device.identity,
        keys: &device.keys,
        access: device.access,
    };
    device.ring.apply(caller, &mut device.trust, round).unwrap()
}

#[tokio::test]
async fn a_first_read_uses_the_header_signed_with_the_current_accepted_key() {
    let Team {
        auth,
        mut a,
        b,
        mut c,
        ..
    } = Team::new(Access::OnlyMyDevices).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let new = a.replace_sharing_key(&auth).await;
    c.trust.accept(&a.id(), &new, true).unwrap();
    c.save(&auth).await;
    a.act(&auth, &[add(ROOT, vec![c.id()])]).await;

    let full = auth
        .sharing()
        .group(&c.principal, group_id(ROOT), Some(0))
        .await
        .unwrap();
    let state = group_of(&full);
    assert_eq!(state.headers.len(), 3);
    c.ring.begin(c.access, &c.trust);
    let caller = Caller {
        identity: &c.identity,
        keys: &c.keys,
        access: c.access,
    };
    assert!(
        c.ring
            .retry(caller, &mut c.trust, vec![(ROOT.to_owned(), Some(state))])
            .unwrap()
            .is_empty()
    );
    assert_eq!(c.ring.group(ROOT).unwrap().header().unwrap().epoch, 3);
}

#[tokio::test]
async fn a_waiting_invitation_opens_only_after_the_individual_read() {
    let Team { auth, mut a, .. } = Team::new(Access::OnlyMyDevices).await;
    let mut guest = Device::new(&auth, "guest", Access::OnlyMyDevices, &mut OsRandom).await;
    a.trust
        .accept(&guest.id(), &guest.identity.public(), true)
        .unwrap();
    make_shared(&auth, &mut a, ROOT, vec![guest.id()]).await;
    let earlier = a.ring.group(ROOT).unwrap().keys().kid().to_string();
    assert_eq!(apply_page(&mut guest, &auth).await, [(ROOT.to_owned(), 1)]);
    assert!(guest.ring.group(ROOT).is_none());
    guest
        .trust
        .accept(&a.id(), &a.identity.public(), true)
        .unwrap();
    guest.save(&auth).await;

    a.act(&auth, &[renew(ROOT)]).await;
    assert_eq!(apply_page(&mut guest, &auth).await, [(ROOT.to_owned(), 1)]);
    assert!(guest.ring.group(ROOT).is_none());
    assert!(guest.read(&auth).await.is_empty());
    let child = guest.ring.group(ROOT).unwrap();
    assert_ne!(child.keys().kid().to_string(), earlier);
    assert_eq!(child.key(&earlier).unwrap().kid().to_string(), earlier);
}

#[tokio::test]
async fn moving_an_inner_group_replaces_its_key_for_the_new_readers() {
    let Team {
        auth,
        mut a,
        mut b,
        mut c,
        ..
    } = Team::new(Access::OnlyMyDevices).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    make_shared(&auth, &mut a, OTHER, vec![c.id()]).await;
    b.accept(&auth, ROOT).await;
    c.accept(&auth, OTHER).await;
    assert!(b.read(&auth).await.is_empty());
    let outgoing = b.ring.group(CHILD).unwrap().keys().kid().to_string();
    assert!(c.read(&auth).await.is_empty());
    assert!(c.ring.group(CHILD).is_none());

    a.act(&auth, &[move_group(CHILD, Some(OTHER))]).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(b.ring.group(CHILD).is_none());
    assert!(c.read(&auth).await.is_empty());
    let incoming = c.ring.group(CHILD).unwrap();
    assert_ne!(incoming.keys().kid().to_string(), outgoing);
    assert_eq!(incoming.key(&outgoing).unwrap().kid().to_string(), outgoing);
}

#[tokio::test]
async fn a_direct_grant_does_not_bypass_a_held_parents_key_check() {
    let Team {
        auth, mut a, mut c, ..
    } = Team::new(Access::OnlyMyDevices).await;
    nested(&auth, &mut a, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    a.act(&auth, &[add(CHILD, vec![c.id()])]).await;
    assert!(c.read(&auth).await.is_empty());
    let cached_parent = c.ring.group(ROOT).unwrap().keys().kid().to_string();

    auth.sharing()
        .leave(&c.principal, group_id(ROOT))
        .await
        .unwrap();
    a.act(&auth, &[renew(ROOT)]).await;
    let full = auth
        .sharing()
        .group(&c.principal, group_id(CHILD), Some(0))
        .await
        .unwrap();
    assert!(full.slot.is_none());
    assert!(full.grant.is_some());
    assert_ne!(
        a.ring.group(ROOT).unwrap().keys().kid().to_string(),
        cached_parent
    );

    let caller = Caller {
        identity: &c.identity,
        keys: &c.keys,
        access: c.access,
    };
    let problems = c
        .ring
        .retry(
            caller,
            &mut c.trust,
            vec![(CHILD.to_owned(), Some(group_of(&full)))],
        )
        .unwrap();
    assert_eq!(problems.get(CHILD), Some(&VaultError::Seal));
    assert!(c.read(&auth).await.is_empty());
    assert!(c.ring.group(ROOT).is_none());
    assert_eq!(
        c.ring.group(CHILD).unwrap().keys().kid(),
        a.ring.group(CHILD).unwrap().keys().kid()
    );
}

#[tokio::test]
async fn a_receipt_does_not_skip_an_intervening_visible_change() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::OnlyMyDevices).await;
    assert!(a.read(&auth).await.is_empty());
    let before = a.ring.begin(a.access, &a.trust).query();
    let planned = a
        .prepare(&auth, &[create(ROOT, None)], &mut People::new())
        .await
        .unwrap()
        .unwrap();

    make_shared(&auth, &mut b, OTHER, vec![a.id()]).await;
    a.send(&auth, *planned).await.unwrap();
    assert_eq!(a.ring.begin(a.access, &a.trust).query(), before);

    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.group(OTHER).is_some());
    assert!(a.ring.group(ROOT).is_some());
}
