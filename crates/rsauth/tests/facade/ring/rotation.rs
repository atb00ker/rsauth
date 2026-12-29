use rsauth::vault::{
    Access, Caller, Current, KeyRing, Keys, OsRandom, Random, RecoveryKey, State, VaultError,
    group_of, new_id, page_of, sharing_of,
};
use rsauth::{RsAuth, Since};

use crate::plain::agreement::{header, rotation};
use crate::ring::device::{Device, Team};
use crate::ring::{CHILD, ROOT, create, group_id, kid, make_shared, nested, renew};

async fn rotate(auth: &RsAuth, device: &mut Device, closes: bool) -> Result<(), VaultError> {
    rotate_with(auth, device, closes, &mut OsRandom).await
}

pub(super) async fn rotate_with(
    auth: &RsAuth,
    device: &mut Device,
    closes: bool,
    source: &mut dyn Random,
) -> Result<(), VaultError> {
    let current = header(&auth.vault().get(&device.principal).await.unwrap());
    let keys = Keys::generate(source);
    let id = new_id(source);
    let recovery = RecoveryKey::generate(source);
    let slot = keys.recovery(source, &id, "Paper", &recovery).unwrap();
    let current = Current {
        keys: &device.keys,
        header: &current,
        seen: None,
    };
    let state = State {
        identity: &device.identity,
        trust: &device.trust,
        revision: device.revision,
    };
    let closed = if closes {
        Some(keys.only_my_devices(source, current, vec![slot.clone()], state, &device.ring)?)
    } else {
        None
    };
    let request = match &closed {
        Some(closed) => rotation(&closed.rotation),
        None => {
            let server = (device.access == Access::Server).then(|| auth.vault().server_key());
            let (request, _) =
                keys.rotate(source, current, vec![slot], state, &device.ring, server)?;
            rotation(&request)
        }
    };
    let saved = auth
        .vault()
        .rotate(&device.principal, request)
        .await
        .unwrap();
    assert_eq!(saved.kid.as_str(), keys.kid().to_string());
    if let Some(closed) = closed {
        device.identity = closed.identity;
        device.trust = closed.trust;
        device.ring = closed.ring;
        device.access = Access::OnlyMyDevices;
    }
    device.keys = keys;
    device.revision = auth
        .sharing()
        .get(&device.principal)
        .await
        .unwrap()
        .revision;
    Ok(())
}

async fn finish_chores(auth: &RsAuth, device: &mut Device) {
    for _ in 0..3 {
        let chores = device.ring.chores(device.caller(), &device.trust).unwrap();
        if chores.is_empty() {
            return;
        }
        device.act(auth, &chores).await;
    }
    panic!("two private groups did not finish their chores");
}

#[tokio::test]
async fn a_rotation_makes_all_private_groups_due_and_chores_renew_them() {
    let Team { auth, mut a, .. } = Team::new(Access::OnlyMyDevices).await;
    a.act(&auth, &[create(ROOT, None), create(CHILD, Some(ROOT))])
        .await;
    let previous = [kid(&a, ROOT), kid(&a, CHILD)];
    assert!(a.read(&auth).await.is_empty());
    rotate(&auth, &mut a, false).await.unwrap();
    for group in [ROOT, CHILD] {
        assert!(a.ring.due(a.caller(), &a.trust, group).unwrap());
        assert!(a.ring.writing(&a.keys, group).is_none());
    }
    finish_chores(&auth, &mut a).await;
    for (group, old) in [ROOT, CHILD].into_iter().zip(previous) {
        assert_ne!(kid(&a, group), old);
        assert!(a.ring.writing(&a.keys, group).is_some());
    }
    assert!(a.ring.chores(a.caller(), &a.trust).unwrap().is_empty());
}

#[tokio::test]
async fn the_old_account_key_opens_no_renewed_group() {
    let Team { auth, mut a, .. } = Team::new(Access::OnlyMyDevices).await;
    a.act(&auth, &[create(ROOT, None), create(CHILD, Some(ROOT))])
        .await;
    let old_account = a.keys.clone();
    assert!(a.read(&auth).await.is_empty());
    rotate(&auth, &mut a, false).await.unwrap();
    finish_chores(&auth, &mut a).await;
    for group in [ROOT, CHILD] {
        let stored = auth
            .sharing()
            .group(&a.principal, group_id(group), None)
            .await
            .unwrap();
        let own = group_of(&stored).own.unwrap();
        assert_eq!(
            own.open(&old_account, group).unwrap_err(),
            VaultError::Damaged
        );
        assert_eq!(own.open(&a.keys, group).unwrap().origin, *a.keys.kid());
    }
}

#[tokio::test]
async fn closing_the_account_remembers_every_shared_group() {
    let Team { auth, mut a, b, .. } = Team::new(Access::Server).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    let mut before = Vec::new();
    for group in [ROOT, CHILD] {
        let found = auth
            .sharing()
            .group(&a.principal, group_id(group), None)
            .await
            .unwrap();
        before.push((group.to_owned(), Some(group_of(&found))));
    }
    let old_revision = a.revision;
    a.act(&auth, &[renew(ROOT)]).await;
    assert!(a.read(&auth).await.is_empty());
    rotate(&auth, &mut a, true).await.unwrap();
    let stored = auth.sharing().get(&a.principal).await.unwrap();
    let (identity, mut trust) = sharing_of(&stored)
        .open(&a.keys, &a.id(), old_revision, Access::OnlyMyDevices)
        .unwrap();
    let caller = Caller {
        identity: &identity,
        keys: &a.keys,
        access: Access::OnlyMyDevices,
    };
    for (group, state) in before {
        let mut second = KeyRing::new();
        second.begin(Access::OnlyMyDevices, &trust);
        let refused = second
            .retry(caller, &mut trust, vec![(group.clone(), state)])
            .unwrap();
        assert_eq!(refused[&group], VaultError::Rollback);
    }
}

#[tokio::test]
async fn closing_waits_for_every_group() {
    let Team { auth, mut a, b, .. } = Team::new(Access::Server).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let mut page = page_of(
        &auth
            .sharing()
            .page(&a.principal, Since::default())
            .await
            .unwrap(),
    );
    page.groups[0].headers.clear();
    a.ring = KeyRing::new();
    let mut round = a.ring.begin(a.access, &a.trust);
    assert!(!round.add(&a.keys, page).unwrap());
    let caller = Caller {
        identity: &a.identity,
        keys: &a.keys,
        access: a.access,
    };
    assert_eq!(a.ring.apply(caller, &mut a.trust, round).unwrap().len(), 1);
    let error = rotate(&auth, &mut a, true).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Open every group before the account is closed to the server."
    );
    assert_eq!(auth.vault().get(&a.principal).await.unwrap().epoch, 1);
}

#[tokio::test]
async fn the_other_device_reads_again_after_the_account_was_closed() {
    let Team { auth, mut a, b, .. } = Team::new(Access::Server).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    assert!(a.read(&auth).await.is_empty());
    let mut other = a.clone();
    rotate(&auth, &mut a, true).await.unwrap();
    let mut round = other.ring.begin(other.access, &other.trust);
    let page = page_of(
        &auth
            .sharing()
            .page(&other.principal, Since::default())
            .await
            .unwrap(),
    );
    assert_eq!(
        round.add(&other.keys, page).unwrap_err(),
        VaultError::OtherKey
    );

    other.keys = a.keys.clone();
    other.access = Access::OnlyMyDevices;
    let stored = auth.sharing().get(&other.principal).await.unwrap();
    (other.identity, other.trust) = sharing_of(&stored)
        .open(&other.keys, &other.id(), other.revision, other.access)
        .unwrap();
    other.revision = stored.revision;
    let rereading = other.ring.begin(other.access, &other.trust);
    assert!(rereading.query().starts_with("since=0&seen="));
    assert!(other.ring.group(ROOT).is_none());
    assert!(other.read(&auth).await.is_empty());
    assert!(other.ring.group(ROOT).is_some());
}
