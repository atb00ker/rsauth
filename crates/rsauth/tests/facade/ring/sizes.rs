use rsauth::vault::{Access, MAX_LISTED, Operation, OsRandom, People, VaultError, to_page};
use rsauth::{RsAuth, Since};
use rsauth_core::entities::MAX_INVITATIONS_FROM_ONE;
use serde::Serialize;

use crate::ring::device::{Device, Team};
use crate::ring::{
    CHILD, OTHER, ROOT, add, create, kid, make_shared, move_group, nested, remove, renew, share,
};

/// What the routes take for a batch of group changes.
const BODY: usize = 12 * 1024 * 1024;

fn numbered_group(index: usize) -> String {
    format!("0198c3d2-7890-7000-8000-{:012x}", 0x1000 + index)
}

fn fits(label: &str, body: &impl Serialize, limit: usize) {
    let bytes = serde_json::to_vec(body).expect("serializable body").len();
    assert!(
        bytes < limit,
        "{label}: {bytes} bytes, expected less than {limit}"
    );
}

async fn measure_and_send(
    device: &mut Device,
    auth: &RsAuth,
    label: &str,
    operations: &[Operation],
    limit: usize,
) {
    assert!(device.read(auth).await.is_empty());
    let plan = device
        .prepare(auth, operations, &mut People::new())
        .await
        .unwrap()
        .unwrap();
    fits(label, plan.request(), limit);
    device.send(auth, *plan).await.unwrap();
}

/// Accounts that `device` accepted.
async fn peers(auth: &RsAuth, device: &mut Device, count: usize) -> Vec<Device> {
    let mut people = Vec::new();
    for index in 0..count {
        let name = format!("peer{index}");
        let peer = Device::new(auth, &name, Access::EndToEnd, &mut OsRandom).await;
        device
            .trust
            .accept(&peer.id(), &peer.identity.public(), true)
            .unwrap();
        people.push(peer);
    }
    people
}

/// Shares ROOT with `audience` and `inside` groups that list everybody in it by themselves too.
/// Everybody answers before they get more invitations than one account may send them.
async fn grow(auth: &RsAuth, owner: &mut Device, audience: &[Device], inside: usize) {
    let people: Vec<_> = audience.iter().map(Device::id).collect();
    make_shared(auth, owner, ROOT, people.clone()).await;
    let inner: Vec<_> = (0..inside).map(numbered_group).collect();
    for batch in inner.chunks(MAX_INVITATIONS_FROM_ONE - 1) {
        let operations: Vec<_> = batch
            .iter()
            .flat_map(|id| [create(id, Some(ROOT)), add(id, people.clone())])
            .collect();
        owner.act(auth, &operations).await;
        for person in audience {
            for id in batch {
                person.accept(auth, id).await;
            }
        }
    }
}

/// Removes somebody from the parent of a tree that is as large as it may be.
async fn renew_largest(auth: &RsAuth, owner: &mut Device, audience: &[Device], inside: usize) {
    assert_eq!((audience.len() + 1) * (inside + 1), MAX_LISTED);
    grow(auth, owner, audience, inside).await;
    assert!(owner.read(auth).await.is_empty());
    let one_more = [create(OTHER, Some(ROOT))];
    let refused = owner.prepare(auth, &one_more, &mut People::new()).await;
    assert!(matches!(refused, Err(VaultError::Invalid(_))), "too large");

    let inner = numbered_group(0);
    let before = [kid(owner, ROOT), kid(owner, &inner)];
    let label = format!("removal with {inside} groups inside");
    let removal = [remove(ROOT, vec![audience[0].id()])];
    measure_and_send(owner, auth, &label, &removal, BODY).await;
    assert_ne!([kid(owner, ROOT), kid(owner, &inner)], before);

    // The same for a renewal, with a new sharing key of the manager too.
    owner.replace_sharing_key(auth).await;
    assert!(owner.read(auth).await.is_empty());
    let chores = owner.ring.chores(owner.caller(), &owner.trust).unwrap();
    assert_eq!(chores, [renew(ROOT)]);
    let label = format!("renewal with {inside} groups inside");
    measure_and_send(owner, auth, &label, &chores, BODY).await;
}

#[tokio::test]
async fn the_largest_tree_with_many_groups_gets_a_new_key() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    renew_largest(&auth, &mut a, &[b, c], 999).await;
}

#[tokio::test]
async fn the_largest_tree_with_many_people_gets_a_new_key() {
    let Team { auth, mut a, .. } = Team::new(Access::EndToEnd).await;
    let people = peers(&auth, &mut a, 99).await;
    renew_largest(&auth, &mut a, &people, 29).await;
}

async fn initial_shares_and_removal() {
    let Team {
        auth,
        mut a,
        b,
        c,
        d,
    } = Team::new(Access::EndToEnd).await;
    a.act(&auth, &[create(OTHER, None)]).await;
    measure_and_send(
        &mut a,
        &auth,
        "first share with two invitees",
        &[share(OTHER, vec![b.id(), c.id()], &[])],
        10_000,
    )
    .await;

    let mut audience = vec![b.id(), c.id(), d.id()];
    let others = peers(&auth, &mut a, 7).await;
    audience.extend(others.iter().map(Device::id));

    let children: Vec<_> = (0..100).map(numbered_group).collect();
    let mut create_batch = vec![create(ROOT, None)];
    create_batch.extend(children.iter().map(|id| create(id, Some(ROOT))));
    a.act(&auth, &create_batch).await;

    let children: Vec<_> = children.iter().map(String::as_str).collect();
    measure_and_send(
        &mut a,
        &auth,
        "first share with ten invitees and one hundred children",
        &[share(ROOT, audience, &children)],
        200_000,
    )
    .await;
    measure_and_send(
        &mut a,
        &auth,
        "removal with one hundred children",
        &[remove(ROOT, vec![b.id()])],
        200_000,
    )
    .await;
}

async fn move_and_page() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    make_shared(&auth, &mut a, OTHER, vec![c.id()]).await;
    measure_and_send(
        &mut a,
        &auth,
        "move between shared parents",
        &[move_group(CHILD, Some(OTHER))],
        3_000,
    )
    .await;

    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    let operations = (0..50)
        .flat_map(|index| {
            let id = numbered_group(index);
            [create(&id, None), share(&id, vec![b.id(), c.id()], &[])]
        })
        .collect::<Vec<_>>();
    a.act(&auth, &operations).await;
    let page = auth
        .sharing()
        .page(&a.principal, Since::default())
        .await
        .unwrap();
    assert_eq!(page.groups.len(), 50);
    assert!(!page.more);
    fits(
        "first page with fifty groups of three members",
        &serde_json::json!({ "data": to_page(&page) }),
        200_000,
    );
}

#[tokio::test]
async fn requests_stay_small() {
    initial_shares_and_removal().await;
    move_and_page().await;
}
