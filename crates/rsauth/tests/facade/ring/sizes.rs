use rsauth::vault::{Access, Operation, OsRandom, People, page_of};
use rsauth::{RsAuth, Since};
use serde::Serialize;

use crate::ring::device::{Device, Team};
use crate::ring::{CHILD, OTHER, ROOT, create, make_shared, move_group, nested, remove, share};

fn numbered_group(index: usize) -> String {
    format!("0198c3d2-7890-7000-8000-{:012x}", 0x1000 + index)
}

fn fits(label: &str, body: &impl Serialize, limit: usize) {
    let bytes = serde_json::to_vec(body).expect("serializable body").len();
    println!("{label}: {bytes} bytes");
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

async fn initial_shares_and_removal() {
    let Team {
        auth,
        mut a,
        b,
        c,
        d,
    } = Team::new(Access::OnlyMyDevices).await;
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
    for index in 0..7 {
        let peer = Device::new(
            &auth,
            &format!("peer{index}"),
            Access::OnlyMyDevices,
            &mut OsRandom,
        )
        .await;
        a.trust
            .accept(&peer.id(), &peer.identity.public(), true)
            .unwrap();
        audience.push(peer.id());
    }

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
    } = Team::new(Access::OnlyMyDevices).await;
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
    } = Team::new(Access::OnlyMyDevices).await;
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
        &serde_json::json!({ "data": page_of(&page) }),
        200_000,
    );
}

#[tokio::test]
async fn requests_stay_small() {
    initial_shares_and_removal().await;
    move_and_page().await;
}
