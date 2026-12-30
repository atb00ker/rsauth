use rsauth::vault::{Access, GroupHeader, Operation};
use rsauth::{RsAuth, UserChanges};

use crate::ring::device::{Device, Team};
use crate::ring::{CHILD, ROOT, add, group_id, nested};

pub(crate) async fn revisits_a_due_child_after_its_manager_accepts(
    auth: &RsAuth,
    owner: &mut Device,
    manager: &Device,
    reader: &Device,
) {
    prepare_child(auth, owner, manager, reader).await;
    let before = header(auth, owner, CHILD).await;
    leave_child(auth, reader).await;
    assert_eq!(auth.renew_shared_groups().await.unwrap().saved, 0);
    assert_eq!(header(auth, owner, CHILD).await, before);

    manager.accept(auth, ROOT).await;
    assert_renewed_child(auth, owner, reader, &before).await;
}

pub(crate) async fn revisits_a_due_child_after_its_manager_is_reenabled(
    auth: &RsAuth,
    owner: &mut Device,
    manager: &Device,
    reader: &Device,
) {
    prepare_child(auth, owner, manager, reader).await;
    manager.accept(auth, ROOT).await;
    let before = header(auth, owner, CHILD).await;
    let manager = manager.principal.user_id;
    auth.admin()
        .update(&owner.principal, manager, UserChanges::new().disabled(true))
        .await
        .unwrap();
    leave_child(auth, reader).await;
    assert_eq!(auth.renew_shared_groups().await.unwrap().saved, 0);
    assert_eq!(header(auth, owner, CHILD).await, before);

    auth.admin()
        .update(
            &owner.principal,
            manager,
            UserChanges::new().disabled(false),
        )
        .await
        .unwrap();
    assert_renewed_child(auth, owner, reader, &before).await;
}

async fn prepare_child(auth: &RsAuth, owner: &mut Device, manager: &Device, reader: &Device) {
    nested(auth, owner, vec![manager.id()]).await;
    owner
        .act(
            auth,
            &[
                Operation::Managers {
                    group: ROOT.to_owned(),
                    people: vec![manager.id()],
                },
                add(CHILD, vec![reader.id()]),
            ],
        )
        .await;
    reader.accept(auth, CHILD).await;
}

async fn leave_child(auth: &RsAuth, reader: &Device) {
    auth.sharing()
        .leave(&reader.principal, group_id(CHILD))
        .await
        .unwrap();
}

async fn assert_renewed_child(
    auth: &RsAuth,
    owner: &Device,
    reader: &Device,
    before: &GroupHeader,
) {
    let parent = header(auth, owner, ROOT).await;
    assert_eq!(auth.renew_shared_groups().await.unwrap().saved, 1);
    let renewed = header(auth, owner, CHILD).await;
    assert_eq!(renewed.epoch, before.epoch + 1);
    assert_ne!(renewed.kid, before.kid);
    assert!(renewed.member(&reader.id()).is_none());
    assert_eq!(header(auth, owner, ROOT).await, parent);
    assert_eq!(auth.renew_shared_groups().await.unwrap().saved, 0);
}

async fn header(auth: &RsAuth, owner: &Device, group: &str) -> GroupHeader {
    let stored = auth
        .sharing()
        .group(&owner.principal, group_id(group), None, None)
        .await
        .unwrap();
    serde_json::from_str(&stored.headers.last().unwrap().header).unwrap()
}

const ACCESS: [Access; 4] = [
    Access::EndToEnd,
    Access::Server,
    Access::Server,
    Access::Server,
];

#[tokio::test]
async fn a_due_child_is_found_when_an_inherited_manager_accepts() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::with_access(ACCESS).await;
    revisits_a_due_child_after_its_manager_accepts(&auth, &mut a, &b, &c).await;
}

#[tokio::test]
async fn a_due_child_is_found_when_an_inherited_manager_is_reenabled() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::with_access(ACCESS).await;
    revisits_a_due_child_after_its_manager_is_reenabled(&auth, &mut a, &b, &c).await;
}
