use axum::Router;
use rsauth::vault::{Access, GroupHeader, Operation};
use rsauth::{RsAuth, UserId};
use sqlx::PgPool;

use crate::builder::capture_logs;
use crate::postgres::{PASSWORD, SETUP, app, config, create, login, register};
use crate::ring::device::{Device, group_id};
use crate::ring::renewal::{
    revisits_a_due_child_after_its_manager_accepts,
    revisits_a_due_child_after_its_manager_is_reenabled,
};

const ROOT: &str = "0198c3d2-7890-7000-8000-000000000001";
const CHILD: &str = "0198c3d2-7890-7000-8000-000000000002";
const PRIVATE: &str = "0198c3d2-7890-7000-8000-000000000003";
const OPENED: &str = "rsauth.vault.opened-for-job";

async fn setup(pool: PgPool, owner: Access) -> (RsAuth, Device, Device) {
    let (auth, mut ann, router, admin) = setup_owner(pool, owner).await;
    let bob = add_user(&auth, &router, &admin, "bob").await;
    if owner == Access::OnlyMyDevices {
        ann.trust
            .accept(&bob.id(), &bob.identity.public(), true)
            .unwrap();
        ann.save(&auth).await;
    }
    (auth, ann, bob)
}

async fn setup_owner(pool: PgPool, owner: Access) -> (RsAuth, Device, Router, String) {
    rsauth::migrate(&pool).await.unwrap();
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config())
        .build()
        .await
        .unwrap();
    let router = app(&auth);
    let (_, signed) = register(&router, "ann", Some(SETUP)).await;
    let token = signed["data"]["token"].as_str().unwrap().to_owned();
    let principal = auth.service().verify(&token).await.unwrap();
    let ann = Device::from_principal(&auth, principal, owner).await;
    (auth, ann, router, token)
}

async fn add_user(auth: &RsAuth, router: &Router, admin: &str, name: &str) -> Device {
    create(router, admin, name).await;
    let (_, signed) = login(router, name, PASSWORD).await.unwrap();
    let principal = auth
        .service()
        .verify(signed["data"]["token"].as_str().unwrap())
        .await
        .unwrap();
    Device::from_principal(auth, principal, Access::Server).await
}

async fn setup_child(pool: PgPool) -> (RsAuth, Device, Device, Device) {
    let (auth, mut ann, router, admin) = setup_owner(pool, Access::OnlyMyDevices).await;
    let bob = add_user(&auth, &router, &admin, "bob").await;
    let carol = add_user(&auth, &router, &admin, "carol").await;
    for device in [&bob, &carol] {
        ann.trust
            .accept(&device.id(), &device.identity.public(), true)
            .unwrap();
    }
    ann.save(&auth).await;
    (auth, ann, bob, carol)
}

async fn share(auth: &RsAuth, ann: &mut Device, bob: &Device, nest: bool) {
    let mut operations = vec![Operation::Create {
        group: ROOT.to_owned(),
        parent: None,
    }];
    if nest {
        operations.push(Operation::Create {
            group: CHILD.to_owned(),
            parent: Some(ROOT.to_owned()),
        });
    }
    operations.push(Operation::Share {
        group: ROOT.to_owned(),
        people: vec![bob.id()],
        inside: if nest {
            vec![CHILD.to_owned()]
        } else {
            Vec::new()
        },
    });
    ann.act(auth, &operations).await;
    bob.accept(auth, ROOT).await;
}

async fn latest_header(auth: &RsAuth, ann: &Device, group: &str) -> GroupHeader {
    let stored = auth
        .sharing()
        .group(&ann.principal, group_id(group), None)
        .await
        .unwrap();
    serde_json::from_str(&stored.headers.last().unwrap().header).unwrap()
}

async fn leave(auth: &RsAuth, bob: &Device) {
    auth.sharing()
        .leave(&bob.principal, group_id(ROOT))
        .await
        .unwrap();
}

fn renewed(before: &GroupHeader, after: &GroupHeader, left: UserId) {
    assert_eq!(after.epoch, before.epoch + 1);
    assert_ne!(after.kid, before.kid);
    assert!(after.member(&left.to_string()).is_none());
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn the_server_renews_a_group_that_somebody_left(pool: PgPool) {
    let (auth, mut ann, bob) = setup(pool, Access::Server).await;
    share(&auth, &mut ann, &bob, true).await;
    ann.act(
        &auth,
        &[Operation::Create {
            group: PRIVATE.to_owned(),
            parent: None,
        }],
    )
    .await;
    let root = latest_header(&auth, &ann, ROOT).await;
    let child = latest_header(&auth, &ann, CHILD).await;
    let private = auth
        .sharing()
        .group(&ann.principal, group_id(PRIVATE), None)
        .await
        .unwrap();
    let revision = auth.sharing().get(&ann.principal).await.unwrap().revision;
    leave(&auth, &bob).await;

    assert_eq!(auth.renew_shared_groups().await.unwrap(), 1);
    let outer = latest_header(&auth, &ann, ROOT).await;
    let inner = latest_header(&auth, &ann, CHILD).await;
    renewed(&root, &outer, bob.principal.user_id);
    renewed(&child, &inner, bob.principal.user_id);
    assert_eq!(inner.parent.unwrap().kid, outer.kid);
    assert_eq!(
        auth.sharing().get(&ann.principal).await.unwrap().revision,
        revision
    );
    assert_eq!(
        auth.sharing()
            .group(&ann.principal, group_id(PRIVATE), None)
            .await
            .unwrap(),
        private
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_deleted_account_is_renewed_away(pool: PgPool) {
    let (auth, mut ann, bob) = setup(pool, Access::Server).await;
    share(&auth, &mut ann, &bob, false).await;
    let before = latest_header(&auth, &ann, ROOT).await;
    auth.admin()
        .delete(&ann.principal, bob.principal.user_id)
        .await
        .unwrap();

    assert_eq!(auth.renew_shared_groups().await.unwrap(), 1);
    let after = latest_header(&auth, &ann, ROOT).await;
    renewed(&before, &after, bob.principal.user_id);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_closed_manager_is_left_alone(pool: PgPool) {
    let (auth, mut ann, bob) = setup(pool, Access::OnlyMyDevices).await;
    share(&auth, &mut ann, &bob, false).await;
    let before = latest_header(&auth, &ann, ROOT).await;
    leave(&auth, &bob).await;

    let (saved, logs) = capture_logs(auth.renew_shared_groups()).await;
    assert_eq!(saved.unwrap(), 0);
    assert!(!logs.contains(OPENED), "{logs}");
    assert_eq!(latest_header(&auth, &ann, ROOT).await, before);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn nothing_to_do_opens_no_account(pool: PgPool) {
    let (auth, mut ann, bob) = setup(pool, Access::Server).await;
    share(&auth, &mut ann, &bob, false).await;
    leave(&auth, &bob).await;

    let (first, logs) = capture_logs(auth.renew_shared_groups()).await;
    assert_eq!(first.unwrap(), 1);
    assert_eq!(logs.matches(OPENED).count(), 1, "{logs}");

    let (next, logs) = capture_logs(auth.renew_shared_groups()).await;
    assert_eq!(next.unwrap(), 0);
    assert!(!logs.contains(OPENED), "{logs}");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_due_child_is_found_when_an_inherited_manager_accepts(pool: PgPool) {
    let (auth, mut ann, bob, carol) = setup_child(pool).await;
    revisits_a_due_child_after_its_manager_accepts(&auth, &mut ann, &bob, &carol).await;
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_due_child_is_found_when_an_inherited_manager_is_reenabled(pool: PgPool) {
    let (auth, mut ann, bob, carol) = setup_child(pool).await;
    revisits_a_due_child_after_its_manager_is_reenabled(&auth, &mut ann, &bob, &carol).await;
}
