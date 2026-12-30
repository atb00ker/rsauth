use axum::Router;
use rsauth::vault::{Access, GroupHeader, Operation};
use rsauth::vault::{Identity, OsRandom, People, to_changes};
use rsauth::{AuthError, ChangesInput, GrantInput, RsAuth, SharingRenewal, UserId};
use sqlx::PgPool;

use crate::fixture::capture_logs;
use crate::postgres::{PASSWORD, SETUP, app, config, create, login, register};
use crate::ring::device::{Device, group_id};
use crate::ring::renewal::{
    leaves_an_invitation_open, revisits_a_due_child_after_its_manager_accepts,
    revisits_a_due_child_after_its_manager_is_reenabled,
};

const ROOT: &str = "0198c3d2-7890-7000-8000-000000000001";
const CHILD: &str = "0198c3d2-7890-7000-8000-000000000002";
const PRIVATE: &str = "0198c3d2-7890-7000-8000-000000000003";
const OPENED: &str = "rsauth.vault.opened-for-job";

async fn setup(pool: PgPool, owner: Access) -> (RsAuth, Device, Device) {
    let (auth, mut ann, router, admin) = setup_owner(pool, owner).await;
    let bob = add_user(&auth, &router, &admin, "bob").await;
    if owner == Access::EndToEnd {
        ann.trust
            .accept(&bob.id(), &bob.identity.public(), true)
            .unwrap();
        ann.save(&auth).await;
    }
    (auth, ann, bob)
}

pub(super) async fn setup_owner(pool: PgPool, owner: Access) -> (RsAuth, Device, Router, String) {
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
    let (auth, mut ann, router, admin) = setup_owner(pool, Access::EndToEnd).await;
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
        .group(&ann.principal, group_id(group), None, None)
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
        .group(&ann.principal, group_id(PRIVATE), None, None)
        .await
        .unwrap();
    let revision = auth.sharing().get(&ann.principal).await.unwrap().revision;
    leave(&auth, &bob).await;

    assert_eq!(auth.renew_shared_groups().await.unwrap().saved, 1);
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
            .group(&ann.principal, group_id(PRIVATE), None, None)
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

    assert_eq!(auth.renew_shared_groups().await.unwrap().saved, 1);
    let after = latest_header(&auth, &ann, ROOT).await;
    renewed(&before, &after, bob.principal.user_id);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_closed_manager_is_left_alone(pool: PgPool) {
    let (auth, mut ann, bob) = setup(pool, Access::EndToEnd).await;
    share(&auth, &mut ann, &bob, false).await;
    let before = latest_header(&auth, &ann, ROOT).await;
    leave(&auth, &bob).await;

    let (saved, logs) = capture_logs(auth.renew_shared_groups()).await;
    assert_eq!(saved.unwrap().saved, 0);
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
    assert_eq!(first.unwrap().saved, 1);
    assert_eq!(logs.matches(OPENED).count(), 1, "{logs}");

    let (next, logs) = capture_logs(auth.renew_shared_groups()).await;
    assert_eq!(next.unwrap().saved, 0);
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

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn an_invitation_stays_open_when_the_job_renews_its_group(pool: PgPool) {
    let (auth, mut ann, bob, carol) = setup_child(pool).await;
    leaves_an_invitation_open(&auth, &mut ann, &bob, &carol).await;
}

// One account and the renewal of everybody else.

/// Ann (administrator), Mallory, Bob and Carol, in the order of their ids. Carol left Bob's group,
/// so the job has to renew it.
async fn bystanders(pool: PgPool) -> (RsAuth, Device, Device, Device) {
    let (auth, ann, router, admin) = setup_owner(pool, Access::Server).await;
    let mallory = add_user(&auth, &router, &admin, "mallory").await;
    let mut bob = add_user(&auth, &router, &admin, "bob").await;
    let carol = add_user(&auth, &router, &admin, "carol").await;
    share(&auth, &mut bob, &carol, false).await;
    leave(&auth, &carol).await;
    (auth, ann, mallory, bob)
}

/// Mallory creates a group shared with `invited`, edited before it is sent.
async fn shared_by(
    auth: &RsAuth,
    who: &Device,
    people: &mut People,
    invited: &str,
    edit: impl FnOnce(&mut ChangesInput),
) -> Result<(), AuthError> {
    let operations = [
        Operation::Create {
            group: PRIVATE.to_owned(),
            parent: None,
        },
        Operation::Share {
            group: PRIVATE.to_owned(),
            people: vec![invited.to_owned()],
            inside: Vec::new(),
        },
    ];
    let plan = who
        .prepare(auth, &operations, people)
        .await
        .unwrap()
        .unwrap();
    let mut input = to_changes(plan.request().clone());
    edit(&mut input);
    auth.sharing()
        .change_groups(&who.principal, &input)
        .await
        .map(|_| ())
}

/// Runs the job, expects Bob's group to be renewed and returns what the job reported and logged.
async fn renews_bob(auth: &RsAuth, bob: &Device) -> (SharingRenewal, String) {
    let before = latest_header(auth, bob, ROOT).await;
    let (result, logs) = capture_logs(auth.renew_shared_groups()).await;
    let renewal = result.expect("the job goes on past a failure");
    assert_eq!(renewal.saved, 1, "{logs}");
    let after = latest_header(auth, bob, ROOT).await;
    assert_eq!(after.epoch, before.epoch + 1);
    assert_ne!(after.kid, before.kid);
    (renewal, logs)
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_group_header_takes_only_base64url_values(pool: PgPool) {
    let (auth, ann, mallory, bob) = bystanders(pool).await;
    let refused = shared_by(&auth, &mallory, &mut People::new(), &ann.id(), |input| {
        let text = &mut input.groups[0].headers[0].header;
        let start = text.find("\"check\":\"").unwrap() + 9;
        let end = start + text[start..].find('"').unwrap();
        text.replace_range(start..end, "not-base64url!");
    })
    .await;
    assert!(
        matches!(refused, Err(AuthError::Validation { ref field, .. }) if field == "header"),
        "{refused:?}"
    );
    let (renewal, _) = renews_bob(&auth, &bob).await;
    assert_eq!(renewal.failed, 0);
}

/// The scan for due groups reads the headers of every account at once.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn an_unreadable_stored_header_stops_no_other_renewal(pool: PgPool) {
    let (auth, ann, mallory, bob) = bystanders(pool.clone()).await;
    shared_by(&auth, &mallory, &mut People::new(), &ann.id(), |_| ())
        .await
        .unwrap();
    let shapes = [
        r#"{"members": [["not", "an", "object"], "text", 1, null]}"#,
        r#"{"members": "text"}"#,
        r#"[1, {"members": [[]]}]"#,
        "null",
    ];
    for (index, header) in shapes.into_iter().enumerate() {
        let id = group_id(&format!("0198c3d2-7890-7000-8000-0000000001{index:02}")).as_uuid();
        for statement in [
            "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, position, placed, id, kid)
             SELECT created_at, updated_at, epoch, position, placed, $2, $3
               FROM auth.sharing_groups WHERE id = $1",
            "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, signature)
             SELECT created_at, epoch, position, $2, $3, signature
               FROM auth.sharing_headers WHERE group_id = $1",
        ] {
            sqlx::query(statement)
                .bind(group_id(PRIVATE).as_uuid())
                .bind(id)
                .bind(header)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    let (renewal, _) = renews_bob(&auth, &bob).await;
    assert_eq!(renewal.failed, 0);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_group_that_its_own_manager_cannot_open_is_skipped(pool: PgPool) {
    let (auth, ann, mallory, bob) = bystanders(pool).await;
    let mut people = People::new();
    let other = Identity::generate(&mut OsRandom, &ann.id())
        .unwrap()
        .public();
    people.insert(ann.id(), Some(other));
    let own = mallory.id();
    shared_by(&auth, &mallory, &mut people, &ann.id(), |input| {
        for GrantInput { account, sealed } in &mut input.groups[0].grants {
            if *account == own {
                let middle = sealed.len() / 2;
                let other = if &sealed[middle..=middle] == "A" {
                    "B"
                } else {
                    "A"
                };
                sealed.replace_range(middle..=middle, other);
            }
        }
    })
    .await
    .expect("the server cannot open grants, so it takes it");
    let (renewal, logs) = renews_bob(&auth, &bob).await;
    assert_eq!(renewal.failed, 1);
    assert!(
        logs.contains("rsauth.sharing.renewal.group-failed"),
        "{logs}"
    );
    assert!(logs.contains(PRIVATE), "{logs}");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_lost_server_copy_is_skipped(pool: PgPool) {
    let (auth, ann, mallory, bob) = bystanders(pool.clone()).await;
    // Mallory shared with Ann, Ann left, and the server lost its copy of Mallory's key.
    shared_by(&auth, &mallory, &mut People::new(), &ann.id(), |_| ())
        .await
        .unwrap();
    auth.sharing()
        .leave(&ann.principal, group_id(PRIVATE))
        .await
        .unwrap();
    sqlx::query("DELETE FROM auth.vault_server_keys WHERE user_id = $1")
        .bind(mallory.principal.user_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let (renewal, logs) = renews_bob(&auth, &bob).await;
    assert_eq!(renewal.failed, 1);
    assert!(
        logs.contains("rsauth.sharing.renewal.account-failed"),
        "{logs}"
    );
    assert!(logs.contains(&mallory.id()), "{logs}");
    // The next two calls try Mallory's account again, then the job lets it go until it changes.
    for call in 0..2 {
        let (result, logs) = capture_logs(auth.renew_shared_groups()).await;
        let renewal = result.expect("the job goes on past a failure");
        assert_eq!((renewal.saved, renewal.failed), (0, 1), "{logs}");
        assert_eq!(
            logs.contains("rsauth.sharing.renewal.given-up"),
            call == 1,
            "{logs}"
        );
    }
    let (result, logs) = capture_logs(auth.renew_shared_groups()).await;
    let renewal = result.expect("nothing left to do");
    assert_eq!((renewal.saved, renewal.failed), (0, 0), "{logs}");
    assert!(!logs.contains(&mallory.id()), "{logs}");
}

/// Ann and Mallory manage Ann's list and Bob left it. The job cannot use the server copy of the
/// key of one of them, so it has to renew the list with the other one.
async fn renews_past_a_lost_copy(pool: PgPool, lower: bool) {
    let (auth, mut ann, router, admin) = setup_owner(pool.clone(), Access::Server).await;
    let mallory = add_user(&auth, &router, &admin, "mallory").await;
    let bob = add_user(&auth, &router, &admin, "bob").await;
    ann.act(
        &auth,
        &[
            Operation::Create {
                group: ROOT.to_owned(),
                parent: None,
            },
            Operation::Share {
                group: ROOT.to_owned(),
                people: vec![mallory.id(), bob.id()],
                inside: Vec::new(),
            },
        ],
    )
    .await;
    mallory.accept(&auth, ROOT).await;
    bob.accept(&auth, ROOT).await;
    ann.act(
        &auth,
        &[Operation::Managers {
            group: ROOT.to_owned(),
            people: vec![ann.id(), mallory.id()],
        }],
    )
    .await;
    let before = latest_header(&auth, &ann, ROOT).await;
    leave(&auth, &bob).await;
    let managers = [ann.principal.user_id, mallory.principal.user_id];
    let lost = if lower {
        managers.iter().min()
    } else {
        managers.iter().max()
    };
    sqlx::query("DELETE FROM auth.vault_server_keys WHERE user_id = $1")
        .bind(lost.expect("two managers").as_uuid())
        .execute(&pool)
        .await
        .unwrap();

    let renewal = auth.renew_shared_groups().await.unwrap();
    assert_eq!(renewal.saved, 1);
    let working = if lost == Some(&ann.principal.user_id) {
        &mallory
    } else {
        &ann
    };
    let after = latest_header(&auth, working, ROOT).await;
    renewed(&before, &after, bob.principal.user_id);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn another_manager_renews_when_the_first_fails(pool: PgPool) {
    renews_past_a_lost_copy(pool, true).await;
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn the_first_manager_renews_when_the_second_fails(pool: PgPool) {
    renews_past_a_lost_copy(pool, false).await;
}
