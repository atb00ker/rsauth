mod changed_keys;
mod depth;
pub(crate) mod device;
mod random;
mod regressions;
#[cfg(feature = "postgres")]
pub(crate) mod renewal;
#[cfg(feature = "postgres")]
mod renewal_failures;
pub(crate) mod rotation;
mod sizes;
mod switch;
mod sync;
mod world;

use rsauth::vault::{
    Access, Caller, Keys, Operation, OsRandom, People, VaultError, to_changes, to_group, to_page,
};
use rsauth::{AuthError, RsAuth, Since, UserChanges};

use crate::ring::device::{Device, Team, group_id};

const ROOT: &str = "0198c3d2-7890-7000-8000-000000000001";
const CHILD: &str = "0198c3d2-7890-7000-8000-000000000002";
const OTHER: &str = "0198c3d2-7890-7000-8000-000000000003";

fn create(group: &str, parent: Option<&str>) -> Operation {
    Operation::Create {
        group: group.to_owned(),
        parent: parent.map(str::to_owned),
    }
}

fn share(group: &str, people: Vec<String>, inside: &[&str]) -> Operation {
    Operation::Share {
        group: group.to_owned(),
        people,
        inside: inside.iter().copied().map(str::to_owned).collect(),
    }
}

fn add(group: &str, people: Vec<String>) -> Operation {
    Operation::Add {
        group: group.to_owned(),
        people,
    }
}

fn remove(group: &str, people: Vec<String>) -> Operation {
    Operation::Remove {
        group: group.to_owned(),
        people,
    }
}

fn move_group(group: &str, parent: Option<&str>) -> Operation {
    Operation::Move {
        group: group.to_owned(),
        parent: parent.map(str::to_owned),
    }
}

fn renew(group: &str) -> Operation {
    Operation::Renew {
        group: group.to_owned(),
    }
}

fn delete(group: &str) -> Operation {
    Operation::Delete {
        group: group.to_owned(),
    }
}

fn kid(device: &Device, group: &str) -> String {
    device.ring.group(group).unwrap().keys().kid().to_string()
}

fn people(device: &Device, group: &str) -> Vec<String> {
    device
        .ring
        .group(group)
        .unwrap()
        .members()
        .iter()
        .map(|one| one.account.clone())
        .collect()
}

async fn make_shared(auth: &RsAuth, owner: &mut Device, id: &str, audience: Vec<String>) {
    owner
        .act(auth, &[create(id, None), share(id, audience, &[])])
        .await;
}

async fn nested(auth: &RsAuth, owner: &mut Device, audience: Vec<String>) {
    owner
        .act(
            auth,
            &[
                create(ROOT, None),
                create(CHILD, Some(ROOT)),
                share(ROOT, audience, &[CHILD]),
            ],
        )
        .await;
}

#[tokio::test]
async fn a_private_group_and_a_group_inside_it() {
    let Team { auth, mut a, .. } = Team::new(Access::EndToEnd).await;
    a.act(&auth, &[create(ROOT, None), create(CHILD, Some(ROOT))])
        .await;
    a.ring = rsauth::vault::KeyRing::new();
    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.group(ROOT).unwrap().header().is_none());
    assert_eq!(a.ring.group(CHILD).unwrap().parent(), Some(ROOT));
    assert!(a.ring.writing(&a.keys, &a.trust, CHILD).is_some());
}

#[tokio::test]
async fn a_first_share_keeps_the_keys() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    a.act(&auth, &[create(ROOT, None), create(CHILD, Some(ROOT))])
        .await;
    let root = kid(&a, ROOT);
    let key = kid(&a, CHILD);
    let record = a
        .ring
        .writing(&a.keys, &a.trust, CHILD)
        .unwrap()
        .seal_json(
            &mut OsRandom,
            "notes",
            "note",
            "1",
            r#"{"note":"before sharing"}"#,
        )
        .unwrap();
    a.act(&auth, &[share(ROOT, vec![b.id()], &[CHILD])]).await;
    assert_eq!(kid(&a, ROOT), root);
    assert_eq!(kid(&a, CHILD), key);
    b.accept(&auth, ROOT).await;
    assert!(b.read(&auth).await.is_empty());
    let opened = b
        .ring
        .group(CHILD)
        .unwrap()
        .key(&key)
        .unwrap()
        .open_json("notes", "note", "1", &record)
        .unwrap();
    assert_eq!(opened.to_string(), r#"{"note":"before sharing"}"#);
}

#[tokio::test]
async fn a_share_that_does_not_know_what_is_inside_is_refused() {
    let Team { auth, mut a, b, .. } = Team::new(Access::EndToEnd).await;
    a.act(&auth, &[create(ROOT, None), create(CHILD, Some(ROOT))])
        .await;
    let failed = a
        .prepare(&auth, &[share(ROOT, vec![b.id()], &[])], &mut People::new())
        .await;
    assert!(matches!(failed, Err(VaultError::Seal)));
    assert!(a.ring.group(CHILD).unwrap().header().is_none());
}

#[tokio::test]
async fn adding_keeps_the_key() {
    let Team {
        auth,
        mut a,
        b,
        mut c,
        ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let before = kid(&a, ROOT);
    a.act(&auth, &[add(ROOT, vec![c.id()])]).await;
    assert_eq!(kid(&a, ROOT), before);
    assert!(c.read(&auth).await.is_empty());
    assert_eq!(kid(&c, ROOT), before);
}

#[tokio::test]
async fn removing_renews_everything_inside() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    b.read(&auth).await;
    let root = kid(&a, ROOT);
    let child = kid(&a, CHILD);
    a.act(&auth, &[remove(ROOT, vec![b.id()])]).await;
    assert_ne!(kid(&a, ROOT), root);
    assert_ne!(kid(&a, CHILD), child);
    b.read(&auth).await;
    assert!(b.ring.group(ROOT).is_none());
    assert!(b.ring.group(CHILD).is_none());
}

#[tokio::test]
async fn new_managers_change_what_is_inside() {
    let Team {
        auth, mut a, b, d, ..
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id(), d.id()]).await;
    b.accept(&auth, ROOT).await;
    let key = kid(&a, CHILD);
    a.act(
        &auth,
        &[Operation::Managers {
            group: ROOT.to_owned(),
            people: vec![b.id(), d.id()],
        }],
    )
    .await;
    assert_eq!(kid(&a, CHILD), key);
    let child = a.ring.group(CHILD).unwrap().header().unwrap();
    assert_eq!(child.epoch, 2);
    assert!(
        child
            .member(&b.id())
            .is_some_and(|member| member.manager && member.inherited)
    );
    assert!(
        child
            .member(&d.id())
            .is_some_and(|member| member.manager && member.inherited)
    );
}

#[tokio::test]
async fn moving_into_a_shared_group_shares_it() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    a.act(&auth, &[create(CHILD, None)]).await;
    let before = kid(&a, CHILD);
    a.act(&auth, &[move_group(CHILD, Some(ROOT))]).await;
    b.accept(&auth, ROOT).await;
    b.read(&auth).await;
    assert_eq!(kid(&b, CHILD), before);
    assert_eq!(b.ring.group(CHILD).unwrap().parent(), Some(ROOT));
}

#[tokio::test]
async fn moving_between_two_shared_groups_renews_only_what_moves() {
    let Team {
        auth,
        mut a,
        b,
        mut c,
        ..
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    make_shared(&auth, &mut a, OTHER, vec![c.id()]).await;
    c.accept(&auth, OTHER).await;
    let root = kid(&a, ROOT);
    let other = kid(&a, OTHER);
    let child = kid(&a, CHILD);
    a.act(&auth, &[move_group(CHILD, Some(OTHER))]).await;
    assert_eq!(kid(&a, ROOT), root);
    assert_eq!(kid(&a, OTHER), other);
    assert_ne!(kid(&a, CHILD), child);
    assert!(c.read(&auth).await.is_empty());
    assert_eq!(c.ring.group(CHILD).unwrap().parent(), Some(OTHER));
}

#[tokio::test]
async fn moving_out_leaves_the_caller_as_the_manager() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    a.act(&auth, &[add(CHILD, vec![c.id()])]).await;
    let original = kid(&a, CHILD);
    a.act(&auth, &[move_group(CHILD, None)]).await;
    let held = a.ring.group(CHILD).unwrap();
    assert!(held.parent().is_none());
    assert_eq!(
        held.header()
            .unwrap()
            .managers()
            .map(|member| member.account.clone())
            .collect::<Vec<_>>(),
        [a.id()]
    );
    assert!(held.header().unwrap().member(&c.id()).is_some());
    assert_ne!(kid(&a, CHILD), original);
}

#[tokio::test]
async fn stopping_and_deleting_keep_only_the_caller() {
    let Team { auth, mut a, b, .. } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let original = kid(&a, ROOT);
    a.act(
        &auth,
        &[Operation::Stop {
            group: ROOT.to_owned(),
        }],
    )
    .await;
    let stopped = kid(&a, ROOT);
    assert_ne!(stopped, original);
    assert_eq!(people(&a, ROOT), [a.id()]);
    a.act(&auth, &[delete(ROOT)]).await;
    assert_ne!(kid(&a, ROOT), stopped);
    assert_eq!(people(&a, ROOT), [a.id()]);
}

#[tokio::test]
async fn a_private_group_is_deleted() {
    let Team { auth, mut a, .. } = Team::new(Access::EndToEnd).await;
    a.act(&auth, &[create(ROOT, None)]).await;
    a.act(&auth, &[delete(ROOT)]).await;
    assert!(a.ring.group(ROOT).is_none());
    assert!(matches!(
        auth.sharing()
            .group(&a.principal, group_id(ROOT), None, None)
            .await,
        Err(AuthError::NotFound { .. })
    ));
}

#[tokio::test]
async fn somebody_left_and_the_next_device_renews() {
    let Team { auth, mut a, b, .. } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let original = kid(&a, ROOT);
    auth.sharing()
        .leave(&b.principal, group_id(ROOT))
        .await
        .unwrap();
    let mut next = a.clone();
    next.ring = rsauth::vault::KeyRing::new();
    next.read(&auth).await;
    let chores = next.ring.chores(next.caller(), &next.trust).unwrap();
    assert_eq!(chores, [renew(ROOT)]);
    next.act(&auth, &chores).await;
    assert_ne!(kid(&next, ROOT), original);
}

#[tokio::test]
async fn a_replaced_sharing_key_signs_two_headers() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.read(&auth).await;
    a.replace_sharing_key(&auth).await;
    let plan = a
        .prepare(&auth, &[renew(ROOT)], &mut People::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan.request().groups[0].headers.len(), 2);
    a.send(&auth, *plan).await.unwrap();
    assert!(b.read(&auth).await.is_empty());
    assert_eq!(b.ring.group(ROOT).unwrap().header().unwrap().epoch, 3);
}

#[tokio::test]
async fn a_parent_that_somebody_left_is_renewed_with_a_change_inside() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    let root = kid(&a, ROOT);
    let child = kid(&a, CHILD);
    auth.sharing()
        .leave(&b.principal, group_id(ROOT))
        .await
        .unwrap();
    a.act(&auth, &[add(CHILD, vec![c.id()])]).await;
    assert_ne!(kid(&a, ROOT), root);
    assert_ne!(kid(&a, CHILD), child);
    assert_eq!(people(&a, CHILD), [c.id()]);
}

#[tokio::test]
async fn a_disabled_account_goes_out_with_the_next_key() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id(), c.id()]).await;
    let original = kid(&a, ROOT);
    auth.admin()
        .update(
            &a.principal,
            c.principal.user_id,
            UserChanges::new().disabled(true),
        )
        .await
        .unwrap();
    a.act(&auth, &[renew(ROOT)]).await;
    assert_ne!(kid(&a, ROOT), original);
    assert!(!people(&a, ROOT).contains(&c.id()));
    assert!(people(&a, ROOT).contains(&b.id()));
}

#[tokio::test]
async fn a_changed_key_stops_the_plan_when_the_switch_is_on() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.replace_sharing_key(&auth).await;
    a.read(&auth).await;
    assert_eq!(a.ring.changed(a.caller(), &a.trust), [b.id()]);
    let plan = a.prepare(&auth, &[renew(ROOT)], &mut People::new()).await;
    assert!(matches!(plan, Err(VaultError::KeyChanged(id)) if id == b.id()));
}

#[tokio::test]
async fn the_server_accounts_accept_a_changed_key() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    let before = kid(&a, ROOT);
    let public = b.replace_sharing_key(&auth).await;
    a.read(&auth).await;
    let plan = a
        .prepare(&auth, &[renew(ROOT)], &mut People::new())
        .await
        .unwrap()
        .unwrap();
    assert!(plan.request().trust.is_none());
    a.send(&auth, *plan).await.unwrap();
    assert_ne!(kid(&a, ROOT), before);
    assert_eq!(
        a.ring
            .group(ROOT)
            .unwrap()
            .header()
            .unwrap()
            .member(&b.id())
            .unwrap()
            .signing,
        public.signing
    );
}

#[tokio::test]
async fn a_removal_leaves_out_somebody_with_a_changed_key() {
    let Team {
        auth,
        mut a,
        mut b,
        mut c,
        ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    make_shared(&auth, &mut a, ROOT, vec![b.id(), c.id()]).await;
    b.read(&auth).await;
    c.read(&auth).await;
    let public = c.replace_sharing_key(&auth).await;
    a.read(&auth).await;
    let ops = [remove(ROOT, vec![b.id()])];
    let mut lookup = People::new();
    assert!(
        matches!(a.prepare(&auth, &ops, &mut lookup).await, Err(VaultError::KeyChanged(id)) if id == c.id())
    );
    lookup.insert(c.id(), None);
    let plan = a.prepare(&auth, &ops, &mut lookup).await.unwrap().unwrap();
    a.send(&auth, *plan).await.unwrap();
    assert_eq!(people(&a, ROOT), [a.id()]);
    b.read(&auth).await;
    c.read(&auth).await;
    assert!(b.ring.group(ROOT).is_none());
    assert!(c.ring.group(ROOT).is_none());

    a.trust.accept(&c.id(), &public, true).unwrap();
    a.act(&auth, &[add(ROOT, vec![c.id()])]).await;
    assert!(c.read(&auth).await.is_empty());
    assert_eq!(kid(&a, ROOT), kid(&c, ROOT));
}

#[tokio::test]
async fn two_devices_at_once_settle_after_a_conflict() {
    let Team {
        auth, mut a, b, c, ..
    } = Team::new(Access::EndToEnd).await;
    make_shared(&auth, &mut a, ROOT, Vec::new()).await;
    let mut other = a.clone();
    let ops = [add(ROOT, vec![c.id()])];
    let pending = other
        .prepare(&auth, &ops, &mut People::new())
        .await
        .unwrap()
        .unwrap();
    a.act(&auth, &[add(ROOT, vec![b.id()])]).await;
    assert!(matches!(
        other.send(&auth, *pending).await,
        Err(AuthError::SharingConflict)
    ));
    other.act(&auth, &ops).await;
    a.read(&auth).await;
    assert!(people(&a, ROOT).contains(&b.id()));
    assert!(people(&a, ROOT).contains(&c.id()));
}

#[tokio::test]
async fn a_lost_answer_is_found_by_the_next_round() {
    let Team { auth, mut a, b, .. } = Team::new(Access::EndToEnd).await;
    a.act(&auth, &[create(ROOT, None)]).await;
    let plan = a
        .prepare(&auth, &[share(ROOT, vec![b.id()], &[])], &mut People::new())
        .await
        .unwrap()
        .unwrap();
    auth.sharing()
        .change_groups(&a.principal, &to_changes(plan.request().clone()))
        .await
        .unwrap();
    assert!(a.ring.group(ROOT).unwrap().header().is_none());
    assert!(a.read(&auth).await.is_empty());
    assert_eq!(a.ring.group(ROOT).unwrap().header().unwrap().epoch, 1);
    assert!(people(&a, ROOT).contains(&b.id()));
}

#[tokio::test]
async fn chores_stop_at_the_limit() {
    let Team { auth, mut a, .. } = Team::new(Access::Server).await;
    let creates = (1..=2001)
        .map(|id| create(&format!("0198c3d2-7890-7000-8000-{id:012x}"), None))
        .collect::<Vec<_>>();
    a.act(&auth, &creates[..2000]).await;
    a.act(&auth, &creates[2000..]).await;
    let next = Keys::generate(&mut OsRandom);
    let caller = Caller {
        keys: &next,
        ..a.caller()
    };
    let chores = a.ring.chores(caller, &a.trust).unwrap();
    assert_eq!(chores.len(), 2000);
    assert!(
        chores
            .iter()
            .all(|one| matches!(one, Operation::Renew { .. }))
    );
}

#[tokio::test]
async fn a_manager_edit_checks_an_explicit_fetched_key_even_without_a_grant() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    make_shared(&auth, &mut a, ROOT, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    let new_key = b.replace_sharing_key(&auth).await;
    a.read(&auth).await;
    let mut supplied = People::from([(b.id(), Some(new_key))]);
    let operation = Operation::Managers {
        group: ROOT.to_owned(),
        people: vec![b.id()],
    };
    let plan = a.prepare(&auth, &[operation], &mut supplied).await;
    assert!(matches!(plan, Err(VaultError::KeyChanged(id)) if id == b.id()));
    assert!(
        a.ring
            .group(ROOT)
            .unwrap()
            .header()
            .unwrap()
            .member(&b.id())
            .is_some_and(|member| !member.manager)
    );
}

#[tokio::test]
async fn a_new_member_gets_its_server_access_flag_from_the_next_read() {
    let Team { auth, mut a, b, .. } = Team::new(Access::Server).await;
    a.act(&auth, &[create(ROOT, None)]).await;
    let before = a.ring.begin(a.access, &a.trust).query();
    a.act(&auth, &[share(ROOT, vec![b.id()], &[])]).await;
    assert_eq!(a.ring.begin(a.access, &a.trust).query(), before);
    a.read(&auth).await;
    assert_ne!(a.ring.begin(a.access, &a.trust).query(), before);
    assert!(
        a.ring
            .group(ROOT)
            .unwrap()
            .members()
            .iter()
            .any(|member| { member.account == b.id() && member.open })
    );
}

#[tokio::test]
async fn a_waiting_child_blocks_related_chores_but_leaves_unrelated_renewals() {
    let Team { auth, mut a, .. } = Team::new(Access::EndToEnd).await;
    let independent = "0198c3d2-7890-7000-8000-000000000004";
    a.act(
        &auth,
        &[
            create(ROOT, None),
            create(CHILD, Some(ROOT)),
            create(OTHER, Some(ROOT)),
            share(ROOT, Vec::new(), &[CHILD, OTHER]),
            create(independent, None),
            share(independent, Vec::new(), &[]),
        ],
    )
    .await;
    a.replace_sharing_key(&auth).await;
    let stored = auth
        .sharing()
        .group(&a.principal, group_id(CHILD), None, None)
        .await
        .unwrap();
    let mut waiting = to_group(&stored);
    waiting.slot = None;
    let mut page = to_page(
        &auth
            .sharing()
            .page(&a.principal, Since::default())
            .await
            .unwrap(),
    );
    page.groups = vec![waiting];
    let mut round = a.ring.begin(a.access, &a.trust);
    assert!(!round.add(&a.keys, page).unwrap());
    let caller = Caller {
        identity: &a.identity,
        keys: &a.keys,
        access: a.access,
    };
    assert_eq!(
        a.ring.apply(caller, &mut a.trust, round).unwrap(),
        [(CHILD.to_owned(), 1)]
    );
    assert!(a.ring.due(a.caller(), &a.trust, ROOT).unwrap());
    assert!(a.ring.due(a.caller(), &a.trust, OTHER).unwrap());
    let chores = a.ring.chores(a.caller(), &a.trust).unwrap();
    assert_eq!(chores, [renew(independent)]);
    let plan = a
        .prepare(&auth, &chores, &mut People::new())
        .await
        .unwrap()
        .unwrap();
    a.send(&auth, *plan).await.unwrap();
}
