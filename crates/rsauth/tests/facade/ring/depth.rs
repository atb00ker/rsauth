use rsauth::AuthError;
use rsauth::vault::{Access, KeyRing, People};

use crate::ring::device::Team;
use crate::ring::{CHILD, ROOT, add, create, kid, make_shared, move_group, nested, remove, renew};

const TASK: &str = "0198c3d2-7890-7000-8000-000000000021";
const DESTINATION: &str = "0198c3d2-7890-7000-8000-000000000022";
const OTHER_GOAL: &str = "0198c3d2-7890-7000-8000-000000000024";
const FOURTH: &str = "0198c3d2-7890-7000-8000-000000000023";

#[tokio::test]
async fn a_task_keeps_its_direct_grants_when_moved_and_detached() {
    let Team {
        auth,
        mut a,
        mut b,
        mut c,
        mut d,
    } = Team::new(Access::EndToEnd).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    a.act(&auth, &[add(CHILD, vec![c.id()])]).await;
    c.accept(&auth, CHILD).await;
    a.act(&auth, &[create(TASK, Some(CHILD)), add(TASK, vec![d.id()])])
        .await;
    d.accept(&auth, TASK).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(c.read(&auth).await.is_empty());
    assert!(d.read(&auth).await.is_empty());
    assert_eq!(kid(&a, TASK), kid(&b, TASK));
    assert_eq!(kid(&a, TASK), kid(&c, TASK));
    assert_eq!(kid(&a, TASK), kid(&d, TASK));
    assert!(d.ring.group(ROOT).is_none());
    assert!(d.ring.group(CHILD).is_none());

    assert!(
        a.prepare(&auth, &[create(FOURTH, Some(TASK))], &mut People::new())
            .await
            .is_err()
    );
    assert!(
        a.prepare(&auth, &[move_group(ROOT, Some(TASK))], &mut People::new())
            .await
            .is_err()
    );
    a.act(&auth, &[add(TASK, vec![b.id()])]).await;
    b.accept(&auth, TASK).await;
    let first = kid(&a, TASK);
    a.act(&auth, &[remove(ROOT, vec![b.id()])]).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(b.ring.group(ROOT).is_none());
    assert!(b.ring.group(CHILD).is_none());
    assert_ne!(kid(&b, TASK), first);
    assert_eq!(kid(&a, TASK), kid(&b, TASK));

    make_shared(&auth, &mut a, OTHER_GOAL, Vec::new()).await;
    a.act(&auth, &[create(DESTINATION, Some(OTHER_GOAL))]).await;
    let mut stale = a.clone();
    let pending = stale
        .prepare(
            &auth,
            &[move_group(TASK, Some(DESTINATION))],
            &mut People::new(),
        )
        .await
        .unwrap()
        .unwrap();
    a.act(&auth, &[renew(TASK)]).await;
    assert!(matches!(
        stale.send(&auth, *pending).await,
        Err(AuthError::SharingConflict)
    ));
    assert!(c.read(&auth).await.is_empty());
    assert_eq!(kid(&a, TASK), kid(&c, TASK));

    a.act(&auth, &[move_group(TASK, Some(DESTINATION))]).await;
    assert!(c.read(&auth).await.is_empty());
    assert!(c.ring.group(TASK).is_none());
    a.act(&auth, &[move_group(TASK, None)]).await;
    assert!(d.read(&auth).await.is_empty());
    assert_eq!(kid(&a, TASK), kid(&d, TASK));
    assert!(d.ring.group(DESTINATION).is_none());
    assert!(d.ring.group(TASK).unwrap().key(&first).is_ok());

    d.ring = KeyRing::new();
    d.reload_trust(&auth).await;
    assert!(d.read(&auth).await.is_empty());
    assert_eq!(kid(&a, TASK), kid(&d, TASK));
    assert!(d.ring.group(TASK).unwrap().key(&first).is_ok());
}

#[tokio::test]
async fn a_goal_members_key_change_holds_task_writes_until_comparison() {
    let Team {
        auth, mut a, mut b, ..
    } = Team::new(Access::EndToEnd).await;
    a.trust.stop_on_change(true);
    a.save(&auth).await;
    nested(&auth, &mut a, vec![b.id()]).await;
    b.accept(&auth, ROOT).await;
    a.act(&auth, &[create(TASK, Some(CHILD))]).await;
    assert!(a.ring.writing(&a.keys, &a.trust, TASK).is_some());

    let key = b.replace_sharing_key(&auth).await;
    assert!(a.read(&auth).await.is_empty());
    assert!(a.ring.writing(&a.keys, &a.trust, TASK).is_none());
    a.trust.accept(&b.id(), &key, true).unwrap();
    a.save(&auth).await;
    a.act(&auth, &[renew(ROOT)]).await;
    assert!(a.ring.writing(&a.keys, &a.trust, TASK).is_some());
}
