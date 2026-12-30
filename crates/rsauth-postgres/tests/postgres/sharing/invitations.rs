//! Open invitations: how many there may be, and what becomes of them when their sender goes.

use rsauth_core::entities::{MAX_INVITATIONS, MAX_INVITATIONS_FROM_ONE};
use rsauth_core::testing::sharing_batches::{member, shared};
use rsauth_core::{AcceptedWays, RetiredKey};
use rsauth_postgres::{SqlxUserRepository, SqlxVaultRepository};

use crate::sharing::batch::{no_visible_gone, save};
use crate::sharing::{
    AuthError, GroupChangeInput, GroupId, PgPool, SharingRepository, SqlxSharingRepository, UserId,
    UserRepository, Uuid, VaultRepository, at, encode, gone, id, names, person,
};

fn group(index: usize) -> GroupId {
    GroupId::from(Uuid::from_u128(id().as_uuid().as_u128() + index as u128))
}

/// A new group of `from` that names each of `people`, as a manager or not.
fn invite(index: usize, from: UserId, people: &[(UserId, bool)]) -> GroupChangeInput {
    let mut members = vec![member(from, true, false)];
    members.extend(
        people
            .iter()
            .map(|&(who, manager)| member(who, manager, false)),
    );
    let recipients: Vec<_> = std::iter::once(from)
        .chain(people.iter().map(|&(who, _)| who))
        .collect();
    shared(
        group(index),
        true,
        from,
        (1, 10),
        None,
        members,
        &recipients,
    )
}

async fn open(pool: &PgPool, who: UserId) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM auth.sharing_members WHERE user_id = $1 AND NOT accepted",
    )
    .bind(who.as_uuid())
    .fetch_one(pool)
    .await
    .expect("counted")
}

fn refused<T: std::fmt::Debug>(result: Result<T, AuthError>) {
    assert!(
        matches!(result, Err(AuthError::Validation { .. })),
        "{result:?}"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn one_account_leaves_room_for_the_invitations_of_others(pool: PgPool) {
    let ann = person(&pool, "ann", 1).await;
    let bob = person(&pool, "bob", 2).await;
    let carol = person(&pool, "carol", 3).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let batch = |range: std::ops::Range<usize>| {
        range
            .map(|index| invite(index, carol, &[(bob, false)]))
            .collect::<Vec<_>>()
    };
    refused(save(&sharing, carol, batch(0..MAX_INVITATIONS)).await);
    refused(save(&sharing, carol, batch(0..MAX_INVITATIONS_FROM_ONE + 1)).await);
    let share = batch(0..MAX_INVITATIONS_FROM_ONE);
    save(&sharing, carol, share).await.expect("its share");
    let next = || batch(MAX_INVITATIONS_FROM_ONE..MAX_INVITATIONS_FROM_ONE + 1);
    refused(save(&sharing, carol, next()).await);

    let from_ann = vec![invite(5_000, ann, &[(bob, false)])];
    save(&sharing, ann, from_ann).await.expect("still invited");

    // An answer makes room again.
    assert!(sharing.accept(group(0), bob).await.expect("accepted"));
    save(&sharing, carol, next()).await.expect("invited");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn invitations_from_everybody_are_limited_until_they_are_answered(pool: PgPool) {
    let bob = person(&pool, "bob", 2).await;
    let senders = MAX_INVITATIONS / MAX_INVITATIONS_FROM_ONE;
    let mut tasks = tokio::task::JoinSet::new();
    for sender in 0..senders + 2 {
        let from = person(&pool, &format!("sender{sender}"), 1).await;
        let groups = (0..MAX_INVITATIONS_FROM_ONE)
            .map(|index| {
                invite(
                    sender * MAX_INVITATIONS_FROM_ONE + index,
                    from,
                    &[(bob, false)],
                )
            })
            .collect();
        let sharing = SqlxSharingRepository::new(pool.clone());
        tasks.spawn(async move { save(&sharing, from, groups).await });
    }
    let (saved, over): (Vec<_>, Vec<_>) =
        tasks.join_all().await.into_iter().partition(Result::is_ok);
    assert_eq!((saved.len(), over.len()), (senders, 2));
    over.into_iter().for_each(refused);

    // One request declines them all, and everybody can invite again.
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert_eq!(
        sharing.decline_all(bob).await.expect("declined"),
        MAX_INVITATIONS
    );
    assert_eq!(open(&pool, bob).await, 0);
    assert_eq!(sharing.decline_all(bob).await.expect("none left"), 0);
    let ann = person(&pool, "ann", 1).await;
    let again = vec![invite(5_000, ann, &[(bob, false)])];
    save(&sharing, ann, again).await.expect("invited");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn declining_all_keeps_the_accepted_places(pool: PgPool) {
    let ann = person(&pool, "ann", 1).await;
    let bob = person(&pool, "bob", 2).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let groups = vec![
        invite(0, ann, &[(bob, true)]),
        invite(1, ann, &[(bob, false)]),
    ];
    save(&sharing, ann, groups).await.expect("invited");
    assert!(sharing.accept(group(1), bob).await.expect("accepted"));

    assert_eq!(sharing.decline_all(bob).await.expect("declined"), 1);
    assert!(gone(&pool, bob).await.is_some());
    let place = |index| sharing.membership(group(index), bob);
    assert_eq!(place(0).await.expect("read"), None);
    assert!(place(1).await.expect("read").expect("member").accepted);
    // As after leaving, the same group waits until they ask.
    assert!(sharing.rejoin(group(0), bob).await.expect("asked"));
    assert!(!sharing.rejoin(group(1), bob).await.expect("never left"));
    no_visible_gone(&pool).await;
}

/// Every way out of a group for its last accepted member.
#[derive(Clone, Copy, Debug)]
enum Way {
    Deleted,
    StartedOver,
    Left,
}

async fn last_member_goes(pool: &PgPool, way: Way, who: UserId) {
    match way {
        Way::Deleted => {
            let users = SqlxUserRepository::new(pool.clone(), names());
            assert!(
                users
                    .delete(None, who, &AcceptedWays::default())
                    .await
                    .expect("deleted")
            );
        }
        Way::StartedOver => {
            let vaults = SqlxVaultRepository::new(pool.clone());
            let vault = VaultRepository::find(&vaults, who).await;
            let vault = vault.expect("read").expect("vault");
            let retired = RetiredKey::new(&vault, None, at(5));
            let deleted = vaults.delete(&retired, vault.created_at).await;
            assert!(deleted.expect("started over"));
        }
        Way::Left => {
            // The manager's account goes first, and the last member leaves.
            let sharing = SqlxSharingRepository::new(pool.clone());
            assert!(sharing.leave(id(), who).await.expect("left"));
        }
    }
}

/// Ann's group with Bob, invited, and for `Way::Left` with Carol, who accepted after Ann created
/// it and is the last to go.
async fn abandoned(pool: &PgPool, way: Way, manager: bool) -> (UserId, UserId) {
    let ann = person(pool, "ann", 1).await;
    let bob = person(pool, "bob", 2).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    if let Way::Left = way {
        let carol = person(pool, "carol", 3).await;
        let new = vec![invite(0, ann, &[(bob, manager), (carol, false)])];
        save(&sharing, ann, new).await.expect("invited");
        assert!(sharing.accept(id(), carol).await.expect("accepted"));
        last_member_goes(pool, Way::Deleted, ann).await;
        assert!(sharing.membership(id(), bob).await.expect("read").is_some());
        last_member_goes(pool, way, carol).await;
    } else {
        let new = vec![invite(0, ann, &[(bob, manager)])];
        save(&sharing, ann, new).await.expect("invited");
        last_member_goes(pool, way, ann).await;
    }
    (ann, bob)
}

async fn check_abandoned(pool: PgPool, way: Way) {
    let (_, bob) = abandoned(&pool, way, false).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert_eq!(sharing.membership(id(), bob).await.expect("read"), None);
    assert_eq!(open(&pool, bob).await, 0, "{way:?}");
    assert!(
        gone(&pool, bob).await.is_some(),
        "{way:?}: devices drop the group"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn invitations_go_with_the_account_of_the_last_member(pool: PgPool) {
    check_abandoned(pool, Way::Deleted).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn invitations_go_when_the_last_member_starts_over(pool: PgPool) {
    check_abandoned(pool, Way::StartedOver).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn invitations_go_when_the_last_member_leaves(pool: PgPool) {
    check_abandoned(pool, Way::Left).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn an_invited_manager_can_take_over_a_group(pool: PgPool) {
    let (_, bob) = abandoned(&pool, Way::Deleted, true).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    // The sender is gone, so this invitation takes no room from others.
    let mut tx = pool.begin().await.expect("connected");
    let counted: i64 = sqlx::query_scalar(
        "SELECT count(invited_by) FROM auth.sharing_members WHERE user_id = $1 AND NOT accepted",
    )
    .bind(bob.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .expect("counted");
    assert_eq!(counted, 0);
    tx.rollback().await.expect("read only");

    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    let mut renewed = shared(
        id(),
        false,
        bob,
        (2, 11),
        None,
        vec![member(bob, true, false)],
        &[bob],
    );
    renewed.past = Some(rsauth_core::PastInput {
        kid: encode(&[10; 16]),
        wrap: encode(&[3; 73]),
    });
    save(&sharing, bob, vec![renewed]).await.expect("renewed");
}

/// Bob accepted a group, and another one lies inside it that he has a place of his own in. The
/// account of the sender of both is gone.
async fn group_inside_another(pool: &PgPool, accepted_inside: bool) -> UserId {
    let ann = person(pool, "ann", 1).await;
    let bob = person(pool, "bob", 2).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let groups = vec![
        invite(0, ann, &[(bob, false)]),
        invite(1, ann, &[(bob, false)]),
    ];
    save(&sharing, ann, groups).await.expect("invited");
    assert!(sharing.accept(group(0), bob).await.expect("accepted"));
    if accepted_inside {
        assert!(sharing.accept(group(1), bob).await.expect("accepted"));
    }
    sqlx::query("UPDATE auth.sharing_groups SET parent_id = $1 WHERE id = $2")
        .bind(group(0).as_uuid())
        .bind(group(1).as_uuid())
        .execute(pool)
        .await
        .expect("moved inside");
    last_member_goes(pool, Way::Deleted, ann).await;
    bob
}

async fn exists(pool: &PgPool, id: GroupId) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM auth.sharing_groups WHERE id = $1)")
        .bind(id.as_uuid())
        .fetch_one(pool)
        .await
        .expect("read")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn declining_all_keeps_a_group_reached_through_its_parent(pool: PgPool) {
    let bob = group_inside_another(&pool, false).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert_eq!(sharing.decline_all(bob).await.expect("declined"), 1);
    assert!(exists(&pool, group(1)).await);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn leaving_a_parent_keeps_an_accepted_inner_group(pool: PgPool) {
    let bob = group_inside_another(&pool, true).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert!(sharing.leave(group(0), bob).await.expect("left"));
    assert!(!exists(&pool, group(0)).await);
    assert!(exists(&pool, group(1)).await);
}
