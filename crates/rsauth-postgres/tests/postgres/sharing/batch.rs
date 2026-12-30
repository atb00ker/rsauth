use std::time::{Duration, Instant};

use rsauth_core::ports::Digest;
use rsauth_core::testing::sharing_batches::{input, member, private, shared};
use rsauth_core::{
    AuthResult, Changed, ChangesInput, GroupChangeInput, GroupChanges, PastInput, Since,
    TrustInput, VaultStatus,
};

use crate::sharing::{
    AuthError, GroupId, PgPool, SharingRepository, SqlxSharingRepository, UserId, Uuid, at, encode,
    id, kid, past, people, person,
};
use crate::statements;

struct FixtureDigest;

impl Digest for FixtureDigest {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        data.try_into().expect("fixed proof")
    }
}

fn next(offset: u128) -> GroupId {
    GroupId::from(Uuid::from_u128(id().as_uuid().as_u128() + offset))
}

fn parsed(actor: UserId, input: &ChangesInput) -> GroupChanges {
    with_job(actor, input, None)
}

pub(super) fn with_job(
    actor: UserId,
    input: &ChangesInput,
    job: Option<VaultStatus>,
) -> GroupChanges {
    GroupChanges::parse(input, actor, at(7), &FixtureDigest, job).expect("parsed batch")
}

pub(super) async fn save(
    sharing: &SqlxSharingRepository,
    actor: UserId,
    groups: Vec<GroupChangeInput>,
) -> AuthResult<Changed> {
    sharing.change_groups(&parsed(actor, &input(groups))).await
}

async fn counter(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT position FROM auth.sharing_clock")
        .fetch_one(pool)
        .await
        .expect("clock")
}

pub(super) async fn no_visible_gone(pool: &PgPool) {
    let visible: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM auth.sharing_gone AS gone
           JOIN auth.sharing_groups AS g ON g.id = gone.group_id
           WHERE g.owner_id = gone.user_id OR EXISTS (
             SELECT 1 FROM auth.sharing_members AS m WHERE m.user_id = gone.user_id
               AND (m.group_id = g.id OR (m.group_id = g.parent_id AND m.accepted))
           )
         )",
    )
    .fetch_one(pool)
    .await
    .expect("visible groups");
    assert!(!visible);
}

async fn start_parent(pool: &PgPool, ann: UserId, bob: UserId) -> Changed {
    let sharing = SqlxSharingRepository::new(pool.clone());
    save(
        &sharing,
        ann,
        vec![
            private(id(), true, None),
            private(next(1), true, Some(id())),
        ],
    )
    .await
    .expect("created private groups");
    save(
        &sharing,
        ann,
        vec![
            shared(
                id(),
                false,
                ann,
                (1, 10),
                None,
                vec![member(ann, true, false), member(bob, false, false)],
                &[ann, bob],
            ),
            shared(
                next(1),
                false,
                ann,
                (1, 10),
                Some((id(), 10)),
                vec![member(ann, true, true)],
                &[],
            ),
        ],
    )
    .await
    .expect("shared parent and child")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_first_share_with_groups_inside_is_one_number(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let changed = start_parent(&pool, ann, bob).await;
    let positions: Vec<(i64, i64, i64, bool)> = sqlx::query_as(
        "SELECT g.position, g.placed, h.position, g.own IS NULL AND g.owner_id IS NULL
           FROM auth.sharing_groups AS g JOIN auth.sharing_headers AS h ON h.group_id = g.id
         ORDER BY g.id",
    )
    .fetch_all(&pool)
    .await
    .expect("stored");
    assert_eq!(
        positions,
        [(
            changed.position,
            changed.position - 1,
            changed.position,
            true
        ); 2]
    );
    assert_eq!(counter(&pool).await, changed.position);
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn half_a_request_saves_nothing(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let before = counter(&pool).await;
    let result = save(
        &sharing,
        ann,
        vec![private(id(), true, None), private(next(1), false, None)],
    )
    .await;
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    assert_eq!(counter(&pool).await, before);
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .is_none()
    );
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn removing_somebody_replaces_all_keys_and_names_them_gone(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    start_parent(&pool, ann, bob).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    let since = counter(&pool).await;
    let mut root = shared(
        id(),
        false,
        ann,
        (2, 11),
        None,
        vec![member(ann, true, false)],
        &[ann],
    );
    root.past = Some(PastInput {
        kid: kid(10).to_string(),
        wrap: past(10, 11).wrap.to_string(),
    });
    let mut child = shared(
        next(1),
        false,
        ann,
        (2, 12),
        Some((id(), 11)),
        vec![member(ann, true, true)],
        &[],
    );
    child.past = Some(PastInput {
        kid: kid(10).to_string(),
        wrap: past(10, 12).wrap.to_string(),
    });
    let saved = save(&sharing, ann, vec![root, child])
        .await
        .expect("renewed");
    let keys: Vec<(i64, String)> =
        sqlx::query_as("SELECT position, next_kid FROM auth.sharing_past_keys ORDER BY group_id")
            .fetch_all(&pool)
            .await
            .expect("past");
    assert_eq!(
        keys,
        [
            (saved.position, kid(11).to_string()),
            (saved.position, kid(12).to_string())
        ]
    );
    let page = sharing
        .page(
            bob,
            Since {
                since,
                ..Since::default()
            },
            10,
        )
        .await
        .expect("page")
        .expect("vault");
    assert_eq!(page.gone, [id(), next(1)]);
    assert!(page.groups.is_empty());
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn moving_an_inner_group_changes_only_it(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let before = start_parent(&pool, ann, bob).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let mut moved = shared(
        next(1),
        false,
        ann,
        (2, 11),
        None,
        vec![member(ann, true, false)],
        &[ann],
    );
    moved.past = Some(PastInput {
        kid: kid(10).to_string(),
        wrap: past(10, 11).wrap.to_string(),
    });
    let after = save(&sharing, ann, vec![moved]).await.expect("moved");
    let rows: Vec<(i64, i64, bool)> = sqlx::query_as(
        "SELECT position, placed, slot IS NULL FROM auth.sharing_groups ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("positions");
    assert_eq!(
        rows,
        [
            (before.position, before.position - 1, true),
            (after.position, after.position, true)
        ]
    );
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_deleted_private_group_can_come_back(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let group = private(id(), true, None);
    save(&sharing, ann, vec![group.clone()])
        .await
        .expect("created");
    let delete = ChangesInput::new(encode(&[1; 32]), Vec::new(), vec![id().to_string()]);
    sharing
        .change_groups(&parsed(ann, &delete))
        .await
        .expect("deleted");
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .is_none()
    );
    save(&sharing, ann, vec![group])
        .await
        .expect("created again");
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .is_some()
    );
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn the_caller_becomes_accepted(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let managers = vec![member(ann, true, false), member(bob, true, false)];
    let created = shared(
        id(),
        true,
        ann,
        (1, 10),
        None,
        managers.clone(),
        &[ann, bob],
    );
    save(&sharing, ann, vec![created]).await.expect("invited");
    let standalone = shared(id(), false, bob, (2, 10), None, managers, &[]);
    let refused = save(&sharing, bob, vec![standalone]).await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));

    assert!(sharing.accept(id(), bob).await.expect("accepted parent"));
    let members = vec![member(ann, true, true), member(bob, true, false)];
    let child = shared(
        next(1),
        true,
        ann,
        (1, 11),
        Some((id(), 10)),
        members.clone(),
        &[bob],
    );
    let original_slot = child.slot.clone();
    save(&sharing, ann, vec![child])
        .await
        .expect("invited to child");

    let mut changed = shared(next(1), false, bob, (2, 11), Some((id(), 10)), members, &[]);
    changed.slot = None;
    let saved = save(&sharing, bob, vec![changed])
        .await
        .expect("changed through accepted parent");
    let seat: (bool, i64, i64) = sqlx::query_as(
        "SELECT accepted, position, joined_epoch FROM auth.sharing_members WHERE group_id = $1 AND user_id = $2",
    )
    .bind(next(1).as_uuid())
    .bind(bob.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("seat");
    assert_eq!(seat, (true, saved.position, 1));
    let view = sharing
        .view(next(1), bob, None, None)
        .await
        .expect("read")
        .expect("child");
    assert_eq!(view.slot.map(|slot| slot.to_string()), original_slot);
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_stale_trust_saves_nothing(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let before = counter(&pool).await;
    let mut stale = input(vec![private(id(), true, None)]);
    stale.trust = Some(TrustInput {
        revision: 0,
        sealed: encode(&[1; 90]),
    });
    let result = sharing.change_groups(&parsed(ann, &stale)).await;
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    assert_eq!(counter(&pool).await, before);
    assert_eq!(
        sharing
            .find(ann)
            .await
            .expect("read")
            .expect("sharing")
            .revision,
        1
    );
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .is_none()
    );
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn one_of_two_requests_at_once_is_a_conflict(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let before = counter(&pool).await;
    let (first, second) = tokio::join!(
        save(&sharing, ann, vec![private(id(), true, None)]),
        save(&sharing, bob, vec![private(id(), true, None)]),
    );
    assert!(matches!(
        (first, second),
        (Ok(_), Err(AuthError::SharingConflict)) | (Err(AuthError::SharingConflict), Ok(_))
    ));
    assert_eq!(counter(&pool).await, before + 1);
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_request_with_1000_groups_takes_a_fixed_number_of_statements(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let root = shared(
        id(),
        true,
        ann,
        (1, 10),
        None,
        vec![member(ann, true, false), member(bob, false, false)],
        &[ann, bob],
    );
    let initial = std::iter::once(root)
        .chain((1..1_000).map(|offset| {
            shared(
                next(offset),
                true,
                ann,
                (1, 11),
                Some((id(), 10)),
                vec![member(ann, true, true)],
                &[],
            )
        }))
        .collect();
    save(&sharing, ann, initial)
        .await
        .expect("created 1,000 shared groups");
    assert!(sharing.accept(id(), bob).await.expect("accepted parent"));

    let mut root = shared(
        id(),
        false,
        ann,
        (2, 12),
        None,
        vec![member(ann, true, false)],
        &[ann],
    );
    root.past = Some(PastInput {
        kid: kid(10).to_string(),
        wrap: past(10, 12).wrap.to_string(),
    });
    let renewed = std::iter::once(root)
        .chain((1..1_000).map(|offset| {
            let mut child = shared(
                next(offset),
                false,
                ann,
                (2, 13),
                Some((id(), 12)),
                vec![member(ann, true, true)],
                &[],
            );
            child.past = Some(PastInput {
                kid: kid(11).to_string(),
                wrap: past(11, 13).wrap.to_string(),
            });
            child
        }))
        .collect();
    let parsed = parsed(ann, &input(renewed));
    let (saved, statements) = statements::counted(sharing.change_groups(&parsed)).await;
    let saved = saved.expect("renewed 1,000 groups");
    assert!((1..=30).contains(&statements), "{statements}");
    let count: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM auth.sharing_groups WHERE position = $1),
                (SELECT count(*) FROM auth.sharing_past_keys WHERE position = $1),
                (SELECT count(*) FROM auth.sharing_gone WHERE position = $1 AND user_id = $2)",
    )
    .bind(saved.position)
    .bind(bob.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("batched rows");
    assert_eq!(count, (1_000, 1_000, 1_000));
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn the_connection_entry_point_requires_a_transaction(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let before = counter(&pool).await;
    let changes = parsed(ann, &input(vec![private(id(), true, None)]));
    let mut conn = pool.acquire().await.expect("connection");
    let result = rsauth_postgres::change_groups(&mut conn, &changes).await;
    assert!(matches!(result, Err(AuthError::Internal { .. })));
    assert_eq!(counter(&pool).await, before);
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .is_none()
    );
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn the_connection_entry_point_leaves_commit_to_the_caller(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let before = counter(&pool).await;
    let changes = parsed(ann, &input(vec![private(id(), true, None)]));
    let mut tx = pool.begin().await.expect("transaction");
    let saved = rsauth_postgres::change_groups(&mut tx, &changes)
        .await
        .expect("saved");
    assert_eq!(saved.position, before + 1);
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert_eq!(counter(&pool).await, before);
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read outside transaction")
            .is_none()
    );
    tx.rollback().await.expect("rolled back");
    assert_eq!(counter(&pool).await, before);
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read after rollback")
            .is_none()
    );
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_waiting_batch_checks_the_group_after_the_lock(pool: PgPool) {
    use sqlx::Connection;

    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    save(&sharing, ann, vec![private(id(), true, None)])
        .await
        .expect("created");
    let rotate = |key| {
        let mut group = private(id(), false, None);
        group.own.as_mut().expect("private").kid = kid(key).to_string();
        group.past = Some(PastInput {
            kid: kid(10).to_string(),
            wrap: past(10, key).wrap.to_string(),
        });
        parsed(ann, &input(vec![group]))
    };
    let mut first = pool.begin().await.expect("first transaction");
    let winning = rsauth_postgres::change_groups(&mut first, &rotate(11))
        .await
        .expect("first batch");
    let second_changes = rotate(12);
    let mut second = pool.acquire().await.expect("second connection");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *second)
        .await
        .expect("backend pid");
    let waiting = tokio::spawn(async move {
        let mut tx = second.begin().await.expect("second transaction");
        let result = rsauth_postgres::change_groups(&mut tx, &second_changes).await;
        tx.rollback().await.expect("rollback");
        result
    });
    let blocked = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                .bind(pid)
                .fetch_one(&pool)
                .await
                .expect("lock status");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    first.commit().await.expect("commit");
    let result = waiting.await.expect("waiting batch finished");
    blocked.expect("the second batch waited for the first");
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    assert_eq!(counter(&pool).await, winning.position);
    let group = sharing
        .view(id(), ann, None, None)
        .await
        .expect("view")
        .expect("group");
    assert_eq!(group.own.expect("own").kid, kid(11));
    no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_batch_writer_retries_when_a_waiting_child_becomes_a_parent(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    start_parent(&pool, ann, bob).await;
    let mut moving = pool.begin().await.expect("move transaction");
    let mut detached = shared(
        next(1),
        false,
        ann,
        (2, 11),
        None,
        vec![member(ann, true, false)],
        &[ann],
    );
    detached.past = Some(PastInput {
        kid: kid(10).to_string(),
        wrap: past(10, 11).wrap.to_string(),
    });
    let nested = shared(
        next(2),
        true,
        ann,
        (1, 12),
        Some((next(1), 11)),
        vec![member(ann, true, true)],
        &[],
    );
    let changes = parsed(ann, &input(vec![detached, nested]));
    let saved = rsauth_postgres::change_groups(&mut moving, &changes)
        .await
        .expect("moved and attached");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *moving)
        .await
        .expect("backend pid");

    let sharing = SqlxSharingRepository::new(pool.clone());
    let waiting = shared(
        next(1),
        false,
        ann,
        (3, 11),
        None,
        vec![member(ann, true, false)],
        &[],
    );
    let waiter = tokio::spawn(async move { save(&sharing, ann, vec![waiting]).await });
    let blocked = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
                   AND query LIKE '%id <> ALL%')",
            )
            .bind(blocker)
            .fetch_one(&pool)
            .await
            .expect("lock status");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    moving.commit().await.expect("committed move");
    let result = waiter.await.expect("batch writer returned");
    blocked.expect("the batch writer waited while the group was still a child");
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    assert_eq!(counter(&pool).await, saved.position);
    let sharing = SqlxSharingRepository::new(pool.clone());
    let parent = sharing
        .membership(next(1), ann)
        .await
        .expect("read")
        .expect("parent");
    let child = sharing
        .membership(next(2), ann)
        .await
        .expect("read")
        .expect("child");
    assert_eq!(parent.through, None);
    assert_eq!(child.through, Some(parent.group));
    no_visible_gone(&pool).await;
}

pub(super) async fn prepare_overlap(sharing: &SqlxSharingRepository, actor: UserId) {
    save(
        sharing,
        actor,
        vec![
            private(next(100), true, None),
            private(next(101), true, None),
            private(next(102), true, Some(next(100))),
            private(next(103), true, Some(next(101))),
        ],
    )
    .await
    .expect("created two parents with children");
}

pub(super) async fn overlap_slots(
    pool: &PgPool,
    actor: UserId,
) -> Vec<(GroupId, rsauth_core::OwnSlot)> {
    let owned: Vec<(Uuid, String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, kid, own, parent_id FROM auth.sharing_groups WHERE owner_id = $1",
    )
    .bind(actor.as_uuid())
    .fetch_all(pool)
    .await
    .unwrap();
    owned
        .into_iter()
        .map(|(id, kid, sealed, parent)| {
            (
                id.into(),
                rsauth_core::OwnSlot {
                    kid: rsauth_core::Kid::parse(&kid, "kid").unwrap(),
                    sealed: rsauth_core::SealedOwnSlot::parse(&sealed, "sealed").unwrap(),
                    parent: parent.map(GroupId::from),
                },
            )
        })
        .collect()
}

pub(super) async fn move_private_groups_while_writing(
    sharing: &SqlxSharingRepository,
    actor: UserId,
    until: Instant,
    mut reverse: bool,
) {
    while Instant::now() < until {
        let (first, second) = if reverse { (101, 100) } else { (100, 101) };
        let request = vec![
            private(next(102), false, Some(next(first))),
            private(next(103), false, Some(next(second))),
        ];
        match save(sharing, actor, request).await {
            Ok(_) | Err(AuthError::SharingConflict) => (),
            Err(error) => panic!("unexpected concurrent batch error: {error:?}"),
        }
        reverse = !reverse;
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn memberships_count_the_parent_and_private_groups(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    start_parent(&pool, ann, bob).await;
    let sharing = SqlxSharingRepository::new(pool);
    let groups = [id(), next(1), next(2)];
    save(&sharing, ann, vec![private(next(2), true, None)])
        .await
        .expect("private");
    let own = sharing
        .membership(next(2), ann)
        .await
        .expect("read")
        .expect("owner");
    assert!(own.manager && own.accepted);
    assert_eq!(own.through, None);
    assert_eq!(own.epoch, 0);
    assert!(
        sharing
            .memberships(bob, &groups)
            .await
            .expect("invited")
            .is_empty()
    );

    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    let places = sharing.memberships(bob, &groups).await.expect("places");
    assert_eq!(
        places.iter().map(|place| place.group).collect::<Vec<_>>(),
        [id(), next(1)]
    );
    assert_eq!(places[1].through, Some(id()));
    assert!(places[1].accepted && !places[1].manager);
    let manager = sharing
        .membership(next(1), ann)
        .await
        .expect("read")
        .expect("manager");
    assert!(manager.manager);
    assert_eq!(manager.through, Some(id()));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn invitations_from_several_people_at_once_keep_the_limit(pool: PgPool) {
    const GROUPS: u128 = 600;
    let bob = person(&pool, "bob", 2).await;
    let mut inviters = Vec::new();
    for name in ["ann", "carol", "dave", "erin"] {
        inviters.push(person(&pool, name, 1).await);
    }
    let mut tasks = tokio::task::JoinSet::new();
    for (index, inviter) in (0u128..).zip(inviters) {
        let groups = (0..GROUPS)
            .map(|offset| {
                shared(
                    next(index * GROUPS + offset),
                    true,
                    inviter,
                    (1, 10),
                    None,
                    vec![member(inviter, true, false), member(bob, false, false)],
                    &[inviter, bob],
                )
            })
            .collect();
        let sharing = SqlxSharingRepository::new(pool.clone());
        tasks.spawn(async move { save(&sharing, inviter, groups).await });
    }
    let (saved, refused): (Vec<_>, Vec<_>) =
        tasks.join_all().await.into_iter().partition(Result::is_ok);
    assert_eq!(saved.len(), 1);
    for error in refused {
        assert!(
            matches!(error, Err(AuthError::Validation { .. })),
            "{error:?}"
        );
    }
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth.sharing_members WHERE user_id = $1 AND NOT accepted",
    )
    .bind(bob.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("counted");
    assert_eq!(open, 600);
}
