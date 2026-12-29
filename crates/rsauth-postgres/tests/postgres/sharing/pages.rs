use rsauth_core::{
    GroupId, GroupPage, Role, SealedParentSlot, SharingRepository, Since, Update, UserId,
};
use rsauth_postgres::SqlxSharingRepository;
use sqlx::PgPool;
use uuid::Uuid;

use crate::sharing::{encode, grant, id, key, kid, past, people, update};
use crate::support::create;

fn next_id(offset: u128) -> GroupId {
    GroupId::from(Uuid::from_u128(id().as_uuid().as_u128() + offset))
}

async fn read_page(
    sharing: &SqlxSharingRepository,
    user: UserId,
    since: Since,
    limit: i64,
) -> GroupPage {
    sharing
        .page(user, since, limit)
        .await
        .expect("read page")
        .expect("vault")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_page_holds_what_changed_after_a_number(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let initial = read_page(&sharing, ann, Since::default(), 2).await;
    let first = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
    assert!(sharing.create_group(&first).await.expect("created"));
    let since = Since {
        since: initial.position,
        ..Since::default()
    };
    let page = read_page(&sharing, ann, since, 2).await;
    assert_eq!(
        (page.history, page.revision, page.kid),
        (initial.history, 1, kid(1))
    );
    assert_eq!(page.groups.len(), 1);
    let group = &page.groups[0];
    assert_eq!(group.id, first.id);
    assert_eq!(group.headers, [first.header]);
    assert_eq!(group.grant, Some(grant(1)));
    assert_eq!(group.members.len(), 1);
    assert!(group.accepted && group.members[0].accepted);
    assert_eq!(group.members[0].account, ann);
    assert_eq!(group.members[0].signing, key(ann, 1, 1).public_key.signing);
    assert!(!group.members[0].open);
    assert!(read_page(&sharing, bob, since, 2).await.groups.is_empty());
    let future = Since {
        after: Some(i64::MAX),
        ..since
    };
    let unchanged = read_page(&sharing, ann, future, 2).await;
    assert_eq!(unchanged.position, page.position);
    assert!(unchanged.groups.is_empty());
    let history: Uuid = sqlx::query_scalar(
        "UPDATE auth.sharing_clock SET history = gen_random_uuid() RETURNING history",
    )
    .fetch_one(&pool)
    .await
    .expect("reset history");
    let restored = read_page(&sharing, ann, Since::default(), 2).await;
    assert_ne!(history, page.history);
    assert_eq!(restored.history, history);
    assert_eq!(restored.groups, page.groups);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn pages_end_between_two_changes(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool);
    for offset in [2, 0, 1] {
        let mut group = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
        group.id = next_id(offset);
        assert!(sharing.create_group(&group).await.expect("created"));
    }
    let initial = read_page(&sharing, ann, Since::default(), 10).await;
    assert!(
        sharing
            .save(&key(ann, 2, 3))
            .await
            .expect("changed sharing key")
    );
    let since = Since {
        since: initial.position,
        ..Since::default()
    };
    let terminal = read_page(&sharing, ann, since, 2).await;
    assert_eq!(
        terminal.groups.iter().map(|g| g.id).collect::<Vec<_>>(),
        [next_id(0), next_id(1), next_id(2)]
    );
    assert!(!terminal.more);
    assert_eq!(terminal.revision, 2);

    let mut group = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
    group.id = next_id(3);
    assert!(sharing.create_group(&group).await.expect("another change"));
    let mut gone = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
    gone.id = next_id(4);
    assert!(sharing.create_group(&gone).await.expect("another change"));
    assert!(sharing.delete_group(gone.id).await.expect("deleted"));
    let mut unseen = update(1, 10, vec![(bob, true, Update::Add(grant(2)))]);
    unseen.id = next_id(5);
    assert!(sharing.create_group(&unseen).await.expect("another change"));
    let first = read_page(&sharing, ann, since, 2).await;
    assert_eq!(first.groups, terminal.groups);
    assert!(first.more);
    assert_eq!(first.position, terminal.position);
    assert!(first.gone.is_empty());
    let next = read_page(
        &sharing,
        ann,
        Since {
            after: Some(first.position),
            ..since
        },
        1,
    )
    .await;
    assert_eq!(
        next.groups.iter().map(|g| g.id).collect::<Vec<_>>(),
        [group.id]
    );
    assert!(!next.more, "a full final page ends the round");
    assert_eq!(next.gone, [gone.id]);
    assert_eq!(
        next.position,
        read_page(&sharing, bob, since, 2).await.position
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_new_member_gets_all_past_keys_on_the_second_page_too(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool);
    let one = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
    assert!(sharing.create_group(&one).await.expect("created"));
    let mut two = update(2, 11, vec![(ann, true, Update::Renew(grant(2)))]);
    two.past = Some(past(10, 11));
    assert!(sharing.change_group(&two).await.expect("rotated"));
    let marker = read_page(&sharing, bob, Since::default(), 10)
        .await
        .position;

    let mut other = update(1, 10, vec![(bob, true, Update::Add(grant(1)))]);
    other.id = next_id(1);
    assert!(sharing.create_group(&other).await.expect("created"));
    let three = update(
        3,
        11,
        vec![
            (ann, true, Update::Keep),
            (bob, false, Update::Add(grant(3))),
        ],
    );
    assert!(sharing.change_group(&three).await.expect("invited"));
    let mut four = update(
        4,
        12,
        vec![
            (ann, true, Update::Renew(grant(4))),
            (bob, false, Update::Renew(grant(5))),
        ],
    );
    four.past = Some(past(11, 12));
    assert!(sharing.change_group(&four).await.expect("rotated"));
    let since = Since {
        since: marker,
        ..Since::default()
    };
    let first = read_page(&sharing, bob, since, 1).await;
    assert!(first.more);
    assert_eq!(first.groups[0].id, other.id);
    let second = read_page(
        &sharing,
        bob,
        Since {
            after: Some(first.position),
            ..since
        },
        1,
    )
    .await;
    assert!(!second.more);
    assert_eq!(second.groups[0].past, [past(10, 11), past(11, 12)]);
    let known = read_page(&sharing, ann, since, 2).await;
    assert_eq!(known.groups[0].past, [past(11, 12)]);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_known_group_gets_only_new_headers(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool);
    let first = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
    assert!(sharing.create_group(&first).await.expect("created"));
    let second = update(2, 10, vec![(ann, true, Update::Keep)]);
    assert!(sharing.change_group(&second).await.expect("changed"));
    let mark = read_page(&sharing, ann, Since::default(), 10)
        .await
        .position;
    let third = update(3, 10, vec![(ann, true, Update::Keep)]);
    assert!(sharing.change_group(&third).await.expect("changed"));
    let since = Since {
        since: mark,
        seen: Some(mark),
        after: None,
    };
    let page = read_page(&sharing, ann, since, 10).await;
    assert_eq!(
        page.groups[0].headers,
        [second.header, third.header.clone()]
    );
    let open = read_page(
        &sharing,
        ann,
        Since {
            seen: None,
            ..since
        },
        10,
    )
    .await;
    assert_eq!(open.groups[0].headers, [third.header]);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_page_refuses_a_missing_current_header(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Update::Add(grant(1)))]);
    assert!(sharing.create_group(&first).await.expect("created"));
    let mark = read_page(&sharing, ann, Since::default(), 10)
        .await
        .position;
    let second = update(2, 10, vec![(ann, true, Update::Keep)]);
    assert!(sharing.change_group(&second).await.expect("changed"));
    sqlx::query("DELETE FROM auth.sharing_headers WHERE group_id = $1 AND epoch = 2")
        .bind(second.id.as_uuid())
        .execute(&pool)
        .await
        .expect("missing header fixture");
    for seen in [None, Some(mark)] {
        let error = sharing
            .page(
                ann,
                Since {
                    since: mark,
                    seen,
                    after: None,
                },
                10,
            )
            .await
            .expect_err("no current header");
        assert_eq!(error.code(), "INTERNAL_ERROR");
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_page_requires_a_positive_limit(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool);
    for limit in [0, -1] {
        let error = sharing
            .page(ann, Since::default(), limit)
            .await
            .expect_err("invalid limit");
        assert!(
            matches!(error, rsauth_core::AuthError::Validation { field, .. } if field == "limit")
        );
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_lost_group_is_named_once(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool);
    let first = update(
        1,
        10,
        vec![
            (ann, true, Update::Add(grant(1))),
            (bob, false, Update::Add(grant(2))),
        ],
    );
    assert!(sharing.create_group(&first).await.expect("created"));
    let mark = read_page(&sharing, bob, Since::default(), 10)
        .await
        .position;
    assert!(sharing.leave(id(), bob).await.expect("left"));
    let page = read_page(
        &sharing,
        bob,
        Since {
            since: mark,
            ..Since::default()
        },
        10,
    )
    .await;
    assert_eq!(page.gone, [id()]);
    assert!(page.groups.is_empty());
    let next = read_page(
        &sharing,
        bob,
        Since {
            since: page.position,
            ..Since::default()
        },
        10,
    )
    .await;
    assert!(next.gone.is_empty());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn an_invitation_to_the_parent_shows_nothing_inside(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let mut parent = update(
        1,
        10,
        vec![
            (ann, true, Update::Add(grant(1))),
            (bob, false, Update::Add(grant(2))),
        ],
    );
    parent.members[1].0.accepted = false;
    assert!(sharing.create_group(&parent).await.expect("created"));
    let mut child = update(1, 11, vec![]);
    child.id = next_id(1);
    assert!(sharing.create_group(&child).await.expect("created"));
    let mut direct = update(1, 12, vec![(bob, false, Update::Add(grant(3)))]);
    direct.id = next_id(2);
    assert!(sharing.create_group(&direct).await.expect("created"));
    let slot = encode(&[8; 73]);
    sqlx::query("UPDATE auth.sharing_groups SET parent_id = $1, slot = $2 WHERE id = ANY($3)")
        .bind(parent.id.as_uuid())
        .bind(&slot)
        .bind([child.id.as_uuid(), direct.id.as_uuid()])
        .execute(&pool)
        .await
        .expect("placed inside parent");

    let invited = read_page(&sharing, bob, Since::default(), 2).await;
    assert_eq!(invited.groups.len(), 2);
    assert_eq!(invited.groups[0].id, parent.id);
    assert!(!invited.groups[0].accepted);
    assert_eq!(invited.groups[1].id, direct.id);
    assert_eq!(invited.groups[1].grant, Some(grant(3)));
    assert_eq!(invited.groups[1].slot, None);
    assert_eq!(sharing.view(child.id, bob, None).await.expect("read"), None);
    assert!(sharing.accept(parent.id, bob).await.expect("accepted"));
    let accepted = read_page(
        &sharing,
        bob,
        Since {
            since: invited.position,
            ..Since::default()
        },
        2,
    )
    .await;
    assert!(!accepted.more);
    assert_eq!(accepted.groups.len(), 3);
    let inner = accepted
        .groups
        .iter()
        .find(|item| item.id == child.id)
        .expect("inner group");
    assert!(inner.accepted);
    assert_eq!(
        inner.slot.as_ref().map(SealedParentSlot::as_str),
        Some(slot.as_str())
    );
    assert_eq!(inner.grant, None);
    assert_eq!(inner.headers, [child.header]);
    assert_eq!(
        sharing
            .view(child.id, bob, None)
            .await
            .expect("read")
            .as_ref(),
        Some(inner)
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_private_group_shows_only_to_its_owner(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let position: i64 = sqlx::query_scalar(
        "UPDATE auth.sharing_clock SET position = position + 1 RETURNING position",
    )
    .fetch_one(&pool)
    .await
    .expect("position");
    let own = encode(&[7; 105]);
    sqlx::query(
        "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, position, placed, id, owner_id, kid, own)
         VALUES (now(), now(), 0, $1, $1, $2, $3, $4, $5)"
    )
    .bind(position).bind(id().as_uuid()).bind(ann.as_uuid()).bind(kid(10).as_str()).bind(&own)
    .execute(&pool).await.expect("private group");
    let owner = read_page(&sharing, ann, Since::default(), 2).await;
    assert_eq!(owner.groups.len(), 1);
    let private = &owner.groups[0];
    assert_eq!(private.id, id());
    let slot = private.own.as_ref().expect("own slot");
    assert_eq!(slot.kid, kid(10));
    assert_eq!(slot.sealed.as_str(), own);
    assert!(private.headers.is_empty() && private.members.is_empty());
    assert_eq!(private.grant, None);
    assert_eq!(
        sharing.view(id(), ann, None).await.expect("read").as_ref(),
        Some(private)
    );
    assert_eq!(sharing.view(id(), bob, None).await.expect("read"), None);
    assert!(
        read_page(&sharing, bob, Since::default(), 2)
            .await
            .groups
            .is_empty()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_page_without_a_vault_is_none(pool: PgPool) {
    let user = create(&pool, "without_vault", Role::User).await;
    let sharing = SqlxSharingRepository::new(pool);
    assert_eq!(
        sharing
            .page(user.id, Since::default(), 2)
            .await
            .expect("read"),
        None
    );
}
