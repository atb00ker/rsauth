use rsauth_core::{
    GROUPS_PAGE, GroupId, GroupItem, GroupPage, Role, SHARING_GROUPS_BYTES, SealedParentSlot,
    SharingRepository, Since, UserId,
};
use rsauth_postgres::SqlxSharingRepository;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::sharing::{batch, grant, id, key, kid, past, people, update, write};
use crate::support::create;

fn next_id(offset: u128) -> GroupId {
    GroupId::from(Uuid::from_u128(id().as_uuid().as_u128() + offset))
}

async fn read_page(
    sharing: &SqlxSharingRepository,
    user: UserId,
    since: Since,
    limit: usize,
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
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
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
    assert_eq!(group.headers, [first.header(ann)]);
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
        let mut group = update(1, 10, vec![(ann, true, Some(grant(1)))]);
        group.id = next_id(offset);
        write(&sharing, &group).await.expect("created");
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
    // The three changed together: a full page ends between them and names its last group.
    let cut = read_page(&sharing, ann, since, 2).await;
    assert_eq!(
        cut.groups.iter().map(|g| g.id).collect::<Vec<_>>(),
        [next_id(0), next_id(1)]
    );
    assert!(cut.more);
    assert_eq!(cut.after_group, Some(next_id(1)));
    let rest = Since {
        after: Some(cut.position),
        after_group: cut.after_group,
        ..since
    };
    let rest = read_page(&sharing, ann, rest, 2).await;
    assert_eq!(
        rest.groups.iter().map(|g| g.id).collect::<Vec<_>>(),
        [next_id(2)]
    );
    assert!(!rest.more);
    let terminal = read_page(&sharing, ann, since, 3).await;
    assert_eq!(
        terminal.groups.iter().map(|g| g.id).collect::<Vec<_>>(),
        [next_id(0), next_id(1), next_id(2)]
    );
    assert!(!terminal.more);
    assert_eq!(terminal.revision, 2);

    let mut group = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    group.id = next_id(3);
    write(&sharing, &group).await.expect("another change");
    let mut gone = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    gone.id = next_id(4);
    write(&sharing, &gone).await.expect("another change");
    assert!(sharing.remove(&[gone.id]).await.expect("deleted") == 1);
    let mut unseen = update(1, 10, vec![(bob, true, Some(grant(2)))]);
    unseen.id = next_id(5);
    write(&sharing, &unseen).await.expect("another change");
    let first = read_page(&sharing, ann, since, 3).await;
    assert_eq!(first.groups, terminal.groups);
    assert!(first.more);
    assert_eq!(first.position, terminal.position);
    assert!(first.gone.is_empty());
    let next = read_page(
        &sharing,
        ann,
        Since {
            after: Some(first.position),
            after_group: first.after_group,
            ..since
        },
        // The lost group takes a place of its own.
        2,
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
    let one = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &one).await.expect("created");
    let mut two = update(2, 11, vec![(ann, true, Some(grant(2)))]);
    two.past = Some(past(10, 11));
    write(&sharing, &two).await.expect("rotated");
    let marker = read_page(&sharing, bob, Since::default(), 10)
        .await
        .position;

    let mut other = update(1, 10, vec![(bob, true, Some(grant(1)))]);
    other.id = next_id(1);
    write(&sharing, &other).await.expect("created");
    let three = update(3, 11, vec![(ann, true, None), (bob, false, Some(grant(3)))]);
    write(&sharing, &three).await.expect("invited");
    let mut four = update(
        4,
        12,
        vec![(ann, true, Some(grant(4))), (bob, false, Some(grant(5)))],
    );
    four.past = Some(past(11, 12));
    write(&sharing, &four).await.expect("rotated");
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
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    let second = update(2, 10, vec![(ann, true, None)]);
    write(&sharing, &second).await.expect("changed");
    let mark = read_page(&sharing, ann, Since::default(), 10)
        .await
        .position;
    let third = update(3, 10, vec![(ann, true, None)]);
    write(&sharing, &third).await.expect("changed");
    let since = Since {
        after_group: None,
        since: mark,
        seen: Some(mark),
        after: None,
    };
    let page = read_page(&sharing, ann, since, 10).await;
    assert_eq!(
        page.groups[0].headers,
        [second.header(ann), third.header(ann)]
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
    assert_eq!(open.groups[0].headers, [third.header(ann)]);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_page_refuses_a_missing_current_header(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    let mark = read_page(&sharing, ann, Since::default(), 10)
        .await
        .position;
    let second = update(2, 10, vec![(ann, true, None)]);
    write(&sharing, &second).await.expect("changed");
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
                    after_group: None,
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
    for limit in [0] {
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
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );
    write(&sharing, &first).await.expect("created");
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
    use rsauth_core::testing::sharing_batches::{member, shared};

    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool);
    let parent = id();
    let child = next_id(1);
    let direct = next_id(2);
    let root = shared(
        parent,
        true,
        ann,
        (1, 10),
        None,
        vec![member(ann, true, false), member(bob, false, false)],
        &[ann, bob],
    );
    let inner = shared(
        child,
        true,
        ann,
        (1, 11),
        Some((parent, 10)),
        vec![member(ann, true, true)],
        &[],
    );
    let own_reader = shared(
        direct,
        true,
        ann,
        (1, 12),
        Some((parent, 10)),
        vec![member(ann, true, true), member(bob, false, false)],
        &[bob],
    );
    let slot = inner.slot.clone().unwrap();
    let grant = own_reader.grants[0].sealed.clone();
    let header = inner.headers[0].header.clone();
    batch::save(&sharing, ann, vec![root, inner, own_reader])
        .await
        .unwrap();

    let invited = read_page(&sharing, bob, Since::default(), 2).await;
    assert_eq!(invited.groups.len(), 2);
    assert_eq!(invited.groups[0].id, parent);
    assert!(!invited.groups[0].accepted);
    assert_eq!(invited.groups[1].id, direct);
    assert_eq!(invited.groups[1].grant.as_ref().unwrap().as_str(), grant);
    assert_eq!(invited.groups[1].slot, None);
    assert_eq!(
        sharing.view(child, bob, None, None).await.expect("read"),
        None
    );
    assert!(sharing.accept(parent, bob).await.expect("accepted"));
    let accepted = read_page(
        &sharing,
        bob,
        Since {
            since: invited.position,
            ..Since::default()
        },
        10,
    )
    .await;
    assert!(!accepted.more);
    assert_eq!(accepted.groups.len(), 3);
    let inner = accepted
        .groups
        .iter()
        .find(|item| item.id == child)
        .expect("inner group");
    assert!(inner.accepted);
    assert_eq!(
        inner.slot.as_ref().map(SealedParentSlot::as_str),
        Some(slot.as_str())
    );
    assert_eq!(inner.grant, None);
    assert_eq!(inner.headers[0].header, header);
    assert_eq!(
        sharing
            .view(child, bob, None, None)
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
    let private = rsauth_core::testing::sharing_batches::private(id(), true, None);
    let own = private.own.as_ref().unwrap().sealed.clone();
    batch::save(&sharing, ann, vec![private]).await.unwrap();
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
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .as_ref(),
        Some(private)
    );
    assert_eq!(
        sharing.view(id(), bob, None, None).await.expect("read"),
        None
    );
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

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_long_list_of_groups_comes_in_pages(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    // As many again as a page holds, all changed at once, and as many lost ones.
    let id = first.id.as_uuid();
    for statement in [
        "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, position, placed, id, \
         kid) SELECT created_at, updated_at, epoch, position, placed, gen_random_uuid(), kid \
         FROM auth.sharing_groups, generate_series(1, 500) WHERE id = $1",
        "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, \
         signature) SELECT h.created_at, h.epoch, h.position, g.id, h.header, h.signature \
         FROM auth.sharing_headers AS h, auth.sharing_groups AS g \
         WHERE h.group_id = $1 AND g.id <> $1",
        "INSERT INTO auth.sharing_members (joined_at, joined_epoch, position, group_id, \
         user_id, manager, accepted, sealed) SELECT m.joined_at, m.joined_epoch, m.position, \
         g.id, m.user_id, m.manager, m.accepted, m.sealed \
         FROM auth.sharing_members AS m, auth.sharing_groups AS g \
         WHERE m.group_id = $1 AND g.id <> $1",
    ] {
        sqlx::query(statement)
            .bind(id)
            .execute(&pool)
            .await
            .expect(statement);
    }
    // Groups of this size reach the size of a page before its number, and the pages together
    // hold each group once.
    let mut since = Since::default();
    let mut seen = std::collections::BTreeSet::new();
    let position = loop {
        let page = read_page(&sharing, ann, since, GROUPS_PAGE).await;
        let bytes: usize = page.groups.iter().map(GroupItem::size).sum();
        assert!(bytes <= SHARING_GROUPS_BYTES, "{bytes}");
        // The store picks the groups by their stored size, so a page is nearly full.
        assert!(
            !page.more || bytes > SHARING_GROUPS_BYTES / 10 * 9,
            "{bytes}"
        );
        for group in &page.groups {
            assert!(seen.insert(group.id), "sent twice");
        }
        if !page.more {
            break page.position;
        }
        since.after = Some(page.position);
        since.after_group = page.after_group;
    };
    assert_eq!(seen.len(), 501);

    // Lost groups take places too.
    sqlx::query(
        "INSERT INTO auth.sharing_gone (position, user_id, group_id) \
         SELECT $2, $1, gen_random_uuid() FROM generate_series(1, 501)",
    )
    .bind(ann.as_uuid())
    .bind(position)
    .execute(&pool)
    .await
    .expect("lost");
    sqlx::query("DELETE FROM auth.sharing_groups")
        .execute(&pool)
        .await
        .expect("deleted");
    let lost = read_page(&sharing, ann, Since::default(), GROUPS_PAGE).await;
    assert_eq!(lost.gone.len(), GROUPS_PAGE);
    assert!(lost.more);
    let after = Since {
        after: Some(lost.position),
        after_group: lost.after_group,
        ..Since::default()
    };
    let rest = read_page(&sharing, ann, after, GROUPS_PAGE).await;
    assert_eq!(rest.gone.len(), 1);
    assert!(!rest.more);
}

/// Groups of 100 people that ann manages, each with the header that lists them.
const CROWDED: [&str; 6] = [
    // An automatic analyze would count its own reads of the rows.
    "ALTER TABLE auth.sharing_members SET (autovacuum_enabled = false)",
    "INSERT INTO auth.users SELECT (jsonb_populate_record(u, jsonb_build_object( \
     'id', gen_random_uuid(), 'username', 'p' || n))).* \
     FROM auth.users AS u, generate_series(1, 98) AS n WHERE u.username = 'ann'",
    "INSERT INTO auth.vaults SELECT (jsonb_populate_record(v, \
     jsonb_build_object('user_id', u.id))).* FROM auth.vaults AS v \
     JOIN auth.users AS owner ON owner.id = v.user_id AND owner.username = 'ann', \
     auth.users AS u WHERE u.username LIKE 'p%'",
    "INSERT INTO auth.sharing_keys SELECT (jsonb_populate_record(k, \
     jsonb_build_object('user_id', u.id))).* FROM auth.sharing_keys AS k \
     JOIN auth.users AS owner ON owner.id = k.user_id AND owner.username = 'ann', \
     auth.users AS u WHERE u.username LIKE 'p%'",
    "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, signature) \
     SELECT g.created_at, g.epoch, g.position, g.id, ( \
       SELECT json_build_object('members', json_agg(json_build_object('account', k.user_id, \
         'fingerprint', repeat('A', 43), 'signing', k.signing, 'manager', false, \
         'inherited', false)))::text FROM auth.sharing_keys AS k), repeat('A', 86) \
     FROM auth.sharing_groups AS g ON CONFLICT DO NOTHING",
    "INSERT INTO auth.sharing_members (joined_at, joined_epoch, position, group_id, user_id, \
     manager, accepted, sealed) SELECT g.created_at, 1, g.position, g.id, k.user_id, false, true, \
     (SELECT sealed FROM auth.sharing_members LIMIT 1) \
     FROM auth.sharing_groups AS g, auth.sharing_keys AS k ON CONFLICT DO NOTHING",
];

/// The rows of `auth.sharing_members` that the only connection of `pool` has read so far.
async fn member_rows_read(pool: &PgPool) -> i64 {
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(pool)
        .await
        .expect("flush");
    sqlx::query_scalar(
        "SELECT seq_tup_read + COALESCE(idx_tup_fetch, 0) FROM pg_stat_user_tables \
         WHERE schemaname = 'auth' AND relname = 'sharing_members'",
    )
    .fetch_one(pool)
    .await
    .expect("statistics")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn pages_read_the_member_rows_that_they_send(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    sqlx::query(
        "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, position, placed, id, \
         kid) SELECT created_at, updated_at, epoch, position, placed, gen_random_uuid(), kid \
         FROM auth.sharing_groups, generate_series(1, 499)",
    )
    .execute(&pool)
    .await
    .expect("groups");
    sqlx::query("DELETE FROM auth.sharing_headers")
        .execute(&pool)
        .await
        .expect("headers");
    // Setup reads rows too: on the connection that counts, so that they are flushed before.
    let single = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("one connection");
    for statement in CROWDED {
        sqlx::query(statement)
            .execute(&single)
            .await
            .expect(statement);
    }
    sqlx::query("ANALYZE")
        .execute(&single)
        .await
        .expect("analyzed");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.sharing_members")
        .fetch_one(&single)
        .await
        .expect("members");
    assert_eq!(stored, 50_000);

    let sharing = SqlxSharingRepository::new(single.clone());
    let before = member_rows_read(&single).await;
    let mut since = Since::default();
    let mut seen = std::collections::BTreeSet::new();
    let mut pages = 0;
    loop {
        let page = read_page(&sharing, ann, since, GROUPS_PAGE).await;
        pages += 1;
        let bytes: usize = page.groups.iter().map(GroupItem::size).sum();
        assert!(bytes <= SHARING_GROUPS_BYTES, "{bytes}");
        for group in &page.groups {
            assert_eq!(group.members.len(), 100);
            assert!(seen.insert(group.id), "sent twice");
        }
        if !page.more {
            break;
        }
        since.after = Some(page.position);
        since.after_group = page.after_group;
    }
    assert_eq!(seen.len(), 500);
    let read = member_rows_read(&single).await - before;
    // Each row at most twice, and ann's own 500 for every page.
    let most = 2 * stored + pages * 500;
    assert!((stored..=most).contains(&read), "{read} in {pages}");
    single.close().await;
}

/// Reads a group to its end. Every answer fits the limit and moves on.
async fn read_whole(sharing: &SqlxSharingRepository, user: UserId) -> (GroupItem, usize) {
    let mut whole = sharing
        .view(id(), user, Some(1), None)
        .await
        .expect("read")
        .expect("group");
    let mut answers = 1;
    while let Some(rest) = whole.rest {
        let next = sharing
            .view(id(), user, Some(rest.from), Some(rest.past))
            .await
            .expect("read")
            .expect("group");
        assert!(next.size() <= SHARING_GROUPS_BYTES, "{}", next.size());
        assert!(next.headers.len() + next.past.len() > 0);
        whole.headers.extend(next.headers);
        whole.past.extend(next.past);
        whole.rest = next.rest;
        answers += 1;
    }
    (whole, answers)
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_group_larger_than_an_answer_comes_in_pages(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    for statement in [
        "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, \
         signature) SELECT h.created_at, n, h.position, h.group_id, repeat('\"', 20000), \
         h.signature FROM auth.sharing_headers AS h, generate_series(2, 40) AS n",
        "INSERT INTO auth.sharing_past_keys (retired_at, position, group_id, kid, next_kid, wrap) \
         SELECT now(), n, id, lpad(n::text, 21, 'A') || 'A', repeat('A', 22), repeat('A', 100) \
         FROM auth.sharing_groups, generate_series(1, 2000) AS n",
        "UPDATE auth.sharing_groups SET epoch = 40",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect(statement);
    }

    // A page sends it without headers and past keys, for the reads of the group alone.
    let since = Since {
        seen: Some(0),
        ..Since::default()
    };
    let page = read_page(&sharing, ann, since, GROUPS_PAGE).await;
    let group = &page.groups[0];
    assert!(group.headers.is_empty() && group.past.is_empty());
    assert!(group.rest.is_some() && !page.more);
    assert_eq!(group.members.len(), 1);
    assert!(group.size() <= SHARING_GROUPS_BYTES);

    let (whole, answers) = read_whole(&sharing, ann).await;
    assert_eq!(whole.headers.len(), 40);
    assert_eq!(whole.past.len(), 2000);
    assert!(answers > 4, "{answers}");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn three_level_pages_follow_accepted_places_and_preserve_direct_access(pool: PgPool) {
    use rsauth_core::testing::sharing_batches::{member, shared};

    let (ann, bob) = people(&pool).await;
    let carol = crate::sharing::person(&pool, "carol", 3).await;
    let dana = crate::sharing::person(&pool, "dana", 4).await;
    let eve = crate::sharing::person(&pool, "eve", 5).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let [goal, project, task] = [id(), next_id(1), next_id(2)];
    batch::save(
        &sharing,
        ann,
        vec![
            shared(
                goal,
                true,
                ann,
                (1, 10),
                None,
                vec![member(ann, true, false), member(bob, false, false)],
                &[ann, bob],
            ),
            shared(
                project,
                true,
                ann,
                (1, 11),
                Some((goal, 10)),
                vec![member(ann, true, true), member(carol, false, false)],
                &[carol],
            ),
            shared(
                task,
                true,
                ann,
                (1, 12),
                Some((project, 11)),
                vec![
                    member(ann, true, true),
                    member(bob, false, false),
                    member(dana, false, false),
                ],
                &[bob, dana],
            ),
        ],
    )
    .await
    .unwrap();

    let pending = sharing.membership(task, bob).await.unwrap().unwrap();
    assert!(!pending.accepted);
    assert!(pending.through.is_none());
    assert!(sharing.accept(goal, bob).await.unwrap());
    assert!(sharing.accept(project, carol).await.unwrap());
    assert!(sharing.accept(task, dana).await.unwrap());
    assert!(
        sharing
            .membership(task, ann)
            .await
            .unwrap()
            .unwrap()
            .manager
    );
    for (user, expected) in [
        (bob, vec![goal, project, task]),
        (carol, vec![project, task]),
        (dana, vec![task]),
    ] {
        let page = read_page(&sharing, user, Since::default(), 10).await;
        let mut visible: Vec<_> = page.groups.iter().map(|group| group.id).collect();
        visible.sort_unstable();
        assert_eq!(visible, expected);
        let place = sharing.membership(task, user).await.unwrap().unwrap();
        assert!(place.accepted);
        assert!(!place.manager);
        assert_eq!(place.through, (user != dana).then_some(project));
        assert!(
            sharing
                .view(task, user, None, None)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        sharing
            .view(goal, dana, None, None)
            .await
            .unwrap()
            .is_none()
    );
    let before_edit = read_page(&sharing, bob, Since::default(), 10).await;
    let mut invite = shared(
        project,
        false,
        ann,
        (2, 11),
        Some((goal, 10)),
        vec![
            member(ann, true, true),
            member(carol, false, false),
            member(eve, false, false),
        ],
        &[eve],
    );
    invite.slot = None;
    batch::save(&sharing, ann, vec![invite]).await.unwrap();
    let changed = read_page(
        &sharing,
        bob,
        Since {
            since: before_edit.position,
            ..Since::default()
        },
        10,
    )
    .await;
    assert_eq!(
        changed.groups.iter().map(|row| row.id).collect::<Vec<_>>(),
        [project]
    );

    assert!(sharing.accept(task, bob).await.unwrap());
    let before = read_page(&sharing, bob, Since::default(), 10).await;
    assert!(sharing.leave(goal, bob).await.unwrap());
    let after = read_page(
        &sharing,
        bob,
        Since {
            since: before.position,
            ..Since::default()
        },
        10,
    )
    .await;
    assert!(after.gone.contains(&goal));
    assert!(after.gone.contains(&project));
    assert!(!after.gone.contains(&task));
    let place = sharing.membership(task, bob).await.unwrap().unwrap();
    assert!(place.accepted);
    assert!(place.through.is_none());

    let destination = next_id(3);
    batch::save(
        &sharing,
        ann,
        vec![shared(
            destination,
            true,
            ann,
            (1, 13),
            None,
            vec![member(ann, true, false)],
            &[ann],
        )],
    )
    .await
    .unwrap();
    let moved = |parent: Option<(GroupId, u8)>, number: (i64, u8), previous| {
        let detached = parent.is_none();
        let everyone = [ann, bob, dana];
        let invitees = [bob, dana];
        let mut edit = shared(
            task,
            false,
            ann,
            number,
            parent,
            vec![
                member(ann, true, !detached),
                member(bob, false, false),
                member(dana, false, false),
            ],
            if detached { &everyone } else { &invitees },
        );
        edit.past = Some(rsauth_core::PastInput {
            kid: kid(previous).to_string(),
            wrap: past(previous, number.1).wrap.to_string(),
        });
        edit
    };
    let stored_parent = async || {
        sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT parent_id FROM auth.sharing_groups WHERE id = $1",
        )
        .bind(task.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(stored_parent().await, Some(project.as_uuid()));
    batch::save(
        &sharing,
        ann,
        vec![moved(Some((destination, 13)), (2, 15), 12)],
    )
    .await
    .unwrap();
    assert!(
        sharing
            .view(task, carol, None, None)
            .await
            .unwrap()
            .is_none()
    );
    let direct = sharing.view(task, dana, None, None).await.unwrap().unwrap();
    assert_eq!(stored_parent().await, Some(destination.as_uuid()));
    assert!(direct.grant.is_some());

    batch::save(&sharing, ann, vec![moved(None, (3, 16), 15)])
        .await
        .unwrap();
    let direct = sharing.view(task, dana, None, None).await.unwrap().unwrap();
    assert_eq!(stored_parent().await, None);
    assert!(direct.grant.is_some());
}
