use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use rsauth::vault::{
    Access, Caller, Current, Header, KeyRing, Keys, Operation, OsRandom, People, Planned,
    RecoveryKey, State, new_id, to_changes, to_group, to_page,
};
use rsauth::{AuthConfig, AuthError, ChangesInput, GroupId, Principal, Refusal, RsAuth, admit};
use rsauth_core::testing::sharing_batches::{input, member, private, shared};
use rsauth_core::testing::{Fakes, SERVER};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgPool};

use crate::postgres::{
    SETUP, SharingPerson, app, config, create, encode, register, send, sharing_data, sharing_json,
    sharing_person,
};

pub(super) fn id() -> GroupId {
    GroupId::parse(&new_id(&mut OsRandom), "id").expect("group id")
}

fn batch(person: &SharingPerson, groups: Vec<rsauth::GroupChangeInput>) -> ChangesInput {
    let mut batch = input(groups);
    batch.proof = person.keys.proof().to_string();
    batch
}

pub(super) async fn owner(
    auth: &RsAuth,
    router: &Router,
    server: bool,
) -> (Principal, SharingPerson) {
    let (_, signed) = register(router, "ann", Some(SETUP)).await;
    let id = signed["data"]["user"]["id"]
        .as_str()
        .expect("registered account");
    let person = sharing_person(router, id, "ann", server.then(|| auth.vault().server_key())).await;
    let caller = auth
        .service()
        .verify(&person.token)
        .await
        .expect("verified owner");
    (caller, person)
}

pub(super) async fn app_table(pool: &PgPool) {
    sqlx::query("CREATE TABLE collections (group_id uuid PRIMARY KEY)")
        .execute(pool)
        .await
        .expect("application table");
}

pub(super) async fn row_exists(pool: &PgPool, id: GroupId) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM collections WHERE group_id = $1)")
        .bind(id.as_uuid())
        .fetch_one(pool)
        .await
        .expect("application row")
}

pub(super) async fn wait_for_lock(pool: &PgPool, pid: i32, blocker: bool) {
    let sql = if blocker {
        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
                        AND $1 = ANY(pg_blocking_pids(pid)))"
    } else {
        "SELECT cardinality(pg_blocking_pids($1)) > 0"
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(sql)
                .bind(pid)
                .fetch_one(pool)
                .await
                .expect("lock status");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("second transaction waits for the first");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn rows_and_groups_are_saved_together(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    app_table(&pool).await;
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let (principal, person) = owner(&auth, &app(&auth), false).await;
    let group = id();
    let input = batch(&person, vec![private(group, true, None)]);
    for commit in [false, true] {
        let mut tx = pool.begin().await.expect("transaction");
        let done = auth
            .sharing_on(&mut tx)
            .change_groups(&principal, &input)
            .await
            .expect("group");
        assert!(done.position > 0);
        sqlx::query("INSERT INTO collections (group_id) VALUES ($1)")
            .bind(group.as_uuid())
            .execute(&mut *tx)
            .await
            .expect("application row");
        if commit {
            tx.commit().await.expect("committed");
        } else {
            tx.rollback().await.expect("rolled back");
        }
        assert_eq!(row_exists(&pool, group).await, commit);
        assert_eq!(
            auth.sharing()
                .membership(group, principal.user_id)
                .await
                .expect("membership")
                .is_some(),
            commit
        );
    }
    let custom_config = AuthConfig::builder()
        .public_url(SERVER)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("custom config");
    let custom = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(custom_config)
        .build()
        .await
        .expect("custom ports");
    let mut tx = pool.begin().await.expect("transaction");
    let refused = custom.sharing_on(&mut tx).remove(&[group]).await;
    assert!(
        matches!(refused, Err(AuthError::Internal { ref key, .. }) if key == "rsauth.sharing.transaction-unavailable")
    );
    tx.commit().await.expect("no writes to commit");
    assert!(
        auth.sharing()
            .membership(group, principal.user_id)
            .await
            .expect("membership")
            .is_some()
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn an_uncommitted_group_does_not_count_as_locked(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let (principal, person) = owner(&auth, &app(&auth), false).await;
    let group = id();
    let mut writer = pool.begin().await.expect("writer");
    auth.sharing_on(&mut writer)
        .change_groups(
            &principal,
            &batch(&person, vec![private(group, true, None)]),
        )
        .await
        .expect("created");

    let mut reader = pool.begin().await.expect("reader");
    let result = auth.sharing_on(&mut reader).lock(&[group]).await;
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    reader.rollback().await.expect("retry required");
    writer.commit().await.expect("group is visible");

    let mut reader = pool.begin().await.expect("retry");
    let mut sharing = auth.sharing_on(&mut reader);
    sharing.lock(&[group, group]).await.expect("group locked");
    let places = sharing
        .memberships(principal.user_id, &[group, group])
        .await
        .expect("memberships");
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].group, group);
    reader.commit().await.expect("read completed");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_record_under_a_replaced_key_waits_and_is_refused(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    app_table(&pool).await;
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let (principal, person) = owner(&auth, &app(&auth), false).await;
    let group = id();
    auth.sharing()
        .change_groups(
            &principal,
            &batch(&person, vec![private(group, true, None)]),
        )
        .await
        .expect("created");
    let old_kid = encode(&[10; 16]);
    let new_kid = encode(&[11; 16]);
    let mut renewed = private(group, false, None);
    renewed
        .own
        .as_mut()
        .expect("own slot")
        .kid
        .clone_from(&new_kid);
    renewed.past = Some(rsauth::PastInput {
        kid: old_kid.clone(),
        wrap: encode(&[6; 73]),
    });
    let mut writer = pool.begin().await.expect("writer");
    auth.sharing_on(&mut writer)
        .change_groups(&principal, &batch(&person, vec![renewed]))
        .await
        .expect("renewed");

    let reader = auth.clone();
    let mut conn = pool.acquire().await.expect("reader connection");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *conn)
        .await
        .expect("reader pid");
    let waiting = tokio::spawn(async move {
        let mut tx = conn.begin().await.expect("reader transaction");
        let groups = [group];
        let mut sharing = reader.sharing_on(&mut tx);
        sharing.lock(&groups).await.expect("locked after renewal");
        let places = sharing
            .memberships(principal.user_id, &groups)
            .await
            .expect("memberships");
        assert_eq!(places[0].kid.as_str(), new_kid);
        let admitted = admit(Some(&places[0].status()), Some(&old_kid));
        if admitted.is_ok() {
            sqlx::query("INSERT INTO collections (group_id) VALUES ($1)")
                .bind(group.as_uuid())
                .execute(&mut *tx)
                .await
                .expect("stored");
        }
        tx.commit().await.expect("reader completed");
        admitted
    });
    wait_for_lock(&pool, pid, false).await;
    writer.commit().await.expect("renewal committed");
    assert!(matches!(
        waiting.await.expect("reader joined"),
        Err(Refusal::OtherKey)
    ));
    assert!(!row_exists(&pool, group).await);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn removing_a_parent_names_what_is_inside(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let (principal, person) = owner(&auth, &app(&auth), false).await;
    let parent = id();
    let child = id();
    let input = batch(
        &person,
        vec![
            private(parent, true, None),
            private(child, true, Some(parent)),
        ],
    );
    let created = auth
        .sharing()
        .change_groups(&principal, &input)
        .await
        .expect("created");
    let mut tx = pool.begin().await.expect("transaction");
    let refused = auth.sharing_on(&mut tx).remove(&[parent]).await;
    assert!(matches!(refused, Err(AuthError::SharingConflict)));
    tx.rollback().await.expect("rolled back");
    assert!(
        auth.sharing()
            .membership(child, principal.user_id)
            .await
            .expect("membership")
            .is_some()
    );

    let mut tx = pool.begin().await.expect("transaction");
    let removed = auth
        .sharing_on(&mut tx)
        .remove(&[child, parent, child])
        .await
        .expect("both removed");
    assert_eq!(removed, 2);
    tx.commit().await.expect("committed");
    let page = auth
        .sharing()
        .page(
            &principal,
            rsauth::Since {
                since: created.position,
                ..rsauth::Since::default()
            },
        )
        .await
        .expect("gone");
    let mut expected = [parent, child];
    expected.sort_unstable();
    assert_eq!(page.gone, expected);
    assert!(page.groups.is_empty());
    assert_eq!(
        auth.sharing()
            .remove(&[parent, child])
            .await
            .expect("absent"),
        0
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn transactional_invitation_operations_roll_back_together(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (ann, person) = owner(&auth, &router, false).await;
    let bob_id = create(&router, &person.token, "bob").await;
    let bob = sharing_person(&router, &bob_id, "bob", None).await;
    let bob = auth.service().verify(&bob.token).await.expect("Bob");
    let group = id();
    let created = shared(
        group,
        true,
        ann.user_id,
        (1, 10),
        None,
        vec![
            member(ann.user_id, true, false),
            member(bob.user_id, false, false),
        ],
        &[ann.user_id, bob.user_id],
    );
    auth.sharing()
        .change_groups(&ann, &batch(&person, vec![created]))
        .await
        .expect("invited");

    let mut tx = pool.begin().await.expect("transaction");
    let mut sharing = auth.sharing_on(&mut tx);
    sharing.accept(&bob, group).await.expect("accepted");
    assert_eq!(
        sharing
            .memberships(bob.user_id, &[group])
            .await
            .expect("memberships")
            .len(),
        1
    );
    sharing.leave(&bob, group).await.expect("left");
    assert!(
        sharing
            .memberships(bob.user_id, &[group])
            .await
            .expect("memberships")
            .is_empty()
    );
    sharing.rejoin(&bob, group).await.expect("asked to rejoin");
    tx.rollback().await.expect("rolled back");

    let invitation = auth
        .sharing()
        .group(&bob, group, None, None)
        .await
        .expect("still invited");
    assert!(!invitation.accepted);
    assert!(
        auth.sharing()
            .membership(group, bob.user_id)
            .await
            .expect("not accepted")
            .is_none()
    );
}

async fn rotation(
    auth: &RsAuth,
    router: &Router,
    person: &SharingPerson,
    ring: &KeyRing,
    closes: bool,
) -> (Option<serde_json::Value>, Keys) {
    let (_, answer) = send(router, "GET", "/api/auth/vault", Some(&person.token), None).await;
    let header: Header = sharing_data(&answer);
    let source = &mut OsRandom;
    let fresh = Keys::generate(source);
    let slot_id = new_id(source);
    let recovery = RecoveryKey::generate(source);
    let slot = fresh
        .recovery(source, &slot_id, "Paper", &recovery)
        .expect("slot");
    let current = Current {
        keys: &person.keys,
        header: &header,
        seen: None,
    };
    let state = State {
        identity: &person.identity,
        trust: &person.trust,
        revision: 1,
    };
    let request = if closes {
        sharing_json(
            fresh
                .enable_end_to_end(source, current, vec![slot], state, ring)
                .expect("close")
                .rotation,
        )
    } else {
        sharing_json(
            fresh
                .rotate(
                    source,
                    current,
                    vec![slot],
                    state,
                    ring,
                    Some(auth.vault().server_key()),
                )
                .expect("rotate")
                .0,
        )
    };
    (request, fresh)
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_job_changes_groups_in_a_transaction(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let one = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("single-connection pool");
    let config = config();
    let auth = RsAuth::builder()
        .pool(one.clone())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let other = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .build()
        .await
        .expect("other instance");
    let router = app(&other);
    let (ann, person) = owner(&other, &router, true).await;
    let bob_id = create(&router, &person.token, "bob").await;
    let mut bob = sharing_person(&router, &bob_id, "bob", Some(other.vault().server_key())).await;
    let bob_principal = auth.service().verify(&bob.token).await.expect("Bob");

    let (closing, _) = rotation(&other, &router, &person, &KeyRing::new(), true).await;
    let group = id();
    let changes = batch(&person, vec![private(group, true, None)]);
    auth.vault()
        .open_for_job(ann.user_id, "test group changes", async |job| {
            let mut foreign = pool.begin().await.expect("foreign transaction");
            let denied = other
                .sharing_on(&mut foreign)
                .change_groups_for(job, &changes)
                .await;
            assert!(matches!(denied, Err(AuthError::Unauthorized)));
            foreign.rollback().await.expect("foreign rolled back");
            let mut deleting = changes.clone();
            deleting.delete = vec![id().to_string()];
            let mut tx = pool.begin().await.expect("transaction");
            let denied = auth
                .sharing_on(&mut tx)
                .change_groups_for(job, &deleting)
                .await;
            assert!(
                matches!(denied, Err(AuthError::Validation { field, .. }) if field == "delete")
            );
            tx.rollback().await.expect("rolled back");
            let (status, body) = send(
                &router,
                "POST",
                "/api/auth/vault/rotate",
                Some(&person.token),
                closing,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let mut tx = one.begin().await.expect("transaction");
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                auth.sharing_on(&mut tx).change_groups_for(job, &changes),
            )
            .await
            .expect("job did not take a second connection");
            assert!(matches!(result, Err(AuthError::VaultClosed)));
            tx.rollback().await.expect("rolled back");
            Ok::<(), AuthError>(())
        })
        .await
        .expect("closed account rejected");
    assert!(
        auth.sharing()
            .membership(group, ann.user_id)
            .await
            .expect("read")
            .is_none()
    );

    let mut ring = KeyRing::new();
    let (rotating, _) = rotation(&other, &router, &bob, &ring, false).await;
    let before = auth.vault().status(bob_principal.user_id).await.unwrap();
    let live_group = id();
    let group_id = live_group.to_string();
    let caller = Caller {
        identity: &bob.identity,
        keys: &bob.keys,
        access: Access::Server,
    };
    let Planned::Ready(plan) = ring
        .plan(
            &mut OsRandom,
            caller,
            (&bob.trust, 1),
            &[Operation::Create {
                group: group_id.clone(),
                parent: None,
            }],
            &People::new(),
        )
        .unwrap()
    else {
        panic!("private group creation must produce a plan");
    };
    let changes = to_changes(plan.request().clone());
    auth.vault()
        .open_for_job(bob_principal.user_id, "test group changes", async |job| {
            let mut tx = one.begin().await.expect("transaction");
            let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await
                .expect("job backend");
            let saved = tokio::time::timeout(
                Duration::from_secs(5),
                auth.sharing_on(&mut tx).change_groups_for(job, &changes),
            )
            .await
            .expect("job did not take a second connection")?;
            assert!(saved.position > 0);
            let token = bob.token.clone();
            let rotating_router = router.clone();
            let waiting = tokio::spawn(async move {
                send(
                    &rotating_router,
                    "POST",
                    "/api/auth/vault/rotate",
                    Some(&token),
                    rotating,
                )
                .await
            });
            wait_for_lock(&pool, blocker, true).await;
            tx.commit().await.expect("job committed");
            let (status, body) = waiting.await.expect("rotation returned");
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["code"], "SHARING_CONFLICT");
            Ok::<(), AuthError>(())
        })
        .await
        .expect("job committed and stale rotation was refused");
    assert_eq!(
        auth.vault().status(bob_principal.user_id).await.unwrap(),
        before
    );
    assert!(
        auth.sharing()
            .membership(live_group, bob_principal.user_id)
            .await
            .expect("read")
            .is_some()
    );
    let stored = auth
        .sharing()
        .group(&bob_principal, live_group, None, None)
        .await
        .unwrap();
    let own = to_group(&stored).own.unwrap();
    let original = own.open(&bob.keys, &group_id).unwrap();
    let mut round = ring.begin(Access::Server, &bob.trust);
    let page = auth
        .sharing()
        .page(&bob_principal, rsauth::Since::default())
        .await
        .unwrap();
    assert!(!round.add(&bob.keys, to_page(&page)).unwrap());
    assert!(
        ring.apply(caller, &mut bob.trust, round)
            .unwrap()
            .is_empty()
    );
    let (rotating, fresh) = rotation(&other, &router, &bob, &ring, false).await;
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/vault/rotate",
        Some(&bob.token),
        rotating,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stored = auth
        .sharing()
        .group(&bob_principal, live_group, None, None)
        .await
        .unwrap();
    let own = to_group(&stored).own.unwrap();
    assert_eq!(
        own.open(&fresh, &group_id).unwrap().keys.kid(),
        original.keys.kid()
    );
    let status = auth
        .vault()
        .status(bob_principal.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.kid.as_str(), fresh.kid().to_string());
}
