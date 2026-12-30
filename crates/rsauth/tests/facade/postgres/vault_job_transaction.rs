use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use rsauth::vault::{
    Access, Current, Header, Identity, KeyRing, Keys, OsRandom, RecoveryKey, State, Trust, new_id,
    sharing_of,
};
use rsauth::{
    AuthConfig, AuthError, AuthResult, GroupId, JobVault, Principal, RsAuth, UserChanges,
    VaultStatus,
};
use rsauth_core::testing::{Fakes, SERVER};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};

use crate::postgres::sharing_transaction::{app_table, id, owner, row_exists, wait_for_lock};
use crate::postgres::{
    SharingPerson, app, config, create, send, sharing_data, sharing_json, sharing_person,
};

async fn write_after_check(
    auth: &RsAuth,
    tx: &mut Transaction<'_, Postgres>,
    job: &JobVault,
    id: GroupId,
) -> AuthResult<VaultStatus> {
    let (status, _) = auth.check_job_on(tx, job).await?;
    sqlx::query("INSERT INTO collections (group_id) VALUES ($1)")
        .bind(id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(|error| AuthError::internal("test.collections.write", error))?;
    Ok(status)
}

async fn another_account(
    auth: &RsAuth,
    router: &Router,
    admin: &SharingPerson,
) -> (Principal, SharingPerson) {
    let account = create(router, &admin.token, "bob").await;
    let person = sharing_person(router, &account, "bob", Some(auth.vault().server_key())).await;
    let principal = auth.service().verify(&person.token).await.unwrap();
    (principal, person)
}

async fn rotation_request(
    auth: &RsAuth,
    router: &Router,
    person: &SharingPerson,
    principal: &Principal,
    fresh: &Keys,
) -> Option<Value> {
    let (status, body) = send(router, "GET", "/api/auth/vault", Some(&person.token), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let header: Header = sharing_data(&body);
    let stored = auth.sharing().get(principal).await.unwrap();
    let (identity, trust) = sharing_of(&stored)
        .open(&person.keys, person.identity.account(), 0, Access::Server)
        .unwrap();
    let slot = recovery_slot(fresh);
    let (rotation, _) = fresh
        .rotate(
            &mut OsRandom,
            Current {
                keys: &person.keys,
                header: &header,
                seen: None,
            },
            vec![slot],
            State {
                identity: &identity,
                trust: &trust,
                revision: stored.revision,
            },
            &KeyRing::new(),
            Some(auth.vault().server_key()),
        )
        .unwrap();
    sharing_json(rotation)
}

fn recovery_slot(keys: &Keys) -> rsauth::vault::Slot {
    keys.recovery(
        &mut OsRandom,
        &new_id(&mut OsRandom),
        "Paper",
        &RecoveryKey::generate(&mut OsRandom),
    )
    .unwrap()
}

async fn rotate(router: &Router, token: &str, request: Option<Value>) {
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/vault/rotate",
        Some(token),
        request,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn revocation_refuses_before_check_and_waits_after_check(pool: PgPool) {
    rsauth::migrate(&pool).await.unwrap();
    app_table(&pool).await;
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .unwrap();
    let router = app(&auth);
    let (admin, ann) = owner(&auth, &router, true).await;
    let (bob, _) = another_account(&auth, &router, &ann).await;
    let refused = id();
    auth.vault()
        .open_for_job(bob.user_id, "write collection", async |job| {
            auth.admin()
                .update(&admin, bob.user_id, UserChanges::new().disabled(true))
                .await?;
            let mut tx = pool.begin().await.unwrap();
            assert!(matches!(
                write_after_check(&auth, &mut tx, job, refused).await,
                Err(AuthError::Unauthorized)
            ));
            tx.rollback().await.unwrap();
            Ok::<(), AuthError>(())
        })
        .await
        .unwrap();
    assert!(!row_exists(&pool, refused).await);
    auth.admin()
        .update(&admin, bob.user_id, UserChanges::new().disabled(false))
        .await
        .unwrap();

    let accepted = id();
    auth.vault()
        .open_for_job(bob.user_id, "write collection", async |job| {
            let mut tx = pool.begin().await.unwrap();
            let blocker = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            write_after_check(&auth, &mut tx, job, accepted).await?;
            let revoke = {
                let auth = auth.clone();
                let admin = admin.clone();
                tokio::spawn(async move {
                    auth.admin()
                        .update(&admin, bob.user_id, UserChanges::new().disabled(true))
                        .await
                })
            };
            wait_for_lock(&pool, blocker, true).await;
            tx.commit().await.unwrap();
            revoke.await.unwrap().unwrap();
            Ok::<(), AuthError>(())
        })
        .await
        .unwrap();
    assert!(row_exists(&pool, accepted).await);
    let reopened = auth
        .vault()
        .open_for_job(bob.user_id, "write collection", async |_| {
            Ok::<_, AuthError>(())
        })
        .await;
    assert!(matches!(reopened, Err(AuthError::Unauthorized)));
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_rotation_refuses_a_stale_job_and_waits_through_commit_or_rollback(pool: PgPool) {
    rsauth::migrate(&pool).await.unwrap();
    app_table(&pool).await;
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .unwrap();
    let router = app(&auth);
    let (ann, mut person) = owner(&auth, &router, true).await;
    let next = Keys::generate(&mut OsRandom);
    let request = rotation_request(&auth, &router, &person, &ann, &next).await;
    let refused = id();
    auth.vault()
        .open_for_job(ann.user_id, "write collection", async |job| {
            rotate(&router, &person.token, request).await;
            let mut tx = pool.begin().await.unwrap();
            assert!(matches!(
                write_after_check(&auth, &mut tx, job, refused).await,
                Err(AuthError::VaultConflict)
            ));
            tx.rollback().await.unwrap();
            Ok::<(), AuthError>(())
        })
        .await
        .unwrap();
    assert!(!row_exists(&pool, refused).await);
    person.keys = next;

    for commit in [true, false] {
        let next = Keys::generate(&mut OsRandom);
        let request = rotation_request(&auth, &router, &person, &ann, &next).await;
        let group = id();
        auth.vault()
            .open_for_job(ann.user_id, "write collection", async |job| {
                let mut tx = pool.begin().await.unwrap();
                let blocker = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                assert_eq!(
                    write_after_check(&auth, &mut tx, job, group).await?,
                    auth.vault().job_status(job)?.clone()
                );
                let token = person.token.clone();
                let next_router = router.clone();
                let rotating =
                    tokio::spawn(async move { rotate(&next_router, &token, request).await });
                wait_for_lock(&pool, blocker, true).await;
                if commit {
                    tx.commit().await.unwrap();
                } else {
                    tx.rollback().await.unwrap();
                }
                rotating.await.unwrap();
                Ok::<(), AuthError>(())
            })
            .await
            .unwrap();
        assert_eq!(row_exists(&pool, group).await, commit);
        person.keys = next;
    }
}

fn envelope(key: &rsauth::RetiredKey) -> rsauth::vault::RetiredKey {
    let next = key.next.as_ref().unwrap();
    rsauth::vault::RetiredKey {
        kid: key.kid.to_string(),
        epoch: key.epoch,
        next_kid: Some(next.kid.to_string()),
        seal: Some(next.seal.to_string()),
        wrap: Some(next.wrap.to_string()),
    }
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_job_reads_only_its_live_lineage_from_its_own_instance(pool: PgPool) {
    rsauth::migrate(&pool).await.unwrap();
    let config = config();
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config.clone())
        .build()
        .await
        .unwrap();
    let other_instance = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .build()
        .await
        .unwrap();
    let custom_config = AuthConfig::builder()
        .public_url(SERVER)
        .opaque_setup(Fakes::SETUP)
        .build()
        .unwrap();
    let custom = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(custom_config)
        .build()
        .await
        .unwrap();
    let router = app(&auth);
    let (ann, mut person) = owner(&auth, &router, true).await;
    let (bob, guest) = another_account(&auth, &router, &person).await;
    let foreign_key = Keys::generate(&mut OsRandom);
    let request = rotation_request(&auth, &router, &guest, &bob, &foreign_key).await;
    rotate(&router, &guest.token, request).await;
    let foreign_history = auth.vault().retired(&bob, None).await.unwrap();
    assert_eq!(foreign_history.len(), 1);
    let previous_start = person.keys.clone();
    let before_reset = Keys::generate(&mut OsRandom);
    let request = rotation_request(&auth, &router, &person, &ann, &before_reset).await;
    rotate(&router, &person.token, request).await;
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/vault/start-over",
        Some(&person.token),
        Some(json!({ "kid": before_reset.kid().to_string() })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let first = Keys::generate(&mut OsRandom);
    person.identity = Identity::generate(&mut OsRandom, person.identity.account()).unwrap();
    person.trust = Trust::new();
    let vault = first
        .create(
            &mut OsRandom,
            &person.identity,
            vec![recovery_slot(&first)],
            Some(auth.vault().server_key()),
            auth.vault().next(&ann).await.unwrap(),
        )
        .unwrap();
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/vault",
        Some(&person.token),
        sharing_json(vault),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    person.keys = first.clone();
    let second = Keys::generate(&mut OsRandom);
    let request = rotation_request(&auth, &router, &person, &ann, &second).await;
    rotate(&router, &person.token, request).await;
    person.keys = second.clone();
    let third = Keys::generate(&mut OsRandom);
    let request = rotation_request(&auth, &router, &person, &ann, &third).await;
    rotate(&router, &person.token, request).await;

    auth.vault().open_for_job(ann.user_id, "read retired collection keys", async |job| {
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(other_instance.check_job_on(&mut tx, job).await, Err(AuthError::Unauthorized)));
        assert!(matches!(
            custom.check_job_on(&mut tx, job).await,
            Err(AuthError::Internal { ref key, .. }) if key == "rsauth.vault.transaction-unavailable"
        ));
        let (status, retired) = tokio::time::timeout(Duration::from_secs(5), auth.check_job_on(&mut tx, job))
            .await.unwrap()?;
        assert_eq!(&status, auth.vault().job_status(job)?);
        assert_eq!(status.kid.as_str(), third.kid().to_string());
        assert_eq!(retired.len(), 2);
        assert!(retired.iter().all(|key| key.user_id == ann.user_id));
        let opened_second = third.open_retired(&envelope(&retired[0])).unwrap();
        assert_eq!(opened_second.export(), second.export());
        assert_eq!(opened_second.open_retired(&envelope(&retired[1])).unwrap().export(), first.export());
        tx.commit().await.unwrap();
        Ok::<(), AuthError>(())
    }).await.unwrap();

    let full = auth.vault().retired(&ann, None).await.unwrap();
    assert_eq!(
        full.iter()
            .map(|key| key.kid.to_string())
            .collect::<Vec<_>>(),
        [
            previous_start.kid(),
            before_reset.kid(),
            first.kid(),
            second.kid()
        ]
        .map(ToString::to_string)
    );
    assert!(full[1].next.is_none());
}
