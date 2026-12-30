//! The check of the caller inside the transaction of a sensitive write (`Caller::admit`): once
//! its session, account, or role is gone, the write stores nothing, however recently the request
//! was verified.

use rsauth_core::{
    AcceptedWays, AccessToken, AccessTokenId, AccessTokenRepository, AuthError, Caller, Email,
    EmailRepository, OpaqueEnrollment, OpaqueRepository, Role, Scope, SessionId, SessionRepository,
    TokenHash, UserId, UserPatch, UserRepository,
};
use rsauth_postgres::{
    SqlxAccessTokenRepository, SqlxEmailRepository, SqlxOpaqueRepository, SqlxSessionRepository,
    SqlxUserRepository,
};
use sqlx::PgPool;

use crate::support::{
    address, at, create, enrollment, names, new_user, operator, owner, password, record, session,
};

fn token(user: UserId) -> AccessToken {
    AccessToken {
        id: AccessTokenId::generate(),
        user_id: user,
        token_hash: TokenHash::new([1; TokenHash::LEN]),
        name: "script".to_owned(),
        scopes: vec![Scope::Read],
        created_at: at(0),
        expires_at: at(60),
        last_used_at: None,
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_caller_without_its_session_writes_nothing(pool: PgPool) {
    let alice = create(&pool, "alice", Role::User).await;
    let records = SqlxOpaqueRepository::new(pool.clone(), names());
    password(&pool, alice.id, record(1, 0)).await;
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let stored = session(alice.id, 1);
    sessions.insert(&stored).await.expect("inserted");
    let caller = Caller {
        session_id: Some(stored.id),
        ..owner(alice.id)
    };
    let gone = Caller {
        session_id: Some(SessionId::generate()),
        ..caller
    };

    let error = records
        .save(&gone, &[1; 43], record(2, 1), None)
        .await
        .expect_err("no session");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    let error = SqlxEmailRepository::new(pool.clone(), names())
        .verify(
            &gone,
            &Email::new("alice@example.com").expect("valid"),
            at(1),
        )
        .await
        .expect_err("no session");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    let tokens = SqlxAccessTokenRepository::new(pool.clone(), names());
    let error = tokens
        .insert(&gone, &token(alice.id), 50)
        .await
        .expect_err("no session");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    assert!(tokens.list(alice.id).await.expect("lists").is_empty());
    assert_eq!(
        records
            .identifier(alice.id, "opaque-v1", &["c2VydmVyLWtleQ".to_owned()])
            .await
            .expect("reads"),
        Some(vec![1; 43])
    );
    // With its session the same caller writes, but not over a password it did not prove.
    let stale = records
        .save(&caller, &[9; 43], record(2, 1), None)
        .await
        .expect("checked");
    assert_eq!(stale, None);
    assert!(
        tokens
            .insert(&caller, &token(alice.id), 50)
            .await
            .expect("stored")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_demoted_or_disabled_administrator_writes_nothing(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), names());
    let root = create(&pool, "root", Role::Administrator).await;
    let second = create(&pool, "second", Role::Administrator).await;
    let caller = Caller {
        role: Role::Administrator,
        ..owner(second.id)
    };
    let demote = UserPatch {
        role: Some(Role::User),
        ..UserPatch::default()
    };
    users
        .update(None, second.id, &demote, at(1), &AcceptedWays::default())
        .await
        .expect("demoted");

    let promote = UserPatch {
        role: Some(Role::Administrator),
        ..UserPatch::default()
    };
    let error = users
        .update(
            Some(&caller),
            second.id,
            &promote,
            at(2),
            &AcceptedWays::default(),
        )
        .await
        .expect_err("demoted");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let records = SqlxOpaqueRepository::new(pool.clone(), names());
    let planted = new_user("planted", Role::Administrator);
    let offer = enrollment(planted.id);
    let error = records
        .invite(&caller, planted, &offer)
        .await
        .expect_err("demoted");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let disable = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    users
        .update(None, second.id, &disable, at(3), &AcceptedWays::default())
        .await
        .expect("disabled");
    let error = users
        .delete(Some(&caller), root.id, &AcceptedWays::default())
        .await
        .expect_err("disabled");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    assert_eq!(crate::support::accounts(&pool).await, 2);
}

/// An administrator's change, a password reset, and a recovery end the access in the transaction
/// of their write, so none of them can stop halfway.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_write_that_ends_access_ends_all_of_it(pool: PgPool) {
    let root = operator(&pool).await;
    let alice = create(&pool, "alice", Role::User).await;
    let users = SqlxUserRepository::new(pool.clone(), names());
    let records = SqlxOpaqueRepository::new(pool.clone(), names());
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let tokens = SqlxAccessTokenRepository::new(pool.clone(), names());
    let sign_in = async |tag: u8| {
        sessions
            .insert(&session(alice.id, tag))
            .await
            .expect("inserted");
        sqlx::query(
            "INSERT INTO auth.mfa_challenges \
             (created_at, expires_at, user_id, token_hash, proof, purpose, method) \
             VALUES (now(), now() + interval '5 minutes', $1, $2, $3, 'verify', 'password')",
        )
        .bind(alice.id.as_uuid())
        .bind(vec![tag; 32])
        .bind(vec![0_u8; 32])
        .execute(&pool)
        .await
        .expect("second step opened");
        sqlx::query(
            "INSERT INTO auth.webauthn_challenges \
             (created_at, expires_at, user_id, purpose, binding, challenge) \
             VALUES (now(), now() + interval '5 minutes', $1, 'step_up', $2, $2)",
        )
        .bind(alice.id.as_uuid())
        .bind(vec![tag; 32])
        .execute(&pool)
        .await
        .expect("security key request opened");
        assert!(
            tokens
                .insert(&owner(alice.id), &token(alice.id), 50)
                .await
                .expect("stored")
        );
    };
    let ended = async |minute: i64| {
        assert!(sessions.list(alice.id).await.expect("lists").is_empty());
        assert!(tokens.list(alice.id).await.expect("lists").is_empty());
        let stored = users.get(alice.id).await.expect("read").expect("stored");
        assert_eq!(stored.access_ended_at, Some(at(minute)));
        let (open,): (i64,) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM auth.mfa_challenges WHERE user_id = $1) \
             + (SELECT count(*) FROM auth.webauthn_challenges WHERE user_id = $1)",
        )
        .bind(alice.id.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("counted");
        assert_eq!(open, 0, "open second steps and security key requests end");
    };
    let offer = |minute| OpaqueEnrollment {
        created_at: at(minute),
        ..enrollment(alice.id)
    };

    let mailbox = address(&pool, alice.id).await;
    sign_in(1).await;
    assert_eq!(
        records
            .offer(&offer(1), &mailbox)
            .await
            .expect("offered")
            .sessions,
        1
    );
    ended(1).await;

    sign_in(2).await;
    let reset = records.reset(&root, &offer(2)).await.expect("reset");
    assert_eq!(reset.sessions, 1);
    ended(2).await;

    sign_in(3).await;
    let mut patch = UserPatch {
        role: Some(Role::Manager),
        ..UserPatch::default()
    };
    users
        .update(
            Some(&root),
            alice.id,
            &patch,
            at(3),
            &AcceptedWays::default(),
        )
        .await
        .expect("updated");
    assert_eq!(sessions.list(alice.id).await.expect("lists").len(), 1);
    patch.end_access = true;
    let updated = users
        .update(
            Some(&root),
            alice.id,
            &patch,
            at(3),
            &AcceptedWays::default(),
        )
        .await
        .expect("updated");
    assert_eq!(updated.access_ended_at, Some(at(3)));
    ended(3).await;
}

/// Only the owner deletes an access token, and purging takes only the expired ones.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn access_tokens_are_deleted_by_their_owner_and_purged_when_expired(pool: PgPool) {
    let alice = create(&pool, "alice", Role::User).await;
    let bob = create(&pool, "bob", Role::User).await;
    let tokens = SqlxAccessTokenRepository::new(pool.clone(), names());
    let first = token(alice.id);
    let second = AccessToken {
        token_hash: TokenHash::new([2; TokenHash::LEN]),
        expires_at: at(120),
        ..token(alice.id)
    };
    for stored in [&first, &second] {
        assert!(
            tokens
                .insert(&owner(alice.id), stored, 50)
                .await
                .expect("stored")
        );
    }
    assert!(!tokens.delete(bob.id, first.id).await.expect("not bob's"));
    assert_eq!(tokens.list(alice.id).await.expect("lists").len(), 2);
    assert_eq!(tokens.purge_expired(at(59)).await.expect("purged"), 0);
    assert_eq!(tokens.purge_expired(at(60)).await.expect("purged"), 1);
    let left = tokens.list(alice.id).await.expect("lists");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, second.id);
    assert!(tokens.delete(alice.id, second.id).await.expect("deleted"));
}
