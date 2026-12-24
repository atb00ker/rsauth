//! The check of the caller inside the transaction of a sensitive write (`Caller::admit`): once
//! its session, account, or role is gone, the write stores nothing, however recently the request
//! was verified.

use rsauth_core::{
    AccessToken, AccessTokenId, AccessTokenRepository, AuthError, Caller, Email, EmailRepository,
    OpaqueRepository, Role, Scope, SessionId, SessionRepository, TokenHash, UserId, UserPatch,
    UserRepository,
};
use rsauth_postgres::{
    SqlxAccessTokenRepository, SqlxEmailRepository, SqlxOpaqueRepository, SqlxSessionRepository,
    SqlxUserRepository,
};
use sqlx::PgPool;

use crate::support::{at, create, names, new_user, owner, password, record, session};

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
    password(&records, alice.id, record(1, 0)).await;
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
        .save(&gone, &[1; 43], record(2, 1))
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
        .save(&caller, &[9; 43], record(2, 1))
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
        .update(None, second.id, &demote, at(1))
        .await
        .expect("demoted");

    let promote = UserPatch {
        role: Some(Role::Administrator),
        ..UserPatch::default()
    };
    let error = users
        .update(Some(&caller), second.id, &promote, at(2))
        .await
        .expect_err("demoted");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let records = SqlxOpaqueRepository::new(pool.clone(), names());
    let planted = new_user("planted", Role::Administrator);
    let offer = crate::support::enrollment(planted.id);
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
        .update(None, second.id, &disable, at(3))
        .await
        .expect("disabled");
    let error = users
        .delete(Some(&caller), root.id)
        .await
        .expect_err("disabled");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    assert_eq!(users.count().await.expect("counted"), 2);
}
