use jiff::{SignedDuration, Timestamp};
use rsauth_core::{Role, User, UserId, UserRepository};
use rsauth_postgres::{RestoredAccess, SqlxUserRepository, end_restored_access};
use sqlx::PgPool;

use crate::support::{insert, names};

const FIXTURE: &str = "
    INSERT INTO auth.sessions
        (id, user_id, token_hash, created_at, last_used_at, expires_at, assurance, methods)
    SELECT gen_random_uuid(), id, decode(repeat('01', 32), 'hex'), now(), now(),
        now() + interval '1 day', 'aal1', ARRAY['password'] FROM auth.users;
    INSERT INTO auth.access_tokens
        (id, user_id, token_hash, created_at, expires_at, name, scopes)
    SELECT gen_random_uuid(), id, decode(repeat('02', 32), 'hex'), now(),
        now() + interval '1 day', 'fixture', ARRAY['read'] FROM auth.users;
    INSERT INTO auth.opaque_enrollments (user_id, token_hash, created_at, expires_at)
    SELECT id, decode(repeat('03', 32), 'hex'), now(), now() + interval '1 day' FROM auth.users;
    INSERT INTO auth.opaque_states (user_id, token_hash, created_at, expires_at, purpose)
    SELECT id, decode(repeat('04', 32), 'hex'), now(), now() + interval '1 day', 'login'
    FROM auth.users;
    INSERT INTO auth.mfa_challenges (user_id, token_hash, proof, created_at, expires_at, purpose, method)
    SELECT id, decode(repeat('05', 32), 'hex'), decode(repeat('0a', 32), 'hex'), now(),
        now() + interval '1 day', 'verify', 'password'
    FROM auth.users;
    INSERT INTO auth.email_challenges
        (id, user_id, code_hash, token_hash, request_hash, created_at, expires_at, purpose, email,
         mailbox)
    SELECT gen_random_uuid(), id, decode(repeat('06', 32), 'hex'), decode(repeat('07', 32), 'hex'),
        decode(repeat('11', 32), 'hex'), now(), now() + interval '1 day', 'recover', 'alice@example.com', 'alice@example.com'
    FROM auth.users;
    INSERT INTO auth.webauthn_challenges (user_id, created_at, expires_at, purpose, binding, challenge)
    SELECT id, now(), now() + interval '1 day', 'verify', decode(repeat('08', 32), 'hex'),
        decode(repeat('09', 32), 'hex') FROM auth.users;
    INSERT INTO auth.passkey_challenges (created_at, expires_at, token_hash, challenge)
    VALUES (now(), now() + interval '1 day', decode(repeat('0a', 32), 'hex'),
        decode(repeat('0b', 32), 'hex'));
    INSERT INTO auth.device_requests
        (expires_at, next_poll, interval_seconds, approved_by, device_hash, user_hash,
         client_id, verification_uri)
    SELECT now() + interval '1 day', now(), 5, id, decode(repeat('0c', 32), 'hex'),
        decode(repeat('0d', 32), 'hex'), 'fixture', 'https://auth.example.com/approve'
    FROM auth.sessions;
    INSERT INTO auth.signup_requests
        (user_id, created_at, updated_at, expires_at, method, approve_hash, reject_hash, note)
    SELECT id, now(), now(), now() + interval '1 day', 'password',
        decode(repeat('0e', 32), 'hex'), decode(repeat('0f', 32), 'hex'), 'kept'
    FROM auth.users;
    INSERT INTO auth.replays (expires_at, token_hash)
    VALUES (now() + interval '1 day', decode(repeat('10', 32), 'hex'));
";

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres"]
async fn ends_temporary_access_in_the_callers_transaction(pool: PgPool) {
    let alice = insert(&pool, "alice", Role::User).await;
    sqlx::raw_sql(FIXTURE).execute(&pool).await.expect("seed");
    let bob = insert(&pool, "bob", Role::User).await;
    sqlx::query(
        "INSERT INTO auth.totp_factors (user_id, created_at, confirmed_at, last_step, secret)
         VALUES ($1, now(), now(), 42, decode('01', 'hex')),
                ($2, now(), NULL, 0, decode('02', 'hex'))",
    )
    .bind(alice.id.as_uuid())
    .bind(bob.id.as_uuid())
    .execute(&pool)
    .await
    .expect("seed confirmed and unconfirmed factor");
    let expected = RestoredAccess {
        sessions: 1,
        access_tokens: 1,
        account_links: 1,
        unfinished: 8,
    };

    let mut transaction = pool.begin().await.expect("begin");
    assert_eq!(
        end_restored_access(&mut transaction)
            .await
            .expect("invalidate"),
        expected
    );
    transaction.rollback().await.expect("undo");

    let mut transaction = pool.begin().await.expect("begin again");
    assert_eq!(
        end_restored_access(&mut transaction)
            .await
            .expect("invalidate again"),
        expected
    );
    transaction.commit().await.expect("commit");

    let mut transaction = pool.begin().await.expect("retry");
    assert_eq!(
        end_restored_access(&mut transaction)
            .await
            .expect("safe retry"),
        RestoredAccess::default()
    );
    transaction.commit().await.expect("commit retry");

    let kept: (i64, i64, bool, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM auth.users),
                (SELECT count(*) FROM auth.replays),
                EXISTS (SELECT 1 FROM auth.signup_requests WHERE note = 'kept' AND expires_at = 'epoch'::timestamptz),
                (SELECT last_step FROM auth.totp_factors),
                (SELECT consumed_at IS NOT NULL FROM auth.email_challenges)",
    )
    .fetch_one(&pool)
    .await
    .expect("read preserved data");
    assert_eq!(kept, (2, 1, true, 42, true));
}

async fn stored(pool: &PgPool, id: UserId) -> User {
    let users = SqlxUserRepository::new(pool.clone(), names());
    users.get(id).await.expect("read").expect("exists")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres"]
async fn application_credentials_end_with_a_restore(pool: PgPool) {
    let alice = insert(&pool, "alice", Role::User).await.id;
    let bob = insert(&pool, "bob", Role::User).await.id;
    let later = Timestamp::now() + SignedDuration::from_hours(1);
    sqlx::query("UPDATE auth.users SET access_ended_at = $2 WHERE id = $1")
        .bind(bob.as_uuid())
        .bind(jiff_sqlx::Timestamp::from(later))
        .execute(&pool)
        .await
        .expect("access ended");
    let later = stored(&pool, bob).await.access_ended_at;
    let made: jiff_sqlx::Timestamp = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .expect("credential made");
    let made = made.to_jiff();
    assert!(stored(&pool, alice).await.admits(made));

    let mut transaction = pool.begin().await.expect("begin");
    end_restored_access(&mut transaction)
        .await
        .expect("invalidate");
    transaction.commit().await.expect("commit");

    let alice = stored(&pool, alice).await;
    assert!(!alice.admits(made), "made before the restore");
    assert!(alice.admits(made + SignedDuration::from_hours(1)));
    let kept = stored(&pool, bob).await.access_ended_at;
    assert_eq!(kept, later, "a later end stays");
}
