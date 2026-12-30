//! Builders shared by the tests, and the write gate that lines up concurrent transactions.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use rsauth_core::testing::FakeTokens;
use rsauth_core::{
    AccessTokenChoice, Assurance, AuthMethod, Caller, DisplayName, Email, EmailRepository,
    EncryptionConfig, Enrolling, Names, NewRecord, NewUser, OpaqueEnrollment, OpaqueRepository,
    Role, Session, SessionId, TokenHash, User, UserId, UserRepository, Username, VaultPorts,
};
use rsauth_postgres::{SqlxEmailRepository, SqlxOpaqueRepository, SqlxUserRepository};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::task::JoinSet;

/// A fixed instant `minutes` after a whole second, so values survive Postgres' microsecond
/// precision unchanged.
pub(crate) fn at(minutes: i64) -> Timestamp {
    Timestamp::from_second(1_800_000_000).expect("valid timestamp")
        + SignedDuration::from_mins(minutes)
}

/// The key the tests seal display names with.
pub(crate) const ENCRYPTION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// Seals display names under [`ENCRYPTION_KEY`] with the fake cipher.
pub(crate) fn names() -> Names {
    Names::new(
        Arc::new(FakeTokens::default()),
        &EncryptionConfig::new(ENCRYPTION_KEY).expect("valid key"),
    )
}

pub(crate) fn new_user(username: &str, role: Role) -> NewUser {
    NewUser {
        id: UserId::generate(),
        username: Username::new(username).expect("valid username"),
        display_name: DisplayName::new(&format!("{username} display")).expect("valid name"),
        role,
        created_at: at(0),
    }
}

/// An OPAQUE registration record whose bytes are `seed`, stored `minutes` after [`at`]`(0)`.
pub(crate) fn record(seed: u8, minutes: i64) -> NewRecord {
    NewRecord {
        suite: "opaque-v1".to_owned(),
        server_key: "c2VydmVyLWtleQ".to_owned(),
        identifier: vec![seed; 43],
        record: vec![seed; 192],
        at: at(minutes),
    }
}

/// An enrollment of `user` whose token hash starts with the account's id, so every account's
/// is unique.
pub(crate) fn enrollment(user: UserId) -> OpaqueEnrollment {
    let mut hash = [0; TokenHash::LEN];
    hash[..16].copy_from_slice(user.as_uuid().as_bytes());
    OpaqueEnrollment {
        user_id: user,
        token_hash: TokenHash::new(hash),
        created_at: at(0),
        expires_at: at(60 * 24),
    }
}

/// Stores an account as it is, without a credential or an enrollment.
pub(crate) async fn insert(pool: &PgPool, username: &str, role: Role) -> User {
    let user = new_user(username, role);
    sqlx::query(
        "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
         VALUES ($1, $1, $2, $3, $4, $5)",
    )
    .bind(jiff_sqlx::Timestamp::from(user.created_at))
    .bind(user.id.as_uuid())
    .bind(user.username.as_str())
    .bind(names().seal(user.id, &user.display_name))
    .bind(role.as_str())
    .execute(pool)
    .await
    .expect("inserted");
    SqlxUserRepository::new(pool.clone(), names())
        .get(user.id)
        .await
        .expect("read")
        .expect("stored")
}

/// Creates an account the way an administrator would: with an enrollment and no password yet.
pub(crate) async fn create(pool: &PgPool, username: &str, role: Role) -> User {
    let user = insert(pool, username, role).await;
    enrolling(pool, user.id).await;
    user
}

/// Stores the [`enrollment`] of `user` in place of any earlier one.
async fn enrolling(pool: &PgPool, user: UserId) {
    let offer = enrollment(user);
    sqlx::query(
        "INSERT INTO auth.opaque_enrollments (created_at, expires_at, user_id, token_hash) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (user_id) DO UPDATE SET \
         expires_at = EXCLUDED.expires_at, token_hash = EXCLUDED.token_hash",
    )
    .bind(jiff_sqlx::Timestamp::from(offer.created_at))
    .bind(jiff_sqlx::Timestamp::from(offer.expires_at))
    .bind(user.as_uuid())
    .bind(offer.token_hash.as_bytes().as_slice())
    .execute(pool)
    .await
    .expect("offered");
}

/// Gives the account a verified address, which a recovery needs.
pub(crate) async fn address(pool: &PgPool, user: UserId) -> Email {
    let address = Email::new(&format!("{user}@example.com")).expect("valid address");
    SqlxEmailRepository::new(pool.clone(), names())
        .verify(&owner(user), &address, at(0))
        .await
        .expect("verified");
    address
}

/// The account `user` as the caller of its own write, without a session.
pub(crate) fn owner(user: UserId) -> Caller {
    Caller {
        user_id: user,
        session_id: None,
        role: Role::User,
    }
}

/// A factor stored without a signed-in caller, through `challenge` when given; the account's
/// access tokens stay.
pub(crate) fn by_challenge(challenge: Option<&TokenHash>) -> Enrolling<'_> {
    Enrolling {
        caller: None,
        challenge,
        tokens: AccessTokenChoice::Keep,
    }
}

/// A new administrator as the caller of a write, without a session.
pub(crate) async fn operator(pool: &PgPool) -> Caller {
    Caller {
        role: Role::Administrator,
        ..owner(insert(pool, "operator", Role::Administrator).await.id)
    }
}

/// Gives the account `record` as its password, by spending a fresh enrollment.
pub(crate) async fn password(pool: &PgPool, user: UserId, record: NewRecord) {
    enrolling(pool, user).await;
    assert!(
        SqlxOpaqueRepository::new(pool.clone(), names())
            .enroll(user, &enrollment(user).token_hash, record)
            .await
            .expect("enrolled")
            .is_some()
    );
}

/// A session of `user` whose token hash is 32 bytes of `seed`.
pub(crate) fn session(user: UserId, seed: u8) -> Session {
    Session {
        id: SessionId::generate(),
        user_id: user,
        token_hash: TokenHash::new([seed; TokenHash::LEN]),
        methods: vec![AuthMethod::Password],
        assurance: Assurance::Aal1,
        created_at: at(0),
        last_used_at: at(0),
        expires_at: at(60),
        user_agent: "example-agent/1.0".to_owned(),
        ip: Some("203.0.113.7".parse().expect("valid address")),
        stepped_up_at: None,
    }
}

/// Runs `tasks` concurrently with writes to `auth.users` held back until every one of them is
/// blocked, then lets them all go, and returns their results (in completion order).
///
/// A separate connection holds `SHARE` on `auth.users`, which lets reads and `SELECT ... FOR
/// UPDATE` through but blocks `INSERT`, `UPDATE`, and `DELETE`. So each transaction makes its
/// decision and then waits at its first write, or waits earlier on the repository's advisory
/// lock. Without that lock, every transaction would decide on the same state before any of
/// them commits, which is exactly the race the lock prevents. At most five tasks: the test pool
/// has five connections and each task holds one.
pub(crate) async fn race<T, F>(pool: &PgPool, tasks: Vec<F>) -> Vec<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let mut gate = PgConnection::connect_with(&pool.connect_options())
        .await
        .expect("gate connected");
    sqlx::raw_sql("BEGIN; LOCK TABLE auth.users IN SHARE MODE")
        .execute(&mut gate)
        .await
        .expect("gate closed");
    let count = i64::try_from(tasks.len()).expect("few tasks");
    let mut running = JoinSet::new();
    for task in tasks {
        running.spawn(task);
    }
    blocked(&mut gate, count).await;
    sqlx::query("COMMIT")
        .execute(&mut gate)
        .await
        .expect("gate opened");
    gate.close().await.expect("gate disconnected");
    running.join_all().await
}

/// Waits on `gate` until `count` transactions of this database wait for a lock.
pub(crate) async fn blocked(gate: &mut PgConnection, count: i64) {
    let mut blocked = 0;
    for _ in 0..1000 {
        // Statistics views keep one snapshot per transaction unless it is cleared.
        sqlx::query("SELECT pg_stat_clear_snapshot()")
            .execute(&mut *gate)
            .await
            .expect("cleared the statistics snapshot");
        blocked = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&mut *gate)
        .await
        .expect("counted blocked transactions");
        if blocked >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        blocked, count,
        "every task should be blocked before the gate opens"
    );
}

/// The vault storage every account needs, on `pool`, and the fakes' boxes.
pub(crate) fn vault_ports(pool: &PgPool) -> VaultPorts {
    VaultPorts {
        vaults: Arc::new(rsauth_postgres::SqlxVaultRepository::new(pool.clone())),
        sharing: Arc::new(rsauth_postgres::SqlxSharingRepository::new(pool.clone())),
        digest: Arc::new(FakeTokens::default()),
        keys: rsauth_core::testing::Fakes::vault_keys(),
    }
}

/// How many accounts there are.
pub(crate) async fn accounts(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth.users")
        .fetch_one(pool)
        .await
        .expect("counted")
}
