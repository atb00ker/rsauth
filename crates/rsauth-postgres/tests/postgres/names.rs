//! Display names sealed at rest (ADR-020): the migration keeps the names stored before it, and
//! `seal_names` seals them and those of a previous key.

use std::sync::Arc;

use rsauth_core::testing::FakeTokens;
use rsauth_core::{Names, NamesConfig, Role, UserId, UserRepository};
use rsauth_postgres::{MIGRATOR, SqlxUserRepository, migrate, seal_names};
use sqlx::PgPool;
use uuid::Uuid;

use crate::support::{NAME_KEY, create, names};

const NEXT_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
/// The migration before `add_sealed_names`.
const BEFORE: i64 = 20_261_222_120_000;

async fn stored(pool: &PgPool, id: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT display_name FROM auth.users WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("stored")
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn seals_the_names_stored_before_the_migration(pool: PgPool) {
    migrate(&pool).await.expect("migrated");
    MIGRATOR.undo(&pool, BEFORE).await.expect("reverted");
    let id = UserId::generate().as_uuid();
    sqlx::query(
        "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
         VALUES (now(), now(), $1, 'alice', 'Alice Liddell', 'user')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .expect("inserted");
    migrate(&pool).await.expect("migrated again");
    assert_eq!(stored(&pool, id).await, b"\x00Alice Liddell");

    let names = names();
    let users = SqlxUserRepository::new(pool.clone(), names.clone());
    users
        .get(UserId::from(id))
        .await
        .expect_err("a plain name is not read before it is sealed");
    assert_eq!(seal_names(&pool, &names).await.expect("sealed"), 1);
    assert_eq!(stored(&pool, id).await[..9], names.header());
    let user = users
        .get(UserId::from(id))
        .await
        .expect("read")
        .expect("found");
    assert_eq!(user.display_name.as_str(), "Alice Liddell");
    assert_eq!(seal_names(&pool, &names).await.expect("nothing left"), 0);

    // Reverting keeps names that are still plain only; a sealed one becomes the username.
    MIGRATOR.undo(&pool, BEFORE).await.expect("reverted");
    let name: String = sqlx::query_scalar("SELECT display_name FROM auth.users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("stored");
    assert_eq!(name, "alice");
}

#[sqlx::test(migrator = "MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn reseals_the_names_of_the_previous_key(pool: PgPool) {
    let alice = create(&pool, "alice", Role::User).await;
    let bob = create(&pool, "bob", Role::User).await;
    let before = stored(&pool, alice.id.as_uuid()).await;
    let rotating = Names::new(
        Arc::new(FakeTokens::default()),
        NamesConfig::builder(NEXT_KEY)
            .previous_key(NAME_KEY)
            .build()
            .expect("valid keys"),
    );
    let users = SqlxUserRepository::new(pool.clone(), rotating.clone());
    let read = users.get(alice.id).await.expect("read").expect("found");
    assert_eq!(read.display_name, alice.display_name);

    assert_eq!(seal_names(&pool, &rotating).await.expect("sealed"), 2);
    let after = stored(&pool, alice.id.as_uuid()).await;
    assert_eq!(after[..9], rotating.header());
    assert_ne!(after, before);
    // The old key alone opens nothing now; the new key alone opens every name.
    SqlxUserRepository::new(pool.clone(), names())
        .get(bob.id)
        .await
        .expect_err("sealed under the new key");
    let next = Names::new(
        Arc::new(FakeTokens::default()),
        NamesConfig::builder(NEXT_KEY).build().expect("valid key"),
    );
    let read = SqlxUserRepository::new(pool.clone(), next)
        .get(bob.id)
        .await
        .expect("read")
        .expect("found");
    assert_eq!(read.display_name, bob.display_name);
}
