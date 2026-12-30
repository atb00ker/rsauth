//! Replacing the server key: `reseal` against a real table of an application, beside RSAuth's own
//! display names, while other connections write.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rsauth_core::testing::FakeTokens;
use rsauth_core::{
    AcceptedWays, DisplayName, EncryptionConfig, Names, Role, SealedField, Sealer, User, UserId,
    UserPatch, UserRepository,
};
use rsauth_postgres::{Resealed, SealedColumn, SqlxUserRepository, reseal};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{ENCRYPTION_KEY, at, insert};

const NEW_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
const NOTE: SealedField = SealedField::new("notes", "notes", "body");
const CODE: SealedField = SealedField::new("codes", "notes", "code_hash");
const COLUMNS: [SealedColumn; 2] = [
    SealedColumn::of_account(NOTE, "id", "owner"),
    SealedColumn::hashes(CODE),
];

fn sealer(config: &EncryptionConfig) -> Sealer {
    Sealer::new(Arc::new(FakeTokens::default()), config, "my-app")
}

fn key(text: &str) -> EncryptionConfig {
    EncryptionConfig::new(text).expect("valid key")
}

/// Before, during, and after the replacement.
fn sealers() -> [Sealer; 3] {
    let during = key(NEW_KEY).previous(ENCRYPTION_KEY).expect("valid key");
    [&key(ENCRYPTION_KEY), &during, &key(NEW_KEY)].map(sealer)
}

async fn notes_table(pool: &PgPool) {
    sqlx::query(
        "CREATE TABLE notes (id bigint PRIMARY KEY, owner uuid, body bytea, code_hash bytea)",
    )
    .execute(pool)
    .await
    .expect("created");
}

async fn add_note(pool: &PgPool, sealer: &Sealer, id: i64, owner: Option<UserId>, body: &str) {
    sqlx::query(
        "INSERT INTO notes (id, owner, body) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO UPDATE SET body = EXCLUDED.body",
    )
    .bind(id)
    .bind(owner.map(|owner| owner.as_uuid()))
    .bind(sealer.seal(&NOTE.at(owner, id), body.as_bytes()))
    .execute(pool)
    .await
    .expect("stored");
}

async fn read_note(pool: &PgPool, sealer: &Sealer, id: i64, owner: Option<UserId>) -> String {
    let body: Vec<u8> = sqlx::query_scalar("SELECT body FROM notes WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read");
    sealer.open_text(&NOTE.at(owner, id), &body).expect("opens")
}

async fn rename(pool: &PgPool, names: Names, user: &User, name: &str) {
    let patch = UserPatch {
        display_name: Some(DisplayName::new(name).expect("valid")),
        ..UserPatch::default()
    };
    SqlxUserRepository::new(pool.clone(), names)
        .update(None, user.id, &patch, at(1), &AcceptedWays::default())
        .await
        .expect("renamed");
}

fn counts(report: Resealed) -> (u64, u64, u64) {
    (report.resealed, report.unreadable, report.remaining)
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres"]
async fn a_key_is_replaced_while_values_are_written(pool: PgPool) {
    const NOTES: i64 = 450;
    const LAST: i64 = 30;
    let [before, during, after] = sealers();
    notes_table(&pool).await;
    let ada = insert(&pool, "ada", Role::User).await;
    let bob = insert(&pool, "bob", Role::User).await;
    let owner =
        |id: i64| [Some(ada.id), Some(bob.id), None][usize::try_from(id % 3).expect("small")];
    for id in 0..NOTES {
        add_note(&pool, &before, id, owner(id), "first").await;
    }

    // Writers on the new configuration, one per range of notes, while the values are resealed.
    let writing = Arc::new(AtomicBool::new(true));
    let mut writers = JoinSet::new();
    for part in 0..3 {
        let (pool, during, writing) = (pool.clone(), during.clone(), writing.clone());
        let (ada, bob) = (ada.clone(), bob.clone());
        writers.spawn(async move {
            let owner = |id: i64| {
                [Some(ada.id), Some(bob.id), None][usize::try_from(id % 3).expect("small")]
            };
            for round in 0..=LAST {
                for id in (part..60).step_by(3) {
                    add_note(&pool, &during, id, owner(id), &format!("round {round}")).await;
                }
                rename(&pool, during.names(), &ada, &format!("Ada {round}")).await;
            }
            writing.store(false, Ordering::Relaxed);
        });
    }
    let mut resealed = 0;
    while writing.load(Ordering::Relaxed) {
        let report = reseal(&pool, &during, &COLUMNS).await.expect("reseals");
        assert_eq!(report.unreadable, 0);
        resealed += report.resealed;
    }
    while let Some(done) = writers.join_next().await {
        done.expect("writes");
    }
    let report = reseal(&pool, &during, &COLUMNS).await.expect("reseals");
    assert!(report.finished(), "{report:?}");
    assert!(resealed + report.resealed >= 390, "the untouched notes");

    // Without the previous key everything opens, and no write was lost to an older value.
    for id in 0..NOTES {
        let expected = if id < 60 {
            format!("round {LAST}")
        } else {
            "first".to_owned()
        };
        assert_eq!(
            read_note(&pool, &after, id, owner(id)).await,
            expected,
            "{id}"
        );
    }
    let users = SqlxUserRepository::new(pool.clone(), after.names());
    for (user, name) in [
        (&ada, format!("Ada {LAST}")),
        (&bob, "bob display".to_owned()),
    ] {
        let stored = users.get(user.id).await.expect("read").expect("stored");
        assert_eq!(stored.display_name.as_str(), name);
        assert_eq!(stored.updated_at == user.updated_at, user.id == bob.id);
    }
    let again = reseal(&pool, &after, &COLUMNS).await.expect("reseals");
    assert_eq!(counts(again), (0, 0, 0));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres"]
async fn reports_what_still_needs_the_previous_key(pool: PgPool) {
    let [before, during, _] = sealers();
    notes_table(&pool).await;
    for id in 1..=3 {
        add_note(&pool, &before, id, None, "text").await;
    }
    // Note 2 holds a value of note 1, note 4 has none, and note 3 a hash of the previous key.
    for change in [
        "UPDATE notes SET body = (SELECT body FROM notes WHERE id = 1) WHERE id = 2",
        "INSERT INTO notes (id) VALUES (4)",
    ] {
        sqlx::query(change).execute(&pool).await.expect("changed");
    }
    sqlx::query("UPDATE notes SET code_hash = $1 WHERE id = 3")
        .bind(before.hash(CODE, b"code"))
        .execute(&pool)
        .await
        .expect("changed");

    // Note 1 is locked by somebody else: left for the next run, without waiting.
    let mut busy = pool.begin().await.expect("begins");
    sqlx::query("SELECT FROM notes WHERE id = 1 FOR UPDATE")
        .execute(&mut *busy)
        .await
        .expect("locked");
    let report = reseal(&pool, &during, &COLUMNS).await.expect("reseals");
    assert_eq!(
        counts(report),
        (1, 1, 3),
        "note 3 done, notes 1, 2 and the hash left"
    );
    assert!(!report.finished());
    busy.rollback().await.expect("released");

    let report = reseal(&pool, &during, &COLUMNS).await.expect("reseals");
    assert_eq!(counts(report), (1, 1, 2));
    let found: i64 = sqlx::query_scalar("SELECT id FROM notes WHERE code_hash = ANY($1)")
        .bind(during.hashes(CODE, b"code"))
        .fetch_one(&pool)
        .await
        .expect("found by the previous hash");
    assert_eq!(found, 3);

    sqlx::query("DELETE FROM notes WHERE id IN (2, 3)")
        .execute(&pool)
        .await
        .expect("deleted");
    let report = reseal(&pool, &during, &COLUMNS).await.expect("reseals");
    assert!(report.finished());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres"]
async fn refuses_tables_whose_rows_have_no_unique_place(pool: PgPool) {
    let [_, during, _] = sealers();
    notes_table(&pool).await;
    sqlx::query("CREATE TABLE more_notes () INHERITS (notes)")
        .execute(&pool)
        .await
        .expect("created");
    assert!(reseal(&pool, &during, &COLUMNS).await.is_err());

    // A row whose place reads as NULL is counted, not fatal.
    sqlx::query("DROP TABLE more_notes")
        .execute(&pool)
        .await
        .expect("dropped");
    let [before, ..] = sealers();
    add_note(&pool, &before, 1, None, "text").await;
    let by_null = [SealedColumn::new(NOTE, "NULL::text")];
    let report = reseal(&pool, &during, &by_null).await.expect("reseals");
    assert_eq!(counts(report), (0, 1, 1));
}
