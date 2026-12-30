//! `end_restored_access` gives the sharing clock a new history, so a device that read past the
//! restored position notices the restore instead of missing the changes made after it.
use rsauth_core::{GroupId, SharingRepository, Since};
use rsauth_postgres::{SqlxSharingRepository, end_restored_access};
use sqlx::PgPool;
use uuid::Uuid;

use crate::sharing::{Edit, grant, id, past, people, update, write};

/// The `auth` tables a backup of the sharing state holds.
async fn tables(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
           WHERE table_schema = 'auth' AND table_name LIKE 'sharing%' ORDER BY table_name",
    )
    .fetch_all(pool)
    .await
    .expect("tables")
}

async fn back_up(pool: &PgPool) {
    sqlx::raw_sql("CREATE SCHEMA backup")
        .execute(pool)
        .await
        .expect("schema");
    for table in tables(pool).await {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE backup.{table} AS SELECT * FROM auth.{table}"
        )))
        .execute(pool)
        .await
        .expect("copied");
    }
}

/// Puts the backup back and runs the documented restore step in the same transaction.
async fn restore(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("transaction");
    sqlx::raw_sql("SET LOCAL session_replication_role = replica")
        .execute(&mut *transaction)
        .await
        .expect("no triggers");
    for table in tables(pool).await {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DELETE FROM auth.{table}; INSERT INTO auth.{table} SELECT * FROM backup.{table}"
        )))
        .execute(&mut *transaction)
        .await
        .expect("restored");
    }
    end_restored_access(&mut transaction)
        .await
        .expect("restore step");
    transaction.commit().await.expect("committed");
}

fn another(offset: u128, member: rsauth_core::UserId) -> Edit {
    let mut edit = update(1, 40, vec![(member, true, Some(grant(1)))]);
    edit.id = GroupId::from(Uuid::from_u128(id().as_uuid().as_u128() + offset));
    edit
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_restore_shows_devices_a_new_history(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let shared = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );
    write(&sharing, &shared).await.expect("shared");
    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    back_up(&pool).await;

    // After the backup a device reads up to a later position.
    for offset in 1..=4 {
        write(&sharing, &another(offset, ann))
            .await
            .expect("written");
    }
    let read = sharing
        .page(ann, Since::default(), 100)
        .await
        .expect("read")
        .expect("vault");
    let marker = read.position;
    restore(&pool).await;

    // The restored database moves past the device's position again.
    let mut renewed = update(2, 11, vec![(ann, true, Some(grant(3)))]);
    renewed.past = Some(past(10, 11));
    write(&sharing, &renewed).await.expect("renewed");
    for offset in 11..=16 {
        write(&sharing, &another(offset, ann))
            .await
            .expect("written");
    }
    let since = Since {
        since: marker,
        seen: Some(marker),
        ..Since::default()
    };
    let page = sharing
        .page(ann, since, 100)
        .await
        .expect("read")
        .expect("vault");
    assert!(
        page.position > marker,
        "the position alone hides the restore"
    );
    assert_ne!(page.history, read.history, "the device answers Restored");
}
