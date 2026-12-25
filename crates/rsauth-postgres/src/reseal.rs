//! `reseal(&pool, &sealer, &columns)`: encrypts stored values again after the server key
//! (`AUTH_ENCRYPTION_KEY`) was replaced (ADR-028).

use rsauth_core::{AuthError, AuthResult, Names, SealedField, Sealer, UserId, VaultKeys};
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use crate::repositories::shared::{count, internal};

const KEY: &str = "rsauth.reseal.failed";
/// Values per transaction, which bounds the memory and how long rows stay locked.
const BATCH: usize = 100;
/// Table blocks searched per query.
const BLOCKS: i64 = 1024;

/// A column of [`reseal`](fn@reseal). Its table, column, and expressions become part of the SQL,
/// which is why only text from the source code fits.
#[derive(Clone, Copy, Debug)]
pub struct SealedColumn {
    field: SealedField,
    content: Content,
}

#[derive(Clone, Copy, Debug)]
enum Content {
    Sealed {
        row: &'static str,
        account: Option<&'static str>,
    },
    Hashes,
}

impl SealedColumn {
    /// Sealed values of a plain table (no partitions, children, or views). `row` is the column
    /// (or SQL expression) whose text is the row given to [`SealedField::at`]. Two rows must never
    /// give the same text: for a key of several columns use `row(a, b)::text`, not `a || b`.
    pub const fn new(field: SealedField, row: &'static str) -> Self {
        Self {
            field,
            content: Content::Sealed { row, account: None },
        }
    }

    /// The same, where each value belongs to the account in the `uuid` column `account`.
    pub const fn of_account(field: SealedField, row: &'static str, account: &'static str) -> Self {
        Self {
            field,
            content: Content::Sealed {
                row,
                account: Some(account),
            },
        }
    }

    /// Lookup hashes ([`Sealer::hash`]). They cannot be made again without the value, so they are
    /// only counted: the application replaces them or lets them expire.
    pub const fn hashes(field: SealedField) -> Self {
        Self {
            field,
            content: Content::Hashes,
        }
    }
}

/// What [`reseal`](fn@reseal) did and what is left.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Resealed {
    /// Values now under the current key.
    pub resealed: u64,
    /// Values that opened under no configured key and were left alone. Each one is logged.
    pub unreadable: u64,
    /// Values and hashes that are not under the current key after the run, the unreadable ones
    /// included.
    pub remaining: u64,
}

impl Resealed {
    /// Whether nothing in this database needs the previous key any more. True only when every
    /// instance already ran with the new key before the run started.
    pub fn finished(&self) -> bool {
        self.remaining == 0
    }
}

/// Encrypts RSAuth's own values (display names and the server's copies of data keys) and `columns`
/// again under the current key of `sealer`, a small
/// transaction at a time. Safe while the application runs and from several processes at once:
/// a row somebody else is changing is left for the next run, so call it until
/// [`Resealed::finished`]. Values already under the current key are not touched.
///
/// Remove `AUTH_ENCRYPTION_KEY_PREVIOUS` only once every application that uses the key reports
/// that it finished. Keep the old key as long as a backup written under it.
pub async fn reseal(
    pool: &PgPool,
    sealer: &Sealer,
    columns: &[SealedColumn],
) -> AuthResult<Resealed> {
    let mut report = Resealed::default();
    let own = [
        SealedColumn::of_account(Names::FIELD, "id", "id"),
        SealedColumn::of_account(VaultKeys::FIELD, "user_id", "user_id"),
    ];
    for column in &own {
        reseal_column(pool, sealer.names().sealer(), column, &mut report).await?;
    }
    for column in columns {
        reseal_column(pool, sealer, column, &mut report).await?;
    }
    tracing::info!(
        resealed = report.resealed,
        unreadable = report.unreadable,
        remaining = report.remaining,
        "rsauth.reseal.done"
    );
    Ok(report)
}

async fn reseal_column(
    pool: &PgPool,
    sealer: &Sealer,
    column: &SealedColumn,
    report: &mut Resealed,
) -> AuthResult<()> {
    let (table, name) = (column.field.table(), column.field.name());
    let header = sealer.header();
    let stale = format!("substring({name} FROM 1 FOR {}) <> $1", header.len());
    if let Content::Sealed { row, account } = column.content {
        // A row's place (`ctid`) is unique only within one plain table: not across the children of
        // an inherited table, and a partitioned table or a view has no rows of its own.
        let (plain, blocks): (bool, i64) = sqlx::query_as(
            "SELECT relkind = 'r' AND NOT EXISTS (SELECT FROM pg_inherits WHERE inhparent = oid), \
             pg_relation_size(oid) / current_setting('block_size')::bigint \
             FROM pg_class WHERE oid = $1::text::regclass",
        )
        .bind(table)
        .fetch_one(pool)
        .await
        .map_err(internal(KEY))?;
        if !plain {
            return Err(AuthError::internal(
                KEY,
                format!("{table} is not a plain table without children"),
            ));
        }
        let find = format!(
            "SELECT ctid::text FROM ONLY {table} \
             WHERE ctid >= $2::text::tid AND ctid < $3::text::tid AND {stale}"
        );
        let read = format!(
            "SELECT ctid::text, ({row})::text, {}, {name} FROM ONLY {table} \
             WHERE ctid = ANY($2::text[]::tid[]) AND {stale} FOR NO KEY UPDATE SKIP LOCKED",
            account.unwrap_or("NULL::uuid")
        );
        // A locked row keeps its place, so the update finds it again.
        let write = format!(
            "UPDATE ONLY {table} SET {name} = fresh.sealed \
             FROM unnest($1::text[]::tid[], $2::bytea[]) AS fresh (place, sealed) \
             WHERE {table}.ctid = fresh.place"
        );
        let mut first = 0;
        while first < blocks {
            let end = first + BLOCKS;
            let found: Vec<String> = sqlx::query_scalar(AssertSqlSafe(find.as_str()))
                .bind(header)
                .bind(format!("({first},0)"))
                .bind(format!("({end},0)"))
                .fetch_all(pool)
                .await
                .map_err(internal(KEY))?;
            for batch in found.chunks(BATCH) {
                reseal_batch(pool, sealer, column.field, (&read, &write), batch, report).await?;
            }
            first = end;
        }
    }
    let remaining: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE {stale}"
    )))
    .bind(header)
    .fetch_one(pool)
    .await
    .map_err(internal(KEY))?;
    report.remaining += count(remaining);
    Ok(())
}

/// A row's place (`ctid`), the text of its key, its account, and its sealed value.
type StoredRow = (String, Option<String>, Option<Uuid>, Vec<u8>);

/// Reads, seals, and writes the rows at `batch` in one transaction that holds their locks.
async fn reseal_batch(
    pool: &PgPool,
    sealer: &Sealer,
    field: SealedField,
    (read, write): (&str, &str),
    batch: &[String],
    report: &mut Resealed,
) -> AuthResult<()> {
    let mut tx = pool.begin().await.map_err(internal(KEY))?;
    let rows: Vec<StoredRow> = sqlx::query_as(AssertSqlSafe(read))
        .bind(sealer.header())
        .bind(batch)
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(KEY))?;
    let mut places = Vec::with_capacity(rows.len());
    let mut sealed = Vec::with_capacity(rows.len());
    for (ctid, row, account, stored) in rows {
        let Some(row) = row else {
            tracing::error!(
                table = field.table(),
                field = field.name(),
                "rsauth.reseal.row-missing"
            );
            report.unreadable += 1;
            continue;
        };
        let place = field.at(account.map(UserId::from), row);
        // The sealer logs what does not open.
        match sealer.open(&place, &stored) {
            Ok(value) => {
                places.push(ctid);
                sealed.push(sealer.seal(&place, &value));
            }
            Err(_) => report.unreadable += 1,
        }
    }
    let written = sqlx::query(AssertSqlSafe(write))
        .bind(places)
        .bind(sealed)
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
    tx.commit().await.map_err(internal(KEY))?;
    report.resealed += written.rows_affected();
    Ok(())
}
