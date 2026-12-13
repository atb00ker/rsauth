//! [`seal_names`]: brings every stored display name under the current key (ADR-020).

use rsauth_core::{AuthResult, Names, UserId, names::HEADER_BYTES};
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories::shared::internal;

/// Names read and sealed per round trip.
const BATCH: i64 = 500;

/// Seals every display name that is not sealed under the current key yet: names in plain text
/// that the migration `add_sealed_names` left behind, and names the previous key
/// (`AUTH_NAME_KEY_PREVIOUS`) sealed. Returns how many it sealed. Each name is written only while
/// it is still the value read, so a concurrent change wins. Fails (and seals nothing more) at a
/// name that neither configured key opens.
///
/// The facade runs it at startup, before any service reads a name. Run it yourself after a
/// rotation if the instances do not restart.
pub async fn seal_names(pool: &PgPool, names: &Names) -> AuthResult<u64> {
    const KEY: &str = "rsauth.users.seal-names.failed";
    let header = names.header().to_vec();
    let length = i32::try_from(HEADER_BYTES).expect("the header is a few bytes");
    let mut after = Uuid::nil();
    let mut sealed = 0;
    loop {
        let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(concat!(
            "SELECT id, display_name FROM auth.users ",
            "WHERE substring(display_name FROM 1 FOR $1) <> $2 AND id > $3 ",
            "ORDER BY id LIMIT $4"
        ))
        .bind(length)
        .bind(&header)
        .bind(after)
        .bind(BATCH)
        .fetch_all(pool)
        .await
        .map_err(internal(KEY))?;
        let Some((last, _)) = rows.last() else {
            break;
        };
        after = *last;
        for (id, stored) in rows {
            let Some(next) = names.reseal(UserId::from(id), &stored)? else {
                continue;
            };
            let done = sqlx::query(
                "UPDATE auth.users SET display_name = $2 WHERE id = $1 AND display_name = $3",
            )
            .bind(id)
            .bind(next)
            .bind(stored)
            .execute(pool)
            .await
            .map_err(internal(KEY))?;
            sealed += done.rows_affected();
        }
    }
    if sealed > 0 {
        tracing::info!(count = sealed, "rsauth.users.names-sealed");
    }
    Ok(sealed)
}
