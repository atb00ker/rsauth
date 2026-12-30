use axum::extract::{Extension, Path, Query, Request};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use rsauth::contracts::{DetailsResponse, SharingChanged, SharingChangesRequest};
use rsauth::vault::{SharingChanges, to_changes};
use rsauth::{AuthError, AuthUser, GroupId, HttpError, JsonBody, RsAuth, admit, base64url};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

const MAX_BATCH_BODY: usize = 12 * 1024 * 1024;
/// The records in one answer: after a full one, ask again with `after` its last id.
const RECORDS_PAGE: i64 = 500;

#[derive(Deserialize)]
struct RecordsQuery {
    after: Option<String>,
}

#[derive(Clone)]
struct Collections {
    auth: RsAuth,
    pool: PgPool,
}

pub(crate) async fn install(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(include_str!("../sql/collections.sql"))
        .execute(pool)
        .await?;
    Ok(())
}

pub(crate) fn routes<S>(auth: &RsAuth, pool: PgPool) -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    let batch = OpenApiRouter::new()
        .routes(routes!(change))
        .route_layer(auth.guard())
        .route_layer(axum::extract::DefaultBodyLimit::max(MAX_BATCH_BODY));
    OpenApiRouter::new()
        .routes(routes!(records))
        .routes(routes!(store_record))
        .route_layer(auth.guard())
        .merge(batch)
        .layer(Extension(Collections {
            auth: auth.clone(),
            pool,
        }))
}

pub(crate) fn application_routes<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(axum::middleware::from_fn(require_collection_batch))
}

async fn require_collection_batch(request: Request, next: Next) -> Response {
    if request.method() == Method::POST && request.uri().path() == "/api/auth/sharing/changes" {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(request).await
}

#[utoipa::path(
    post,
    path = "/collections/changes",
    security(("bearerAuth" = [])),
    request_body = SharingChangesRequest,
    responses((status = 200, description = "Committed collection and group changes", body = DetailsResponse<SharingChanged>))
)]
async fn change(
    Extension(app): Extension<Collections>,
    user: AuthUser,
    JsonBody(changes): JsonBody<SharingChanges>,
) -> Result<Json<DetailsResponse<SharingChanged>>, HttpError> {
    let edited = changes
        .groups
        .iter()
        .map(|edit| Ok((GroupId::parse(&edit.id, "collection")?, edit.new)))
        .collect::<Result<Vec<_>, AuthError>>()?;
    let deleted = changes
        .delete
        .iter()
        .map(|id| GroupId::parse(id, "collection"))
        .collect::<Result<Vec<_>, AuthError>>()?;

    let mut tx = app.pool.begin().await.map_err(database_error)?;
    let changed = app
        .auth
        .sharing_on(&mut tx)
        .change_groups(user.principal(), &to_changes(changes))
        .await?;
    // The group change holds a row that every group change needs until the commit, so write each
    // kind of change with one statement.
    let (added, updated): (Vec<_>, Vec<_>) = edited.into_iter().partition(|(_, new)| *new);
    let added: Vec<_> = added.into_iter().map(|(id, _)| id.as_uuid()).collect();
    let updated: Vec<_> = updated.into_iter().map(|(id, _)| id.as_uuid()).collect();
    let deleted: Vec<_> = deleted.into_iter().map(|id| id.as_uuid()).collect();
    sqlx::query(
        "INSERT INTO example.collections (id, sharing_position) SELECT unnest($1::uuid[]), $2",
    )
    .bind(&added)
    .bind(changed.position)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    let written =
        sqlx::query("UPDATE example.collections SET sharing_position = $2 WHERE id = ANY($1)")
            .bind(&updated)
            .bind(changed.position)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
    let removed = sqlx::query("DELETE FROM example.collections WHERE id = ANY($1)")
        .bind(&deleted)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    if written.rows_affected() != updated.len() as u64
        || removed.rows_affected() != deleted.len() as u64
    {
        return Err(AuthError::not_found("Collection").into());
    }
    tx.commit().await.map_err(database_error)?;
    Ok(Json(DetailsResponse {
        data: SharingChanged {
            history: changed.history.to_string(),
            position: changed.position,
            revision: changed.revision,
        },
    }))
}

#[derive(Serialize, ToSchema)]
struct Record {
    id: String,
    kid: String,
    sealed: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct RecordEnvelope {
    kid: String,
    sealed: String,
}

#[utoipa::path(
    put,
    path = "/collections/{collection}/records/{record}",
    security(("bearerAuth" = [])),
    params(("collection" = String, Path), ("record" = String, Path)),
    request_body = RecordEnvelope,
    responses((status = 204, description = "Record stored"))
)]
async fn store_record(
    Extension(app): Extension<Collections>,
    user: AuthUser,
    Path((collection, record)): Path<(String, String)>,
    JsonBody(envelope): JsonBody<RecordEnvelope>,
) -> Result<StatusCode, HttpError> {
    user.require_sign_in()?;
    let group = GroupId::parse(&collection, "collection")?;
    if record.is_empty() || record.len() > 128 {
        return Err(AuthError::validation("record", "Use a record ID of 1 to 128 bytes.").into());
    }
    if base64url::decode(&envelope.sealed).is_none_or(|sealed| sealed.is_empty()) {
        return Err(AuthError::validation("sealed", "An encoded record is required.").into());
    }

    let mut tx = app.pool.begin().await.map_err(database_error)?;
    let place = membership(&app, &mut tx, &user, group).await?;
    admit(Some(&place.status()), Some(&envelope.kid)).map_err(|error| {
        HttpError::transport(StatusCode::CONFLICT, &error.to_string(), error.code())
    })?;
    sqlx::query(
        "INSERT INTO example.collection_records (collection_id, id, kid, sealed)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (collection_id, id) DO UPDATE SET kid = EXCLUDED.kid, sealed = EXCLUDED.sealed",
    )
    .bind(group.as_uuid())
    .bind(record)
    .bind(envelope.kid)
    .bind(envelope.sealed)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/collections/{collection}/records",
    security(("bearerAuth" = [])),
    params(("collection" = String, Path), ("after" = Option<String>, Query)),
    responses((status = 200, description = "Up to 500 records of the collection by id", body = DetailsResponse<Vec<Record>>))
)]
async fn records(
    Extension(app): Extension<Collections>,
    user: AuthUser,
    Path(collection): Path<String>,
    Query(query): Query<RecordsQuery>,
) -> Result<Json<DetailsResponse<Vec<Record>>>, HttpError> {
    user.require_sign_in()?;
    let group = GroupId::parse(&collection, "collection")?;
    let mut tx = app.pool.begin().await.map_err(database_error)?;
    membership(&app, &mut tx, &user, group).await?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, kid, sealed FROM example.collection_records \
         WHERE collection_id = $1 AND ($2::text IS NULL OR id > $2) ORDER BY id LIMIT $3",
    )
    .bind(group.as_uuid())
    .bind(query.after)
    .bind(RECORDS_PAGE)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    let data = rows
        .into_iter()
        .map(|(id, kid, sealed)| Record { id, kid, sealed })
        .collect();
    Ok(Json(DetailsResponse { data }))
}

async fn membership(
    app: &Collections,
    conn: &mut PgConnection,
    user: &AuthUser,
    group: GroupId,
) -> Result<rsauth::Membership, HttpError> {
    let groups = [group];
    let mut sharing = app.auth.sharing_on(conn);
    sharing.lock(&groups).await?;
    sharing
        .memberships(user.user_id, &groups)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| AuthError::not_found("Collection").into())
}

fn database_error(error: sqlx::Error) -> HttpError {
    let code = error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code);
    if matches!(code.as_deref(), Some("40001" | "40P01" | "23505")) {
        return AuthError::SharingConflict.into();
    }
    AuthError::internal("example.collections.failed", error).into()
}

#[cfg(test)]
mod tests;
