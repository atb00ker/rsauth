//! `/auth/sharing*`: sharing between encrypted accounts (ADR-024), for signed-in callers whose
//! account is approved.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    DeleteSharingGroupRequest, DetailsResponse, ErrorResponse, ListResponse, SaveSharingRequest,
    SharingChanged, SharingChangesRequest, SharingGroup, SharingGroupQuery, SharingGroupRequest,
    SharingGroupsQuery, SharingHeader, SharingMember, SharingOwnSlot, SharingPage, SharingPastKey,
    SharingPeopleRequest, SharingPerson, SharingPublicKey, SharingResponse,
};
use rsauth_core::{
    ChangesInput, GroupChangeInput, GroupId, GroupInput, GroupItem, PublicKey, SharingInput,
    SharingKey, Since, UserId,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, IdPath, JsonBody, QueryParams};
use crate::state::AuthState;

type Group = Json<DetailsResponse<SharingGroup>>;

fn to_public(key: PublicKey) -> SharingPublicKey {
    SharingPublicKey {
        scheme: key.scheme,
        encryption: key.encryption.as_str().to_owned(),
        signing: key.signing.as_str().to_owned(),
    }
}

fn to_sharing(key: SharingKey) -> Json<DetailsResponse<SharingResponse>> {
    Json(DetailsResponse {
        data: SharingResponse {
            revision: key.revision,
            kid: key.kid.as_str().to_owned(),
            public_key: to_public(key.public_key),
            sealed: key.sealed.as_str().to_owned(),
            trust: key.trust.as_str().to_owned(),
        },
    })
}

fn to_input(body: SharingGroupRequest) -> GroupInput {
    let grants = body.grants.into_iter();
    let grants = grants.map(|grant| (grant.account, grant.sealed)).collect();
    let input = GroupInput::new(body.header, body.signature, body.proof, grants);
    match body.wrap {
        Some(wrap) => input.wrap(wrap),
        None => input,
    }
}

fn batch_input(body: SharingChangesRequest) -> ChangesInput {
    let groups = body
        .groups
        .into_iter()
        .map(|group| {
            let mut input = GroupChangeInput::new(group.id, group.new);
            input.own = group.own.map(|own| (own.kid, own.sealed, own.parent));
            input.headers = group
                .headers
                .into_iter()
                .map(|header| (header.header, header.signature))
                .collect();
            input.grants = group
                .grants
                .into_iter()
                .map(|grant| (grant.account, grant.sealed))
                .collect();
            input.slot = group.slot;
            input.past = group.past.map(|past| (past.kid, past.wrap));
            input
        })
        .collect();
    let mut input = ChangesInput::new(body.proof, groups, body.delete);
    input.trust = body.trust.map(|trust| (trust.revision, trust.sealed));
    input
}

pub(crate) fn sharing_input(body: SaveSharingRequest) -> SharingInput {
    let key = body.public_key;
    SharingInput::new(
        body.revision,
        body.proof,
        body.kid,
        (key.scheme, key.encryption, key.signing),
        body.sealed,
        body.trust,
    )
}

fn to_group(view: GroupItem) -> SharingGroup {
    let headers = view.headers.into_iter().map(|header| SharingHeader {
        header: header.header,
        signature: header.signature.as_str().to_owned(),
    });
    let past = view.past.into_iter().map(|past| SharingPastKey {
        kid: past.kid.as_str().to_owned(),
        next_kid: past.next_kid.as_str().to_owned(),
        wrap: past.wrap.as_str().to_owned(),
    });
    SharingGroup {
        id: view.id.to_string(),
        own: view.own.map(|own| SharingOwnSlot {
            kid: own.kid.to_string(),
            sealed: own.sealed.to_string(),
            parent: own.parent.map(|id| id.to_string()),
        }),
        headers: headers.collect(),
        grant: view.grant.map(|grant| grant.to_string()),
        slot: view.slot.map(|slot| slot.to_string()),
        past: past.collect(),
        accepted: view.accepted,
        members: view
            .members
            .into_iter()
            .map(|member| SharingMember {
                account: member.account.to_string(),
                accepted: member.accepted,
                open: member.open,
                signing: member.signing.to_string(),
            })
            .collect(),
    }
}

/// The caller's own sharing key, sealed.
#[utoipa::path(
    get,
    path = "/auth/sharing",
    operation_id = "rsauth_sharing_get",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The sharing key", body = DetailsResponse<SharingResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "The caller has no sharing key (`SHARING_MISSING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn get(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<SharingResponse>>, HttpError> {
    Ok(to_sharing(state.sharing().get(&user).await?))
}

/// Stores the caller's sharing key, or its next revision, proven with the vault's data key.
#[utoipa::path(
    put,
    path = "/auth/sharing",
    operation_id = "rsauth_sharing_save",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = SaveSharingRequest,
    responses(
        (status = 200, description = "Stored", body = DetailsResponse<SharingResponse>),
        (status = 400, description = "Invalid value (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong proof (`PROOF_INVALID`), or a new public key needs a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 404, description = "The caller has no vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "Another device saved in between (`SHARING_CONFLICT`), or replaced the data key (`VAULT_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn save(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<SaveSharingRequest>,
) -> Result<Json<DetailsResponse<SharingResponse>>, HttpError> {
    let input = sharing_input(body);
    Ok(to_sharing(state.sharing().save(&user, input).await?))
}

/// Another account's public sharing key, by account id. Clients pin it, and ask the user when it
/// changes.
#[utoipa::path(
    get,
    path = "/auth/sharing/people/{id}",
    operation_id = "rsauth_sharing_person",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The account's id")),
    responses(
        (status = 200, description = "The public key", body = DetailsResponse<SharingPublicKey>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No active account with a sharing key (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn person(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<Json<DetailsResponse<SharingPublicKey>>, HttpError> {
    let key = state.sharing().person(&user, UserId::from(id)).await?;
    Ok(Json(DetailsResponse {
        data: to_public(key),
    }))
}

/// Public sharing keys of up to 100 accounts, named by canonical lowercase, non-nil UUIDs.
/// Accounts without an active key are omitted.
#[utoipa::path(
    post,
    path = "/auth/sharing/people",
    operation_id = "rsauth_sharing_people",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = SharingPeopleRequest,
    responses(
        (status = 200, description = "Public keys, sorted by account with duplicates removed", body = ListResponse<SharingPerson>),
        (status = 400, description = "Invalid accounts or request body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The account is pending (`ACCOUNT_PENDING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn people(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<SharingPeopleRequest>,
) -> Result<Json<ListResponse<SharingPerson>>, HttpError> {
    let people = state.sharing().people(&user, &body.accounts).await?;
    let total = people.len() as u64;
    let items = people
        .into_iter()
        .map(|(account, key)| SharingPerson {
            account: account.to_string(),
            public_key: to_public(key),
        })
        .collect();
    Ok(Json(ListResponse { items, total }))
}

/// Groups that changed for the caller and groups they lost, in one page.
#[utoipa::path(
    get,
    path = "/auth/sharing/groups",
    operation_id = "rsauth_sharing_groups",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(SharingGroupsQuery),
    responses(
        (status = 200, description = "The page of group changes", body = DetailsResponse<SharingPage>),
        (status = 400, description = "Invalid position (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "The caller has no vault (`VAULT_MISSING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn groups(
    State(state): State<AuthState>,
    user: AuthUser,
    QueryParams(query): QueryParams<SharingGroupsQuery>,
) -> Result<Json<DetailsResponse<SharingPage>>, HttpError> {
    let since = Since {
        since: query.since.unwrap_or_default(),
        after: query.after,
        seen: query.seen,
    };
    let page = state.sharing().page(&user, since).await?;
    Ok(Json(DetailsResponse {
        data: SharingPage {
            history: page.history.to_string(),
            kid: page.kid.to_string(),
            position: page.position,
            revision: page.revision,
            more: page.more,
            groups: page.groups.into_iter().map(to_group).collect(),
            gone: page.gone.into_iter().map(|id| id.to_string()).collect(),
        },
    }))
}

/// Creates a group that the caller manages, and invites the other members.
#[utoipa::path(
    post,
    path = "/auth/sharing/groups",
    operation_id = "rsauth_sharing_group_create",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = SharingGroupRequest,
    responses(
        (status = 201, description = "Created", body = DetailsResponse<SharingGroup>),
        (status = 400, description = "Invalid value (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong proof (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 409, description = "The id is taken (`SHARING_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn create(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<SharingGroupRequest>,
) -> Result<(StatusCode, Group), HttpError> {
    let view = state.sharing().create(&user, to_input(body)).await?;
    Ok((
        StatusCode::CREATED,
        Json(DetailsResponse {
            data: to_group(view),
        }),
    ))
}

/// A group the caller is in or invited to: its headers, the caller's grant, and the earlier keys.
#[utoipa::path(
    get,
    path = "/auth/sharing/groups/{id}",
    operation_id = "rsauth_sharing_group_get",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The group's id"), SharingGroupQuery),
    responses(
        (status = 200, description = "The group", body = DetailsResponse<SharingGroup>),
        (status = 400, description = "Invalid epoch (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such group, or the caller is not in it (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn group(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
    QueryParams(query): QueryParams<SharingGroupQuery>,
) -> Result<Group, HttpError> {
    let sharing = state.sharing();
    let view = sharing.group(&user, GroupId::from(id), query.from).await?;
    Ok(Json(DetailsResponse {
        data: to_group(view),
    }))
}

/// Saves a batch of group changes and an optional trust update in one transaction.
#[utoipa::path(
    post,
    path = "/auth/sharing/changes",
    operation_id = "rsauth_sharing_changes",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = SharingChangesRequest,
    responses(
        (status = 200, description = "The committed history, position and any new trust revision", body = DetailsResponse<SharingChanged>),
        (status = 400, description = "Invalid value (`VALIDATION_ERROR`) or a former member has not asked to rejoin (`LEFT_GROUP`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The caller lacks permission (`FORBIDDEN`), or the proof is wrong (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No such group visible to the caller (`ENTITY_NOT_FOUND`), or the vault is missing (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "The request conflicts with stored state (`SHARING_CONFLICT`)", body = ErrorResponse),
        (status = 413, description = "The body exceeds 8 MiB (`PAYLOAD_TOO_LARGE`)", body = ErrorResponse),
    )
)]
pub(crate) async fn changes(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<SharingChangesRequest>,
) -> Result<Json<DetailsResponse<SharingChanged>>, HttpError> {
    let changed = state
        .sharing()
        .change_groups(&user, &batch_input(body))
        .await?;
    Ok(Json(DetailsResponse {
        data: SharingChanged {
            history: changed.history.to_string(),
            position: changed.position,
            revision: changed.revision,
        },
    }))
}

/// Replaces the members or the key of a group, as one of its managers. A member who is gone
/// requires a new key.
#[utoipa::path(
    put,
    path = "/auth/sharing/groups/{id}",
    operation_id = "rsauth_sharing_group_change",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The group's id")),
    request_body = SharingGroupRequest,
    responses(
        (status = 200, description = "Changed; the headers start at the new one", body = DetailsResponse<SharingGroup>),
        (status = 400, description = "Invalid value (`VALIDATION_ERROR`) or a former member has not asked to rejoin (`LEFT_GROUP`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The caller does not manage the group (`FORBIDDEN`), or the proof is wrong (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No such group, or the caller is not in it (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 409, description = "The group changed in between (`SHARING_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn change(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
    JsonBody(body): JsonBody<SharingGroupRequest>,
) -> Result<Group, HttpError> {
    let sharing = state.sharing();
    let view = sharing
        .change(&user, GroupId::from(id), to_input(body))
        .await?;
    Ok(Json(DetailsResponse {
        data: to_group(view),
    }))
}

/// Deletes a group, as one of its managers. Nobody can open its records afterwards, unless their
/// device kept the key.
#[utoipa::path(
    delete,
    path = "/auth/sharing/groups/{id}",
    operation_id = "rsauth_sharing_group_delete",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The group's id")),
    request_body = DeleteSharingGroupRequest,
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The caller does not manage the group (`FORBIDDEN`), or the proof is wrong (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No such group, or the caller is not in it (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn delete(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
    JsonBody(body): JsonBody<DeleteSharingGroupRequest>,
) -> Result<StatusCode, HttpError> {
    let sharing = state.sharing();
    sharing
        .delete(&user, GroupId::from(id), &body.proof)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Accepts an invitation to a group.
#[utoipa::path(
    post,
    path = "/auth/sharing/groups/{id}/accept",
    operation_id = "rsauth_sharing_group_accept",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The group's id")),
    responses(
        (status = 204, description = "A member now"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such group, or the caller is not invited (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn accept(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.sharing().accept(&user, GroupId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Allows a manager to invite the caller again to a group they left.
#[utoipa::path(
    post,
    path = "/auth/sharing/groups/{id}/rejoin",
    operation_id = "rsauth_sharing_group_rejoin",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The group's id")),
    responses(
        (status = 204, description = "May be invited again"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "The caller did not leave such a group (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn rejoin(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.sharing().rejoin(&user, GroupId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Takes the caller out of a group or declines its invitation. The only accepted manager of a
/// standalone group must appoint another manager before leaving.
#[utoipa::path(
    post,
    path = "/auth/sharing/groups/{id}/leave",
    operation_id = "rsauth_sharing_group_leave",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The group's id")),
    responses(
        (status = 204, description = "Left"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such group, or the caller is not in it (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 422, description = "The caller is the only accepted manager of a standalone group (`LAST_MANAGER`)", body = ErrorResponse),
    )
)]
pub(crate) async fn leave(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.sharing().leave(&user, GroupId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}
