//! `/auth/vault*`: the encryption vault that every account has (ADR-007, ADR-029), for signed-in
//! callers whose account is approved.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    ChangeVaultRequest, CreateVaultRequest, DetailsResponse, ErrorResponse, ItemsResponse,
    OpenVaultRequest, OpenVaultResponse, RestoreServerKeyRequest, RotateVaultRequest,
    StartOverRequest, VaultKdf, VaultNextResponse, VaultResponse, VaultRetiredKeyResponse,
    VaultRetiredQuery, VaultServerResponse, VaultSlotKind, VaultSlotRequest, VaultSlotResponse,
};
use rsauth_core::{
    AuthError, KdfInput, KeySlot, NewVault, OwnSlotInput, RekeyedSlot, RetiredKey, Rotation,
    SlotInput, SlotKind, Vault, VaultChange,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, IdPath, JsonBody, QueryParams};
use crate::routes::sharing::sharing_input;
use crate::state::AuthState;

fn kind_name(kind: VaultSlotKind) -> &'static str {
    match kind {
        VaultSlotKind::Passphrase => SlotKind::Passphrase.as_str(),
        VaultSlotKind::RecoveryKey => SlotKind::RecoveryKey.as_str(),
        VaultSlotKind::SecurityKey => SlotKind::SecurityKey.as_str(),
        VaultSlotKind::Password => SlotKind::Password.as_str(),
        VaultSlotKind::Server => SlotKind::Server.as_str(),
        // A kind the contract adds before the core knows it: the service refuses it as invalid.
        _ => "unknown",
    }
}

/// The contract's kind; a kind the contract does not know yet is a server error rather than a
/// wrong kind, which would break every client's seal check.
fn to_kind(kind: SlotKind) -> Result<VaultSlotKind, AuthError> {
    match kind {
        SlotKind::Passphrase => Ok(VaultSlotKind::Passphrase),
        SlotKind::RecoveryKey => Ok(VaultSlotKind::RecoveryKey),
        SlotKind::SecurityKey => Ok(VaultSlotKind::SecurityKey),
        SlotKind::Password => Ok(VaultSlotKind::Password),
        SlotKind::Server => Ok(VaultSlotKind::Server),
        other => Err(AuthError::internal(
            "rsauth.vault.kind-unknown",
            format!("no contract kind for {other}"),
        )),
    }
}

fn to_input(slot: VaultSlotRequest) -> SlotInput {
    let mut input = SlotInput::new(
        slot.id,
        kind_name(slot.kind),
        slot.scheme,
        slot.label,
        slot.wrap,
    );
    if let Some(kdf) = slot.kdf {
        input = input.kdf(KdfInput::new(kdf.alg, kdf.m, kdf.t, kdf.p, kdf.salt));
    }
    // A slot with only one of the two keeps it, so the service names the missing one.
    input.prf_salt = slot.prf_salt;
    input.credential_id = slot.credential_id;
    input.rp_id = slot.rp_id;
    input.salt = slot.salt;
    input
}

fn to_slot(slot: &KeySlot) -> Result<VaultSlotResponse, AuthError> {
    Ok(VaultSlotResponse {
        id: slot.id.to_string(),
        kind: to_kind(slot.kind)?,
        scheme: slot.scheme.as_str().to_owned(),
        label: slot.label.as_str().to_owned(),
        wrap: slot.wrap.as_ref().map(|wrap| wrap.as_str().to_owned()),
        kdf: slot.kdf.as_ref().map(|kdf| VaultKdf {
            alg: kdf.alg.clone(),
            m: kdf.memory,
            t: kdf.passes,
            p: kdf.lanes,
            salt: kdf.salt.as_str().to_owned(),
        }),
        prf_salt: slot.prf_salt.as_ref().map(|salt| salt.as_str().to_owned()),
        credential_id: slot.credential_id.as_ref().map(|id| id.as_str().to_owned()),
        rp_id: slot.rp_id.as_ref().map(|id| id.as_str().to_owned()),
        salt: slot.salt.as_ref().map(|salt| salt.as_str().to_owned()),
        stale: slot.stale,
        last_used_at: slot.last_used_at,
        created_at: slot.created_at,
        updated_at: slot.updated_at,
    })
}

fn to_vault(vault: &Vault) -> Result<DetailsResponse<VaultResponse>, AuthError> {
    Ok(DetailsResponse {
        data: VaultResponse {
            scheme: vault.scheme.as_str().to_owned(),
            kid: vault.kid.as_str().to_owned(),
            epoch: vault.epoch,
            verifier: vault.verifier.as_str().to_owned(),
            seal: vault.seal.as_str().to_owned(),
            slots: vault.slots.iter().map(to_slot).collect::<Result<_, _>>()?,
            created_at: vault.created_at,
            updated_at: vault.updated_at,
        },
    })
}

/// The caller's vault: header and slots, all opaque to the server. A password slot carries
/// `stale` when it no longer opens with the account's password (ADR-016).
#[utoipa::path(
    get,
    path = "/auth/vault",
    operation_id = "rsauth_vault_get",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The vault", body = DetailsResponse<VaultResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "The caller has no vault (`VAULT_MISSING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn get(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<VaultResponse>>, HttpError> {
    let vault = state.vault().get(&user).await?;
    Ok(Json(to_vault(&vault)?))
}

/// The epoch a new vault of the caller starts at, so epochs never go back for the life of the
/// account, also after the person started over.
#[utoipa::path(
    get,
    path = "/auth/vault/next",
    operation_id = "rsauth_vault_next",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The start epoch of a new vault", body = DetailsResponse<VaultNextResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn next(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<VaultNextResponse>>, HttpError> {
    let epoch = state.vault().next(&user).await?;
    Ok(Json(DetailsResponse {
        data: VaultNextResponse { epoch },
    }))
}

fn to_retired(retired: RetiredKey) -> VaultRetiredKeyResponse {
    let next = retired.next.as_ref();
    VaultRetiredKeyResponse {
        kid: retired.kid.as_str().to_owned(),
        epoch: retired.epoch,
        next_kid: next.map(|next| next.kid.as_str().to_owned()),
        seal: next.map(|next| next.seal.as_str().to_owned()),
        wrap: next.map(|next| next.wrap.as_str().to_owned()),
        retired_at: retired.retired_at,
    }
}

/// The data keys the caller's vaults no longer use, oldest first (ADR-023). A client whose key is
/// not the vault's checks here that a holder of that key retired it.
#[utoipa::path(
    get,
    path = "/auth/vault/retired",
    operation_id = "rsauth_vault_retired",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(VaultRetiredQuery),
    responses(
        (status = 200, description = "Up to 100 retired keys by epoch, also after the person started over", body = ItemsResponse<VaultRetiredKeyResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn retired(
    State(state): State<AuthState>,
    user: AuthUser,
    QueryParams(query): QueryParams<VaultRetiredQuery>,
) -> Result<Json<ItemsResponse<VaultRetiredKeyResponse>>, HttpError> {
    let retired = state.vault().retired(&user, query.after).await?;
    let items = retired.into_iter().map(to_retired).collect();
    Ok(Json(ItemsResponse { items }))
}

/// Creates the caller's vault with their sharing key. The first one needs only the sign-in, a
/// later one (after starting over) a recent sign-in.
#[utoipa::path(
    post,
    path = "/auth/vault",
    operation_id = "rsauth_vault_create",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = CreateVaultRequest,
    responses(
        (status = 201, description = "Vault created at its start epoch", body = DetailsResponse<VaultResponse>),
        (status = 400, description = "A bad value or slot set, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing token (`UNAUTHORIZED`), or the sign-in is too old (`REAUTH_REQUIRED`)", body = ErrorResponse),
        (status = 409, description = "The caller already has a vault (`VAULT_EXISTS`), or the epoch is not above the last vault's (`VAULT_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn create(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<CreateVaultRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<VaultResponse>>), HttpError> {
    let input = NewVault::new(
        body.scheme,
        body.kid,
        body.verifier,
        body.seal,
        body.slots.into_iter().map(to_input).collect(),
        sharing_input(body.sharing),
    )
    .epoch(body.epoch);
    let input = match body.server_key {
        Some(sealed) => input.server_key(sealed),
        None => input,
    };
    let vault = state.vault().create(&user, input).await?;
    Ok((StatusCode::CREATED, Json(to_vault(&vault)?)))
}

/// Adds, replaces, and removes slots in one atomic step, proven with the data key.
#[utoipa::path(
    patch,
    path = "/auth/vault",
    operation_id = "rsauth_vault_change",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = ChangeVaultRequest,
    responses(
        (status = 200, description = "The changed vault", body = DetailsResponse<VaultResponse>),
        (status = 400, description = "A bad value, an empty change, a slot set over its limits, or a password slot that would be alone or that password sign-in cannot back (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The proof does not match (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`) or no such slot (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 409, description = "The vault changed since it was read (`VAULT_CONFLICT`)", body = ErrorResponse),
        (status = 422, description = "No slot would remain (`LAST_SLOT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn change(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<ChangeVaultRequest>,
) -> Result<Json<DetailsResponse<VaultResponse>>, HttpError> {
    let mut change = VaultChange::new(body.epoch, body.proof, body.seal);
    change.add = body.add.into_iter().map(to_input).collect();
    change.replace = body.replace.into_iter().map(to_input).collect();
    change.remove = body.remove;
    change.server_key = body.server_key;
    let vault = state.vault().change(&user, change).await?;
    Ok(Json(to_vault(&vault)?))
}

/// Replaces the data key with a new key id and slot set, proven with the old key.
#[utoipa::path(
    post,
    path = "/auth/vault/rotate",
    operation_id = "rsauth_vault_rotate",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = RotateVaultRequest,
    responses(
        (status = 200, description = "The vault under the new key", body = DetailsResponse<VaultResponse>),
        (status = 400, description = "A bad value or slot set, a key id used before, a server slot added by a new key, or the old sharing key on an account that the server can no longer open (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or the server can open the account and the sign-in is too old (`REAUTH_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "The proof does not match (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "The vault (`VAULT_CONFLICT`) or sharing data (`SHARING_CONFLICT`) changed since it was read", body = ErrorResponse),
        (status = 413, description = "The body exceeds 15 MiB (`PAYLOAD_TOO_LARGE`)", body = ErrorResponse),
    )
)]
pub(crate) async fn rotate(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<RotateVaultRequest>,
) -> Result<Json<DetailsResponse<VaultResponse>>, HttpError> {
    let mut vault = NewVault::new(
        body.scheme,
        body.kid,
        body.verifier,
        body.seal,
        body.slots.into_iter().map(to_input).collect(),
        sharing_input(body.sharing),
    );
    vault.server_key = body.server_key;
    let rotation = Rotation::new(
        body.epoch,
        body.proof,
        vault,
        body.retired_seal,
        body.retired_wrap,
        body.own
            .into_iter()
            .map(|slot| RekeyedSlot {
                group: slot.id,
                slot: OwnSlotInput {
                    kid: slot.kid,
                    sealed: slot.sealed,
                    parent: slot.parent,
                },
            })
            .collect(),
    );
    let vault = state.vault().rotate(&user, rotation).await?;
    Ok(Json(to_vault(&vault)?))
}

/// What a device seals the data key to when it gives the server a copy (ADR-029).
#[utoipa::path(
    get,
    path = "/auth/vault/server",
    operation_id = "rsauth_vault_server_key",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The server's public key", body = DetailsResponse<VaultServerResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn server_key(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<VaultServerResponse>>, HttpError> {
    user.require_sign_in()?;
    Ok(Json(DetailsResponse {
        data: VaultServerResponse {
            public_key: state.vault().server_key().to_owned(),
        },
    }))
}

/// Gives the server its copy of the data key again when the server slot is `stale`, proven with
/// the data key. The header stays as it is, so no other device notices.
#[utoipa::path(
    put,
    path = "/auth/vault/server",
    operation_id = "rsauth_vault_restore_server_key",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = RestoreServerKeyRequest,
    responses(
        (status = 204, description = "The server can open the account again"),
        (status = 400, description = "Not the vault's key, or not sealed to the server's current key (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The proof does not match (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "Only the person's devices can open the account (`VAULT_CLOSED`), or the vault changed (`VAULT_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn restore(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<RestoreServerKeyRequest>,
) -> Result<StatusCode, HttpError> {
    state
        .vault()
        .restore(&user, &body.proof, &body.server_key)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Gives a device of the person the data key, sealed to a key the device made for this request.
/// Only a full sign-in: no personal access token, no pending account, nobody who still owes a
/// second factor.
#[utoipa::path(
    post,
    path = "/auth/vault/open",
    operation_id = "rsauth_vault_open",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OpenVaultRequest,
    responses(
        (status = 200, description = "The data key, sealed to the device", body = DetailsResponse<OpenVaultResponse>),
        (status = 400, description = "Not an X-Wing public key (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token, or a personal access token (`UNAUTHORIZED`), or a second factor is owed (`STEP_UP_REQUIRED`, `MFA_ENROLLMENT_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "A pending account (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "Only the person's devices can open the account (`VAULT_CLOSED`), or the server lost its copy (`SERVER_KEY_LOST`)", body = ErrorResponse),
    )
)]
pub(crate) async fn open(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<OpenVaultRequest>,
) -> Result<Json<DetailsResponse<OpenVaultResponse>>, HttpError> {
    let (kid, sealed) = state.vault().open(&user, &body.device_key).await?;
    Ok(Json(DetailsResponse {
        data: OpenVaultResponse {
            kid: kid.as_str().to_owned(),
            sealed,
        },
    }))
}

/// Deletes the vault that the person confirmed, with their sharing key and their place in every
/// group, for somebody who has no way left to unlock it. Needs a recent sign-in.
#[utoipa::path(
    post,
    path = "/auth/vault/start-over",
    operation_id = "rsauth_vault_start_over",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = StartOverRequest,
    responses(
        (status = 204, description = "Everything under the old key is gone; the next vault starts above its epoch"),
        (status = 400, description = "A malformed key id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing token (`UNAUTHORIZED`), the sign-in is too old (`REAUTH_REQUIRED`), or a step-up is due (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "The account waits for approval (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "The vault has another key by now (`VAULT_CONFLICT`), or the application's records refuse it (`VAULT_IN_USE`)", body = ErrorResponse),
    )
)]
pub(crate) async fn start_over(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<StartOverRequest>,
) -> Result<StatusCode, HttpError> {
    state.vault().start_over(&user, &body.kid).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Records that the caller unlocked with a slot (its `lastUsedAt`).
#[utoipa::path(
    post,
    path = "/auth/vault/slots/{id}/used",
    operation_id = "rsauth_vault_slot_used",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "Slot id")),
    responses(
        (status = 204, description = "Recorded"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such slot of the caller (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn used(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state
        .vault()
        .used(&user, &id.hyphenated().to_string())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
