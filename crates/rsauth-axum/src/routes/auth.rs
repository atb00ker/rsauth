//! `/auth/*` routes every sign-in method shares: setup status and the caller's own account.

use axum::extract::State;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, OidcProviderResponse, SetupStatusResponse, Signups,
    UpdateProfileRequest, UserResponse,
};
use rsauth_core::{DisplayName, OidcProvider};

use crate::error::HttpError;
use crate::extract::{AuthUser, JsonBody};
use crate::routes::convert::{Details, details};
use crate::routes::convert::{to_methods, to_summary, to_user};
use crate::state::AuthState;

/// Whether the first account still has to be created, and whether sign-ups are open.
#[utoipa::path(
    get,
    path = "/auth/setup",
    operation_id = "rsauth_setup_status",
    tag = "rsauth.auth",
    responses(
        (status = 200, description = "Setup status", body = DetailsResponse<SetupStatusResponse>),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
) -> Result<Details<SetupStatusResponse>, HttpError> {
    let status = state.auth().setup_status().await?;
    Ok(details(SetupStatusResponse {
        needs_setup: status.needs_setup,
        registration: Signups::from(status.registration),
        methods: to_methods(&status.methods),
        oidc: status.oidc.map(to_provider),
        google: status.google.map(to_provider),
        apple: status.apple.map(to_provider),
        okta: status.okta.map(to_provider),
        auth0: status.auth0.map(to_provider),
        password_recovery: status.password_recovery,
        email_captcha: status.email_captcha,
        password_min_length: status.password_min_length,
        administrator_password_enrollment: status.administrator_password_enrollment,
        administrator_mfa_reset: status.administrator_mfa_reset,
        end_to_end_by_default: status.end_to_end_by_default,
        access_token_choice: status.access_token_choice,
    }))
}

fn to_provider(provider: OidcProvider) -> OidcProviderResponse {
    OidcProviderResponse {
        name: provider.name,
        issuer: provider.issuer,
        client_id: provider.client_id,
    }
}

/// The caller's account, with its two-factor state (`mfa`) while two-factor authentication is
/// on.
#[utoipa::path(
    get,
    path = "/auth/me",
    operation_id = "rsauth_get_me",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The caller's account", body = DetailsResponse<UserResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn me(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Details<UserResponse>, HttpError> {
    let account = state.auth().me(&user).await?;
    let mut response = to_user(&account);
    if let Some(mfa) = state.auth().mfa() {
        response.mfa = Some(to_summary(&mfa.summary(&account, user.method).await?));
    }
    Ok(details(response))
}

/// Changes the caller's display name.
#[utoipa::path(
    patch,
    path = "/auth/me",
    operation_id = "rsauth_update_me",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "The updated account", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Invalid display name (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn update_me(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<UpdateProfileRequest>,
) -> Result<Details<UserResponse>, HttpError> {
    let display_name = DisplayName::new(&body.display_name)?;
    let account = state.auth().update_profile(&user, display_name).await?;
    Ok(details(to_user(&account)))
}
