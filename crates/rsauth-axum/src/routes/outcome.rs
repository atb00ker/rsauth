//! The answers of the sign-in routes that issue sessions (password and email sign-in): a
//! session, or the second step the account needs (ADR-008), and the enrollments an
//! administrator or a recovery hands out.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rsauth_contracts::{DetailsResponse, MfaChallengeResponse, MfaStatus, SignInResponse};
#[cfg(feature = "password")]
use rsauth_contracts::{EnrollmentResponse, PasswordSetResponse};
#[cfg(feature = "password")]
use rsauth_core::{AccessLeft, Enrollment, OpaqueSignIn};
use rsauth_core::{AuthError, AuthResult, MfaStep, SessionToken, SignIn};

#[cfg(feature = "password")]
use crate::routes::convert::to_user;
use crate::routes::convert::{to_factors, to_sign_in};

#[cfg(feature = "password")]
/// An enrollment an administrator handed out, with its token (shown once).
pub(crate) fn to_enrollment(enrollment: &Enrollment) -> EnrollmentResponse {
    EnrollmentResponse {
        user: to_user(&enrollment.user),
        enrollment: enrollment.token.expose().to_owned(),
        expires_at: enrollment.expires_at,
        passkeys_ended: enrollment.access.passkeys_ended,
        sign_in_email: address(&enrollment.access),
        content_needs_key: enrollment.access.content_needs_key,
    }
}

#[cfg(feature = "password")]
/// What a new password ended.
pub(crate) fn to_password_set(access: &AccessLeft) -> PasswordSetResponse {
    PasswordSetResponse {
        passkeys_ended: access.passkeys_ended,
        sign_in_email: address(access),
        content_needs_key: access.content_needs_key,
    }
}

#[cfg(feature = "password")]
fn address(access: &AccessLeft) -> Option<String> {
    access
        .sign_in_email
        .as_ref()
        .map(|email| email.as_str().to_owned())
}

fn to_challenge(status: MfaStatus, step: &MfaStep) -> MfaChallengeResponse {
    MfaChallengeResponse {
        status,
        challenge: step.challenge.expose().to_owned(),
        factors: to_factors(&step.factors),
        expires_at: step.expires_at,
        rekey: None,
        device: None,
    }
}

#[cfg(feature = "email")]
/// The answer to a correct first factor: `200` with the session, or `202` with the second step
/// the account needs (ADR-008). Only accounts with two-factor authentication ever see `202`.
pub(crate) fn to_outcome(outcome: SignIn) -> AuthResult<Response> {
    respond(outcome, None, None)
}

#[cfg(feature = "password")]
/// The answer to a proven OPAQUE password: as [`to_outcome`], with the rekey token of a record
/// under the previous server setup (ADR-017) and a new device token in either body.
pub(crate) fn to_password(signed: OpaqueSignIn) -> AuthResult<Response> {
    respond(
        signed.outcome,
        signed.rekey.as_ref(),
        signed.device.as_ref(),
    )
}

fn respond(
    outcome: SignIn,
    rekey: Option<&SessionToken>,
    device: Option<&SessionToken>,
) -> AuthResult<Response> {
    let rekey = rekey.map(|token| token.expose().to_owned());
    let device = device.map(|token| token.expose().to_owned());
    let challenge = |status, step: &MfaStep| {
        let data = MfaChallengeResponse {
            rekey: rekey.clone(),
            device: device.clone(),
            ..to_challenge(status, step)
        };
        (StatusCode::ACCEPTED, Json(DetailsResponse { data })).into_response()
    };
    match outcome {
        SignIn::Session(signed) => {
            let data = SignInResponse {
                rekey: rekey.clone(),
                device: device.clone(),
                ..to_sign_in(&signed)
            };
            Ok(Json(DetailsResponse { data }).into_response())
        }
        SignIn::MfaRequired(step) => Ok(challenge(MfaStatus::MfaRequired, &step)),
        SignIn::EnrollmentRequired(step) => Ok(challenge(MfaStatus::MfaEnrollmentRequired, &step)),
        // `SignIn` is `#[non_exhaustive]`: an outcome this adapter does not map yet.
        _ => Err(AuthError::internal(
            "rsauth.http.sign-in-outcome-unknown",
            "the sign-in answered an outcome this adapter does not know",
        )),
    }
}
