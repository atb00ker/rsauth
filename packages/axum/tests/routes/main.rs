//! Route tests: the auth router and guard over core's in-memory fakes, driven with
//! `tower::ServiceExt::oneshot`.

mod admin;
mod apple;
mod auth;
mod email;
mod forward;
mod google;
mod limits;
mod merge;
mod methods;
mod mfa;
mod oidc;
mod opaque;
mod passkey;
mod recovery;
mod signup;
mod support;
mod tokens;
mod vault;
mod webauthn;
