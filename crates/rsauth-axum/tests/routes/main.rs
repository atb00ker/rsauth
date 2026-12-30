//! Route tests: the auth router and guard over core's in-memory fakes, driven with
//! `tower::ServiceExt::oneshot`.

mod admin;
mod apple;
mod arrival;
mod auth;
mod auth0;
mod description;
mod email;
mod forward;
mod google;
mod held;
mod limits;
mod merge;
mod methods;
mod mfa;
mod oidc;
mod okta;
mod opaque;
mod passkey;
mod recovery;
mod signup;
mod support;
mod tokens;
mod vault;
mod webauthn;
