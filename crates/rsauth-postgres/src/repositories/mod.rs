//! sqlx implementations of `UserRepository`, `SessionRepository`, `AccessTokenRepository`,
//! `IdentityRepository`,
//! `EmailRepository`, `VaultRepository`, `MfaRepository`, `PasskeyRepository`, and
//! `OpaqueRepository`.
//!
//! Queries are checked at runtime (`sqlx::query_as`), so builds never need a database. Driver
//! errors become `AuthError::internal("rsauth.<table>.<operation>.failed", error)`; a duplicate
//! username becomes `AuthError::UsernameTaken`.

mod access_tokens;
mod devices;
mod emails;
mod groups;
mod identities;
mod mfa;
mod opaque;
mod passkeys;
mod replays;
mod rows;
mod sessions;
pub(crate) mod shared;
mod sharing;
mod signups;
mod users;
mod vaults;

pub use crate::repositories::access_tokens::SqlxAccessTokenRepository;
pub use crate::repositories::emails::SqlxEmailRepository;
pub use crate::repositories::groups::{
    accept, change_groups, decline_all, leave, lock, memberships, rejoin, remove,
};
pub use crate::repositories::identities::SqlxIdentityRepository;
pub use crate::repositories::mfa::SqlxMfaRepository;
pub use crate::repositories::opaque::SqlxOpaqueRepository;
pub use crate::repositories::passkeys::SqlxPasskeyRepository;
pub use crate::repositories::replays::SqlxReplayRepository;
pub use crate::repositories::sessions::SqlxSessionRepository;
pub use crate::repositories::sharing::SqlxSharingRepository;
pub use crate::repositories::signups::SqlxSignupRepository;
pub use crate::repositories::users::SqlxUserRepository;
pub use crate::repositories::vaults::{SqlxVaultRepository, check_vault_job};
