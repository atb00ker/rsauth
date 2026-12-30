//! The account of a first sign-in with an identity provider (Microsoft, OpenID Connect, Google,
//! Apple, Okta, Auth0, or forward auth): created with a username derived from the identity, linked
//! to its provider-scoped key in one step.

use jiff::Timestamp;

use crate::entities::{Identity, NewUser, User};
use crate::error::AuthResult;
use crate::ports::IdentityRepository;
use crate::services::username::with_free_username;
use crate::values::{AuthMethod, Role, UserId};

/// Creates the account of `identity`'s first sign-in with `method` (role `user`, pending when
/// `pending` is set) and links it, trying the derived username, then numbered and random
/// suffixes while one is taken. When another request linked the identity first, that account is
/// returned instead.
pub(crate) async fn provision(
    identities: &dyn IdentityRepository,
    identity: &Identity,
    method: AuthMethod,
    pending: bool,
    now: Timestamp,
) -> AuthResult<User> {
    let create = |suffix: Option<String>| {
        let username = identity.username(suffix.as_deref());
        let user = NewUser {
            id: UserId::generate(),
            display_name: identity.display_name(&username),
            username,
            role: Role::User,
            created_at: now,
        };
        identities.link(&identity.key, user, pending)
    };
    let (user, created) = with_free_username(
        create,
        "rsauth.identity.username-unavailable",
        format!("every username tried for a new {method} account was taken"),
    )
    .await?;
    if created {
        tracing::info!(user_id = %user.id, %method, pending, "rsauth.identity.account-created");
    }
    Ok(user)
}
