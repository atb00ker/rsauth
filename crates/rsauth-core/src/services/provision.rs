//! The account of a first sign-in with an identity provider (Microsoft, OpenID Connect, Google,
//! Apple, Okta, Auth0, or forward auth): created with a username derived from the identity, linked
//! to its provider-scoped key in one step.

use jiff::Timestamp;

use crate::entities::{Identity, NewUser, User};
use crate::error::{AuthError, AuthResult};
use crate::ports::IdentityRepository;
use crate::values::{AuthMethod, Role, UserId};

/// Numbered username suffixes tried after the derived name (`jane_2` to `jane_5`), before random
/// ones.
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=5;
/// Random username suffixes tried after the numbered ones.
const RANDOM: usize = 2;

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
    let numbered = NUMBERED.map(|number| Some(number.to_string()));
    let random = (0..RANDOM).map(|_| Some(random_suffix()));
    for suffix in std::iter::once(None).chain(numbered).chain(random) {
        let username = identity.username(suffix.as_deref());
        let user = NewUser {
            id: UserId::generate(),
            display_name: identity.display_name(&username),
            username,
            role: Role::User,
            created_at: now,
        };
        match identities.link(&identity.key, user, pending).await {
            Ok((user, created)) => {
                if created {
                    tracing::info!(
                        user_id = %user.id,
                        %method,
                        pending,
                        "rsauth.identity.account-created"
                    );
                }
                return Ok(user);
            }
            Err(AuthError::UsernameTaken) => {}
            Err(error) => return Err(error),
        }
    }
    Err(AuthError::internal(
        "rsauth.identity.username-unavailable",
        format!("every username tried for a new {method} account was taken"),
    ))
}

/// Eight hex digits from the random part of a fresh UUID v7.
fn random_suffix() -> String {
    let simple = UserId::generate().as_uuid().simple().to_string();
    simple[simple.len() - 8..].to_owned()
}
