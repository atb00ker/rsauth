//! A free username for an account that a first sign-in creates.

use crate::entities::User;
use crate::error::{AuthError, AuthResult};
use crate::values::UserId;

/// Numbered username suffixes tried after the derived name (`jane_2` to `jane_5`), before random
/// ones.
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=5;
/// Random username suffixes tried after the numbered ones.
const RANDOM: usize = 2;

/// Runs `create` without a suffix, then with numbered and random ones while the username is
/// taken. When all are, fails as `key` with `message`.
pub(crate) async fn with_free_username<F>(
    mut create: impl FnMut(Option<String>) -> F,
    key: &'static str,
    message: String,
) -> AuthResult<(User, bool)>
where
    F: Future<Output = AuthResult<(User, bool)>>,
{
    let numbered = NUMBERED.map(|number| Some(number.to_string()));
    let random = (0..RANDOM).map(|_| Some(random_suffix()));
    for suffix in std::iter::once(None).chain(numbered).chain(random) {
        match create(suffix).await {
            Err(AuthError::UsernameTaken) => {}
            result => return result,
        }
    }
    Err(AuthError::internal(key, message))
}

/// Eight hex digits from the random part of a fresh UUID v7.
fn random_suffix() -> String {
    let simple = UserId::generate().as_uuid().simple().to_string();
    simple[simple.len() - 8..].to_owned()
}
