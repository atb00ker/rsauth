//! Identifiers: `UserId`, `SessionId`, `ChallengeId`, `DeviceId`, `PasskeyId`, and `AccessTokenId`, UUID v7
//! generated in Rust.

use std::fmt;

use uuid::Uuid;

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn fresh() -> Uuid {
    Uuid::now_v7()
}

/// Only the server makes ids. The clients built for WebAssembly bring their own randomness, and
/// taking it from the JavaScript runtime here would keep them out of every other host.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn fresh() -> Uuid {
    unreachable!("a client makes no ids")
}

macro_rules! identifier {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(Uuid);

        impl $name {
            /// A new time-ordered (v7) identifier.
            pub fn generate() -> Self {
                Self(fresh())
            }

            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

identifier! {
    /// Identifies an account. Stored as `auth.users.id`, part of the database contract.
    UserId
}

identifier! {
    /// Identifies a session (one signed-in device). Not secret: the bearer token is.
    SessionId
}

identifier! {
    /// Identifies an email challenge (one mailed code and link). Not secret: the code and the
    /// token are.
    ChallengeId
}

identifier! {
    /// Identifies a device that signed in before, for the limit on mails of ADR-006. Not secret:
    /// it counts only inside a device token of the server.
    DeviceId
}

identifier! {
    /// Identifies a registered security key or passkey. Not secret, and not the WebAuthn
    /// credential id (which the authenticator chose).
    PasskeyId
}

identifier! {
    /// Identifies a personal access token. Not secret: the token is.
    AccessTokenId
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_v7_ids() {
        let first = UserId::generate();
        let second = UserId::generate();
        assert_ne!(first, second);
        assert_eq!(first.as_uuid().get_version_num(), 7);
    }

    #[test]
    fn converts_to_and_from_uuid() {
        let uuid = Uuid::now_v7();
        let id = SessionId::from(uuid);
        assert_eq!(Uuid::from(id), uuid);
        assert_eq!(id.to_string(), uuid.to_string());
    }
}
