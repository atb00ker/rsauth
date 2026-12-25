//! `Names`: display names sealed at rest (`auth.users.display_name`, ADR-020) with the
//! [`Sealer`].

use std::sync::Arc;

use crate::config::EncryptionConfig;
use crate::error::AuthResult;
use crate::ports::MfaCrypto;
use crate::sealer::{Place, SealedField, Sealer};
use crate::values::{DisplayName, UserId};

/// Seals and opens display names for storage, under keys derived from [`EncryptionConfig`].
#[derive(Clone, Debug)]
pub struct Names {
    sealer: Sealer,
}

impl Names {
    /// The column of display names. The row and the account are the account's id.
    pub const FIELD: SealedField = SealedField::new("display-names", "auth.users", "display_name");

    pub fn new(crypto: Arc<dyn MfaCrypto>, config: &EncryptionConfig) -> Self {
        Self::from(Sealer::own(crypto, config))
    }

    pub(crate) fn from(sealer: Sealer) -> Self {
        Self { sealer }
    }

    /// Seals `name` of `user` under the current key.
    pub fn seal(&self, user: UserId, name: &DisplayName) -> Vec<u8> {
        self.sealer.seal(&place(user), name.as_str().as_bytes())
    }

    /// Opens what [`Names::seal`] stored for `user`. Fails like [`Sealer::open`].
    pub fn open(&self, user: UserId, stored: &[u8]) -> AuthResult<DisplayName> {
        self.sealer
            .open_text(&place(user), stored)
            .map(DisplayName::stored)
    }

    /// The sealer under the names, for storage that encrypts them again.
    pub fn sealer(&self) -> &Sealer {
        &self.sealer
    }
}

fn place(user: UserId) -> Place {
    Names::FIELD.at(user, user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeTokens;

    #[test]
    fn a_name_opens_for_its_account_only() {
        let config =
            EncryptionConfig::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE").expect("valid");
        let crypto = Arc::new(FakeTokens::default());
        let names = Names::new(crypto.clone(), &config);
        let user = UserId::generate();
        let jane = DisplayName::new("Jane Doe").expect("valid");
        let stored = names.seal(user, &jane);
        assert_eq!(names.open(user, &stored).expect("opens"), jane);
        assert!(names.open(UserId::generate(), &stored).is_err());

        let application = Sealer::new(crypto, &config, "my-app");
        assert!(application.open(&place(user), &stored).is_err());
        assert_eq!(
            application.names().open(user, &stored).expect("opens"),
            jane
        );
    }
}
