//! `AuthMethod` and `Assurance`: how a session was established.

use std::fmt;
use std::str::FromStr;

use crate::error::AuthError;

/// A sign-in method: how a caller proved who they are. `password` signs in with a username and
/// password and then uses an opaque session token; `microsoft` presents a Microsoft Entra ID
/// access token on every request; `oidc` exchanges an OpenID Connect ID token once for an opaque
/// session token, `google` a Google ID token, `apple` an Apple identity token, `okta` an Okta ID
/// token, and `auth0` an Auth0 ID token; `email` redeems a code or link mailed to a verified
/// address for an opaque session token; `passkey` signs in with a discoverable WebAuthn credential
/// that verifies the user (ADR-015), a session at `aal2` on its own; `forward` exchanges the
/// identity a trusted reverse proxy asserts in a header for an opaque session token (ADR-021). More
/// come later, so match with a wildcard arm.
///
/// `access_token` marks a caller that presented a personal access token (ADR-022). It is no
/// sign-in method either: it appears only in [`crate::Principal::method`], and `AUTH_METHODS`
/// never accepts it.
///
/// `totp`, `recovery_code`, and `webauthn` are second factors (ADR-008, ADR-009), not sign-in methods
/// ([`AuthMethod::is_factor`]): they appear only in a session's `methods`, after the method it
/// signed in with, and `AUTH_METHODS` never accepts them.
///
/// The methods a server accepts are chosen at startup (`AUTH_METHODS`); see
/// [`crate::AuthConfig::methods`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum AuthMethod {
    Password,
    Microsoft,
    Oidc,
    /// A Google ID token exchanged for a session.
    Google,
    /// A Sign in with Apple identity token exchanged for a session.
    Apple,
    /// An Okta ID token exchanged for a session.
    Okta,
    /// An Auth0 ID token exchanged for a session.
    Auth0,
    Email,
    /// A discoverable security key or passkey that verified the user, without a username
    /// (ADR-015). Not a second factor: it signs in on its own, at `aal2`.
    Passkey,
    /// The identity a trusted reverse proxy (forward auth) asserts, exchanged for a session
    /// (ADR-021).
    Forward,
    /// A code from an authenticator app, as the second step of a sign-in or a step-up.
    Totp,
    /// A single-use recovery code, as the second step of a sign-in or a step-up.
    RecoveryCode,
    /// A security key or passkey (WebAuthn), as the second step of a sign-in or a step-up.
    WebAuthn,
    /// A personal access token of a service client (ADR-022), on every request.
    AccessToken,
}

impl AuthMethod {
    /// A method read back from storage, second factors included; `None` for a value that is no
    /// method, which readers treat as a corrupt row.
    pub fn stored(value: &str) -> Option<Self> {
        match value {
            "totp" => Some(Self::Totp),
            "recovery_code" => Some(Self::RecoveryCode),
            "webauthn" => Some(Self::WebAuthn),
            other => other.parse().ok(),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Microsoft => "microsoft",
            Self::Oidc => "oidc",
            Self::Google => "google",
            Self::Apple => "apple",
            Self::Okta => "okta",
            Self::Auth0 => "auth0",
            Self::Email => "email",
            Self::Passkey => "passkey",
            Self::Forward => "forward",
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::WebAuthn => "webauthn",
            Self::AccessToken => "access_token",
        }
    }

    /// Whether this build has the method: each sign-in method is a Cargo feature, and a method
    /// left out of the build cannot be enabled (`AUTH_METHODS`). Second factors are always built.
    pub fn compiled(&self) -> bool {
        match self {
            Self::Password => cfg!(feature = "password"),
            Self::Microsoft => cfg!(feature = "microsoft"),
            Self::Oidc => cfg!(feature = "oidc"),
            Self::Google => cfg!(feature = "google"),
            Self::Apple => cfg!(feature = "apple"),
            Self::Okta => cfg!(feature = "okta"),
            Self::Auth0 => cfg!(feature = "auth0"),
            Self::Email => cfg!(feature = "email"),
            Self::Passkey => cfg!(feature = "passkey"),
            Self::Forward => cfg!(feature = "forward"),
            Self::Totp | Self::RecoveryCode | Self::WebAuthn | Self::AccessToken => true,
        }
    }

    /// Whether this is a second factor rather than a sign-in method.
    pub fn is_factor(&self) -> bool {
        matches!(self, Self::Totp | Self::RecoveryCode | Self::WebAuthn)
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AuthMethod {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            "microsoft" => Ok(Self::Microsoft),
            "oidc" => Ok(Self::Oidc),
            "google" => Ok(Self::Google),
            "apple" => Ok(Self::Apple),
            "okta" => Ok(Self::Okta),
            "auth0" => Ok(Self::Auth0),
            "email" => Ok(Self::Email),
            "passkey" => Ok(Self::Passkey),
            "forward" => Ok(Self::Forward),
            _ => Err(AuthError::validation(
                "method",
                "Sign-in method must be password, microsoft, oidc, google, apple, okta, auth0, email, passkey, or forward.",
            )),
        }
    }
}

/// Authenticator assurance level of a session (NIST SP 800-63B): `aal1` (one factor) or
/// `aal2` (a second factor verified at sign-in or by a step-up, ADR-008). Ordered so a check for
/// a minimum level works.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum Assurance {
    Aal1,
    Aal2,
}

impl Assurance {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aal1 => "aal1",
            Self::Aal2 => "aal2",
        }
    }
}

impl fmt::Display for Assurance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Assurance {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "aal1" => Ok(Self::Aal1),
            "aal2" => Ok(Self::Aal2),
            _ => Err(AuthError::validation(
                "assurance",
                "Assurance level must be aal1 or aal2.",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sign-in methods. The match has no wildcard, so a new variant has to be placed here.
    fn sign_in_methods() -> impl Iterator<Item = AuthMethod> {
        use AuthMethod::*;
        std::iter::successors(Some(Password), |method| match method {
            Password => Some(Microsoft),
            Microsoft => Some(Oidc),
            Oidc => Some(Google),
            Google => Some(Apple),
            Apple => Some(Okta),
            Okta => Some(Auth0),
            Auth0 => Some(Email),
            Email => Some(Passkey),
            Passkey => Some(Forward),
            Forward | Totp | RecoveryCode | WebAuthn | AccessToken => None,
        })
    }

    #[test]
    fn the_integration_guide_lists_every_sign_in_method() {
        let guide = include_str!("../../../../docs/integration.md");
        for start in ["Each sign-in method is a feature", "| `AUTH_METHODS` |"] {
            let line = guide.lines().find(|line| line.starts_with(start));
            let line = line.unwrap_or_else(|| panic!("no line starts with {start}"));
            for method in sign_in_methods() {
                assert!(line.contains(&format!("`{method}`")), "{method}: {start}");
            }
        }
    }

    #[test]
    fn round_trips_through_text() {
        assert_eq!(
            "password".parse::<AuthMethod>().expect("known"),
            AuthMethod::Password
        );
        assert_eq!(AuthMethod::Password.to_string(), "password");
        assert_eq!(
            "microsoft".parse::<AuthMethod>().expect("known"),
            AuthMethod::Microsoft
        );
        assert_eq!(AuthMethod::Microsoft.to_string(), "microsoft");
        assert_eq!(
            "oidc".parse::<AuthMethod>().expect("known"),
            AuthMethod::Oidc
        );
        assert_eq!(AuthMethod::Oidc.to_string(), "oidc");
        assert_eq!(
            "google".parse::<AuthMethod>().expect("known"),
            AuthMethod::Google
        );
        assert_eq!(AuthMethod::Google.to_string(), "google");
        assert_eq!(
            "apple".parse::<AuthMethod>().expect("known"),
            AuthMethod::Apple
        );
        assert_eq!(AuthMethod::Apple.to_string(), "apple");
        assert_eq!(
            "okta".parse::<AuthMethod>().expect("known"),
            AuthMethod::Okta
        );
        assert_eq!(AuthMethod::Okta.to_string(), "okta");
        assert_eq!(
            "auth0".parse::<AuthMethod>().expect("known"),
            AuthMethod::Auth0
        );
        assert_eq!(AuthMethod::Auth0.to_string(), "auth0");
        assert_eq!(
            "email".parse::<AuthMethod>().expect("known"),
            AuthMethod::Email
        );
        assert_eq!(AuthMethod::Email.to_string(), "email");
        assert_eq!(
            "passkey".parse::<AuthMethod>().expect("known"),
            AuthMethod::Passkey
        );
        assert_eq!(AuthMethod::Passkey.to_string(), "passkey");
        assert_eq!("aal1".parse::<Assurance>().expect("known"), Assurance::Aal1);
        assert_eq!(Assurance::Aal1.to_string(), "aal1");
        assert_eq!("aal2".parse::<Assurance>().expect("known"), Assurance::Aal2);
        assert_eq!(Assurance::Aal2.to_string(), "aal2");
        assert!(Assurance::Aal2 > Assurance::Aal1);
    }

    #[test]
    fn factors_are_stored_but_never_parsed_as_sign_in_methods() {
        for factor in [
            AuthMethod::Totp,
            AuthMethod::RecoveryCode,
            AuthMethod::WebAuthn,
        ] {
            assert!(factor.is_factor());
            assert_eq!(AuthMethod::stored(factor.as_str()), Some(factor));
            assert!(factor.as_str().parse::<AuthMethod>().is_err());
        }
        assert!(!AuthMethod::Password.is_factor());
        assert!(!AuthMethod::Email.is_factor());
    }

    #[test]
    fn stored_reads_methods_and_factors_only() {
        assert_eq!(AuthMethod::stored("password"), Some(AuthMethod::Password));
        assert_eq!(AuthMethod::stored("passkey"), Some(AuthMethod::Passkey));
        assert_eq!(AuthMethod::stored("saml"), None);
    }

    #[test]
    fn rejects_unknown_values() {
        assert!("saml".parse::<AuthMethod>().is_err());
        assert!("aal3".parse::<Assurance>().is_err());
    }
}
