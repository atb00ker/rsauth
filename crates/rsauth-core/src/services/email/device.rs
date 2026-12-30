//! Devices the server knows, for the limit on mails (ADR-006): a signed-in person's device keeps
//! a token for their verified address, and its requests for mails count on their own. The token
//! is stateless and gives nothing else.

use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::entities::Principal;
use crate::error::{AuthError, AuthResult};
use crate::services::email::EmailService;
use crate::services::shared::approved;
use crate::values::{DeviceId, Email, SessionToken, TokenHash, base64};

/// How long a device is known.
const LIFETIME: SignedDuration = SignedDuration::from_hours(90 * 24);
/// What the key of the tokens is derived from the server secret with.
const KEY_LABEL: &str = "rsauth.email.device";

/// A device token for the caller's address ([`EmailService::remember_device`]).
#[derive(Clone, Debug)]
pub struct KnownDevice {
    /// The client keeps it and sends it when it asks for a mail
    /// ([`ClientInfo::with_device`](crate::ClientInfo::with_device)).
    pub token: SessionToken,
    pub expires_at: Timestamp,
}

impl EmailService {
    /// Makes the caller's device a known one for their verified address (`NotFound` without
    /// one), whichever method they signed in with. Its requests for mails to that address count
    /// against an allowance of its own (`AUTH_EMAIL_PER_HOUR`), so nobody else can use it up. The
    /// token works for 90 days and gives nothing else. Ask for a new one now and then, and after
    /// a change of the address: the tokens of one session share one allowance. A pending account
    /// fails with `AccountPending`.
    pub async fn remember_device(&self, principal: &Principal) -> AuthResult<KnownDevice> {
        principal.require_sign_in()?;
        approved(principal)?;
        let user = self.users.get(principal.user_id).await?;
        let user = user.ok_or(AuthError::Unauthorized)?;
        let Some(email) = user.verified_email() else {
            return Err(AuthError::not_found("Verified email address"));
        };
        // One device for each session, or for the account of a caller without one, so that asking
        // again gives no further allowance.
        let device = DeviceId::from(
            principal
                .session_id
                .map_or(user.id.as_uuid(), |session| session.as_uuid()),
        );
        // Whole seconds, as the token carries them.
        let expires_at = Timestamp::from_second((self.clock.now() + LIFETIME).as_second())
            .map_err(|error| AuthError::internal("rsauth.email.device.expiry-failed", error))?;
        let mac = self.device_mac(self.config.secret(), device, expires_at, email);
        let token = [
            device.as_uuid().as_bytes().as_slice(),
            &expires_at.as_second().to_be_bytes(),
            mac.as_bytes(),
        ]
        .concat();
        Ok(KnownDevice {
            token: SessionToken::new(base64::encode(&token)),
            expires_at,
        })
    }

    /// The device `token` is of, while it is valid for the mailbox of `email`.
    pub(super) fn known_device(&self, token: &str, email: &Email) -> Option<DeviceId> {
        let bytes: [u8; 56] = base64::decode(token)?.try_into().ok()?;
        let (device, rest) = bytes.split_first_chunk::<16>()?;
        let (expiry, mac) = rest.split_first_chunk::<8>()?;
        let device = DeviceId::from(Uuid::from_bytes(*device));
        let expires_at = Timestamp::from_second(i64::from_be_bytes(*expiry)).ok()?;
        let mac = TokenHash::try_from(mac).ok()?;
        let valid = self.config.secrets().any(|secret| {
            self.device_mac(secret, device, expires_at, email)
                .matches(&mac)
        });
        (valid && self.clock.now() < expires_at).then_some(device)
    }

    fn device_mac(
        &self,
        secret: &[u8],
        device: DeviceId,
        expires_at: Timestamp,
        email: &Email,
    ) -> TokenHash {
        let key = self.keyed.hash(secret, KEY_LABEL);
        let message = format!("{device}:{}:{}", expires_at.as_second(), email.mailbox());
        self.keyed.hash(key.as_bytes(), &message)
    }
}

#[cfg(test)]
mod tests;
