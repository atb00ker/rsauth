use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::entities::{PublicKey, SHARING_SCHEME, VaultStatus};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::Clock;
use crate::values::{AuthMethod, EncryptionKey, Kid, SessionId, SigningKey, UserId};

pub(crate) const VAULT_TRANSFER: &str = "vault_transfer";

/// The public part of a transfer offer. The QR confirmation stays on the two devices.
#[derive(Clone, Debug)]
pub struct VaultTransferOffer {
    pub request_id: Uuid,
    pub recipient_public: PublicKey,
    pub account: UserId,
    pub origin: String,
    pub status: VaultStatus,
    pub expires_at: Timestamp,
}

impl VaultTransferOffer {
    /// Parses the public offer made by the new device.
    #[expect(
        clippy::too_many_arguments,
        reason = "validates the fields of the public wire offer"
    )]
    pub fn parse(
        request_id: &str,
        scheme: &str,
        encryption: &str,
        signing: &str,
        account: &str,
        origin: String,
        kid: &str,
        epoch: i64,
        expires_at: i64,
    ) -> AuthResult<Self> {
        if scheme != SHARING_SCHEME {
            return Err(AuthError::validation(
                "recipientPublic",
                "Unsupported key scheme.",
            ));
        }
        let expires_at = Timestamp::from_second(expires_at)
            .map_err(|_| AuthError::validation("expiresAt", "Invalid expiry."))?;
        Ok(Self {
            request_id: transfer_id(request_id)?,
            recipient_public: PublicKey {
                scheme: scheme.to_owned(),
                encryption: EncryptionKey::parse(encryption, "recipientPublic.encryption")?,
                signing: SigningKey::parse(signing, "recipientPublic.signing")?,
            },
            account: Uuid::parse_str(account)
                .map(UserId::from)
                .map_err(|_| AuthError::validation("account", "Expected an account UUID."))?,
            origin,
            status: VaultStatus {
                kid: Kid::parse(kid, "kid")?,
                epoch,
            },
            expires_at,
        })
    }
}

/// Session and server constraints to recheck during a relay transaction.
#[derive(Clone, Copy)]
pub struct VaultTransferSession<'a> {
    pub user: UserId,
    pub session: SessionId,
    pub origin: &'a str,
    pub clock: &'a dyn Clock,
    pub methods: &'a [AuthMethod],
    pub session_max: SignedDuration,
}

/// A guarded relay transaction. Only the initiating session can collect a response.
pub enum VaultTransferOp<'a> {
    Begin(&'a VaultTransferOffer),
    Offer(Uuid),
    CheckApproval(Uuid),
    Approve {
        request_id: Uuid,
        status: &'a VaultStatus,
        sealed: &'a str,
    },
    Collect(Uuid),
}

/// What the relay returns to the vault service.
pub enum VaultTransferReply {
    Stored,
    Offer(Box<VaultTransferOffer>),
    Pending,
    Sealed(String),
}

pub(crate) fn transfer_id(id: &str) -> AuthResult<Uuid> {
    Uuid::parse_str(id)
        .ok()
        .filter(|uuid| uuid.get_version_num() == 4 && uuid.to_string() == id)
        .ok_or_else(|| AuthError::validation("requestId", "Expected a version 4 UUID."))
}

name_only_debug!(VaultTransferSession<'_>, VaultTransferOp<'_>);
name_only_debug!(VaultTransferReply);
