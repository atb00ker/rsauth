use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::entities::PublicKeyInput;
use crate::entities::Session;
use crate::entities::{PublicKey, SHARING_SCHEME, VaultStatus};
use crate::error::{AuthError, AuthResult};
use crate::name_only_debug::name_only_debug;
use crate::ports::Clock;
use crate::values::{AuthMethod, EncryptionKey, Kid, SessionId, SigningKey, UserId};

pub(crate) const VAULT_TRANSFER: &str = "vault_transfer";

/// How long the new device waits between two polls of one transfer.
pub const TRANSFER_POLL: SignedDuration = SignedDuration::from_secs(3);

/// How often open devices may read one offer before an approval; after that it is gone.
pub const TRANSFER_ATTEMPTS: i32 = 5;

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

/// The public offer as the new device sends it.
#[derive(Clone, Debug)]
pub struct VaultTransferOfferInput {
    pub request_id: String,
    pub public_key: PublicKeyInput,
    pub account: String,
    pub origin: String,
    pub kid: String,
    pub epoch: i64,
    /// Seconds since the Unix epoch.
    pub expires_at: i64,
}

impl VaultTransferOffer {
    /// Parses the public offer made by the new device.
    pub fn parse(input: VaultTransferOfferInput) -> AuthResult<Self> {
        let VaultTransferOfferInput {
            request_id,
            public_key,
            account,
            origin,
            kid,
            epoch,
            expires_at,
        } = input;
        if public_key.scheme != SHARING_SCHEME {
            return Err(AuthError::validation(
                "recipientPublic",
                "Unsupported key scheme.",
            ));
        }
        let expires_at = Timestamp::from_second(expires_at)
            .map_err(|_| AuthError::validation("expiresAt", "Invalid expiry."))?;
        Ok(Self {
            request_id: transfer_id(&request_id)?,
            recipient_public: PublicKey {
                scheme: public_key.scheme,
                encryption: EncryptionKey::parse(
                    &public_key.encryption,
                    "recipientPublic.encryption",
                )?,
                signing: SigningKey::parse(&public_key.signing, "recipientPublic.signing")?,
            },
            account: Uuid::parse_str(&account)
                .map(UserId::from)
                .map_err(|_| AuthError::validation("account", "Expected an account UUID."))?,
            origin,
            status: VaultStatus {
                kid: Kid::parse(&kid, "kid")?,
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

impl VaultTransferSession<'_> {
    /// Checks the sessions a transfer needs, as the store locked them, and answers the time of
    /// the check. `required` is sorted and without duplicates ([`StoredTransfer::sessions`]);
    /// `held` holds the caller's sessions among them, ordered by id. Each must be a full sign-in
    /// of the caller, not made by a device sign-in, after the account's access last ended, within
    /// the longest session lifetime, unexpired, and with methods that are still enabled.
    /// `Unauthorized` otherwise.
    pub fn admit(&self, held: &[HeldSession], required: &[SessionId]) -> AuthResult<Timestamp> {
        let now = self.clock.now();
        let issued_after = now
            .checked_sub(self.session_max)
            .map_err(|error| AuthError::internal("rsauth.vault.transfer.time", error))?;
        let full = held.len() == required.len()
            && held.iter().zip(required).all(|(session, expected)| {
                session.id == *expected
                    && !session.via_device
                    && session.ended.is_none_or(|ended| session.created_at > ended)
                    && session.created_at > issued_after
                    && session.expires_at > now
                    && session.methods.as_ref().is_some_and(|methods| {
                        Session::enabled_method(methods, self.methods).is_some()
                    })
            });
        if full {
            Ok(now)
        } else {
            Err(AuthError::Unauthorized)
        }
    }

    /// Refuses a transfer for a vault the server can open (`VaultConflict`), and an offer for
    /// another key or epoch than the vault's.
    pub fn check_offer(&self, vault: &TransferVault, offer: &VaultTransferOffer) -> AuthResult<()> {
        vault.relayable()?;
        if offer.status != vault.status {
            return Err(AuthError::VaultConflict);
        }
        Ok(())
    }
}

/// A session of the caller as the store locked it for a transfer.
#[derive(Clone, Debug)]
pub struct HeldSession {
    pub id: SessionId,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    /// `None` when a stored method is unknown to this version.
    pub methods: Option<Vec<AuthMethod>>,
    /// Made by a device sign-in (RFC 8628), which never takes part in a transfer.
    pub via_device: bool,
    /// When the account's access last ended (`User::access_ended_at`).
    pub ended: Option<Timestamp>,
}

/// The caller's vault as the store locked it for a transfer.
#[derive(Clone, Debug)]
pub struct TransferVault {
    pub status: VaultStatus,
    /// The vault has a server slot.
    pub server: bool,
}

impl TransferVault {
    /// Only a vault that the server cannot open is transferred between devices.
    pub fn relayable(&self) -> AuthResult<()> {
        if self.server {
            Err(AuthError::VaultConflict)
        } else {
            Ok(())
        }
    }
}

/// A stored transfer, read under the vault's lock. Its rules live here so every store keeps
/// them: the store locks, calls [`StoredTransfer::begin`] or [`StoredTransfer::advance`], and
/// saves the result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredTransfer {
    pub request_id: Uuid,
    pub account: UserId,
    pub origin: String,
    /// The new device's session: the only one that collects.
    pub recipient: SessionId,
    pub recipient_public: PublicKey,
    pub status: VaultStatus,
    pub expires_at: Timestamp,
    /// The new device may not collect before this time.
    pub next_poll: Timestamp,
    /// The session that approved, once one did.
    pub approver: Option<SessionId>,
    /// How often open devices read the offer to approve it.
    pub attempts: i32,
    /// The response was collected: the transfer is over.
    pub spent: bool,
    /// The response, until it is collected.
    pub sealed: Option<String>,
}

impl StoredTransfer {
    /// The transfer that `offer` starts for `session`, after
    /// [`VaultTransferSession::check_offer`] and the session check at `now`.
    pub fn begin(
        offer: &VaultTransferOffer,
        session: SessionId,
        now: Timestamp,
    ) -> AuthResult<Self> {
        if offer.expires_at <= now {
            return Err(Self::missing());
        }
        Ok(Self {
            request_id: offer.request_id,
            account: offer.account,
            origin: offer.origin.clone(),
            recipient: session,
            recipient_public: offer.recipient_public.clone(),
            status: offer.status.clone(),
            expires_at: offer.expires_at,
            next_poll: now,
            approver: None,
            attempts: 0,
            spent: false,
            sealed: None,
        })
    }

    /// Whether the offer `request_id` of the session `caller` may take this transfer's place: an
    /// expired or finished one, one for another key, and one of the same session. An id that is
    /// stored is taken (`VaultConflict`), and a transfer that another session still has open
    /// answers `TransferPending`.
    pub fn check_replace(
        &self,
        request_id: Uuid,
        caller: SessionId,
        vault: &TransferVault,
        now: Timestamp,
    ) -> AuthResult<()> {
        if self.expires_at <= now {
            return Ok(());
        }
        if self.request_id == request_id {
            return Err(AuthError::VaultConflict);
        }
        if self.recipient == caller || self.check(vault).is_err() {
            return Ok(());
        }
        let left = self.expires_at.duration_since(now);
        Err(AuthError::TransferPending {
            retry_after_secs: left.as_secs().unsigned_abs() + 1,
        })
    }

    /// What a store answers for a transfer it does not have.
    pub fn missing() -> AuthError {
        AuthError::not_found("vault transfer")
    }

    /// Refuses a transfer that is over, or one for another key or epoch than the vault's now.
    pub fn check(&self, vault: &TransferVault) -> AuthResult<()> {
        vault.relayable()?;
        if self.spent || self.status != vault.status {
            return Err(Self::missing());
        }
        Ok(())
    }

    /// The sessions that must still hold: the caller's, the new device's, and the approver's,
    /// sorted and without duplicates.
    pub fn sessions(&self, caller: SessionId) -> Vec<SessionId> {
        let mut sessions = vec![caller, self.recipient];
        sessions.extend(self.approver);
        sessions.sort_unstable();
        sessions.dedup();
        sessions
    }

    /// Applies `operation` of the session `caller` at `now`, after [`StoredTransfer::check`] and
    /// the session check. The store saves the changed transfer in the same transaction. Only the
    /// new device collects, at most every [`TRANSFER_POLL`], and the response only once. Only
    /// another session reads the offer, at most [`TRANSFER_ATTEMPTS`] times, and approves once,
    /// after reading it to approve.
    pub fn advance(
        &mut self,
        caller: SessionId,
        now: Timestamp,
        operation: &VaultTransferOp<'_>,
    ) -> AuthResult<VaultTransferReply> {
        if self.expires_at <= now {
            return Err(Self::missing());
        }
        if matches!(operation, VaultTransferOp::Collect(_)) {
            if caller != self.recipient {
                return Err(Self::missing());
            }
            if self.next_poll > now {
                return Err(AuthError::RateLimited {
                    retry_after_secs: TRANSFER_POLL.as_secs().unsigned_abs(),
                });
            }
            self.next_poll = now
                .checked_add(TRANSFER_POLL)
                .map_err(|error| AuthError::internal("rsauth.vault.transfer.time", error))?;
            let sealed = self.sealed.take();
            self.spent = sealed.is_some();
            return Ok(sealed.map_or(VaultTransferReply::Pending, VaultTransferReply::Sealed));
        }
        if caller == self.recipient || self.approver.is_some() {
            return Err(Self::missing());
        }
        match operation {
            VaultTransferOp::Offer(_) | VaultTransferOp::CheckApproval(_) => {
                if self.attempts >= TRANSFER_ATTEMPTS {
                    return Err(Self::missing());
                }
                if matches!(operation, VaultTransferOp::CheckApproval(_)) {
                    self.attempts += 1;
                }
                Ok(VaultTransferReply::Offer(Box::new(self.offer())))
            }
            VaultTransferOp::Approve { status, sealed, .. } => {
                if self.status != **status || self.attempts == 0 {
                    return Err(Self::missing());
                }
                self.approver = Some(caller);
                self.sealed = Some((*sealed).to_owned());
                Ok(VaultTransferReply::Stored)
            }
            VaultTransferOp::Begin(_) | VaultTransferOp::Collect(_) => Err(Self::missing()),
        }
    }

    /// The public offer, as the new device made it.
    pub fn offer(&self) -> VaultTransferOffer {
        VaultTransferOffer {
            request_id: self.request_id,
            recipient_public: self.recipient_public.clone(),
            account: self.account,
            origin: self.origin.clone(),
            status: self.status.clone(),
            expires_at: self.expires_at,
        }
    }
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
