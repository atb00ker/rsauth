use jiff::SignedDuration;

use crate::entities::Principal;
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    VAULT_TRANSFER, VaultTransferOffer, VaultTransferOp, VaultTransferReply, VaultTransferSession,
    transfer_id,
};
use crate::services::shared::approved;
use crate::services::vault::VaultService;
use crate::values::base64;

const LIFETIME: SignedDuration = SignedDuration::from_secs(300);
/// Characters of the sealed answer of a vault transfer, as `rsauth-vault` seals it.
const SEALED_TRANSFER_CHARS: usize = 1644;

impl VaultService {
    /// Accepts an offer from an authenticated device for its current vault with end-to-end encryption.
    pub async fn begin_transfer(
        &self,
        principal: &Principal,
        offer: &VaultTransferOffer,
    ) -> AuthResult<()> {
        let session = self.transfer_session(principal).await?;
        let now = session.clock.now();
        if offer.account != principal.user_id || offer.origin != self.transfer_origin {
            return Err(AuthError::validation("offer", "Invalid account or server."));
        }
        if offer.expires_at <= now || offer.expires_at.duration_since(now) > LIFETIME {
            return Err(AuthError::validation("expiresAt", "Invalid expiry."));
        }
        self.vaults
            .relay_transfer(session, VaultTransferOp::Begin(offer))
            .await?;
        tracing::info!(user_id = %principal.user_id, "rsauth.vault.transfer-started");
        Ok(())
    }

    /// Reads an offer from another session of the caller's account using its scanned request ID.
    pub async fn transfer_offer(
        &self,
        principal: &Principal,
        request_id: &str,
    ) -> AuthResult<VaultTransferOffer> {
        match self
            .transfer(principal, VaultTransferOp::Offer(transfer_id(request_id)?))
            .await?
        {
            VaultTransferReply::Offer(offer) => Ok(*offer),
            _ => Err(transfer_missing()),
        }
    }

    /// Stores one opaque response from an open device, after it proves possession of the key.
    pub async fn approve_transfer(
        &self,
        principal: &Principal,
        request_id: &str,
        proof: &str,
        sealed: &str,
    ) -> AuthResult<()> {
        let request_id = transfer_id(request_id)?;
        if sealed.len() != SEALED_TRANSFER_CHARS || base64::decode(sealed).is_none() {
            return Err(AuthError::validation("sealed", "Invalid sealed transfer."));
        }
        let session = self.transfer_session(principal).await?;
        self.step.check(principal).await?;
        let VaultTransferReply::Offer(offer) = self
            .vaults
            .relay_transfer(session, VaultTransferOp::CheckApproval(request_id))
            .await?
        else {
            return Err(transfer_missing());
        };
        let vault = self.unlocked(principal, proof, offer.status.epoch).await?;
        if vault.server_can_open() || vault.kid != offer.status.kid {
            return Err(AuthError::VaultConflict);
        }
        self.transfer(
            principal,
            VaultTransferOp::Approve {
                request_id,
                status: &offer.status,
                sealed,
            },
        )
        .await?;
        tracing::info!(user_id = %principal.user_id, "rsauth.vault.transfer-approved");
        Ok(())
    }

    /// Collects the response once, or returns `None` while awaiting confirmation.
    pub async fn collect_transfer(
        &self,
        principal: &Principal,
        request_id: &str,
    ) -> AuthResult<Option<String>> {
        match self
            .transfer(
                principal,
                VaultTransferOp::Collect(transfer_id(request_id)?),
            )
            .await?
        {
            VaultTransferReply::Pending => Ok(None),
            VaultTransferReply::Sealed(sealed) => {
                tracing::info!(user_id = %principal.user_id, "rsauth.vault.transfer-collected");
                Ok(Some(sealed))
            }
            _ => Err(transfer_missing()),
        }
    }

    async fn transfer(
        &self,
        principal: &Principal,
        op: VaultTransferOp<'_>,
    ) -> AuthResult<VaultTransferReply> {
        let session = self.transfer_session(principal).await?;
        self.vaults.relay_transfer(session, op).await
    }

    async fn transfer_session(
        &self,
        principal: &Principal,
    ) -> AuthResult<VaultTransferSession<'_>> {
        principal.require_sign_in()?;
        approved(principal)?;
        let session = principal.session_id.ok_or(AuthError::Unauthorized)?;
        self.step.assure(principal).await?;
        if self.transfer_origin.is_empty() {
            return Err(AuthError::MethodDisabled {
                method: VAULT_TRANSFER,
            });
        }
        Ok(VaultTransferSession {
            user: principal.user_id,
            session,
            origin: &self.transfer_origin,
            clock: self.clock.as_ref(),
            methods: &self.transfer_methods,
            session_max: self.session_max,
        })
    }
}

fn transfer_missing() -> AuthError {
    AuthError::not_found("vault transfer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_typescript_schema_has_the_same_sealed_length() {
        let schema = include_str!("../../../../../packages/contracts/ts/index.ts");
        let length = format!("sealed: base64url.length({SEALED_TRANSFER_CHARS})");
        assert!(schema.contains(&length), "{length}");
    }
}
