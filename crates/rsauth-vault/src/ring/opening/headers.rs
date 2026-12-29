use crate::error::VaultError;
use crate::group::{Caller, GroupHeader, Member, SignedHeader};
use crate::memory::Access;
use crate::ring::HeldGroup;
use crate::ring::opening::Stop;
use crate::trust::Trust;

pub(super) struct Read<'a> {
    pub(super) header: GroupHeader,
    pub(super) digest: String,
    signed: &'a SignedHeader,
}

impl<'a> Read<'a> {
    pub(super) fn new(id: &str, signed: &'a SignedHeader) -> Result<Self, VaultError> {
        let header = signed.read(id)?;
        if header.epoch < 1 {
            return Err(VaultError::Seal);
        }
        Ok(Self {
            header,
            digest: signed.digest(),
            signed,
        })
    }

    fn signer(&self) -> Result<&Member, VaultError> {
        self.header
            .manager(&self.header.signer)
            .ok_or(VaultError::Seal)
    }

    fn follows(&self, before: &Read<'_>) -> Result<(), VaultError> {
        let signer = before
            .header
            .manager(&self.header.signer)
            .ok_or(VaultError::Seal)?;
        self.signed.check(&signer.signing)?;
        if before.header.epoch.checked_add(1) != Some(self.header.epoch)
            || self.header.previous.as_ref() != Some(&before.digest)
        {
            return Err(VaultError::Seal);
        }
        Ok(())
    }

    fn check_parent(&self, parent: &HeldGroup) -> Result<(), VaultError> {
        let place = self.header.parent.as_ref().ok_or(VaultError::Seal)?;
        let head = parent.header().ok_or(VaultError::Seal)?;
        let manager = head.manager(&self.header.signer).ok_or(VaultError::Seal)?;
        let listed = self.signer()?;
        if parent.parent().is_some()
            || place.kid != parent.keys.kid().to_string()
            || manager.fingerprint != listed.fingerprint
            || manager.signing != listed.signing
        {
            return Err(VaultError::Seal);
        }
        self.signed.check(&manager.signing)
    }
}

pub(super) fn follow<'a>(
    caller: Caller<'_>,
    trust: &Trust,
    id: &str,
    chain: &'a [Read<'a>],
    above: Option<&HeldGroup>,
    old: Option<&HeldGroup>,
) -> Result<&'a Read<'a>, Stop> {
    let newest = chain.last().ok_or(VaultError::Unproven)?;
    if caller.access == Access::Server {
        newest.signed.check(&newest.signer()?.signing)?;
        if let Some(above) = above {
            newest.check_parent(above)?;
        }
        return Ok(newest);
    }

    let seen = trust.seen(id);
    let was_private = old.is_some_and(|old| old.header().is_none());
    let start = if let Some(seen) = seen {
        let Some(index) = chain
            .iter()
            .position(|next| next.header.epoch >= seen.epoch)
        else {
            return Err(Stop {
                error: VaultError::Rollback,
                ask: Some(seen.epoch),
            });
        };
        let first = &chain[index];
        if first.header.epoch > seen.epoch {
            return Err(Stop {
                error: VaultError::Unproven,
                ask: Some(seen.epoch),
            });
        }
        if first.digest != seen.digest {
            return Err(VaultError::Seal.into());
        }
        index
    } else if was_private {
        let first = &chain[0];
        if first.header.epoch != 1 {
            return Err(Stop {
                error: VaultError::Unproven,
                ask: Some(1),
            });
        }
        let signer = first.signer()?;
        let own = caller.identity.public();
        let account = caller.identity.account();
        if signer.account != account
            || signer.fingerprint != own.fingerprint(account)?
            || signer.signing != own.signing
        {
            return Err(VaultError::Seal.into());
        }
        first.signed.check(&own.signing)?;
        0
    } else if above.is_some() {
        0
    } else {
        introduced(caller, trust, chain)?
    };
    for pair in chain[start..].windows(2) {
        pair[1].follows(&pair[0])?;
    }
    if let Some(above) = above {
        newest.check_parent(above)?;
    }
    Ok(newest)
}

fn introduced(caller: Caller<'_>, trust: &Trust, chain: &[Read<'_>]) -> Result<usize, Stop> {
    let account = caller.identity.account();
    let own = caller.identity.public();
    let fingerprint = own.fingerprint(account)?;
    for (index, next) in chain.iter().enumerate().rev() {
        let signer = next.signer()?;
        let known = if signer.account == account {
            Some((fingerprint.as_str(), own.signing.as_str()))
        } else {
            trust
                .pin(&signer.account)
                .map(|pin| (pin.fingerprint.as_str(), pin.signing.as_str()))
        };
        if let Some((fingerprint, signing)) = known
            && signer.fingerprint == fingerprint
            && signer.signing == signing
            && next.signed.check(signing).is_ok()
        {
            return Ok(index);
        }
    }
    let newest = chain.last().ok_or(VaultError::Unproven)?;
    let signer = &newest.header.signer;
    let error = if signer == account {
        VaultError::Seal
    } else if trust.pin(signer).is_some() {
        VaultError::KeyChanged(signer.clone())
    } else {
        VaultError::Untrusted(signer.clone())
    };
    Err(Stop {
        error,
        ask: chain.first().map(|first| first.header.epoch),
    })
}
