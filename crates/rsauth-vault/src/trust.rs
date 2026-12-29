//! What an account knows about others (ADR-024): the keys it accepted, the last header of each
//! group it saw, and its own earlier sharing keys. It is stored on the server, sealed under the
//! account's data key ([`Identity::save`]), so every device of the account shares it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode_exact, encode};
use crate::error::VaultError;
use crate::group::{GroupHeader, Member};
use crate::identity::{Identity, PublicKey};
use crate::keys::Keys;
use crate::memory::Access;

pub(crate) const TRUST: &str = "rsauth/sharing/trust/v1";

/// What this account knows about another account's key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Familiarity {
    /// Never accepted. Show the code and let the person accept it.
    New,
    /// Accepted without comparing the code.
    Accepted,
    /// Accepted after comparing the code.
    Verified,
    /// Another key than the accepted one: the person set up encryption again, or the server hands
    /// out a key of its own. Say so, and accept it only when the person confirms it.
    Changed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    pub(crate) fingerprint: String,
    pub(crate) signing: String,
    verified: bool,
}

/// The last header of a group this account checked.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Seen {
    pub(crate) epoch: i64,
    pub(crate) digest: String,
}

/// The accepted keys, the groups' last headers, and the account's earlier sharing keys. A secret:
/// it goes to the server only through [`Identity::save`]. Save it after every change.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    #[serde(default)]
    people: BTreeMap<String, Pin>,
    #[serde(default)]
    groups: BTreeMap<String, Seen>,
    /// Seeds, oldest first.
    #[serde(default)]
    earlier: Vec<Zeroizing<String>>,
    #[serde(default)]
    position: i64,
}

impl std::fmt::Debug for Trust {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Trust")
            .field("people", &self.people.len())
            .field("groups", &self.groups.len())
            .finish_non_exhaustive()
    }
}

impl Trust {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seals trust for the revision the server will store after a successful change.
    pub fn seal(
        &self,
        source: &mut dyn Random,
        keys: &Keys,
        account: &str,
        revision: i64,
    ) -> Result<String, VaultError> {
        let json = serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|error| VaultError::invalid(format!("trust: {error}")))?;
        let next = revision
            .checked_add(1)
            .ok_or_else(|| VaultError::invalid("revision is out of range"))?
            .to_be_bytes();
        let fields = [keys.kid().bytes(), account.as_bytes(), &next];
        Ok(encode(&keys.encrypt(source, TRUST, &fields, &json)?))
    }

    /// The latest change through which the list of groups is complete.
    pub fn position(&self) -> i64 {
        self.position
    }

    /// Whether an update carries new trust information beyond the page position.
    pub fn worth_saving(&self, saved: &Self) -> bool {
        self.people != saved.people || self.groups != saved.groups || self.earlier != saved.earlier
    }

    pub(crate) fn reached(&mut self, position: i64) {
        self.position = self.position.max(position);
    }

    pub(crate) fn closed_at(&mut self, position: i64) {
        self.position = position;
    }

    /// What is known about `key`, which the server says belongs to `account`.
    pub fn familiarity(&self, account: &str, key: &PublicKey) -> Result<Familiarity, VaultError> {
        let fingerprint = key.fingerprint(account)?;
        Ok(match self.people.get(account) {
            None => Familiarity::New,
            Some(pin) if pin.fingerprint != fingerprint => Familiarity::Changed,
            Some(pin) if pin.verified => Familiarity::Verified,
            Some(_) => Familiarity::Accepted,
        })
    }

    /// Accepts `key` as `account`'s, in place of an earlier one. `verified` says that the person
    /// compared the code ([`PublicKey::code`]).
    pub fn accept(
        &mut self,
        account: &str,
        key: &PublicKey,
        verified: bool,
    ) -> Result<(), VaultError> {
        let pin = Pin {
            fingerprint: key.fingerprint(account)?,
            signing: key.signing.clone(),
            verified,
        };
        self.people.insert(account.to_owned(), pin);
        Ok(())
    }

    /// The epoch of the last header of `group` this account checked: ask the server for the
    /// headers from there on. `None`, for all of them, when it never opened the group, and while
    /// the server can open the account: a restored database may only have older ones.
    pub fn epoch(&self, group: &str, access: Access) -> Option<i64> {
        self.seen(group)
            .filter(|_| access == Access::OnlyMyDevices)
            .map(|seen| seen.epoch)
    }

    /// The members of `header` whose key is not the one this account accepted for them. Tell the
    /// person: a manager may have been given a wrong key.
    pub fn changed<'a>(&self, header: &'a GroupHeader) -> Vec<&'a str> {
        let members = header.members.iter();
        members
            .filter(|member| {
                let pin = self.people.get(&member.account);
                pin.is_some_and(|pin| pin.fingerprint != member.fingerprint)
            })
            .map(|member| &*member.account)
            .collect()
    }

    /// Accepts the key that a group lists for `member`, unless it is the accepted one: the rule
    /// for an account that the server can open ([`Access::Server`]).
    pub(crate) fn accept_listed(&mut self, member: &Member) {
        let pin = self.people.get(&member.account);
        if pin.is_some_and(|pin| pin.fingerprint == member.fingerprint) {
            return;
        }
        let pin = Pin {
            fingerprint: member.fingerprint.clone(),
            signing: member.signing.clone(),
            verified: false,
        };
        self.people.insert(member.account.clone(), pin);
    }

    /// The accounts whose key was accepted without comparing the code. Show them to a person whose
    /// account only their devices can open.
    pub fn uncompared(&self) -> Vec<&str> {
        let people = self.people.iter();
        people
            .filter(|(_, pin)| !pin.verified)
            .map(|(account, _)| account.as_str())
            .collect()
    }

    /// Counts no accepted key as compared any more: whoever could open the account could have
    /// written this list.
    pub(crate) fn doubt(&mut self) {
        for pin in self.people.values_mut() {
            pin.verified = false;
        }
    }

    /// Forgets a group the account left or that was deleted.
    pub fn forget(&mut self, group: &str) {
        self.groups.remove(group);
    }

    /// A new sharing key in place of `identity`, which stays here so that groups this account
    /// knows under it still open; it introduces no other group. Save both, then change every group
    /// the account manages so that it lists the new key; managers of the other groups have to
    /// accept it. Everybody who accepted the old key is told.
    ///
    /// First open every group the account is in, so that it is known here: one that `identity`
    /// signed and this trust does not know is refused afterwards.
    pub fn replace(
        &mut self,
        source: &mut dyn Random,
        identity: &Identity,
    ) -> Result<Identity, VaultError> {
        self.earlier.push(identity.seed_text());
        Identity::generate(source, identity.account())
    }

    pub(crate) fn pin(&self, account: &str) -> Option<&Pin> {
        self.people.get(account)
    }

    pub(crate) fn seen(&self, group: &str) -> Option<&Seen> {
        self.groups.get(group)
    }

    pub(crate) fn see(&mut self, group: &str, epoch: i64, digest: String) {
        self.groups.insert(group.to_owned(), Seen { epoch, digest });
    }

    /// The account's sharing key with `fingerprint`: `identity` or an earlier one.
    pub(crate) fn own(
        &self,
        identity: &Identity,
        fingerprint: &str,
    ) -> Result<Identity, VaultError> {
        let account = identity.account();
        let earlier = self.earlier.iter().rev().map(|seed| {
            let seed = Zeroizing::new(decode_exact(seed, "seed")?);
            Ok(Identity::new(account.to_owned(), seed))
        });
        for candidate in std::iter::once(Ok(identity.clone())).chain(earlier) {
            let candidate: Identity = candidate?;
            if candidate.public().fingerprint(account)? == fingerprint {
                return Ok(candidate);
            }
        }
        Err(VaultError::OtherKey)
    }
}
