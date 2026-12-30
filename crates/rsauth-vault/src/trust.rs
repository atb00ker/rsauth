//! What an account knows about others (ADR-024): the keys it accepted, the last header of each
//! group it saw, and its own earlier sharing keys. It is stored on the server, sealed under the
//! account's data key ([`Identity::save`]), so every device of the account shares it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode_exact, encode};
use crate::error::VaultError;
use crate::group::{KeyName, Member};
use crate::identity::{Identity, PublicKey, fingerprint_code, vouched};
use crate::keys::Keys;
use crate::memory::Access;

pub(crate) const TRUST: &str = "rsauth/sharing/trust/v1";
/// The replaced keys remembered for each person. A list that nobody renewed for longer gives a
/// notice again.
const MAX_REPLACED: usize = 8;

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
    fingerprint: String,
    signing: String,
    verified: bool,
    /// Whether the server could open their account when a group last said so, `None` before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    open: Option<bool>,
    /// The fingerprints this key replaced, oldest first. A list may name one until it is renewed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    replaced: Vec<String>,
    /// Taken without the signature of the key before and never accepted by the person, so its own
    /// signature confirms no other key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unconfirmed: bool,
    /// The fingerprint of another key that a list names, whose notice the person dismissed while
    /// "Stop Sharing When a Key Changes" was off. It only keeps that notice from coming back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dismissed: Option<String>,
}

impl Pin {
    pub(crate) fn key(&self) -> KeyName<'_> {
        KeyName {
            fingerprint: &self.fingerprint,
            signing: &self.signing,
        }
    }

    /// Puts another key in this one's place, as not compared.
    fn renew(&mut self, fingerprint: &str, signing: &str) {
        if self.fingerprint != fingerprint {
            // Going back to an earlier key forgets the ones after it, which did not hold.
            match self.replaced.iter().position(|old| old == fingerprint) {
                Some(index) => self.replaced.truncate(index),
                None => self.replaced.push(self.fingerprint.clone()),
            }
            if self.replaced.len() > MAX_REPLACED {
                self.replaced.remove(0);
            }
        }
        fingerprint.clone_into(&mut self.fingerprint);
        signing.clone_into(&mut self.signing);
        self.verified = false;
        self.unconfirmed = false;
        self.dismissed = None;
    }
}

/// Why somebody's key needs a notice.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KeyChange {
    /// Another key, which the old one did not confirm. Show the new code ([`Notice::code`]).
    NotConfirmed,
    /// Another key, which the accepted one signed when they turned on end-to-end encryption.
    /// The server cannot make this signature for an account it could not open before. A key that
    /// was only taken, and that nobody accepted, confirms no other one.
    EndToEnd,
    /// The same key, but the server can now open their account: they turned off end-to-end
    /// encryption, so the server can open what is shared with them.
    ServerCanOpen,
}

/// A change of somebody's key to show the person until they dismiss it ([`Trust::dismiss`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub change: KeyChange,
    fingerprint: String,
    signing: String,
    /// Only a list names this key, and the server does not report it as the person's current one.
    /// It holds back that list alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    listed: bool,
}

impl Notice {
    fn changed(change: KeyChange, fingerprint: &str, signing: &str) -> Self {
        Self {
            change,
            fingerprint: fingerprint.to_owned(),
            signing: signing.to_owned(),
            listed: false,
        }
    }

    fn changes_key(&self) -> bool {
        matches!(self.change, KeyChange::NotConfirmed | KeyChange::EndToEnd)
    }

    /// The code of the key the notice is about, to compare with the person.
    pub fn code(&self) -> Result<String, VaultError> {
        fingerprint_code(&self.fingerprint)
    }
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
    /// "Stop Sharing When a Key Changes".
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    stop_on_change: bool,
    /// At most one about the key and one about who can open the account, for each person.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    notices: BTreeMap<String, Vec<Notice>>,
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

    /// Whether an update carries new trust information beyond a later page position.
    pub fn worth_saving(&self, saved: &Self) -> bool {
        self.people != saved.people
            || self.groups != saved.groups
            || self.earlier != saved.earlier
            || self.stop_on_change != saved.stop_on_change
            || self.notices != saved.notices
            || self.position < saved.position
    }

    /// Forgets the position, so that [`VaultError::Restored`] ends. Call it only after the person
    /// confirmed that the server has an older copy of the data, then discard the ring, save the
    /// trust and read again from the start. The accepted keys and the headers seen stay. A vault
    /// that changed after the restored backup is [`VaultError::Rollback`] or
    /// [`VaultError::Unproven`] from [`crate::standing`] first: after the same confirmation,
    /// forget the stored [`crate::Memory`] and any kept key, and ask it again.
    pub fn accept_restore(&mut self) {
        self.position = 0;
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
    /// compared the code ([`PublicKey::code`]): it ends every notice about them and what
    /// "Stop Sharing When a Key Changes" holds back for them.
    pub fn accept(
        &mut self,
        account: &str,
        key: &PublicKey,
        verified: bool,
    ) -> Result<(), VaultError> {
        let fingerprint = key.fingerprint(account)?;
        if verified {
            self.notices.remove(account);
        }
        self.put_key(account, &fingerprint, &key.signing).verified = verified;
        Ok(())
    }

    fn put_key(&mut self, account: &str, fingerprint: &str, signing: &str) -> &mut Pin {
        self.people
            .entry(account.to_owned())
            .and_modify(|pin| pin.renew(fingerprint, signing))
            .or_insert_with(|| Pin {
                fingerprint: fingerprint.to_owned(),
                signing: signing.to_owned(),
                verified: false,
                open: None,
                replaced: Vec::new(),
                unconfirmed: false,
                dismissed: None,
            })
    }

    /// Whether "Stop Sharing When a Key Changes" is on. Off by default.
    pub fn stops_on_change(&self) -> bool {
        self.stop_on_change
    }

    /// Turns "Stop Sharing When a Key Changes" on or off for every device of the account. With it
    /// off, a changed key counts as not compared and sharing goes on. With it on, nothing more
    /// goes to that person until the codes are compared and the key accepted ([`Trust::accept`]).
    /// Turned on later, it also covers the changes whose notice is still open.
    pub fn stop_on_change(&mut self, on: bool) {
        self.stop_on_change = on;
    }

    /// Takes `key`, which the server reports for `account`, when it is not the accepted one: with
    /// "Stop Sharing When a Key Changes" off it counts as accepted without comparing; either way
    /// the person gets a notice. Returns whether the key now counts. A new person's key is not
    /// taken: accept it with [`Trust::accept`]. A key that is held back ([`Trust::held`]) does not
    /// count.
    /// With the accepted key's signature in `key.vouch`, the notice says [`KeyChange::EndToEnd`],
    /// unless an earlier change of theirs is still not confirmed.
    pub fn take(&mut self, account: &str, key: &PublicKey) -> Result<bool, VaultError> {
        let fingerprint = key.fingerprint(account)?;
        Ok(self.take_key(account, &fingerprint, &key.signing, key.vouch.as_deref()))
    }

    pub(crate) fn take_listed(&mut self, member: &Member, vouch: Option<&str>) -> bool {
        self.take_key(&member.account, &member.fingerprint, &member.signing, vouch)
    }

    fn take_key(
        &mut self,
        account: &str,
        fingerprint: &str,
        signing: &str,
        vouch: Option<&str>,
    ) -> bool {
        let Some(pin) = self.people.get_mut(account) else {
            return false;
        };
        if pin.fingerprint == fingerprint && pin.signing == signing {
            return !self.held(account);
        }
        let confirmed = !pin.unconfirmed
            && vouch.is_some_and(|vouch| vouched(account, &pin.signing, fingerprint, vouch));
        let change = if confirmed {
            KeyChange::EndToEnd
        } else {
            KeyChange::NotConfirmed
        };
        if !self.stop_on_change {
            pin.renew(fingerprint, signing);
            pin.unconfirmed = !confirmed;
        }
        self.notify(account, Notice::changed(change, fingerprint, signing));
        !self.stop_on_change
    }

    /// Gives a notice about a key that a checked header lists for `member` and that the server does
    /// not report as current. The key is not taken. One that the accepted key replaced is known,
    /// since a list names it until a manager renews it. So is one whose notice was dismissed, while
    /// "Stop Sharing When a Key Changes" is off.
    pub(crate) fn saw_listed(&mut self, member: &Member) {
        let known = self.people.get(&member.account).is_none_or(|pin| {
            pin.key() == member.key()
                || pin.replaced.contains(&member.fingerprint)
                || (!self.stop_on_change && pin.dismissed.as_ref() == Some(&member.fingerprint))
        });
        if known {
            return;
        }
        let mut open = self.notices.get_mut(&member.account).into_iter().flatten();
        if let Some(notice) = open.find(|notice| notice.changes_key()) {
            if notice.fingerprint != member.fingerprint {
                notice.change = KeyChange::NotConfirmed;
            }
            return;
        }
        let notice = Notice {
            listed: true,
            ..Notice::changed(
                KeyChange::NotConfirmed,
                &member.fingerprint,
                &member.signing,
            )
        };
        self.notify(&member.account, notice);
    }

    /// Gives a notice that a group this account manages goes to another key of `member`, whose key it
    /// never accepted. That does not accept it: a key the person never answered for introduces no
    /// group, and nothing new is shared with it.
    pub(crate) fn gave_other_key(&mut self, member: &Member) {
        if !self.people.contains_key(&member.account) {
            self.hold_listed(member);
        }
    }

    /// Adds `notice`, in place of an open one of the same sort. A change that is not confirmed stays
    /// so until the person has seen it, whatever key follows.
    fn notify(&mut self, account: &str, mut notice: Notice) {
        let open = self.notices.entry(account.to_owned()).or_default();
        let earlier = open
            .iter_mut()
            .find(|earlier| earlier.changes_key() == notice.changes_key());
        match earlier {
            Some(earlier) => {
                if earlier.change == KeyChange::NotConfirmed {
                    notice.change = KeyChange::NotConfirmed;
                }
                *earlier = notice;
            }
            None => open.push(notice),
        }
    }

    /// Remembers whether the server can open `account`, from a group's member list, and gives a
    /// notice when it could not before.
    pub(crate) fn saw_open(&mut self, account: &str, open: bool) {
        let Some(pin) = self.people.get_mut(account) else {
            return;
        };
        if pin.open.replace(open) == Some(false) && open {
            let notice = Notice::changed(KeyChange::ServerCanOpen, &pin.fingerprint, &pin.signing);
            self.notify(account, notice);
        }
    }

    /// The changes to show, by account: one can have a notice about the key and one that the server
    /// can open the account.
    pub fn notices(&self) -> impl Iterator<Item = (&str, &Notice)> {
        self.notices
            .iter()
            .flat_map(|(account, open)| open.iter().map(|notice| (account.as_str(), notice)))
    }

    /// Removes the notices about `account` once the person has seen them. While sharing with them is
    /// held back ([`Trust::held`]), the one about the key stays until the codes are compared.
    pub fn dismiss(&mut self, account: &str) {
        let held = self.held(account);
        if !self.stop_on_change
            && let Some(pin) = self.people.get_mut(account)
            && let Some(notice) = self
                .notices
                .get(account)
                .and_then(|open| open.iter().find(|notice| notice.listed))
        {
            pin.dismissed = Some(notice.fingerprint.clone());
        }
        self.notices.retain(|other, open| {
            if other == account {
                open.retain(|notice| held && notice.changes_key());
            }
            !open.is_empty()
        });
    }

    /// Whether nothing more may go to `account`: "Stop Sharing When a Key Changes" is on, their key
    /// changed, and the codes are not compared yet.
    pub fn held(&self, account: &str) -> bool {
        self.stop_on_change
            && self.notices.get(account).is_some_and(|open| {
                open.iter()
                    .any(|notice| notice.changes_key() && !notice.listed)
            })
    }

    /// The epoch of the last header of `group` this account checked: ask the server for the
    /// headers from there on. `None`, for all of them, when it never opened the group, and while
    /// the server can open the account: a restored database may only have older ones.
    pub(crate) fn epoch(&self, group: &str, access: Access) -> Option<i64> {
        self.seen(group)
            .filter(|_| access == Access::EndToEnd)
            .map(|seen| seen.epoch)
    }

    /// Accepts the key that a group lists for `member`, unless it is the accepted one: the rule
    /// for an account that the server can open ([`Access::Server`]).
    pub(crate) fn accept_listed(&mut self, member: &Member) {
        let pin = self.people.get(&member.account);
        if pin.is_none_or(|pin| pin.key() != member.key()) {
            self.put_key(&member.account, &member.fingerprint, &member.signing);
        }
    }

    /// Holds back everything for `member`, for whom the account knows more than one key, until the
    /// codes are compared.
    pub(crate) fn hold_listed(&mut self, member: &Member) {
        self.notify(
            &member.account,
            Notice::changed(
                KeyChange::NotConfirmed,
                &member.fingerprint,
                &member.signing,
            ),
        );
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
