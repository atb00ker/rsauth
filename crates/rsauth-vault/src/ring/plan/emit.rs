use std::collections::BTreeMap;

use crate::Random;
use crate::encoding::encode;
use crate::error::VaultError;
use crate::group::{
    Caller, GROUP_SCHEME, GrantRecipient, GroupHeader, MAX_MEMBERS, Member, Parent, PastKey,
    Person, SignedHeader, check, grant,
};
use crate::group_slots::{OwnKey, OwnSlot, seal_parent_slot};
use crate::identity::PublicKey;
use crate::keys::Keys;
use crate::memory::Access;
use crate::ring::plan::draft::Want;
use crate::ring::plan::policy::closed_to;
use crate::ring::{GroupEdit, HeldGroup, KeyRing, People, Place, ReplacedKey};
use crate::trust::{Pin, Trust};

pub(super) struct Emitter<'a> {
    ring: &'a KeyRing,
    caller: Caller<'a>,
    trust: &'a Trust,
    people: &'a People,
    own_public: PublicKey,
}

impl<'a> Emitter<'a> {
    pub(super) fn new(
        ring: &'a KeyRing,
        caller: Caller<'a>,
        trust: &'a Trust,
        people: &'a People,
    ) -> Self {
        Self {
            ring,
            caller,
            trust,
            people,
            own_public: caller.identity.public(),
        }
    }

    pub(super) fn emit(
        &self,
        source: &mut dyn Random,
        id: &str,
        want: &Want,
        after: &BTreeMap<String, HeldGroup>,
    ) -> Result<(GroupEdit, HeldGroup), VaultError> {
        let old = self.ring.group(id);
        let keys = match old {
            Some(old) if !want.fresh => old.keys.clone(),
            _ => Keys::generate(source),
        };
        let mut edit = GroupEdit {
            id: id.to_owned(),
            new: old.is_none(),
            own: None,
            headers: Vec::new(),
            grants: Vec::new(),
            slot: None,
            past: None,
        };
        let mut past = old.map_or_else(Vec::new, |group| group.past.clone());
        if let Some(old) = old
            && want.fresh
        {
            let replaced = ReplacedKey {
                kid: old.keys.kid().to_string(),
                wrap: keys.wrap_past(source, &old.keys)?,
            };
            past.push(PastKey {
                kid: replaced.kid.clone(),
                next_kid: keys.kid().to_string(),
                wrap: replaced.wrap.clone(),
            });
            edit.past = Some(replaced);
        }
        let place = if want.shared {
            self.shared(source, &mut edit, &keys, want, after)?
        } else {
            let origin = match old.map(|old| &old.place) {
                Some(Place::Private { origin, .. }) if !want.fresh => *origin,
                _ => *self.caller.keys.kid(),
            };
            let own = OwnKey {
                keys: keys.clone(),
                origin,
                parent: want.parent.clone(),
            };
            edit.own = Some(OwnSlot::seal(source, self.caller.keys, id, &own)?);
            Place::Private {
                origin,
                parent: want.parent.clone(),
            }
        };
        Ok((
            edit,
            HeldGroup {
                keys,
                past,
                mark: None,
                place,
            },
        ))
    }

    fn shared(
        &self,
        source: &mut dyn Random,
        edit: &mut GroupEdit,
        keys: &Keys,
        want: &Want,
        after: &BTreeMap<String, HeldGroup>,
    ) -> Result<Place, VaultError> {
        let id = edit.id.as_str();
        let old = self.ring.group(id);
        let head = old.and_then(HeldGroup::header);
        let parent = self.parent(want, after)?;
        let above = parent.and_then(|(_, group)| group.header());
        let (members, grants) = self.members(id, want, head, above)?;
        edit.grants = grant(source, keys, id, &grants)?;
        let named_parent = parent.map(|(id, group)| Parent {
            group: id.to_owned(),
            kid: group.keys.kid().to_string(),
        });
        if let Some((id_parent, group)) = parent
            && (want.fresh || head.is_none_or(|head| head.parent != named_parent))
        {
            let mut ancestors = std::iter::successors(Some(group), |ancestor| {
                let id = ancestor.parent()?;
                after.get(id).or_else(|| self.ring.group(id))
            })
            .take(2);
            if let Some(account) =
                ancestors.find_map(|ancestor| closed_to(self.caller, self.trust, ancestor))
            {
                return Err(VaultError::KeyChanged(account.to_owned()));
            }
            edit.slot = Some(seal_parent_slot(
                source,
                (id_parent, &group.keys),
                (id, keys),
            )?);
        }
        let (epoch, previous) = match old.map(|group| &group.place) {
            Some(Place::Shared { header, digest, .. }) => {
                (next_epoch(header.epoch)?, Some(digest.clone()))
            }
            _ => (1, None),
        };
        let actor = self.caller.identity.account();
        let mut header = GroupHeader {
            scheme: GROUP_SCHEME.to_owned(),
            group: id.to_owned(),
            epoch,
            kid: keys.kid().to_string(),
            check: encode(check(keys).as_ref()),
            previous,
            parent: named_parent,
            signer: actor.to_owned(),
            members,
        };
        self.bridge(head, &mut header, &mut edit.headers)?;
        let signed = SignedHeader::new(&header, self.caller.identity)?;
        let digest = signed.digest();
        edit.headers.push(signed);
        let members = header
            .own_people()
            .map(|member| {
                let before = old.and_then(|group| {
                    group
                        .members()
                        .iter()
                        .find(|person| person.account == member.account)
                });
                let key = if member.account == actor
                    || grants
                        .iter()
                        .any(|recipient| recipient.account == member.account)
                {
                    member.key()
                } else {
                    before.map_or(member.key(), Person::key)
                };
                let vouch = before
                    .filter(|person| person.key() == key)
                    .and_then(|person| person.vouch.clone());
                Person {
                    account: member.account.clone(),
                    accepted: member.account == actor
                        || before.is_some_and(|person| person.accepted),
                    open: if member.account == actor {
                        self.caller.access == Access::Server
                    } else {
                        before.is_none_or(|person| person.open)
                    },
                    fingerprint: key.fingerprint.to_owned(),
                    signing: key.signing.to_owned(),
                    vouch,
                }
            })
            .collect();
        let accepted = header.member(actor).is_some_and(|one| !one.inherited)
            || parent.is_some_and(|(_, group)| group.accepted());
        Ok(Place::Shared {
            header: Box::new(header),
            digest,
            accepted,
            members,
        })
    }

    fn parent<'b>(
        &'b self,
        want: &'b Want,
        after: &'b BTreeMap<String, HeldGroup>,
    ) -> Result<Option<(&'b str, &'b HeldGroup)>, VaultError> {
        want.parent
            .as_deref()
            .map(|id| {
                let parent = after
                    .get(id)
                    .or_else(|| self.ring.group(id))
                    .filter(|group| group.header().is_some())
                    .ok_or_else(|| VaultError::invalid("the shared parent is unavailable"))?;
                Ok((id, parent))
            })
            .transpose()
    }

    fn members(
        &self,
        id: &str,
        want: &Want,
        before: Option<&GroupHeader>,
        parent: Option<&GroupHeader>,
    ) -> Result<(Vec<Member>, Vec<GrantRecipient>), VaultError> {
        let mut members = BTreeMap::<_, Member>::new();
        if let Some(parent) = parent {
            for manager in parent.managers() {
                let mut inherited = manager.clone();
                inherited.inherited = !want.own.contains(&manager.account);
                members.insert(manager.account.clone(), inherited);
            }
        }

        let mut grants = Vec::new();
        let recipients = self
            .ring
            .grant_recipients(id, want)
            .collect::<std::collections::BTreeSet<_>>();
        for account in &want.own {
            let listed = before.and_then(|head| head.member(account));
            let parent_manager = members.get(account);
            let mut member = if recipients.contains(account.as_str()) {
                let key = self.public_key(account, listed.or(parent_manager))?;
                let member = Member {
                    account: account.clone(),
                    fingerprint: key.fingerprint(account)?,
                    signing: key.signing.clone(),
                    manager: want.managers.contains(account),
                    inherited: false,
                };
                grants.push(GrantRecipient {
                    account: account.clone(),
                    key: key.clone(),
                });
                member
            } else {
                if self.caller.access == Access::EndToEnd && self.people.contains_key(account) {
                    self.public_key(account, listed.or(parent_manager))?;
                }
                listed.or(parent_manager).cloned().ok_or(VaultError::Seal)?
            };
            if let Some(manager) = parent_manager {
                if member.key() != manager.key() {
                    return Err(VaultError::KeyChanged(account.clone()));
                }
                member.manager = true;
            } else {
                member.manager = want.managers.contains(account);
            }
            member.inherited = false;
            members.insert(account.clone(), member);
        }
        if members.len() > MAX_MEMBERS {
            return Err(VaultError::invalid(format!(
                "a group has at most {MAX_MEMBERS} members"
            )));
        }
        if !members
            .get(self.caller.identity.account())
            .is_some_and(|member| member.manager)
        {
            return Err(VaultError::invalid("the caller must remain a manager"));
        }
        Ok((members.into_values().collect(), grants))
    }

    fn public_key(&self, account: &str, listed: Option<&Member>) -> Result<&PublicKey, VaultError> {
        if account == self.caller.identity.account() {
            return Ok(&self.own_public);
        }
        let public = self
            .people
            .get(account)
            .and_then(Option::as_ref)
            .ok_or_else(|| VaultError::invalid("somebody has no active sharing account"))?;
        if self.caller.access == Access::EndToEnd {
            if self.trust.held(account) {
                return Err(VaultError::KeyChanged(account.to_owned()));
            }
            // Somebody whom another manager added: their key goes on as listed, or, unless changes
            // stop here, as the server reports it now. It is not accepted by that.
            let pin = self.trust.pin(account);
            let known = pin
                .map(Pin::key)
                .or_else(|| listed.map(Member::key))
                .ok_or_else(|| VaultError::Untrusted(account.to_owned()))?;
            if (pin.is_some() || self.trust.stops_on_change())
                && (known.fingerprint != public.fingerprint(account)?
                    || known.signing != public.signing)
            {
                return Err(VaultError::KeyChanged(account.to_owned()));
            }
        }
        Ok(public)
    }

    fn bridge(
        &self,
        before: Option<&GroupHeader>,
        header: &mut GroupHeader,
        signed: &mut Vec<SignedHeader>,
    ) -> Result<(), VaultError> {
        let Some(before) = before else {
            return Ok(());
        };
        let actor = self.caller.identity.account();
        let previous = before.manager(actor).ok_or(VaultError::Seal)?;
        let current = header.manager(actor).ok_or(VaultError::Seal)?;
        if previous.key() == current.key() {
            return Ok(());
        }
        let signer = self
            .trust
            .own(self.caller.identity, &previous.fingerprint)?;
        if signer.public().signing != previous.signing {
            return Err(VaultError::Seal);
        }
        let mut bridge = header.clone();
        bridge
            .members
            .retain(|member| before.member(&member.account).is_some());
        let first = SignedHeader::new(&bridge, &signer)?;
        header.epoch = next_epoch(header.epoch)?;
        header.previous = Some(first.digest());
        signed.push(first);
        Ok(())
    }
}

fn next_epoch(epoch: i64) -> Result<i64, VaultError> {
    epoch
        .checked_add(1)
        .ok_or_else(|| VaultError::invalid("the group epoch is out of range"))
}
