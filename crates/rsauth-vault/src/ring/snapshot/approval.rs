use serde::{Deserialize, Serialize};

use crate::error::VaultError;
use crate::frame::frame;
use crate::identity::signed_by;
use crate::memory::Access;
use crate::ring::{KeyRing, Place, RecordCheckpoint, RecordSnapshot, SnapshotScope};
use crate::slot::check_id;
use crate::{Caller, Random, Trust};

const APPROVAL: &str = "rsauth/record-checkpoint-approval/v1";
const SIGNATURE_TEXT_LEN: usize = 86;
const FINGERPRINT_TEXT_LEN: usize = 43;

/// A current group manager's signed approval of a record checkpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordCheckpointApproval {
    pub publisher: String,
    pub fingerprint: String,
    pub position: i64,
    pub signature: String,
}

struct CheckpointAuthority<'a> {
    history: &'a str,
    signing: &'a str,
    headers: Vec<&'a str>,
}

impl CheckpointAuthority<'_> {
    fn message(&self, scope: SnapshotScope<'_>, approval: &RecordCheckpointApproval) -> Vec<u8> {
        let position = approval.position.to_be_bytes();
        let mut fields = vec![
            self.history.as_bytes(),
            scope.group.as_bytes(),
            scope.feed.as_bytes(),
            scope.boundary.as_bytes(),
            approval.publisher.as_bytes(),
            approval.fingerprint.as_bytes(),
            &position,
        ];
        fields.extend(self.headers.iter().map(|digest| digest.as_bytes()));
        frame(APPROVAL, &fields)
    }
}

impl KeyRing {
    /// Verifies a manager's approval against the current checked group and ancestor headers,
    /// then opens the exact checkpoint. The app supplies the expected feed and boundary.
    pub fn open_approved_record_checkpoint(
        &self,
        scope: SnapshotScope<'_>,
        trust: &Trust,
        approval: &RecordCheckpointApproval,
        sealed: Option<&str>,
    ) -> Result<RecordSnapshot, VaultError> {
        scope.check()?;
        if approval.signature.len() != SIGNATURE_TEXT_LEN
            || approval.fingerprint.len() != FINGERPRINT_TEXT_LEN
            || !(0..=self.position).contains(&approval.position)
        {
            return Err(VaultError::Restored);
        }
        let authority = self.checkpoint_authority(scope.group, &approval.publisher, trust)?;
        if !signed_by(
            authority.signing,
            &authority.message(scope, approval),
            &approval.signature,
        ) {
            return Err(VaultError::Restored);
        }
        self.open_record_checkpoint(scope, &approval.fingerprint, sealed)
    }

    fn checkpoint_authority(
        &self,
        id: &str,
        publisher: &str,
        trust: &Trust,
    ) -> Result<CheckpointAuthority<'_>, VaultError> {
        check_id(publisher)?;
        if self.access != Access::EndToEnd {
            return Err(VaultError::invalid(
                "Checkpoint approvals require end-to-end sharing.",
            ));
        }
        if self.position < trust.position() {
            return Err(VaultError::Restored);
        }
        let (history, group) = self.snapshot_group(id)?;
        if self.holds(trust, group) {
            return Err(VaultError::Restored);
        }
        let member = group
            .header()
            .and_then(|header| header.manager(publisher))
            .ok_or(VaultError::Restored)?;
        if trust.held(publisher)
            || trust
                .pin(publisher)
                .is_some_and(|pin| pin.key() != member.key())
        {
            return Err(VaultError::Restored);
        }
        let mut current = group;
        let mut headers = Vec::new();
        loop {
            let Place::Shared {
                header,
                digest,
                members,
                ..
            } = &current.place
            else {
                return Err(VaultError::Restored);
            };
            let manager = header.manager(publisher).ok_or(VaultError::Restored)?;
            let seen = trust.seen(&header.group).ok_or(VaultError::Restored)?;
            if manager.key() != member.key() || seen.epoch != header.epoch || seen.digest != *digest
            {
                return Err(VaultError::Restored);
            }
            headers.push(digest.as_str());
            let Some(parent) = current.parent() else {
                if !members.iter().any(|person| {
                    person.account == publisher && person.accepted && person.key() == manager.key()
                }) {
                    return Err(VaultError::Restored);
                }
                break;
            };
            if headers.len() == 3 {
                return Err(VaultError::Restored);
            }
            (_, current) = self.snapshot_group(parent)?;
        }
        Ok(CheckpointAuthority {
            history,
            signing: &member.signing,
            headers,
        })
    }
}

impl RecordSnapshot {
    /// Seals an inventory and signs its approval as the current checked group manager.
    /// Both values can travel through app-owned storage.
    pub fn approve_checkpoint(
        &self,
        ring: &KeyRing,
        caller: Caller<'_>,
        trust: &Trust,
        source: &mut dyn Random,
    ) -> Result<(RecordCheckpoint, RecordCheckpointApproval), VaultError> {
        ring.check_access(caller.access)?;
        let scope = self.scope();
        let publisher = caller.identity.account();
        if publisher != scope.account {
            return Err(VaultError::Restored);
        }
        let authority = ring.checkpoint_authority(scope.group, publisher, trust)?;
        if authority.signing != caller.identity.public().signing {
            return Err(VaultError::Restored);
        }
        let checkpoint = self.seal_checkpoint(ring, trust, source)?;
        let mut approval = RecordCheckpointApproval {
            publisher: publisher.to_owned(),
            fingerprint: checkpoint.fingerprint.clone(),
            position: ring.position,
            signature: String::new(),
        };
        approval.signature = caller.identity.sign(&authority.message(scope, &approval));
        Ok((checkpoint, approval))
    }
}
