mod approval;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::key::Kid;
use crate::ring::storage::JsonLength;
use crate::ring::{HeldGroup, KeyRing};
use crate::slot::check_id;
use crate::{Envelope, Keys, Random, Trust};

pub use crate::ring::snapshot::approval::RecordCheckpointApproval;

const SNAPSHOT: &str = "rsauth/record-snapshot/v1";
const CHECKPOINT: &str = "rsauth/record-checkpoint/v1";
const MAX_PLAINTEXT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SEALED_TEXT_BYTES: usize = (MAX_PLAINTEXT_BYTES + 64).div_ceil(3) * 4;

/// The device's expected record feed and completed boundary. Use the boundary from saved local
/// sync state when loading evidence, never one supplied by a repair response.
#[derive(Clone, Copy, Debug)]
pub struct SnapshotScope<'a> {
    pub account: &'a str,
    pub group: &'a str,
    pub feed: &'a str,
    pub boundary: &'a str,
}

impl SnapshotScope<'_> {
    fn check(&self) -> Result<(), VaultError> {
        check_id(self.account)?;
        check_id(self.group)?;
        if valid_field(self.feed) && valid_field(self.boundary) {
            Ok(())
        } else {
            Err(VaultError::Restored)
        }
    }

    fn fields(&self) -> [&[u8]; 4] {
        [self.account, self.group, self.feed, self.boundary].map(str::as_bytes)
    }

    fn feed_fields(&self) -> [&[u8]; 3] {
        [self.group, self.feed, self.boundary].map(str::as_bytes)
    }
}

/// One application record from the group named by the snapshot scope. Kind and ID together
/// identify a record in that feed. Version is the stable application version.
#[derive(Clone, Copy)]
pub struct SnapshotRecord<'a> {
    pub group: &'a str,
    pub kind: &'a str,
    pub id: &'a str,
    pub version: &'a str,
    pub envelope: &'a Envelope,
}

impl fmt::Debug for SnapshotRecord<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SnapshotRecord")
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    version: String,
    kid: String,
    digest: [u8; 32],
}

type Records = BTreeMap<String, BTreeMap<String, Witness>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence<R = Records> {
    history: String,
    position: i64,
    records: R,
}

/// Account-sealed evidence of which exact encrypted records a device accepted.
pub struct RecordSnapshot {
    account: String,
    group: String,
    feed: String,
    boundary: String,
    saved: Evidence,
}

impl fmt::Debug for RecordSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordSnapshot")
            .finish_non_exhaustive()
    }
}

/// Portable evidence from a trusted device. The record feed can store `sealed`.
/// Deliver `fingerprint` separately through the application's authenticated approval channel.
pub struct RecordCheckpoint {
    pub fingerprint: String,
    pub sealed: String,
}

impl fmt::Debug for RecordCheckpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordCheckpoint")
            .finish_non_exhaustive()
    }
}

/// Tracks a repair without changing the saved evidence or the key ring.
pub struct RecordRepair<'a> {
    group: &'a HeldGroup,
    saved: &'a RecordSnapshot,
    missing: BTreeSet<(&'a str, &'a str)>,
    rejected: bool,
}

impl fmt::Debug for RecordRepair<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordRepair")
            .field("missing", &self.missing.len())
            .finish_non_exhaustive()
    }
}

impl KeyRing {
    /// Records a complete feed boundary after the application has read and accepted its full
    /// inventory. New or changed records must use the current key. An older-key record may
    /// carry forward when it exactly matches prior evidence.
    pub fn record_snapshot<'a>(
        &self,
        scope: SnapshotScope<'_>,
        previous: Option<&RecordSnapshot>,
        records: impl IntoIterator<Item = SnapshotRecord<'a>>,
    ) -> Result<RecordSnapshot, VaultError> {
        scope.check()?;
        let (history, group) = self.snapshot_group(scope.group)?;
        if let Some(prior) = previous {
            prior.check(self, scope)?;
        }
        let mut saved = Records::new();
        let current_kid = group.keys().kid().to_string();
        for record in records {
            if record.group != scope.group {
                return Err(VaultError::Restored);
            }
            if ![record.kind, record.id, record.version]
                .into_iter()
                .all(valid_field)
            {
                return Err(VaultError::invalid(
                    "Invalid snapshot record identity or version.",
                ));
            }
            let witness = Witness::new(record);
            if previous.is_some_and(|prior| prior.matching_id(record, &witness.digest).is_some()) {
                group.key(&record.envelope.kid)?;
            } else if record.envelope.kid != current_kid {
                return Err(VaultError::OtherKey);
            }
            if saved
                .entry(record.kind.to_owned())
                .or_default()
                .insert(record.id.to_owned(), witness)
                .is_some()
            {
                return Err(VaultError::invalid("Duplicate record in snapshot."));
            }
        }
        Ok(RecordSnapshot::new(
            scope,
            Evidence {
                history: history.to_owned(),
                position: self.position,
                records: saved,
            },
        ))
    }

    /// Reopens evidence against the saved device boundary and the current verified ring.
    /// Missing, damaged, or mismatched evidence returns `Restored` so the app can review it.
    /// `OtherKey` allows retry with the proper retained account key.
    pub fn open_record_snapshot(
        &self,
        keys: &Keys,
        scope: SnapshotScope<'_>,
        sealed: Option<&str>,
    ) -> Result<RecordSnapshot, VaultError> {
        scope.check()?;
        let (kid, ciphertext) = evidence_parts(sealed)?;
        if kid != *keys.kid() {
            return Err(VaultError::OtherKey);
        }
        self.open_evidence(keys, SNAPSHOT, &scope.fields(), scope, ciphertext)
    }

    /// Opens a checkpoint against the expected feed and boundary and the checked sharing ring.
    /// The expected fingerprint must come from a trusted source outside the record response.
    /// The returned snapshot is scoped to the receiving account for later local storage.
    pub fn open_record_checkpoint(
        &self,
        scope: SnapshotScope<'_>,
        trusted_fingerprint: &str,
        sealed: Option<&str>,
    ) -> Result<RecordSnapshot, VaultError> {
        scope.check()?;
        let sealed = sealed
            .filter(|text| text.len() <= MAX_SEALED_TEXT_BYTES)
            .ok_or(VaultError::Restored)?;
        if trusted_fingerprint != checkpoint_fingerprint(sealed) {
            return Err(VaultError::Restored);
        }
        let (_, group) = self.snapshot_group(scope.group)?;
        group.header().ok_or(VaultError::Restored)?;
        let (kid, ciphertext) = evidence_parts(Some(sealed))?;
        let key = group
            .key(&kid.to_string())
            .map_err(|_| VaultError::Restored)?;
        self.open_evidence(&key, CHECKPOINT, &scope.feed_fields(), scope, ciphertext)
    }

    fn open_evidence(
        &self,
        keys: &Keys,
        label: &str,
        fields: &[&[u8]],
        scope: SnapshotScope<'_>,
        ciphertext: &str,
    ) -> Result<RecordSnapshot, VaultError> {
        let ciphertext = decode(ciphertext, "record evidence").map_err(|_| VaultError::Restored)?;
        let plain = keys
            .decrypt(label, fields, &ciphertext)
            .map_err(|_| VaultError::Restored)?;
        if plain.len() > MAX_PLAINTEXT_BYTES {
            return Err(VaultError::Restored);
        }
        let saved = serde_json::from_slice(&plain).map_err(|_| VaultError::Restored)?;
        let snapshot = RecordSnapshot::new(scope, saved);
        snapshot.check(self, scope)?;
        Ok(snapshot)
    }

    fn snapshot_group(&self, id: &str) -> Result<(&str, &HeldGroup), VaultError> {
        let history = self.history.as_deref().ok_or(VaultError::Restored)?;
        let group = self
            .group(id)
            .filter(|group| group.accepted() && !self.waiting.contains_key(id))
            .ok_or(VaultError::Restored)?;
        Ok((history, group))
    }
}

impl RecordSnapshot {
    fn new(scope: SnapshotScope<'_>, saved: Evidence) -> Self {
        Self {
            account: scope.account.to_owned(),
            group: scope.group.to_owned(),
            feed: scope.feed.to_owned(),
            boundary: scope.boundary.to_owned(),
            saved,
        }
    }

    /// Seals evidence for device storage. Save it atomically with the application's trusted
    /// boundary. It can be resealed under the new account key after an account rotation.
    pub fn seal(&self, source: &mut dyn Random, keys: &Keys) -> Result<String, VaultError> {
        self.seal_evidence(
            source,
            keys,
            SNAPSHOT,
            &self.scope().fields(),
            self.saved.position,
        )
    }

    /// Seals a previously verified live inventory with the current shared group key.
    /// Approve its fingerprint only for the exact app history and boundary this snapshot covers.
    pub fn seal_checkpoint(
        &self,
        ring: &KeyRing,
        trust: &Trust,
        source: &mut dyn Random,
    ) -> Result<RecordCheckpoint, VaultError> {
        let scope = self.scope();
        let group = self.check(ring, scope)?;
        group.header().ok_or(VaultError::Restored)?;
        if ring.holds(trust, group) {
            return Err(VaultError::invalid(
                "Compare the changed sharing key before publishing a record checkpoint.",
            ));
        }
        let sealed = self.seal_evidence(
            source,
            group.keys(),
            CHECKPOINT,
            &scope.feed_fields(),
            ring.position,
        )?;
        let fingerprint = checkpoint_fingerprint(&sealed);
        Ok(RecordCheckpoint {
            fingerprint,
            sealed,
        })
    }

    fn seal_evidence(
        &self,
        source: &mut dyn Random,
        keys: &Keys,
        label: &str,
        fields: &[&[u8]],
        position: i64,
    ) -> Result<String, VaultError> {
        let evidence = Evidence {
            history: self.saved.history.clone(),
            position,
            records: &self.saved.records,
        };
        let mut length = JsonLength::default();
        serde_json::to_writer(&mut length, &evidence).map_err(|_| VaultError::Seal)?;
        if length.0 > MAX_PLAINTEXT_BYTES {
            return Err(VaultError::invalid(
                "Record snapshot exceeds the size limit.",
            ));
        }
        let mut plain = Zeroizing::new(vec![0; length.0]);
        serde_json::to_writer(plain.as_mut_slice(), &evidence).map_err(|_| VaultError::Seal)?;
        let sealed = keys.encrypt(source, label, fields, &plain)?;
        Ok(format!("{}.{}", keys.kid(), encode(&sealed)))
    }

    /// Starts a repair against a current checked ring. The ring may have advanced or rotated
    /// since the snapshot as long as it is still on the same history and can open the group.
    pub fn repair<'a>(&'a self, ring: &'a KeyRing) -> Result<RecordRepair<'a>, VaultError> {
        let group = self.check(ring, self.scope())?;
        let missing = self
            .saved
            .records
            .iter()
            .flat_map(|(kind, records)| records.keys().map(move |id| (kind.as_str(), id.as_str())))
            .collect();
        Ok(RecordRepair {
            group,
            saved: self,
            missing,
            rejected: false,
        })
    }

    fn scope(&self) -> SnapshotScope<'_> {
        SnapshotScope {
            account: &self.account,
            group: &self.group,
            feed: &self.feed,
            boundary: &self.boundary,
        }
    }

    fn check<'a>(
        &self,
        ring: &'a KeyRing,
        scope: SnapshotScope<'_>,
    ) -> Result<&'a HeldGroup, VaultError> {
        let (history, group) = ring.snapshot_group(scope.group)?;
        if self.account != scope.account
            || self.group != scope.group
            || self.feed != scope.feed
            || self.saved.history != history
            || !(0..=ring.position).contains(&self.saved.position)
        {
            return Err(VaultError::Restored);
        }
        Ok(group)
    }

    fn matching_id(&self, record: SnapshotRecord<'_>, digest: &[u8; 32]) -> Option<(&str, &str)> {
        if record.group != self.group {
            return None;
        }
        let (kind, records) = self.saved.records.get_key_value(record.kind)?;
        let (id, saved) = records.get_key_value(record.id)?;
        (saved.version == record.version
            && saved.kid == record.envelope.kid
            && saved.digest == *digest)
            .then_some((kind.as_str(), id.as_str()))
    }
}

impl RecordRepair<'_> {
    /// Counts an exact cached copy as present. A missing or older cached copy is left for repair.
    pub fn retain(&mut self, record: SnapshotRecord<'_>) -> bool {
        let Some(identity) = self.saved.matching_id(record, &record_digest(record)) else {
            return false;
        };
        self.missing.remove(&identity);
        true
    }

    /// The kind and ID of each record the application still needs to request.
    pub fn missing(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.missing.iter().copied()
    }

    /// Verifies an expected reply before giving the app its historical key. Use the returned key
    /// only to open this exact envelope through the application's normal record decoder.
    pub fn accept(&mut self, record: SnapshotRecord<'_>) -> Result<Keys, VaultError> {
        let candidate = self.saved.matching_id(record, &record_digest(record));
        if let Some(identity) = candidate
            && !self.rejected
            && self.missing.contains(&identity)
            && let Ok(key) = self.group.key(&record.envelope.kid)
        {
            self.missing.remove(&identity);
            return Ok(key);
        }
        self.rejected = true;
        Err(VaultError::Restored)
    }

    /// Reports whether the inventory was completely repaired. Commit staged records and advance
    /// trusted state only for `Ok(true)`. Start a fresh attempt after a rejected reply.
    pub fn finish(self) -> Result<bool, VaultError> {
        if self.rejected {
            return Err(VaultError::Restored);
        }
        Ok(self.missing.is_empty())
    }
}

impl Witness {
    fn new(record: SnapshotRecord<'_>) -> Self {
        Self {
            version: record.version.to_owned(),
            kid: record.envelope.kid.clone(),
            digest: record_digest(record),
        }
    }
}

fn checkpoint_fingerprint(sealed: &str) -> String {
    encode(&Sha256::digest(sealed.as_bytes()))
}

fn evidence_parts(sealed: Option<&str>) -> Result<(Kid, &str), VaultError> {
    let (kid, ciphertext) = sealed
        .filter(|text| text.len() <= MAX_SEALED_TEXT_BYTES)
        .and_then(|text| text.split_once('.'))
        .ok_or(VaultError::Restored)?;
    Ok((
        Kid::parse(kid).map_err(|_| VaultError::Restored)?,
        ciphertext,
    ))
}

fn record_digest(record: SnapshotRecord<'_>) -> [u8; 32] {
    Sha256::digest(record.envelope.sealed.as_bytes()).into()
}

fn valid_field(field: &str) -> bool {
    !field.is_empty() && field.len() <= 4096
}
