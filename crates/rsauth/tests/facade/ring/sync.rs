//! The real key ring against a server that lies about its pages. Each page and each group read
//! goes through the checks of `Round` and `KeyRing`; the fixtures only change what is served.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsauth::RsAuth;
use rsauth::ports::SharingRepository;
use rsauth::vault::{
    Access, Caller, Changed, Envelope, GroupHeader, GroupPage, GroupState, KeyRing, Operation,
    PastKey, People, Person, VaultError, to_group, to_page,
};

use crate::ring::device::{Device, Team, group_id, query};
use crate::ring::world::Seeded;
use crate::ring::{CHILD, OTHER, ROOT, add, create, renew, share};

const SEED: u64 = 234;
const LABEL: &str = "rs-auth/sync-test/v1";
const MODES: [Access; 2] = [Access::EndToEnd, Access::Server];

type Problems = BTreeMap<String, VaultError>;

enum Fault {
    None,
    /// Serves this earlier page again, unchanged.
    Replay(GroupPage),
    /// Serves these groups at the current position, in pages and in individual reads.
    Groups(Vec<GroupState>),
    /// Stops answering after this many pages.
    DropAfter(usize),
    /// Leaves out the page with this index and serves the one behind it.
    Skip(usize),
}

struct FakeServer {
    store: Arc<dyn SharingRepository>,
    limit: usize,
    fault: Fault,
    served: Vec<GroupPage>,
}

impl FakeServer {
    async fn stored(&self, device: &Device, cursor: &str) -> GroupPage {
        let page = self
            .store
            .page(device.principal.user_id, query(cursor), self.limit)
            .await
            .unwrap()
            .unwrap();
        to_page(&page)
    }

    async fn page(&mut self, device: &Device, cursor: &str) -> Option<GroupPage> {
        let mut page = self.stored(device, cursor).await;
        match &self.fault {
            Fault::Replay(earlier) => page = earlier.clone(),
            Fault::Groups(groups) => page.groups.clone_from(groups),
            Fault::DropAfter(count) if self.served.len() == *count => return None,
            Fault::Skip(index) if self.served.len() == *index => {
                assert!(page.more, "the last page cannot be left out");
                // The last `after` wins in `query`, as it does for the real cursor.
                let mut next = format!("{cursor}&after={}", page.position);
                if let Some(group) = &page.after_group {
                    next = format!("{next}&afterGroup={group}");
                }
                page = self.stored(device, &next).await;
            }
            _ => {}
        }
        self.served.push(page.clone());
        Some(page)
    }

    async fn group(
        &self,
        auth: &RsAuth,
        device: &Device,
        id: &str,
        from: i64,
    ) -> Option<GroupState> {
        if let Fault::Groups(groups) = &self.fault
            && let Some(group) = groups.iter().find(|group| group.id == id)
        {
            return Some(group.clone());
        }
        let group = auth
            .sharing()
            .group(&device.principal, group_id(id), Some(from), None)
            .await
            .unwrap();
        Some(to_group(&group))
    }
}

#[derive(Debug, PartialEq)]
enum Failed {
    Dropped,
    Refused(VaultError),
}

/// A record that the owner sealed under one key of a group.
struct Record {
    group: &'static str,
    id: String,
    envelope: Envelope,
}

struct Scene {
    auth: RsAuth,
    store: Arc<dyn SharingRepository>,
    owner: Device,
    reader: Device,
    others: [Device; 2],
    random: Seeded,
    groups: Vec<&'static str>,
    records: Vec<Record>,
}

impl Scene {
    /// Three groups side by side, shared with the reader.
    async fn flat(access: Access) -> Self {
        Self::new(access, &[(ROOT, None), (CHILD, None), (OTHER, None)]).await
    }

    /// A group with another one inside, shared with the reader through the outer one.
    async fn nested(access: Access) -> Self {
        Self::new(access, &[(ROOT, None), (CHILD, Some(ROOT))]).await
    }

    async fn new(access: Access, groups: &[(&'static str, Option<&str>)]) -> Self {
        let mut random = Seeded::new(SEED);
        let (auth, store) = Team::in_memory().await;
        let Team { auth, a, b, c, d } = Team::register(auth, [access; 4], &mut random).await;
        let mut scene = Self {
            auth,
            store,
            owner: a,
            reader: b,
            others: [c, d],
            random,
            groups: groups.iter().map(|(id, _)| *id).collect(),
            records: Vec::new(),
        };
        let mut operations: Vec<_> = groups
            .iter()
            .map(|(id, parent)| create(id, *parent))
            .collect();
        for (id, _) in groups.iter().filter(|(_, parent)| parent.is_none()) {
            let inside: Vec<_> = groups
                .iter()
                .filter(|(_, parent)| *parent == Some(*id))
                .map(|(id, _)| *id)
                .collect();
            operations.push(share(id, vec![scene.reader.id()], &inside));
        }
        scene.edit(&operations).await;
        for (id, _) in groups.iter().filter(|(_, parent)| parent.is_none()) {
            scene.reader.accept(&scene.auth, id).await;
        }
        scene.current_sync().await;
        scene
    }

    async fn edit(&mut self, operations: &[Operation]) {
        let problems = self.owner.read_with(&self.auth, &mut self.random).await;
        assert!(problems.is_empty(), "owner read: {problems:?}");
        let plan = self
            .owner
            .prepare_with(&self.auth, operations, &mut People::new(), &mut self.random)
            .await
            .unwrap()
            .unwrap();
        self.owner.send(&self.auth, *plan).await.unwrap();
        for &group in &self.groups {
            let keys = self.owner.ring.group(group).unwrap().keys();
            let kid = keys.kid().to_string();
            if self.records.iter().any(|one| one.envelope.kid == kid) {
                continue;
            }
            let id = format!("{group}:{}", self.records.len());
            let text = serde_json::json!(id).to_string();
            let envelope = keys
                .seal_json(&mut self.random, LABEL, "record", &id, &text)
                .unwrap();
            self.records.push(Record {
                group,
                id,
                envelope,
            });
        }
    }

    /// Renews one group after another, so that each has a change number and a page of its own.
    async fn renew_each(&mut self, groups: &[&str]) {
        for group in groups {
            self.edit(&[renew(group)]).await;
        }
    }

    fn server(&self, limit: usize, fault: Fault) -> FakeServer {
        FakeServer {
            store: self.store.clone(),
            limit,
            fault,
            served: Vec::new(),
        }
    }

    /// One read as `docs/integration.md` describes it, up to the marks for complete records.
    async fn sync(&mut self, server: &mut FakeServer) -> Result<Problems, Failed> {
        let device = &mut self.reader;
        let mut round = device.ring.begin(device.access, &device.trust);
        loop {
            let Some(page) = server.page(device, &round.query()).await else {
                let caller = device.caller();
                let partial = device
                    .ring
                    .clone()
                    .apply(caller, &mut device.trust.clone(), round);
                assert!(matches!(partial, Err(VaultError::Invalid(_))));
                return Err(Failed::Dropped);
            };
            if !round.add(&device.keys, page).map_err(Failed::Refused)? {
                break;
            }
        }
        if round.revision() != device.revision {
            device.reload_trust(&self.auth).await;
        }
        let saved = device.trust.clone();
        let caller = Caller {
            identity: &device.identity,
            keys: &device.keys,
            access: device.access,
        };
        let waiting = device
            .ring
            .apply(caller, &mut device.trust, round)
            .map_err(Failed::Refused)?;
        let mut answers = Vec::new();
        for (id, from) in waiting {
            let group = server.group(&self.auth, device, &id, from).await;
            answers.push((id, group));
        }
        let problems = device
            .ring
            .retry(caller, &mut device.trust, answers)
            .map_err(Failed::Refused)?;
        if device.trust.worth_saving(&saved) {
            device.save_with(&self.auth, &mut self.random).await;
        }
        let before = device.ring.before_records();
        let read: Vec<_> = before.keys().cloned().collect();
        device.ring.after_records(&before, &read);
        Ok(problems)
    }

    /// Reads the current pages one by one and checks that nothing is missing afterwards.
    async fn current_sync(&mut self) {
        let mut server = self.server(1, Fault::None);
        assert_eq!(self.sync(&mut server).await, Ok(Problems::new()));
        for group in &self.groups {
            assert_eq!(kid(&self.reader, group), kid(&self.owner, group), "{group}");
        }
        self.assert_opens(self.records.len());
    }

    /// The reader still opens the first `count` records.
    fn assert_opens(&self, count: usize) {
        for record in &self.records[..count] {
            let group = self.reader.ring.group(record.group).unwrap();
            let opened = group
                .key(&record.envelope.kid)
                .and_then(|key| key.open_json(LABEL, "record", &record.id, &record.envelope))
                .unwrap_or_else(|error| panic!("{}: {error}", record.id));
            assert_eq!(opened.to_string(), serde_json::json!(record.id).to_string());
        }
    }
}

fn kid(device: &Device, group: &str) -> String {
    let group = device.ring.group(group).unwrap();
    group.keys().kid().to_string()
}

/// The key, the signed header and the reported people of each group the device holds.
fn verified(device: &Device) -> BTreeMap<String, (String, Option<GroupHeader>, Vec<Person>)> {
    device
        .ring
        .groups()
        .map(|(id, group)| {
            let state = (
                group.keys().kid().to_string(),
                group.header().cloned(),
                group.members().to_vec(),
            );
            (id.to_owned(), state)
        })
        .collect()
}

fn cursor(device: &Device) -> String {
    let mut ring = device.ring.clone();
    ring.begin(device.access, &device.trust).query()
}

#[tokio::test]
async fn a_stale_page_is_refused_and_a_current_read_completes() {
    for access in MODES {
        let mut scene = Scene::flat(access).await;
        scene.renew_each(&[ROOT]).await;
        let mut server = scene.server(50, Fault::None);
        assert_eq!(scene.sync(&mut server).await, Ok(Problems::new()));
        let earlier = server.served.remove(0);
        assert_eq!(earlier.groups[0].id, ROOT);

        scene.renew_each(&[ROOT, CHILD]).await;
        scene.current_sync().await;
        let before = (verified(&scene.reader), cursor(&scene.reader));
        let mut server = scene.server(50, Fault::Replay(earlier));
        assert_eq!(
            scene.sync(&mut server).await,
            Err(Failed::Refused(VaultError::Restored)),
            "{access:?}"
        );
        assert_eq!((verified(&scene.reader), cursor(&scene.reader)), before);
        scene.assert_opens(scene.records.len());

        scene.renew_each(&[OTHER]).await;
        scene.current_sync().await;
    }
}

#[tokio::test]
async fn a_stale_group_at_the_current_position_is_a_rollback() {
    for access in MODES {
        let mut scene = Scene::flat(access).await;
        scene.renew_each(&[ROOT]).await;
        let mut server = scene.server(50, Fault::None);
        assert_eq!(scene.sync(&mut server).await, Ok(Problems::new()));
        let earlier = server.served.remove(0).groups;

        scene.renew_each(&[ROOT]).await;
        scene.current_sync().await;
        let before = verified(&scene.reader);
        let mut server = scene.server(50, Fault::Groups(earlier));
        assert_eq!(
            scene.sync(&mut server).await,
            Ok(Problems::from([(ROOT.to_owned(), VaultError::Rollback)])),
            "{access:?}"
        );
        assert_eq!(verified(&scene.reader), before, "{access:?}");
        scene.assert_opens(scene.records.len());
        scene.current_sync().await;
    }
}

#[tokio::test]
async fn an_interrupted_sync_changes_nothing_and_starts_again() {
    for access in MODES {
        for pages in 0..3 {
            let mut scene = Scene::flat(access).await;
            let before = (verified(&scene.reader), cursor(&scene.reader));
            let known = scene.records.len();
            scene.renew_each(&[ROOT, CHILD, OTHER]).await;

            let mut server = scene.server(1, Fault::DropAfter(pages));
            assert_eq!(scene.sync(&mut server).await, Err(Failed::Dropped));
            assert_eq!(server.served.len(), pages);
            assert!(server.served.iter().all(|page| page.more));
            assert_eq!((verified(&scene.reader), cursor(&scene.reader)), before);
            scene.assert_opens(known);

            scene.renew_each(&[CHILD]).await;
            scene.current_sync().await;
        }
    }
}

#[tokio::test]
async fn a_missing_parent_page_is_refused_and_the_stored_ring_completes() {
    for access in MODES {
        let mut scene = Scene::nested(access).await;
        let before = verified(&scene.reader);
        let stored = scene.reader.ring.clone();
        let known = scene.records.len();
        // The first change renews both groups, the second only the inner one.
        scene.renew_each(&[ROOT, CHILD]).await;

        let mut server = scene.server(1, Fault::Skip(0));
        assert_eq!(
            scene.sync(&mut server).await,
            Ok(Problems::from([(CHILD.to_owned(), VaultError::Seal)])),
            "{access:?}"
        );
        assert_eq!(verified(&scene.reader), before, "{access:?}");
        scene.assert_opens(known);

        // A ring is stored only after a successful round, so its position is before the gap.
        scene.reader.ring = stored;
        scene.current_sync().await;
    }
}

/// Nothing in an honest page points at an unrelated group that was left out, so the round goes
/// through. The group stays at its last checked state until the next change or a read from before.
#[tokio::test]
async fn a_missing_page_of_an_unrelated_group_leaves_it_as_it_was() {
    for access in MODES {
        for reload in [true, false] {
            let mut scene = Scene::flat(access).await;
            let before = verified(&scene.reader);
            let stored = scene.reader.ring.clone();
            let known = scene.records.len();
            scene.renew_each(&[ROOT, CHILD, OTHER]).await;

            let mut server = scene.server(1, Fault::Skip(1));
            assert_eq!(scene.sync(&mut server).await, Ok(Problems::new()));
            let after = verified(&scene.reader);
            assert_eq!(after[CHILD], before[CHILD], "{access:?}");
            for group in [ROOT, OTHER] {
                assert_eq!(kid(&scene.reader, group), kid(&scene.owner, group));
            }
            scene.assert_opens(known);

            if reload {
                scene.reader.ring = stored;
            } else {
                scene.renew_each(&[CHILD]).await;
            }
            scene.current_sync().await;
        }
    }
}

/// Continues `device`'s ring without the server and returns what it would serve to `victim`.
async fn forge(
    scene: &mut Scene,
    mut device: Device,
    victim: &str,
    mut state: GroupState,
    batches: &[Vec<Operation>],
) -> GroupState {
    for batch in batches {
        let plan = device
            .prepare_with(&scene.auth, batch, &mut People::new(), &mut scene.random)
            .await
            .unwrap()
            .unwrap();
        let edit = plan.request().groups[0].clone();
        assert_eq!(edit.id, state.id);
        state.headers.extend(edit.headers);
        let grant = edit.grants.into_iter().find(|one| one.account == victim);
        state.grant = Some(grant.expect("a grant for the victim").sealed);
        let answer = Changed {
            history: OTHER.to_owned(),
            position: 1,
            revision: None,
        };
        device.ring.done(&mut device.trust, *plan, &answer);
        if let Some(past) = edit.past {
            state.past.push(PastKey {
                kid: past.kid,
                next_kid: kid(&device, &state.id),
                wrap: past.wrap,
            });
        }
    }
    state
}

/// Serves each lie to the reader and checks the exact answer and what is left on the device.
async fn refuse(scene: &mut Scene, lies: Vec<(&str, GroupState, VaultError)>) {
    let before = verified(&scene.reader);
    let ring = scene.reader.ring.clone();
    for (name, lie, error) in lies {
        let mut server = scene.server(50, Fault::Groups(vec![lie]));
        assert_eq!(
            scene.sync(&mut server).await,
            Ok(Problems::from([(ROOT.to_owned(), error)])),
            "{name}"
        );
        assert_eq!(verified(&scene.reader), before, "{name}");
        scene.assert_opens(scene.records.len());
        scene.reader.ring = ring.clone();
    }
    scene.current_sync().await;
}

/// The group as a new device reads it, with every header.
async fn from_the_start(scene: &Scene) -> GroupState {
    let mut server = scene.server(50, Fault::None);
    let page = server.page(&scene.reader, "since=0&seen=0").await.unwrap();
    page.groups.into_iter().find(|one| one.id == ROOT).unwrap()
}

#[tokio::test]
async fn a_chain_signed_by_somebody_else_does_not_replace_a_group() {
    let mut scene = Scene::flat(Access::EndToEnd).await;
    scene.renew_each(&[ROOT]).await;
    scene.current_sync().await;
    let victim = scene.reader.id();
    let real = from_the_start(&scene).await;
    assert_eq!(real.headers.len(), 2);
    let empty = GroupState {
        headers: Vec::new(),
        past: Vec::new(),
        ..real.clone()
    };
    let batches = [
        vec![create(ROOT, None), share(ROOT, vec![victim.clone()], &[])],
        vec![renew(ROOT)],
        vec![renew(ROOT)],
    ];
    // The victim accepted the keys of these people, but they manage nothing here.
    for mut forger in scene.others.clone() {
        forger.ring = KeyRing::new();
        forger.ring.begin(forger.access, &forger.trust);
        let mut forged = Vec::new();
        for count in 1..=batches.len() {
            let batches = &batches[..count];
            let state = empty.clone();
            forged.push(forge(&mut scene, forger.clone(), &victim, state, batches).await);
        }
        let [older, same, newer] = forged.try_into().unwrap();
        let mut newest = newer.clone();
        newest.headers.drain(..2);
        let mut behind = newest.clone();
        behind.headers.splice(0..0, real.headers.clone());
        let lies = vec![
            ("an older epoch", older, VaultError::Rollback),
            ("the epoch the victim saw", same, VaultError::Seal),
            ("a newer epoch", newer, VaultError::Seal),
            ("only a newer header", newest, VaultError::Unproven),
            ("behind the real headers", behind, VaultError::Seal),
        ];
        refuse(&mut scene, lies).await;
    }
}

#[tokio::test]
async fn a_stolen_device_does_not_go_on_from_before_a_renewal() {
    let mut scene = Scene::flat(Access::EndToEnd).await;
    let victim = scene.reader.id();
    let stolen = scene.owner.clone();
    let earlier = from_the_start(&scene).await;
    scene.owner.replace_sharing_key(&scene.auth).await;
    scene.renew_each(&[ROOT]).await;
    scene.current_sync().await;
    // The renewal signs once with the replaced key and once with the new one.
    assert_eq!(from_the_start(&scene).await.headers.len(), 3);
    let mut lies = Vec::new();
    for (name, count, error) in [
        ("behind the renewal", 1, VaultError::Rollback),
        ("the same epoch", 2, VaultError::Seal),
        ("a newer epoch", 3, VaultError::Seal),
    ] {
        let batches = vec![vec![renew(ROOT)]; count];
        let state = earlier.clone();
        let state = forge(&mut scene, stolen.clone(), &victim, state, &batches).await;
        lies.push((name, state, error));
    }
    refuse(&mut scene, lies).await;
}

#[tokio::test]
async fn a_new_header_needs_its_own_signature() {
    let mut scene = Scene::flat(Access::EndToEnd).await;
    let ring = scene.reader.ring.clone();
    let trust = scene.reader.trust.clone();
    scene.renew_each(&[ROOT]).await;
    let mut lie = from_the_start(&scene).await;
    lie.headers[1].signature = lie.headers[0].signature.clone();
    let before = verified(&scene.reader);
    let mut server = scene.server(50, Fault::Groups(vec![lie]));
    assert_eq!(
        scene.sync(&mut server).await,
        Ok(Problems::from([(ROOT.to_owned(), VaultError::Seal)]))
    );
    assert_eq!(verified(&scene.reader), before);
    (scene.reader.ring, scene.reader.trust) = (ring, trust);
    scene.current_sync().await;
}

/// A left out header behind the one that introduces the group is no reason for a false alarm.
#[tokio::test]
async fn the_newest_header_with_an_accepted_key_introduces_a_group() {
    let mut scene = Scene::flat(Access::EndToEnd).await;
    std::mem::swap(&mut scene.reader, &mut scene.others[0]);
    let reader = scene.reader.id();
    scene.edit(&[add(ROOT, vec![reader])]).await;
    scene.renew_each(&[ROOT, ROOT]).await;
    let mut state = from_the_start(&scene).await;
    assert_eq!(state.headers.len(), 3);
    state.headers.remove(1);
    let mut server = scene.server(50, Fault::Groups(vec![state]));
    assert_eq!(scene.sync(&mut server).await, Ok(Problems::new()));
    assert_eq!(kid(&scene.reader, ROOT), kid(&scene.owner, ROOT));
}
