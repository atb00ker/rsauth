use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsauth::ports::SharingRepository;

use rsauth::vault::{Access, Envelope, KeyRing, Operation, People, Random, VaultError, page_of};
use rsauth::{AuthError, RsAuth, Since};

use crate::plain::agreement::{change, header};
use crate::ring::device::{Device, Team, group_id, query};
use crate::ring::rotation::rotate_with;
use crate::ring::{add, create, move_group, remove, renew, share};

const LABEL: &str = "rs-auth/history-test/v1";
const GROUPS: [&str; 6] = [
    "0198c3d2-7890-7000-8000-000000000101",
    "0198c3d2-7890-7000-8000-000000000102",
    "0198c3d2-7890-7000-8000-000000000103",
    "0198c3d2-7890-7000-8000-000000000104",
    "0198c3d2-7890-7000-8000-000000000105",
    "0198c3d2-7890-7000-8000-000000000106",
];

const ACCESS: [Access; 4] = [
    Access::OnlyMyDevices,
    Access::Server,
    Access::OnlyMyDevices,
    Access::Server,
];

pub(super) struct Seeded(u64);

impl Seeded {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        // SplitMix64 keeps test choices and fixture bytes repeatable for each seed.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    fn choose(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

impl Random for Seeded {
    fn fill(&mut self, bytes: &mut [u8]) {
        for part in bytes.chunks_mut(8) {
            part.copy_from_slice(&self.next().to_le_bytes()[..part.len()]);
        }
    }
}

struct Probe {
    id: String,
    envelope: Envelope,
}

struct Expected {
    parent: Option<usize>,
    members: BTreeMap<usize, bool>,
    managers: BTreeSet<usize>,
    left: BTreeSet<usize>,
    records: Vec<Probe>,
}

impl Expected {
    fn root(invitee: usize) -> Self {
        Self {
            parent: None,
            members: BTreeMap::from([(0, true), (invitee, true)]),
            managers: BTreeSet::from([0]),
            left: BTreeSet::new(),
            records: Vec::new(),
        }
    }

    fn child(parent: usize) -> Self {
        Self {
            parent: Some(parent),
            members: BTreeMap::new(),
            managers: BTreeSet::new(),
            left: BTreeSet::new(),
            records: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Add(usize, usize),
    Accept(usize, usize),
    Leave(usize, usize),
    Rejoin(usize, usize),
    Remove(usize, usize),
    Move(usize, usize),
    Managers(usize, usize),
    Renew(usize),
    Chores,
}

pub(super) struct World {
    auth: RsAuth,
    paging: Arc<dyn SharingRepository>,
    devices: [[Device; 2]; 4],
    ledger: [Expected; 6],
    random: Seeded,
    seed: u64,
    tick: usize,
}

impl World {
    pub(super) async fn new(seed: u64) -> Self {
        let mut random = Seeded::new(seed);
        let (auth, paging) = Team::in_memory().await;
        let team = Team::register(auth, ACCESS, &mut random).await;
        Self::start(seed, random, team, paging).await
    }

    #[cfg(all(feature = "postgres", feature = "opaque"))]
    pub(super) async fn on_postgres(seed: u64, pool: sqlx::PgPool) -> Self {
        use rsauth::opaque::{Registration, generate_setup};
        use rsauth::{AuthConfig, ClientInfo, EncryptionConfig, Signups};
        use rsauth_core::testing::{Fakes, SERVER};

        use crate::fixture::{PASSWORD, SETUP};

        rsauth::migrate(&pool).await.unwrap();
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(generate_setup())
            .registration(Signups::Open)
            .encryption(EncryptionConfig::new(Fakes::ENCRYPTION_KEY).unwrap())
            .build()
            .unwrap();
        let auth = RsAuth::builder()
            .pool(pool.clone())
            .config(config)
            .build()
            .await
            .unwrap();
        let client = ClientInfo::new(None, "ring-conformance");
        let opaque = auth.opaque().unwrap();
        let mut principals = Vec::new();
        for name in ["root", "bob", "carol", "dana"] {
            let (registration, request) = Registration::start(PASSWORD).unwrap();
            let step = opaque.register_start(name, &request).await.unwrap();
            let record = registration.finish(PASSWORD, &step.response).unwrap();
            let signed = opaque
                .register_finish(
                    step.token.expose(),
                    name,
                    Some(SETUP),
                    &record.upload,
                    &client,
                )
                .await
                .unwrap();
            principals.push(auth.service().verify(signed.token.expose()).await.unwrap());
        }
        let mut random = Seeded::new(seed);
        let team =
            Team::with_principals(auth, ACCESS, &mut random, principals.try_into().unwrap()).await;
        let paging = Arc::new(rsauth_postgres::SqlxSharingRepository::new(pool));
        Self::start(seed, random, team, paging).await
    }

    async fn start(
        seed: u64,
        random: Seeded,
        Team { auth, a, b, c, d }: Team,
        paging: Arc<dyn SharingRepository>,
    ) -> Self {
        let mut world = Self {
            auth,
            paging,
            devices: [a, b, c, d].map(|device| [device.clone(), device]),
            ledger: [
                Expected::root(1),
                Expected::root(2),
                Expected::child(0),
                Expected::child(0),
                Expected::child(1),
                Expected::child(1),
            ],
            random,
            seed,
            tick: 0,
        };
        let operations = vec![
            create(GROUPS[0], None),
            create(GROUPS[1], None),
            create(GROUPS[2], Some(GROUPS[0])),
            create(GROUPS[3], Some(GROUPS[0])),
            create(GROUPS[4], Some(GROUPS[1])),
            create(GROUPS[5], Some(GROUPS[1])),
            share(GROUPS[0], vec![world.account(1)], &[GROUPS[2], GROUPS[3]]),
            share(GROUPS[1], vec![world.account(2)], &[GROUPS[4], GROUPS[5]]),
        ];
        world.edit(0, &operations).await;
        for (root, account) in [(0, 1), (1, 2)] {
            world.accept(root, account, 0).await;
        }
        world
    }

    fn renewed_by(&self, step: Step) -> Vec<(usize, String)> {
        let (Step::Renew(group) | Step::Remove(group, _) | Step::Move(group, _)) = step else {
            return Vec::new();
        };
        std::iter::once(group)
            .chain(
                self.ledger
                    .iter()
                    .enumerate()
                    .filter_map(|(id, entry)| (entry.parent == Some(group)).then_some(id)),
            )
            .map(|id| {
                (
                    id,
                    self.ledger[id].records.last().unwrap().envelope.kid.clone(),
                )
            })
            .collect()
    }

    fn account(&self, user: usize) -> String {
        self.devices[user][0].id()
    }

    fn parent_access(&self, group: usize, user: usize) -> bool {
        self.ledger[group]
            .parent
            .is_some_and(|parent| self.ledger[parent].members.get(&user) == Some(&true))
    }

    fn visible(&self, group: usize, user: usize) -> bool {
        self.ledger[group].members.contains_key(&user) || self.parent_access(group, user)
    }

    fn context(&self) -> String {
        format!("seed {} step {}", self.seed, self.tick)
    }

    pub(super) async fn history(&mut self, steps: usize) {
        self.lifecycle().await;
        self.check(false).await;
        self.interleaved_renewals().await;
        for tick in 1..=steps {
            self.tick = tick;
            let step = self.choose();
            let previous = self.renewed_by(step);
            self.apply(step).await;
            self.check(tick % 5 == 0).await;
            for (group, kid) in previous {
                let current = &self.ledger[group].records.last().unwrap().envelope.kid;
                assert_ne!(
                    current,
                    &kid,
                    "{}: {step:?} left the key unchanged",
                    self.context()
                );
            }
        }
        self.run_chores(0).await;
        self.check(true).await;
        for user in 0..self.devices.len() {
            let mut fresh = self.devices[user][0].clone();
            fresh.ring = KeyRing::new();
            fresh.reload_trust(&self.auth).await;
            assert!(
                fresh
                    .read_with(&self.auth, &mut self.random)
                    .await
                    .is_empty(),
                "{} fresh read",
                self.context()
            );
            self.check_device(user, &fresh);
            let problems = self.devices[user][1]
                .read_with(&self.auth, &mut self.random)
                .await;
            assert!(
                problems.is_empty(),
                "{} returning read: {problems:?}",
                self.context()
            );
            self.check_device(user, &self.devices[user][1]);
        }
    }

    pub(super) async fn shared_manager_rotation(&mut self) {
        let context = self.context();
        let manager = self.account(1);
        let reader = self.account(2);
        self.edit(
            0,
            &[
                Operation::Managers {
                    group: GROUPS[0].to_owned(),
                    people: vec![manager],
                },
                add(GROUPS[2], vec![reader]),
            ],
        )
        .await;
        self.ledger[0].managers.insert(1);
        self.ledger[2].members.insert(2, false);
        self.accept(2, 2, 0).await;
        self.check(true).await;

        self.tick = 1;
        self.edit(0, &[renew(GROUPS[0])]).await;
        self.check(false).await;
        let primary = &mut self.devices[1][0];
        let previous_vault = self.auth.vault().get(&primary.principal).await.unwrap();
        rotate_with(&self.auth, primary, false, &mut self.random)
            .await
            .unwrap_or_else(|error| panic!("{context}: manager rotation: {error}"));
        let rotated = self.auth.vault().get(&primary.principal).await.unwrap();
        assert_ne!(previous_vault.kid, rotated.kid, "{context}");
        assert_eq!(previous_vault.epoch + 1, rotated.epoch, "{context}");

        self.tick = 2;
        self.apply(Step::Leave(2, 2)).await;
        let previous = self.ledger[2].records.last().unwrap().envelope.kid.clone();
        assert!(
            self.run_chores_for(1, 0).await,
            "{context}: manager had no child renewal"
        );
        self.drain_chores().await;
        self.check(false).await;
        let current = &self.ledger[2].records.last().unwrap().envelope.kid;
        assert_ne!(current, &previous, "{context}: child key was unchanged");

        let [primary, offline] = &mut self.devices[1];
        offline.keys = primary.keys.clone();
        offline.reload_trust(&self.auth).await;
        let problems = offline.read_with(&self.auth, &mut self.random).await;
        assert!(
            problems.is_empty(),
            "{context}: returning manager: {problems:?}"
        );
        self.check_device(1, &self.devices[1][1]);
    }

    async fn drain_chores(&mut self) {
        for _ in 0..3 {
            let mut work = false;
            for user in 0..self.devices.len() {
                work |= self.run_chores_for(user, 0).await;
            }
            if !work {
                return;
            }
        }
        panic!("{}: chores did not settle in three rounds", self.context());
    }

    async fn interleaved_renewals(&mut self) {
        let context = self.context();
        let operations = [renew(GROUPS[self.random.choose(2)])];
        let backup = &mut self.devices[0][1];
        assert!(
            backup
                .read_with(&self.auth, &mut self.random)
                .await
                .is_empty(),
            "{context}: preparing the concurrent edit"
        );
        let pending = backup
            .prepare_with(
                &self.auth,
                &operations,
                &mut People::new(),
                &mut self.random,
            )
            .await
            .unwrap_or_else(|error| panic!("{context}: preparing the concurrent edit: {error}"))
            .unwrap();
        let mut reader = self.devices[0][1].clone();
        reader.ring = KeyRing::new();
        self.auth.sharing().get(&reader.principal).await.unwrap();
        let mut round = reader.ring.begin(reader.access, &reader.trust);
        let first = self
            .paging
            .page(reader.principal.user_id, query(&round.query()), 1)
            .await
            .unwrap()
            .unwrap();
        assert!(
            round.add(&reader.keys, page_of(&first)).unwrap(),
            "{context}: expected a second page"
        );

        self.edit(0, &operations).await;
        assert!(
            matches!(
                self.devices[0][1].send(&self.auth, *pending).await,
                Err(AuthError::SharingConflict)
            ),
            "{context}: the concurrent edit should conflict"
        );
        self.check(false).await;
        let problems = reader
            .finish_read(
                &self.auth,
                &mut self.random,
                Some((self.paging.as_ref(), 1)),
                round,
            )
            .await;
        assert!(
            problems.is_empty(),
            "{context}: paged read after a write: {problems:?}"
        );
        self.check_device(0, &reader);
        self.edit(1, &operations).await;
        self.check(true).await;
    }

    async fn lifecycle(&mut self) {
        let context = self.context();
        for (user, closes) in [(1, false), (3, true)] {
            let [primary, secondary] = &mut self.devices[user];
            assert!(
                primary
                    .read_with(&self.auth, &mut self.random)
                    .await
                    .is_empty(),
                "{context}"
            );
            rotate_with(&self.auth, primary, closes, &mut self.random)
                .await
                .unwrap_or_else(|error| panic!("{context}: rotation for {user}: {error}"));
            let page = self
                .auth
                .sharing()
                .page(&secondary.principal, Since::default())
                .await
                .unwrap();
            let mut round = secondary.ring.begin(secondary.access, &secondary.trust);
            assert_eq!(
                round.add(&secondary.keys, page_of(&page)),
                Err(VaultError::OtherKey),
                "{context}"
            );
            secondary.keys = primary.keys.clone();
            secondary.access = primary.access;
            secondary.reload_trust(&self.auth).await;
            assert!(
                secondary
                    .read_with(&self.auth, &mut self.random)
                    .await
                    .is_empty(),
                "{context}"
            );
        }

        let [primary, secondary] = &mut self.devices[3];
        let stored = self.auth.vault().get(&primary.principal).await.unwrap();
        let closed = header(&stored);
        assert_eq!(closed.access(), Access::OnlyMyDevices, "{context}");
        let (request, expected) = primary
            .keys
            .change(&closed, Some(closed.epoch))
            .open_to_server(
                &mut self.random,
                self.auth.vault().server_key(),
                &primary.id(),
            )
            .unwrap()
            .finish()
            .unwrap();
        let reopened = self
            .auth
            .vault()
            .change(&primary.principal, change(&request))
            .await
            .unwrap();
        assert_eq!(header(&reopened), expected, "{context}");
        assert_eq!(expected.kid, closed.kid, "{context}");
        assert_eq!(expected.access(), Access::Server, "{context}");
        primary.access = Access::Server;
        secondary.access = Access::Server;

        let account = primary.id();
        let key = primary.identity.public();
        for user in [0, 2] {
            let [first, second] = &mut self.devices[user];
            first.trust.accept(&account, &key, true).unwrap();
            first.save_with(&self.auth, &mut self.random).await;
            second.reload_trust(&self.auth).await;
        }
    }

    fn choose(&mut self) -> Step {
        let group = self.random.choose(GROUPS.len());
        let peer = self.random.choose(self.devices.len() - 1) + 1;
        let entry = &self.ledger[group];
        match self.random.choose(9) {
            0 if !entry.members.contains_key(&peer) && !entry.left.contains(&peer) => {
                Step::Add(group, peer)
            }
            1 if entry.members.get(&peer) == Some(&false) => Step::Accept(group, peer),
            2 if entry.members.contains_key(&peer) => Step::Leave(group, peer),
            3 if entry.left.contains(&peer) => Step::Rejoin(group, peer),
            4 if entry.members.contains_key(&peer) => Step::Remove(group, peer),
            5 if entry.parent.is_some() => Step::Move(group, 1 - entry.parent.unwrap()),
            6 if entry.parent.is_none() && entry.members.contains_key(&peer) => {
                Step::Managers(group, peer)
            }
            7 => Step::Chores,
            _ => Step::Renew(group),
        }
    }

    async fn apply(&mut self, step: Step) {
        let device = self.random.choose(2);
        let context = self.context();
        match step {
            Step::Add(group, user) => {
                self.edit(device, &[add(GROUPS[group], vec![self.account(user)])])
                    .await;
                self.ledger[group].members.insert(user, false);
            }
            Step::Accept(group, user) => self.accept(group, user, device).await,
            Step::Leave(group, user) => {
                self.auth
                    .sharing()
                    .leave(
                        &self.devices[user][device].principal,
                        group_id(GROUPS[group]),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("{context}: {step:?}: {error}"));
                let entry = &mut self.ledger[group];
                entry.members.remove(&user);
                entry.managers.remove(&user);
                entry.left.insert(user);
            }
            Step::Rejoin(group, user) => {
                self.auth
                    .sharing()
                    .rejoin(
                        &self.devices[user][device].principal,
                        group_id(GROUPS[group]),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("{context}: {step:?}: {error}"));
                self.ledger[group].left.remove(&user);
            }
            Step::Remove(group, user) => {
                self.edit(device, &[remove(GROUPS[group], vec![self.account(user)])])
                    .await;
                self.ledger[group].members.remove(&user);
                self.ledger[group].managers.remove(&user);
            }
            Step::Move(group, parent) => {
                self.edit(device, &[move_group(GROUPS[group], Some(GROUPS[parent]))])
                    .await;
                self.ledger[group].parent = Some(parent);
            }
            Step::Managers(group, user) => {
                let operation = Operation::Managers {
                    group: GROUPS[group].to_owned(),
                    people: vec![self.account(user)],
                };
                self.edit(device, &[operation]).await;
                self.ledger[group].managers = BTreeSet::from([0, user]);
            }
            Step::Renew(group) => self.edit(device, &[renew(GROUPS[group])]).await,
            Step::Chores => self.run_chores(device).await,
        }
    }

    async fn accept(&mut self, group: usize, user: usize, device: usize) {
        let context = self.context();
        let reader = &mut self.devices[user][device];
        let problems = reader.read_with(&self.auth, &mut self.random).await;
        assert!(
            problems.is_empty(),
            "{context}: invitation read: {problems:?}"
        );
        assert!(
            reader.ring.group(GROUPS[group]).is_some(),
            "{context}: invitation did not open"
        );
        reader.accept(&self.auth, GROUPS[group]).await;
        self.ledger[group].members.insert(user, true);
    }

    async fn run_chores(&mut self, device: usize) {
        self.run_chores_for(0, device).await;
    }

    async fn run_chores_for(&mut self, user: usize, device: usize) -> bool {
        let context = self.context();
        let actor = &mut self.devices[user][device];
        let problems = actor.read_with(&self.auth, &mut self.random).await;
        assert!(problems.is_empty(), "{context}: chores read: {problems:?}");
        let chores = actor.ring.chores(actor.caller(), &actor.trust).unwrap();
        if chores.is_empty() {
            return false;
        }
        self.edit_as(user, device, &chores).await;
        true
    }

    async fn edit(&mut self, device: usize, operations: &[Operation]) {
        self.edit_as(0, device, operations).await;
    }

    async fn edit_as(&mut self, user: usize, device: usize, operations: &[Operation]) {
        let context = self.context();
        let owner = &mut self.devices[user][device];
        for _ in 0..3 {
            let problems = owner.read_with(&self.auth, &mut self.random).await;
            assert!(problems.is_empty(), "{context}: owner read: {problems:?}");
            let plan = owner
                .prepare_with(&self.auth, operations, &mut People::new(), &mut self.random)
                .await
                .unwrap_or_else(|error| panic!("{context}: {operations:?}: {error}"));
            let Some(plan) = plan else { return };
            match owner.send(&self.auth, *plan).await {
                Ok(()) => return,
                Err(AuthError::SharingConflict) => {}
                Err(error) => panic!("{context}: {operations:?}: {error}"),
            }
        }
        panic!("{context}: three conflicts for {operations:?}");
    }

    async fn check(&mut self, check_single_reads: bool) {
        let context = self.context();
        for user in 0..self.devices.len() {
            let limit = [1, 2, 50][(self.tick + user) % 3];
            let problems = self.devices[user][0]
                .read_pages(
                    &self.auth,
                    &mut self.random,
                    Some((self.paging.as_ref(), limit)),
                )
                .await;
            assert!(
                problems.is_empty(),
                "{context}: device {user} read: {problems:?}"
            );
        }
        let owner = &self.devices[0][0];
        for (&id, expected) in GROUPS.iter().zip(&mut self.ledger) {
            let held = owner
                .ring
                .group(id)
                .unwrap_or_else(|| panic!("{context}: owner lost {id}"));
            if expected
                .records
                .last()
                .is_none_or(|record| record.envelope.kid != held.keys().kid().to_string())
            {
                let record_id = format!("{}:{}", id, expected.records.len());
                let envelope = held
                    .keys()
                    .seal_json(
                        &mut self.random,
                        LABEL,
                        "probe",
                        &record_id,
                        &serde_json::json!(record_id).to_string(),
                    )
                    .unwrap();
                expected.records.push(Probe {
                    id: record_id,
                    envelope,
                });
            }
        }
        for user in 0..self.devices.len() {
            self.check_device(user, &self.devices[user][0]);
            if check_single_reads {
                self.check_server_access(user).await;
                let problems = self.devices[user][1]
                    .read_with(&self.auth, &mut self.random)
                    .await;
                assert!(
                    problems.is_empty(),
                    "{context}: device {user} returning: {problems:?}"
                );
                self.check_device(user, &self.devices[user][1]);
            }
        }
    }

    async fn check_server_access(&self, user: usize) {
        let context = self.context();
        for (group, id) in GROUPS.iter().enumerate() {
            let state = self
                .auth
                .sharing()
                .group(&self.devices[user][0].principal, group_id(id), None)
                .await;
            if self.visible(group, user) {
                assert!(
                    state.is_ok(),
                    "{context}: account {user} could not read {id}: {state:?}"
                );
            } else {
                assert!(
                    matches!(state, Err(AuthError::NotFound { .. })),
                    "{context}: account {user} could read {id}"
                );
            }
        }
    }

    fn check_device(&self, user: usize, device: &Device) {
        let context = self.context();
        let expected = GROUPS
            .iter()
            .enumerate()
            .filter(|(index, _)| self.visible(*index, user))
            .map(|(_, id)| *id)
            .collect::<BTreeSet<_>>();
        let actual = device
            .ring
            .groups()
            .map(|(id, _)| id)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, expected, "{context}: account {user} visibility");
        for (index, id) in GROUPS
            .iter()
            .enumerate()
            .filter(|(index, _)| self.visible(*index, user))
        {
            let group = device.ring.group(id).unwrap();
            let entry = &self.ledger[index];
            assert_eq!(
                group.parent(),
                entry.parent.map(|root| GROUPS[root]),
                "{context}: parent of {id}"
            );
            let direct = group
                .members()
                .iter()
                .map(|person| (person.account.clone(), person.accepted))
                .collect::<BTreeMap<_, _>>();
            let wanted: BTreeMap<_, _> = entry
                .members
                .iter()
                .map(|(&account, &accepted)| (self.account(account), accepted))
                .collect();
            assert_eq!(direct, wanted, "{context}: direct members of {id}");
            let authority = &self.ledger[entry.parent.unwrap_or(index)];
            for manager in 0..self.devices.len() {
                let expected = authority.managers.contains(&manager)
                    && authority.members.get(&manager) == Some(&true)
                    && entry.parent.is_none_or(|parent| self.visible(parent, user));
                assert_eq!(
                    device.ring.manages(&self.account(manager), id),
                    expected,
                    "{context}: permissions of account {manager} in {id} while read by {user}"
                );
            }
            assert_eq!(
                group.keys().kid().to_string(),
                entry.records.last().unwrap().envelope.kid,
                "{context}: current key for {id}"
            );
            for probe in &entry.records {
                let key = group.key(&probe.envelope.kid).unwrap_or_else(|error| {
                    panic!(
                        "{context}: account {user} cannot find {}: {error}",
                        probe.id
                    )
                });
                let opened = key
                    .open_json(LABEL, "probe", &probe.id, &probe.envelope)
                    .unwrap_or_else(|error| {
                        panic!(
                            "{context}: account {user} cannot open {}: {error}",
                            probe.id
                        )
                    });
                assert_eq!(
                    opened.to_string(),
                    serde_json::json!(probe.id).to_string(),
                    "{context}: record {}",
                    probe.id
                );
            }
        }
    }
}
