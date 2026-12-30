use std::sync::Arc;

use rsauth::ports::{MfaCipher, ShaDigest, SharingRepository, VaultBoxes, VaultKeys};
use rsauth::vault::{
    Access, Caller, GroupState, Identity, KeyRing, Keys, Operation, OsRandom, People, Plan,
    Planned, PublicKey, Random, RecoveryKey, Round, SaveSharing, Trust, VaultError, new_id,
    to_changed, to_changes, to_group, to_page, to_public_key, to_sharing,
};
use rsauth::{
    AuthConfig, AuthError, ClientInfo, EncryptionConfig, GroupId, NewVault, Principal,
    PublicKeyInput, RsAuth, SharingInput, Signups, Since, SlotInput,
};
use rsauth_core::testing::{Fakes, SERVER};

use crate::fixture::{SETUP, register};

pub(super) struct Team {
    pub(super) auth: RsAuth,
    pub(super) a: Device,
    pub(super) b: Device,
    pub(super) c: Device,
    pub(super) d: Device,
}

impl Team {
    pub(super) async fn new(access: Access) -> Self {
        Self::with_source([access; 4], &mut OsRandom).await
    }

    #[cfg(feature = "postgres")]
    pub(super) async fn with_access(access: [Access; 4]) -> Self {
        Self::with_source(access, &mut OsRandom).await
    }

    pub(super) async fn with_source(access: [Access; 4], source: &mut dyn Random) -> Self {
        let (auth, _) = Self::in_memory().await;
        Self::register(auth, access, source).await
    }

    pub(super) async fn register(
        auth: RsAuth,
        access: [Access; 4],
        source: &mut dyn Random,
    ) -> Self {
        let client = ClientInfo::new(None, "ring-conformance");
        let mut principals = Vec::new();
        for name in ["root", "bob", "carol", "dana"] {
            let signed = register(&auth, name, &client).await;
            principals.push(auth.service().verify(signed.token.expose()).await.unwrap());
        }
        Self::with_principals(auth, access, source, principals.try_into().unwrap()).await
    }

    pub(super) async fn in_memory() -> (RsAuth, Arc<dyn SharingRepository>) {
        Self::over(|sharing| sharing).await
    }

    /// An instance in memory whose sharing storage is what `wrap` makes of the usual one.
    pub(super) async fn over(
        wrap: impl FnOnce(Arc<dyn SharingRepository>) -> Arc<dyn SharingRepository>,
    ) -> (RsAuth, Arc<dyn SharingRepository>) {
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .registration(Signups::Open)
            .build()
            .unwrap();
        let encryption = EncryptionConfig::new(Fakes::ENCRYPTION_KEY).unwrap();
        let mut ports = Fakes::new().ports();
        ports.vault.digest = Arc::new(ShaDigest);
        ports.vault.keys = VaultKeys::new(Arc::new(MfaCipher), Arc::new(VaultBoxes), &encryption);
        let sharing = wrap(ports.vault.sharing);
        ports.vault.sharing = sharing.clone();
        let auth = RsAuth::builder()
            .ports(ports)
            .config(config)
            .build()
            .await
            .unwrap();
        (auth, sharing)
    }

    pub(super) async fn with_principals(
        auth: RsAuth,
        access: [Access; 4],
        source: &mut dyn Random,
        [root, bob, carol, dana]: [Principal; 4],
    ) -> Self {
        let mut a = Device::with_principal(&auth, root, access[0], source).await;
        let mut b = Device::with_principal(&auth, bob, access[1], source).await;
        let mut c = Device::with_principal(&auth, carol, access[2], source).await;
        let mut d = Device::with_principal(&auth, dana, access[3], source).await;
        let public: Vec<_> = [&a, &b, &c, &d]
            .iter()
            .map(|device| (device.id(), device.identity.public()))
            .collect();
        for device in [&mut a, &mut b, &mut c, &mut d] {
            if device.access == Access::Server {
                continue;
            }
            for (id, key) in &public {
                if id != device.identity.account() {
                    device.trust.accept(id, key, true).unwrap();
                }
            }
            device.save_with(&auth, source).await;
        }
        Self { auth, a, b, c, d }
    }
}

#[derive(Clone)]
pub(crate) struct Device {
    pub(crate) principal: Principal,
    pub(super) keys: Keys,
    pub(crate) identity: Identity,
    pub(crate) trust: Trust,
    pub(super) ring: KeyRing,
    pub(super) access: Access,
    pub(super) revision: i64,
}

impl Device {
    pub(super) async fn new(
        auth: &RsAuth,
        name: &str,
        access: Access,
        source: &mut dyn Random,
    ) -> Self {
        let client = ClientInfo::new(None, "ring-conformance");
        let signed = register(auth, name, &client).await;
        let principal = auth.service().verify(signed.token.expose()).await.unwrap();
        Self::with_principal(auth, principal, access, source).await
    }

    #[cfg(feature = "postgres")]
    pub(crate) async fn from_principal(
        auth: &RsAuth,
        principal: Principal,
        access: Access,
    ) -> Self {
        Self::with_principal(auth, principal, access, &mut OsRandom).await
    }

    async fn with_principal(
        auth: &RsAuth,
        principal: Principal,
        access: Access,
        source: &mut dyn Random,
    ) -> Self {
        let keys = Keys::generate(source);
        let identity = Identity::generate(source, &principal.user_id.to_string()).unwrap();
        let paper = RecoveryKey::generate(source);
        let id = new_id(source);
        let slot = keys.recovery(source, &id, "Paper", &paper).unwrap();
        let server = (access == Access::Server).then(|| auth.vault().server_key());
        let data = keys
            .create(source, &identity, vec![slot], server, 1)
            .unwrap();
        let slots = data
            .slots
            .into_iter()
            .map(|slot| {
                SlotInput::new(
                    slot.id,
                    slot.kind.as_str(),
                    slot.scheme,
                    slot.label,
                    slot.wrap,
                )
            })
            .collect();
        let mut input = NewVault::new(
            data.scheme,
            data.kid,
            data.verifier,
            data.seal,
            slots,
            sharing_input(data.sharing),
        );
        input.server_key = data.server_key;
        auth.vault().create(&principal, input).await.unwrap();
        let revision = auth.sharing().get(&principal).await.unwrap().revision;
        Self {
            principal,
            keys,
            identity,
            trust: Trust::new(),
            ring: KeyRing::new(),
            access,
            revision,
        }
    }

    pub(crate) fn id(&self) -> String {
        self.identity.account().to_owned()
    }

    pub(super) fn caller(&self) -> Caller<'_> {
        Caller {
            identity: &self.identity,
            keys: &self.keys,
            access: self.access,
        }
    }

    pub(crate) async fn save(&mut self, auth: &RsAuth) {
        self.save_with(auth, &mut OsRandom).await;
    }

    pub(super) async fn save_with(&mut self, auth: &RsAuth, source: &mut dyn Random) {
        let data = self
            .identity
            .save(source, &self.keys, &self.trust, self.revision)
            .unwrap();
        let saved = auth
            .sharing()
            .save(&self.principal, sharing_input(data))
            .await
            .unwrap();
        self.revision = saved.revision;
    }

    pub(super) async fn read(
        &mut self,
        auth: &RsAuth,
    ) -> std::collections::BTreeMap<String, VaultError> {
        self.read_with(auth, &mut OsRandom).await
    }

    pub(super) async fn reload_trust(&mut self, auth: &RsAuth) {
        let stored = auth.sharing().get(&self.principal).await.unwrap();
        (self.identity, self.trust) = to_sharing(&stored)
            .open(
                &self.keys,
                self.identity.account(),
                self.revision,
                self.access,
            )
            .unwrap();
        self.revision = stored.revision;
    }

    pub(super) async fn read_with(
        &mut self,
        auth: &RsAuth,
        source: &mut dyn Random,
    ) -> std::collections::BTreeMap<String, VaultError> {
        self.read_pages(auth, source, None).await
    }

    pub(super) async fn read_pages(
        &mut self,
        auth: &RsAuth,
        source: &mut dyn Random,
        paging: Option<(&dyn SharingRepository, usize)>,
    ) -> std::collections::BTreeMap<String, VaultError> {
        if paging.is_some() {
            auth.sharing().get(&self.principal).await.unwrap();
        }
        let round = self.ring.begin(self.access, &self.trust);
        self.finish_read(auth, source, paging, round).await
    }

    pub(super) async fn finish_read(
        &mut self,
        auth: &RsAuth,
        source: &mut dyn Random,
        paging: Option<(&dyn SharingRepository, usize)>,
        mut round: Round,
    ) -> std::collections::BTreeMap<String, VaultError> {
        loop {
            let since = query(&round.query());
            let page = if let Some((store, limit)) = paging {
                store
                    .page(self.principal.user_id, since, limit)
                    .await
                    .unwrap()
                    .unwrap()
            } else {
                auth.sharing().page(&self.principal, since).await.unwrap()
            };
            if !round.add(&self.keys, to_page(&page)).unwrap() {
                break;
            }
        }
        if round.revision() != self.revision {
            self.reload_trust(auth).await;
        }
        let saved = self.trust.clone();
        let caller = Caller {
            identity: &self.identity,
            keys: &self.keys,
            access: self.access,
        };
        let waiting = self.ring.apply(caller, &mut self.trust, round).unwrap();
        let mut full = Vec::new();
        for (id, from) in waiting {
            let group = self.read_group(auth, &id, from).await;
            full.push((id, group));
        }
        let problems = self.ring.retry(caller, &mut self.trust, full).unwrap();
        if self.trust.worth_saving(&saved) {
            self.save_with(auth, source).await;
        }
        problems
    }

    /// The group from epoch `from` on, in as many reads as it takes.
    async fn read_group(&self, auth: &RsAuth, id: &str, from: i64) -> Option<GroupState> {
        let mut whole: Option<GroupState> = None;
        let (mut from, mut past) = (from, None);
        loop {
            let read = auth
                .sharing()
                .group(&self.principal, group_id(id), Some(from), past)
                .await;
            let group = match read {
                Ok(group) => to_group(&group),
                Err(AuthError::NotFound { .. }) => return None,
                Err(error) => panic!("read failed: {error}"),
            };
            let rest = group.rest;
            match &mut whole {
                Some(whole) => whole.extend(group),
                None => whole = Some(group),
            }
            match rest {
                Some(rest) => (from, past) = (rest.from, Some(rest.past)),
                None => return whole,
            }
        }
    }

    pub(crate) async fn prepare(
        &self,
        auth: &RsAuth,
        operations: &[Operation],
        people: &mut People,
    ) -> Result<Option<Box<Plan>>, VaultError> {
        self.prepare_with(auth, operations, people, &mut OsRandom)
            .await
    }

    pub(super) async fn prepare_with(
        &self,
        auth: &RsAuth,
        operations: &[Operation],
        people: &mut People,
        source: &mut dyn Random,
    ) -> Result<Option<Box<Plan>>, VaultError> {
        loop {
            match self.ring.plan(
                source,
                self.caller(),
                (&self.trust, self.revision),
                operations,
                people,
            )? {
                Planned::Nothing => return Ok(None),
                Planned::Ready(plan) => return Ok(Some(plan)),
                Planned::People(ids) => {
                    for chunk in ids.chunks(100) {
                        let found = auth.sharing().people(&self.principal, chunk).await.unwrap();
                        for id in chunk {
                            people.insert(id.clone(), None);
                        }
                        people.extend(found.into_iter().map(|person| {
                            let key = to_public_key(&person.public_key, person.vouch.as_ref());
                            (person.account.to_string(), Some(key))
                        }));
                    }
                }
                _ => panic!("unknown plan variant"),
            }
        }
    }

    pub(super) async fn send(&mut self, auth: &RsAuth, plan: Plan) -> Result<(), AuthError> {
        let saved = auth
            .sharing()
            .change_groups(&self.principal, &to_changes(plan.request().clone()))
            .await?;
        let answer = to_changed(&saved);
        self.revision = answer.revision.unwrap_or(self.revision);
        self.ring.done(&mut self.trust, plan, &answer);
        Ok(())
    }

    pub(crate) async fn act(&mut self, auth: &RsAuth, operations: &[Operation]) {
        for _ in 0..3 {
            self.read(auth).await;
            let plan = self
                .prepare(auth, operations, &mut People::new())
                .await
                .unwrap();
            let Some(plan) = plan else { return };
            match self.send(auth, *plan).await {
                Ok(()) => return,
                Err(AuthError::SharingConflict) => {}
                Err(error) => panic!("change failed: {error}"),
            }
        }
        panic!("three attempts conflicted");
    }

    pub(crate) async fn accept(&self, auth: &RsAuth, id: &str) {
        auth.sharing()
            .accept(&self.principal, group_id(id))
            .await
            .unwrap();
    }

    pub(super) async fn replace_sharing_key(&mut self, auth: &RsAuth) -> PublicKey {
        self.identity = self.trust.replace(&mut OsRandom, &self.identity).unwrap();
        let data = self
            .identity
            .save(&mut OsRandom, &self.keys, &self.trust, self.revision)
            .unwrap();
        let saved = auth
            .sharing()
            .save(&self.principal, sharing_input(data))
            .await
            .unwrap();
        self.revision = saved.revision;
        self.identity.public()
    }
}

pub(crate) fn group_id(id: &str) -> GroupId {
    GroupId::parse(id, "group").unwrap()
}

fn sharing_input(save: SaveSharing) -> SharingInput {
    SharingInput::new(
        save.revision,
        save.proof.as_str(),
        save.kid,
        PublicKeyInput {
            scheme: save.public_key.scheme,
            encryption: save.public_key.encryption,
            signing: save.public_key.signing,
            vouch: save.public_key.vouch,
        },
        save.sealed,
        save.trust,
    )
}

pub(super) fn query(text: &str) -> Since {
    let mut since = Since::default();
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=').unwrap();
        let number = || value.parse().unwrap();
        match key {
            "since" => since.since = number(),
            "after" => {
                since.after = Some(number());
                since.after_group = None;
            }
            "afterGroup" => since.after_group = Some(GroupId::parse(value, "afterGroup").unwrap()),
            "seen" => since.seen = Some(number()),
            _ => panic!("unknown page parameter"),
        }
    }
    since
}
