use rsauth::ports::ShaDigest;
use rsauth::vault::{
    Access, Caller, Identity, KeyRing, Keys, Operation, OsRandom, People, Plan, Planned, PublicKey,
    RecoveryKey, SaveSharing, Trust, VaultError, changed_of, changes_of, group_of, new_id, page_of,
    public_key_of, sharing_of,
};
use rsauth::{
    AuthConfig, AuthError, ClientInfo, EncryptionConfig, GroupId, NewVault, Principal, RsAuth,
    SharingInput, Signups, Since, SlotInput,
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
        let config = AuthConfig::builder()
            .public_url(SERVER)
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .registration(Signups::Open)
            .encryption(EncryptionConfig::new(Fakes::ENCRYPTION_KEY).unwrap())
            .build()
            .unwrap();
        let mut ports = Fakes::new().ports().digest(std::sync::Arc::new(ShaDigest));
        ports.vault_keys = None;
        let auth = RsAuth::builder()
            .ports(ports)
            .config(config)
            .build()
            .await
            .unwrap();
        let mut a = Device::new(&auth, "root", access).await;
        let mut b = Device::new(&auth, "bob", access).await;
        let mut c = Device::new(&auth, "carol", access).await;
        let mut d = Device::new(&auth, "dana", access).await;
        let public: Vec<_> = [&a, &b, &c, &d]
            .iter()
            .map(|device| (device.id(), device.identity.public()))
            .collect();
        if access == Access::OnlyMyDevices {
            for device in [&mut a, &mut b, &mut c, &mut d] {
                for (id, key) in &public {
                    if id != device.identity.account() {
                        device.trust.accept(id, key, true).unwrap();
                    }
                }
                device.save(&auth).await;
            }
        }
        Self { auth, a, b, c, d }
    }
}

#[derive(Clone)]
pub(super) struct Device {
    pub(super) principal: Principal,
    pub(super) keys: Keys,
    pub(super) identity: Identity,
    pub(super) trust: Trust,
    pub(super) ring: KeyRing,
    pub(super) access: Access,
    pub(super) revision: i64,
}

impl Device {
    async fn new(auth: &RsAuth, name: &str, access: Access) -> Self {
        let client = ClientInfo::new(None, "ring-conformance");
        let signed = register(auth, name, &client).await;
        let principal = auth.service().verify(signed.token.expose()).await.unwrap();
        let keys = Keys::generate(&mut OsRandom);
        let identity = Identity::generate(&mut OsRandom, &principal.user_id.to_string()).unwrap();
        let slot = keys
            .recovery(
                &mut OsRandom,
                &new_id(&mut OsRandom),
                "Paper",
                &RecoveryKey::generate(&mut OsRandom),
            )
            .unwrap();
        let server = (access == Access::Server).then(|| auth.vault().server_key());
        let data = keys
            .create(&mut OsRandom, &identity, vec![slot], server, 1)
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

    pub(super) fn id(&self) -> String {
        self.identity.account().to_owned()
    }

    pub(super) fn caller(&self) -> Caller<'_> {
        Caller {
            identity: &self.identity,
            keys: &self.keys,
            access: self.access,
        }
    }

    pub(super) async fn save(&mut self, auth: &RsAuth) {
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
    }

    pub(super) async fn read(
        &mut self,
        auth: &RsAuth,
    ) -> std::collections::BTreeMap<String, VaultError> {
        let mut round = self.ring.begin(self.access, &self.trust);
        loop {
            let since = query(&round.query());
            let page = auth.sharing().page(&self.principal, since).await.unwrap();
            if !round.add(&self.keys, page_of(&page)).unwrap() {
                break;
            }
        }
        if round.revision() != self.revision {
            let stored = auth.sharing().get(&self.principal).await.unwrap();
            (self.identity, self.trust) = sharing_of(&stored)
                .open(
                    &self.keys,
                    self.identity.account(),
                    self.revision,
                    self.access,
                )
                .unwrap();
            self.revision = stored.revision;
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
            match auth
                .sharing()
                .group(&self.principal, group_id(&id), Some(from))
                .await
            {
                Ok(group) => full.push((id, Some(group_of(&group)))),
                Err(AuthError::NotFound { .. }) => full.push((id, None)),
                Err(error) => panic!("read failed: {error}"),
            }
        }
        let problems = self.ring.retry(caller, &mut self.trust, full).unwrap();
        if self.trust.worth_saving(&saved) {
            self.save(auth).await;
        }
        problems
    }

    pub(super) async fn prepare(
        &self,
        auth: &RsAuth,
        operations: &[Operation],
        people: &mut People,
    ) -> Result<Option<Box<Plan>>, VaultError> {
        loop {
            match self.ring.plan(
                &mut OsRandom,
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
                        people.extend(
                            found
                                .into_iter()
                                .map(|(id, key)| (id.to_string(), Some(public_key_of(&key)))),
                        );
                    }
                }
                _ => panic!("unknown plan variant"),
            }
        }
    }

    pub(super) async fn send(&mut self, auth: &RsAuth, plan: Plan) -> Result<(), AuthError> {
        let saved = auth
            .sharing()
            .change_groups(&self.principal, &changes_of(plan.request().clone()))
            .await?;
        let answer = changed_of(&saved);
        self.revision = answer.revision.unwrap_or(self.revision);
        self.ring.done(&mut self.trust, plan, &answer);
        Ok(())
    }

    pub(super) async fn act(&mut self, auth: &RsAuth, operations: &[Operation]) {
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

    pub(super) async fn accept(&self, auth: &RsAuth, id: &str) {
        auth.sharing()
            .accept(&self.principal, group_id(id))
            .await
            .unwrap();
    }

    pub(super) async fn replace_sharing_key(&mut self, auth: &RsAuth) -> PublicKey {
        self.identity = self.trust.replace(&mut OsRandom, &self.identity).unwrap();
        self.save(auth).await;
        self.identity.public()
    }
}

pub(super) fn group_id(id: &str) -> GroupId {
    GroupId::parse(id, "group").unwrap()
}

fn sharing_input(save: SaveSharing) -> SharingInput {
    SharingInput::new(
        save.revision,
        save.proof,
        save.kid,
        (
            save.public_key.scheme,
            save.public_key.encryption,
            save.public_key.signing,
        ),
        save.sealed,
        save.trust,
    )
}

fn query(text: &str) -> Since {
    let mut since = Since::default();
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=').unwrap();
        let value = value.parse().unwrap();
        match key {
            "since" => since.since = value,
            "after" => since.after = Some(value),
            "seen" => since.seen = Some(value),
            _ => panic!("unknown page parameter"),
        }
    }
    since
}
