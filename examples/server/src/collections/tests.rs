use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rsauth::opaque::{Registration, generate_setup};
use rsauth::vault::{
    Access, Caller, Changed, Envelope, GroupPage, Identity, KeyRing, Keys, Operation, OsRandom,
    People, Planned, RecoveryKey, Trust, new_id,
};
use rsauth::{AuthConfig, ClientInfo, EncryptionConfig, GroupId, RsAuth, Signups};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{app, collections};

const SETUP: &str = "a-long-enough-setup-token";
const CHANGES: &str = "/api/collections/changes";
const LABEL: &str = "my-app/record/v1";

struct Device {
    token: String,
    keys: Keys,
    identity: Identity,
    trust: Trust,
    ring: KeyRing,
    revision: i64,
}

impl Device {
    async fn create(auth: &RsAuth, router: &Router, username: &str, setup: Option<&str>) -> Self {
        let password = "correct horse battery staple";
        let opaque = auth.opaque().unwrap();
        let (client, request) = Registration::start(password, 15).unwrap();
        let step = opaque.register_start(username, &request).await.unwrap();
        let record = client.finish(password, &step.response).unwrap();
        let signed = opaque
            .register_finish(
                step.token.expose(),
                username,
                setup,
                &record.upload,
                &ClientInfo::new(None, "example collections test"),
            )
            .await
            .unwrap();
        let token = signed.token.expose().to_owned();
        let keys = Keys::generate(&mut OsRandom);
        let identity = Identity::generate(&mut OsRandom, &signed.user.id.to_string()).unwrap();
        let slot = keys
            .recovery(
                &mut OsRandom,
                &new_id(&mut OsRandom),
                "Paper",
                &RecoveryKey::generate(&mut OsRandom),
            )
            .unwrap();
        let vault = keys
            .create(&mut OsRandom, &identity, vec![slot], None, 1)
            .unwrap();
        let (status, reply) = send(router, "POST", "/api/auth/vault", &token, to_json(vault)).await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        let mut device = Self {
            token,
            keys,
            identity,
            trust: Trust::new(),
            ring: KeyRing::new(),
            revision: 1,
        };
        device.read(router).await;
        device
    }

    async fn read(&mut self, router: &Router) {
        let mut round = self.ring.begin(Access::EndToEnd, &self.trust);
        loop {
            let path = format!("/api/auth/sharing/groups?{}", round.query());
            let (status, reply) = send(router, "GET", &path, &self.token, None).await;
            assert_eq!(status, StatusCode::OK, "{reply}");
            let page: GroupPage = serde_json::from_value(reply["data"].clone()).unwrap();
            if !round.add(&self.keys, page).unwrap() {
                break;
            }
        }
        let caller = Caller {
            identity: &self.identity,
            keys: &self.keys,
            access: Access::EndToEnd,
        };
        assert!(
            self.ring
                .apply(caller, &mut self.trust, round)
                .unwrap()
                .is_empty()
        );
    }

    async fn change(&mut self, router: &Router, operations: &[Operation], people: &People) {
        let caller = Caller {
            identity: &self.identity,
            keys: &self.keys,
            access: Access::EndToEnd,
        };
        let Planned::Ready(plan) = self
            .ring
            .plan(
                &mut OsRandom,
                caller,
                (&self.trust, self.revision),
                operations,
                people,
            )
            .unwrap()
        else {
            panic!("ready plan");
        };
        let (status, reply) = send(
            router,
            "POST",
            CHANGES,
            &self.token,
            to_json(plan.request()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let changed: Changed = serde_json::from_value(reply["data"].clone()).unwrap();
        self.revision = changed.revision.unwrap_or(self.revision);
        self.ring.done(&mut self.trust, *plan, &changed);
    }
}

fn to_json(body: impl Serialize) -> Option<Value> {
    Some(serde_json::to_value(body).unwrap())
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let request = match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let reply = router.clone().oneshot(request).await.unwrap();
    let status = reply.status();
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres (set DATABASE_URL)"]
async fn records_follow_a_collection_without_resealing(pool: PgPool) {
    rsauth::migrate(&pool).await.unwrap();
    collections::install(&pool).await.unwrap();
    let config = AuthConfig::builder()
        .public_url(rsauth::testing::SERVER)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .registration(Signups::Open)
        .encryption(EncryptionConfig::new(rsauth::testing::Fakes::ENCRYPTION_KEY).unwrap())
        .build()
        .unwrap();
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .build()
        .await
        .unwrap();
    let router = app(&auth, Some(pool.clone()));
    let mut owner = Device::create(&auth, &router, "owner", Some(SETUP)).await;
    let mut guest = Device::create(&auth, &router, "guest", None).await;
    let account = guest.identity.account().to_owned();
    owner
        .trust
        .accept(&account, &guest.identity.public(), true)
        .unwrap();
    let people = People::from([(account.clone(), Some(guest.identity.public()))]);
    let root = new_id(&mut OsRandom);
    let child = new_id(&mut OsRandom);
    owner
        .change(
            &router,
            &[
                Operation::Create {
                    group: root.clone(),
                    parent: None,
                },
                Operation::Create {
                    group: child.clone(),
                    parent: None,
                },
            ],
            &people,
        )
        .await;
    let records = format!("/api/collections/{child}/records");
    let path = format!("{records}/first");
    let envelope = owner
        .ring
        .writing(&owner.keys, &owner.trust, &child)
        .unwrap()
        .seal_json(&mut OsRandom, LABEL, "note", "first", r#"{"note":"milk"}"#)
        .unwrap();
    let (status, _) = send(&router, "PUT", &path, &owner.token, to_json(&envelope)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    owner
        .change(
            &router,
            &[
                Operation::Share {
                    group: root.clone(),
                    people: vec![account],
                    inside: Vec::new(),
                },
                Operation::Move {
                    group: child.clone(),
                    parent: Some(root.clone()),
                },
            ],
            &people,
        )
        .await;
    let nested = new_id(&mut OsRandom);
    owner
        .change(
            &router,
            &[Operation::Create {
                group: nested.clone(),
                parent: Some(root.clone()),
            }],
            &people,
        )
        .await;
    let (status, _) = send(&router, "GET", &records, &guest.token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    guest
        .trust
        .accept(owner.identity.account(), &owner.identity.public(), true)
        .unwrap();
    guest.read(&router).await;
    assert!(
        !guest
            .ring
            .group(&root)
            .expect("opened invitation")
            .accepted()
    );
    let accept = format!("/api/auth/sharing/groups/{root}/accept");
    let (status, _) = send(&router, "POST", &accept, &guest.token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    guest.read(&router).await;
    let (status, answer) = send(&router, "GET", &records, &guest.token, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["data"],
        json!([{ "id": "first", "kid": envelope.kid, "sealed": envelope.sealed }])
    );
    let mut stored = answer["data"][0].clone();
    stored.as_object_mut().unwrap().remove("id");
    let stored: Envelope = serde_json::from_value(stored).unwrap();
    let opened = guest
        .ring
        .group(&child)
        .unwrap()
        .keys()
        .open_json(LABEL, "note", "first", &stored)
        .unwrap();
    assert_eq!(opened.as_str(), r#"{"note":"milk"}"#);
    let nested_records = format!("/api/collections/{nested}/records");
    let (status, answer) = send(&router, "GET", &nested_records, &guest.token, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["data"], json!([]));

    // One record more than a page holds.
    sqlx::query(
        "INSERT INTO example.collection_records (collection_id, id, kid, sealed) \
         SELECT $1, lpad(n::text, 4, '0'), '', '' FROM generate_series(1, 501) n",
    )
    .bind(GroupId::parse(&nested, "collection").unwrap().as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    let (_, answer) = send(&router, "GET", &nested_records, &guest.token, None).await;
    assert_eq!(answer["data"].as_array().unwrap().len(), 500);
    let next = format!("{nested_records}?after=0500");
    let (_, answer) = send(&router, "GET", &next, &guest.token, None).await;
    assert_eq!(
        answer["data"],
        json!([{ "id": "0501", "kid": "", "sealed": "" }])
    );
    let wrong = Envelope {
        kid: guest.keys.kid().to_string(),
        ..envelope
    };
    let (status, answer) = send(&router, "PUT", &path, &guest.token, to_json(wrong)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(answer["code"], "ENCRYPTION_KEY_REPLACED");

    let occupied = new_id(&mut OsRandom);
    let id = GroupId::parse(&occupied, "collection").unwrap();
    sqlx::query("INSERT INTO example.collections (id, sharing_position) VALUES ($1, 0)")
        .bind(id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let caller = Caller {
        identity: &owner.identity,
        keys: &owner.keys,
        access: Access::EndToEnd,
    };
    let Planned::Ready(plan) = owner
        .ring
        .plan(
            &mut OsRandom,
            caller,
            (&owner.trust, owner.revision),
            &[Operation::Create {
                group: occupied,
                parent: None,
            }],
            &people,
        )
        .unwrap()
    else {
        panic!("ready plan");
    };
    let (status, _) = send(
        &router,
        "POST",
        "/api/auth/sharing/changes",
        &owner.token,
        to_json(plan.request()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, answer) = send(
        &router,
        "POST",
        CHANGES,
        &owner.token,
        to_json(plan.request()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(answer["code"], "SHARING_CONFLICT");
    let group = format!("/api/auth/sharing/groups/{id}");
    let (status, _) = send(&router, "GET", &group, &owner.token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
