//! The vault routes: signed in, with the proof, epoch, and plaintext-secret rules of ADR-007, and
//! the server slot of ADR-029.

use axum::http::StatusCode;
use rsauth_core::ports::Digest;
use rsauth_core::testing::{FakeTokens, SERVER};
use rsauth_core::values::Kid;
use rsauth_core::values::base64::encode;
use rsauth_core::{AccountKey, AuthConfig};
use serde_json::{Value, json};

use crate::support::{App, PASSWORD, delete, get, patch, post, put};

const PASSPHRASE: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000001";
const RECOVERY: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000002";
const PASSWORD_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000004";
const SERVER_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000005";

fn wrap(byte: u8) -> String {
    format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48]))
}

fn proof(byte: u8) -> String {
    encode(&[byte; 32])
}

/// The sharing key sealed under the data key `byte` (key id `[byte; 16]`), at `revision`.
fn sharing(byte: u8, revision: i64) -> Value {
    json!({
        "revision": revision,
        "proof": proof(byte),
        "kid": encode(&[byte; 16]),
        "publicKey": {
            "scheme": "rsauth/sharing/v1",
            "encryption": encode(&[byte; 1216]),
            "signing": encode(&[byte; 32]),
        },
        "sealed": encode(&[byte; 73]),
        "trust": encode(&[byte; 80]),
    })
}

fn body(app: &App) -> Value {
    json!({
        "scheme": "rsauth/v1",
        "epoch": 1,
        "kid": encode(&[1; 16]),
        "verifier": encode(&app.fakes.tokens.sha256(&[1; 32])),
        "seal": encode(&[5; 32]),
        "slots": [
            {
                "id": PASSPHRASE,
                "kind": "passphrase",
                "scheme": "rsauth/v1",
                "label": "Passphrase",
                "wrap": wrap(1),
                "kdf": { "alg": "argon2id", "m": 65536, "t": 10, "p": 1, "salt": encode(&[1; 16]) },
            },
            { "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(2) },
        ],
        "sharing": sharing(1, 0),
    })
}

async fn vault_app() -> (App, String) {
    let app = App::with(AuthConfig::builder().public_url(SERVER)).await;
    let token = app.root().await;
    (app, token)
}

/// The caller's account id.
async fn account(app: &App, token: &str) -> rsauth_core::values::UserId {
    let reply = app.send(get("/auth/me").token(token)).await;
    let id = reply.body["data"]["id"].as_str().expect("id");
    id.parse::<uuid::Uuid>().expect("uuid").into()
}

/// The data key `[byte; 32]` under key id `[byte; 16]`, sealed to the server's public key.
async fn deposit(app: &App, token: &str, byte: u8) -> String {
    let reply = app.send(get("/auth/vault/server").token(token)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let server = reply.body["data"]["publicKey"].as_str().expect("key");
    let kid = Kid::parse(&encode(&[byte; 16]), "kid").expect("kid");
    let user = account(app, token).await;
    FakeTokens::seal_key(server, user, &AccountKey::new(kid, [byte; 32]))
}

/// [`body`] with a server slot and the server's copy.
async fn open_body(app: &App, token: &str) -> Value {
    let mut sent = body(app);
    sent["slots"]
        .as_array_mut()
        .expect("slots")
        .push(json!({ "id": SERVER_SLOT, "kind": "server", "scheme": "rsauth/v1" }));
    sent["serverKey"] = json!(deposit(app, token, 1).await);
    sent
}

#[tokio::test]
async fn vault_routes_need_a_sign_in() {
    let (app, _) = vault_app().await;
    let reply = app.send(get("/auth/vault")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn creates_reads_and_changes() {
    let (app, token) = vault_app().await;
    let reply = app.send(get("/auth/vault").token(&token)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");

    let reply = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 1);
    assert_eq!(reply.body["data"]["slots"][0]["kdf"]["m"], 65536);
    assert_eq!(reply.body["data"]["slots"][1]["label"], "");
    assert!(reply.body["data"]["slots"][1].get("kdf").is_none());

    let reply = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_EXISTS");

    let used = format!("/auth/vault/slots/{RECOVERY}/used");
    let reply = app.send(post(&used).token(&token)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);

    let change =
        json!({ "epoch": 1, "proof": proof(1), "seal": encode(&[6; 32]), "remove": [RECOVERY] });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(change.clone()))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 2);
    assert_eq!(
        reply.body["data"]["slots"].as_array().map(Vec::len),
        Some(1)
    );

    // The same change again is stale.
    let reply = app
        .send(patch("/auth/vault").token(&token).json(change))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CONFLICT");

    let last =
        json!({ "epoch": 2, "proof": proof(1), "seal": encode(&[7; 32]), "remove": [PASSPHRASE] });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(last))
        .await;
    reply.assert_error(StatusCode::UNPROCESSABLE_ENTITY, "LAST_SLOT");
}

#[tokio::test]
async fn the_server_hands_its_copy_to_a_new_device() {
    let (app, token) = vault_app().await;
    let sent = open_body(&app, &token).await;
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let server = &reply.body["data"]["slots"][2];
    assert_eq!(server["kind"], "server", "{}", reply.body);
    assert!(server.get("wrap").is_none());

    let device = encode(&[7; 1216]);
    let reply = app
        .send(
            post("/auth/vault/open")
                .token(&token)
                .json(json!({ "deviceKey": device })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["kid"], encode(&[1; 16]));
    let kid = Kid::parse(&encode(&[1; 16]), "kid").expect("kid");
    let user = account(&app, &token).await;
    let expected = FakeTokens::seal_key(&device, user, &AccountKey::new(kid, [1; 32]));
    assert_eq!(reply.body["data"]["sealed"], expected);

    // The key never travels in clear, and a copy sealed to anything but the server is refused.
    let mut wrong = open_body(&app, &token).await;
    wrong["serverKey"] = json!(encode(&[1; 64]));
    app.create(&token, "bob", "user").await;
    let other = app.login("bob").await;
    let reply = app
        .send(post("/auth/vault").token(&other).json(wrong))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
}

#[tokio::test]
async fn an_account_only_its_devices_open_gives_nothing() {
    let (app, token) = vault_app().await;
    app.send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    let reply = app
        .send(
            post("/auth/vault/open")
                .token(&token)
                .json(json!({ "deviceKey": encode(&[7; 1216]) })),
        )
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CLOSED");
    let restore = json!({ "proof": proof(1), "serverKey": deposit(&app, &token, 1).await });
    let reply = app
        .send(put("/auth/vault/server").token(&token).json(restore))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CLOSED");
}

#[tokio::test]
async fn starting_over_needs_the_confirmed_key() {
    let (app, token) = vault_app().await;
    app.send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    let wrong = json!({ "kid": encode(&[2; 16]) });
    let reply = app
        .send(post("/auth/vault/start-over").token(&token).json(wrong))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CONFLICT");
    app.fakes.clock.advance(jiff::SignedDuration::from_hours(1));
    let start = json!({ "kid": encode(&[1; 16]) });
    let reply = app
        .send(
            post("/auth/vault/start-over")
                .token(&token)
                .json(start.clone()),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "REAUTH_REQUIRED");
    let token = app.login("root").await;
    let reply = app
        .send(post("/auth/vault/start-over").token(&token).json(start))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&token)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
}

#[tokio::test]
async fn a_vault_created_again_starts_above_the_old_epoch() {
    let (app, token) = vault_app().await;
    let reply = app.send(get("/auth/vault/next").token(&token)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 1);
    let reply = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let start = json!({ "kid": encode(&[1; 16]) });
    let reply = app
        .send(post("/auth/vault/start-over").token(&token).json(start))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let reply = app.send(get("/auth/vault/next").token(&token)).await;
    assert_eq!(reply.body["data"]["epoch"], 2);
    let reply = app.send(get("/auth/vault/retired").token(&token)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body.get("total"), None);
    assert_eq!(reply.body["items"].as_array().unwrap().len(), 1);
    let item = &reply.body["items"][0];
    assert_eq!(item["epoch"], 1);
    assert!(item.get("seal").is_none(), "{}", reply.body);
    assert!(item.get("nextKid").is_none() && item.get("wrap").is_none());
    let mut again = body(&app);
    again["kid"] = json!(encode(&[2; 16]));
    again["verifier"] = json!(encode(&app.fakes.tokens.sha256(&[2; 32])));
    again["sharing"] = sharing(2, 0);
    again["epoch"] = json!(1);
    let reply = app
        .send(post("/auth/vault").token(&token).json(again.clone()))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CONFLICT");
    again["epoch"] = json!(2);
    let reply = app
        .send(post("/auth/vault").token(&token).json(again))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 2);
}

fn rotation_body(app: &App) -> Value {
    json!({
        "epoch": 1,
        "proof": proof(1),
        "scheme": "rsauth/v1",
        "kid": encode(&[2; 16]),
        "verifier": encode(&app.fakes.tokens.sha256(&[2; 32])),
        "seal": encode(&[8; 32]),
        "slots": [{ "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(3) }],
        "retiredSeal": encode(&[9; 32]),
        "retiredWrap": encode(&[4; 73]),
        "sharing": sharing(2, 1),
    })
}

#[tokio::test]
async fn rotation_swaps_the_key() {
    let (app, token) = vault_app().await;
    app.send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    let rotate = rotation_body(&app);
    let reply = app
        .send(post("/auth/vault/rotate").token(&token).json(rotate))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["kid"], encode(&[2; 16]));
    assert_eq!(reply.body["data"]["scheme"], "rsauth/v1");
    assert_eq!(reply.body["data"]["epoch"], 2);
    let reply = app.send(get("/auth/vault/retired").token(&token)).await;
    let item = &reply.body["items"][0];
    assert_eq!(item["kid"], encode(&[1; 16]), "{}", reply.body);
    assert_eq!(item["nextKid"], encode(&[2; 16]));
    assert_eq!(item["wrap"], encode(&[4; 73]));
}

#[tokio::test]
async fn plaintext_secrets_are_refused() {
    let (app, token) = vault_app().await;
    let mut sent = body(&app);
    sent["slots"][0]["passphrase"] = json!("correct horse battery staple");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    let mut sent = body(&app);
    sent["recoveryKey"] = json!("ABCDE-FGHJK");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
}

#[tokio::test]
async fn invalid_values_name_their_field() {
    let (app, token) = vault_app().await;
    let mut sent = body(&app);
    sent["slots"][1]["wrap"] = json!("not-a-wrap");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "slots[1].wrap", "{}", reply.body);
}

/// The header names its scheme (ADR-018): an unknown one is refused by name, and a body
/// without one does not read.
#[tokio::test]
async fn unknown_vault_schemes_are_refused() {
    let (app, token) = vault_app().await;
    let mut sent = body(&app);
    sent["scheme"] = json!("rsauth/v2");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "scheme", "{}", reply.body);
    let mut sent = body(&app);
    sent.as_object_mut().expect("object").remove("scheme");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    let reply = app.send(get("/auth/vault").token(&token)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
}

/// A security key slot carries its relying party id there and back; one on another kind is
/// refused by name.
#[tokio::test]
async fn security_key_slots_carry_their_relying_party() {
    let (app, token) = vault_app().await;
    let key = json!({
        "id": "0195a2b4-7c1d-7e3f-8a9b-000000000003",
        "kind": "security_key",
        "scheme": "rsauth/v1",
        "label": "Blue key",
        "wrap": wrap(3),
        "prfSalt": encode(&[3; 32]),
        "credentialId": encode(&[4; 48]),
        "rpId": "vault.example.com",
    });
    let mut wrong = body(&app);
    wrong["slots"][1]["rpId"] = json!("vault.example.com");
    let reply = app
        .send(post("/auth/vault").token(&token).json(wrong))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "slots[1].rpId", "{}", reply.body);

    let mut sent = body(&app);
    sent["slots"]
        .as_array_mut()
        .expect("slots")
        .push(key.clone());
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&token)).await;
    let slot = &reply.body["data"]["slots"][2];
    assert_eq!(slot["rpId"], "vault.example.com", "{}", reply.body);
    assert_eq!(slot["credentialId"], key["credentialId"]);
    assert!(reply.body["data"]["slots"][0].get("rpId").is_none());
}

/// Every vault route works on the caller's own vault only: another account sees no vault, and
/// the first account's proof, epoch, and slot ids get it nothing.
#[tokio::test]
async fn each_account_reaches_only_its_own_vault() {
    let (app, root) = vault_app().await;
    let reply = app
        .send(post("/auth/vault").token(&root).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    app.create(&root, "bob", "user").await;
    let bob = app.login("bob").await;

    let reply = app.send(get("/auth/vault").token(&bob)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
    let used = format!("/auth/vault/slots/{RECOVERY}/used");
    let reply = app.send(post(&used).token(&bob)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    let change =
        json!({ "epoch": 1, "proof": proof(1), "seal": encode(&[6; 32]), "remove": [RECOVERY] });
    let reply = app
        .send(patch("/auth/vault").token(&bob).json(change))
        .await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
    let start = json!({ "kid": encode(&[1; 16]) });
    let reply = app
        .send(post("/auth/vault/start-over").token(&bob).json(start))
        .await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");

    // Bob's own vault may reuse the same slot ids; root's stays as it was.
    let reply = app
        .send(post("/auth/vault").token(&bob).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&root)).await;
    assert_eq!(reply.body["data"]["epoch"], 1);
    assert_eq!(
        reply.body["data"]["slots"].as_array().map(Vec::len),
        Some(2)
    );
}

fn password_slot(byte: u8) -> Value {
    json!({
        "id": PASSWORD_SLOT,
        "kind": "password",
        "scheme": "rsauth/v1",
        "label": "Password",
        "wrap": wrap(byte),
        "salt": encode(&[byte; 32]),
    })
}

/// The `stale` flag of the password slot in a vault reply.
fn stale(reply: &Value) -> Value {
    reply["data"]["slots"]
        .as_array()
        .and_then(|slots| slots.iter().find(|slot| slot["kind"] == "password"))
        .map_or(Value::Null, |slot| slot["stale"].clone())
}

#[tokio::test]
async fn password_slots_turn_stale_when_the_password_changes() {
    let (app, token) = vault_app().await;
    let mut create = body(&app);
    create["slots"] = json!([
        { "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(2) },
        password_slot(4),
    ]);
    let reply = app
        .send(post("/auth/vault").token(&token).json(create))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(stale(&reply.body), json!(false));
    assert_eq!(reply.body["data"]["slots"][1]["salt"], encode(&[4; 32]));
    assert_eq!(reply.body["data"]["slots"][0]["stale"], json!(false));
    assert!(reply.body["data"]["slots"][0].get("salt").is_none());

    app.fakes.clock.advance(jiff::SignedDuration::from_secs(1));
    let reply = app.change(&token, PASSWORD, "a brand new password").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&token)).await;
    assert_eq!(stale(&reply.body), json!(true), "{}", reply.body);

    let rewrap = json!({
        "epoch": 1,
        "proof": proof(1),
        "seal": encode(&[6; 32]),
        "replace": [password_slot(5)],
    });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(rewrap))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(stale(&reply.body), json!(false));
}

#[tokio::test]
async fn a_password_slot_is_never_alone() {
    let (app, token) = vault_app().await;
    let mut create = body(&app);
    create["slots"] = json!([password_slot(4)]);
    let reply = app
        .send(post("/auth/vault").token(&token).json(create))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "slots", "{}", reply.body);

    let mut create = body(&app);
    create["slots"] = json!([
        { "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(2) },
        password_slot(4),
    ]);
    let reply = app
        .send(post("/auth/vault").token(&token).json(create))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let alone =
        json!({ "epoch": 1, "proof": proof(1), "seal": encode(&[6; 32]), "remove": [RECOVERY] });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(alone))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
}

#[tokio::test]
async fn reads_public_sharing_keys_in_one_request() {
    let path = "/auth/sharing/people";
    let (app, token) = vault_app().await;
    app.send(post(path).json(json!({"accounts": [PASSPHRASE]})))
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    app.create(&token, "bob", "user").await;
    let bob = app.login("bob").await;
    for session in [&token, &bob] {
        let created = app
            .send(post("/auth/vault").token(session).json(body(&app)))
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    let mut ids = [account(&app, &token).await, account(&app, &bob).await].map(|id| id.to_string());
    ids.sort();
    let reply = app
        .send(post(path).token(&token).json(json!({
            "accounts": [&ids[1], &ids[0], &ids[1]],
        })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let public = &sharing(1, 0)["publicKey"];
    assert_eq!(
        reply.body,
        json!({
            "items": ids.map(|id| json!({"account": id, "publicKey": public})),
            "total": 2,
        })
    );
    for body in [
        json!({"accounts": ["invalid"]}),
        json!({"accounts": [PASSPHRASE], "unknown": true}),
    ] {
        app.send(post(path).token(&token).json(body))
            .await
            .assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    }
}

#[tokio::test]
async fn sharing_routes_page_changes_and_hide_groups_from_non_members() {
    const LIST: &str = "/auth/sharing/groups";
    const CHANGES: &str = "/auth/sharing/changes";
    const ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000221";

    let (app, ann) = vault_app().await;
    let missing = app.send(get(LIST).token(&ann)).await;
    missing.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");

    let bob_id = app.create(&ann, "bob", "user").await;
    let bob = app.login("bob").await;
    for token in [&ann, &bob] {
        let reply = app
            .send(post("/auth/vault").token(token).json(body(&app)))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    }
    let ann_id = account(&app, &ann).await.to_string();
    let mut members = [(&ann_id, true), (&bob_id, false)].map(|(id, manager)| {
        json!({
            "account": id,
            "manager": manager,
            "inherited": false,
            "fingerprint": encode(&[5; 32]),
            "signing": encode(&[1; 32]),
        })
    });
    members.sort_by(|left, right| left["account"].as_str().cmp(&right["account"].as_str()));
    let text = json!({
        "scheme": "rsauth/group/v1",
        "group": ID,
        "epoch": 1,
        "kid": encode(&[2; 16]),
        "check": encode(&[4; 32]),
        "signer": ann_id,
        "members": members,
    })
    .to_string();
    let created = app
        .send(post(CHANGES).token(&ann).json(json!({
            "proof": proof(1),
            "groups": [{
                "id": ID,
                "new": true,
                "headers": [{"header": text, "signature": encode(&[1; 64])}],
                "grants": [
                    {"account": ann_id, "sealed": encode(&[1; 1193])},
                    {"account": bob_id, "sealed": encode(&[2; 1193])},
                ],
            }],
        })))
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);

    let page = app.send(get(LIST).token(&bob)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let page = &page.body["data"];
    assert_eq!(page["groups"].as_array().expect("groups").len(), 1);
    let group = &page["groups"][0];
    assert_eq!(group["id"], ID);
    assert_eq!(group["accepted"], false);
    assert_eq!(group["grant"], encode(&[2; 1193]));
    assert!(group.get("own").is_none());
    assert!(group.get("kid").is_none());
    assert!(group.get("manager").is_none());
    assert_eq!(page["more"], false);
    assert_eq!(page["gone"], json!([]));
    assert_eq!(page["position"], created.body["data"]["position"]);
    assert_eq!(page["history"], created.body["data"]["history"]);
    let marker = page["position"].as_i64().expect("position");

    let path = format!("{LIST}/{ID}");
    let one = app.send(get(&path).token(&bob)).await;
    assert_eq!(one.status, StatusCode::OK, "{}", one.body);
    assert_eq!(&one.body["data"], group);
    let owner = app.send(get(&path).token(&ann)).await;
    assert_eq!(owner.status, StatusCode::OK, "{}", owner.body);
    assert_eq!(owner.body["data"]["id"], ID);
    assert_eq!(owner.body["data"]["accepted"], true);
    assert_eq!(owner.body["data"]["grant"], encode(&[1; 1193]));

    let round = format!("{LIST}?since={marker}");
    let empty = app.send(get(&round).token(&bob)).await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.body);
    assert_eq!(empty.body["data"]["groups"], json!([]));
    assert_eq!(empty.body["data"]["gone"], json!([]));
    assert_eq!(empty.body["data"]["history"], page["history"]);

    for invalid in [
        format!("{LIST}?since=-1"),
        format!("{LIST}?since=x"),
        format!("{path}?from=-1"),
    ] {
        let reply = app.send(get(&invalid).token(&bob)).await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    }

    let accept = app.send(post(&format!("{path}/accept")).token(&bob)).await;
    assert_eq!(accept.status, StatusCode::NO_CONTENT, "{}", accept.body);
    let leave = app.send(post(&format!("{path}/leave")).token(&bob)).await;
    assert_eq!(leave.status, StatusCode::NO_CONTENT, "{}", leave.body);
    let gone = app.send(get(&round).token(&bob)).await;
    assert_eq!(gone.status, StatusCode::OK, "{}", gone.body);
    assert_eq!(gone.body["data"]["groups"], json!([]));
    assert_eq!(gone.body["data"]["gone"], json!([ID]));

    let hidden = app.send(get(&path).token(&bob)).await;
    hidden.assert_error(StatusCode::NOT_FOUND, "ENTITY_NOT_FOUND");

    let decline = delete("/auth/sharing/invitations");
    let none = app.send(decline.token(&bob)).await;
    assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);
}

#[tokio::test]
async fn sharing_batch_creates_a_private_group_and_performs_its_first_share() {
    const CHANGES: &str = "/auth/sharing/changes";
    const GROUP: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000230";
    let (app, token) = vault_app().await;
    let vault = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(vault.status, StatusCode::CREATED, "{}", vault.body);

    let own = json!({ "kid": encode(&[2; 16]), "sealed": encode(&[1; 105]) });
    let mut create = json!({
        "proof": proof(1),
        "groups": [{ "id": GROUP, "new": true, "own": own }],
    });
    let mut invalid = create.clone();
    invalid["groups"][0]["unexpected"] = json!(true);
    let response = app.send(post(CHANGES).token(&token).json(invalid)).await;
    response.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    create["proof"] = json!(proof(2));
    let response = app
        .send(post(CHANGES).token(&token).json(create.clone()))
        .await;
    response.assert_error(StatusCode::FORBIDDEN, "PROOF_INVALID");

    create["proof"] = json!(proof(1));
    let created = app.send(post(CHANGES).token(&token).json(create)).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let receipt = &created.body["data"];
    assert_eq!(receipt.as_object().expect("receipt").len(), 2);

    let listed = app.send(get("/auth/sharing/groups").token(&token)).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let page = &listed.body["data"];
    assert_eq!(page["history"], receipt["history"]);
    assert_eq!(page["position"], receipt["position"]);
    assert_eq!(page["groups"].as_array().expect("groups").len(), 1);
    assert_eq!(page["groups"][0]["id"], GROUP);
    assert_eq!(page["groups"][0]["own"], own);

    let actor = account(&app, &token).await.to_string();
    let header = json!({
        "scheme": "rsauth/group/v1",
        "group": GROUP,
        "epoch": 1,
        "kid": own["kid"],
        "check": encode(&[4; 32]),
        "signer": actor,
        "members": [{
            "account": actor, "manager": true, "inherited": false,
            "fingerprint": encode(&[5; 32]), "signing": encode(&[1; 32]),
        }],
    })
    .to_string();
    let grant = encode(&[1; 1193]);
    let shared = json!({
        "proof": proof(1),
        "groups": [{
            "id": GROUP,
            "new": false,
            "headers": [{ "header": header, "signature": encode(&[1; 64]) }],
            "grants": [{ "account": actor, "sealed": grant }],
        }],
        "trust": { "revision": page["revision"], "sealed": encode(&[3; 80]) },
    });
    let saved = app
        .send(post(CHANGES).token(&token).json(shared.clone()))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["data"]["history"], receipt["history"]);
    assert_eq!(
        saved.body["data"]["position"],
        page["position"].as_i64().expect("position") + 1
    );
    assert_eq!(
        saved.body["data"]["revision"],
        page["revision"].as_i64().expect("revision") + 1
    );
    assert_eq!(saved.body["data"].as_object().expect("receipt").len(), 3);

    let replayed = app.send(post(CHANGES).token(&token).json(shared)).await;
    replayed.assert_error(StatusCode::CONFLICT, "SHARING_CONFLICT");

    let group = app
        .send(get(&format!("/auth/sharing/groups/{GROUP}")).token(&token))
        .await;
    assert_eq!(group.status, StatusCode::OK, "{}", group.body);
    assert!(group.body["data"].get("own").is_none());
    assert_eq!(group.body["data"]["headers"][0]["header"], header);
    assert_eq!(group.body["data"]["grant"], grant);
    assert_eq!(group.body["data"]["accepted"], true);
}

#[tokio::test]
async fn a_large_trust_fits() {
    let (app, token) = vault_app().await;
    let vault = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(vault.status, StatusCode::CREATED, "{}", vault.body);
    let current = app.send(get("/auth/sharing").token(&token)).await;
    let revision = current.body["data"]["revision"].as_i64().expect("revision");
    let mut request = sharing(1, revision);
    request["trust"] = json!(encode(&vec![4; 3 * 1024 * 1024]));
    let unauthorized = app.send(put("/auth/sharing").json(request.clone())).await;
    unauthorized.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let saved = app
        .send(put("/auth/sharing").token(&token).json(request.clone()))
        .await;
    assert_eq!(saved.status, StatusCode::OK);
    assert_eq!(saved.body["data"]["revision"], revision + 1);
    let stored = app.send(get("/auth/sharing").token(&token)).await;
    assert_eq!(stored.status, StatusCode::OK);
    assert_eq!(stored.body["data"]["trust"], request["trust"]);
    let refused = app
        .send(patch("/auth/vault").token(&token).json(request))
        .await;
    refused.assert_error(StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE");
}

#[tokio::test]
async fn rotation_takes_twenty_thousand_private_groups() {
    let (app, token) = vault_app().await;
    let created = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let kid = encode(&[3; 16]);
    let source = encode(&[4; 105]);
    // The longest slot and the longest trust that the server takes.
    let resealed = encode(&[5; 256]);
    let ids: Vec<_> = (0..20_000)
        .map(|index| format!("0195a2b4-7c1d-7e3f-8a9b-{index:012x}"))
        .collect();
    for batch in ids.chunks(2_000) {
        let groups: Vec<_> = batch
            .iter()
            .map(|id| {
                let mut own = json!({ "kid": kid, "sealed": source });
                if id == &ids[1] {
                    own["parent"] = json!(ids[0]);
                }
                json!({ "id": id, "new": true, "own": own })
            })
            .collect();
        let reply = app
            .send(
                post("/auth/sharing/changes")
                    .token(&token)
                    .json(json!({ "proof": proof(1), "groups": groups })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }
    let own: Vec<_> = ids
        .iter()
        .map(|id| {
            let mut slot = json!({ "id": id, "kid": kid, "sealed": resealed });
            if id == &ids[1] {
                slot["parent"] = json!(ids[0]);
            }
            slot
        })
        .collect();
    let mut request = rotation_body(&app);
    request["own"] = json!(own);
    request["sharing"]["trust"] = json!(encode(&vec![4; 4 * 1024 * 1024]));
    let bytes = serde_json::to_vec(&request).unwrap().len();
    assert!(bytes > 12 * 1024 * 1024, "{bytes}");
    // Only the rotation takes this much.
    let refused = app
        .send(
            post("/auth/sharing/changes")
                .token(&token)
                .json(request.clone()),
        )
        .await;
    refused.assert_error(StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE");
    let endless = json!({ "proof": "A".repeat(16 * 1024 * 1024) });
    let refused = app
        .send(post("/auth/vault/rotate").token(&token).json(endless))
        .await;
    refused.assert_error(StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE");
    let rotated = app
        .send(post("/auth/vault/rotate").token(&token).json(request))
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    assert_eq!(rotated.body["data"]["epoch"], 2);
    let read = app
        .send(get(&format!("/auth/sharing/groups/{}", ids[1])).token(&token))
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.body["data"]["own"]["sealed"], resealed);
    assert_eq!(read.body["data"]["own"]["parent"], ids[0]);
}
