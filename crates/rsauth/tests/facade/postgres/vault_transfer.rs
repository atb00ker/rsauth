use rsauth::RsAuth;
use rsauth::vault::{
    Header, Memory, OsRandom, TransferContext, TransferRequest, VaultTransfer, approve_transfer,
    transfer_request_id,
};
use serde_json::json;
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::postgres::{
    PASSWORD, SERVER, SETUP, app, change, config, register, send, sharing_data, sharing_person,
    token,
};
use axum::http::StatusCode;

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_new_session_opens_an_end_to_end_vault_with_a_scan(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config())
        .build()
        .await
        .expect("auth");
    let router = app(&auth);
    let (status, registered) = register(&router, "ann", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let account = registered["data"]["user"]["id"].as_str().expect("account");
    let open = sharing_person(&router, account, "ann", None).await;
    let receiver = token(&router, "ann", PASSWORD).await;
    let (status, response) = send(&router, "GET", "/api/auth/vault", Some(&receiver), None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let header: Header = sharing_data(&response);
    let local = Memory::new();
    let context = || TransferContext {
        origin: SERVER,
        account,
        header: &header,
        memory: &local,
        retired: &[],
        now: i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_secs(),
        )
        .expect("seconds"),
    };
    let transfer = VaultTransfer::begin(&mut OsRandom, context()).expect("new offer");
    let offer = serde_json::to_value(transfer.request()).expect("offer");
    let base = "/api/auth/vault/transfer";
    let (status, response) = send(&router, "POST", base, None, Some(offer.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{response}");
    let (status, response) = send(&router, "POST", base, Some(&receiver), Some(offer)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");

    let qr = transfer.qr();
    let id = transfer_request_id(&qr).expect("scan");
    let offer_path = format!("{base}/offer");
    let (status, response) = send(
        &router,
        "POST",
        &offer_path,
        Some(&receiver),
        Some(json!({ "requestId": id })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    let (status, response) = send(
        &router,
        "POST",
        &offer_path,
        Some(&open.token),
        Some(json!({ "requestId": id })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let request: TransferRequest = sharing_data(&response);
    let sealed =
        approve_transfer(&mut OsRandom, context(), &open.keys, &request, &qr).expect("confirmed");
    let proof = open.keys.proof();
    let approval = json!({ "requestId": id, "proof": proof.as_str(), "sealed": sealed });
    let (status, response) = send(
        &router,
        "POST",
        &format!("{base}/approve"),
        Some(&open.token),
        Some(approval),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");

    let collection = format!("{base}/collect");
    let (status, response) = send(
        &router,
        "POST",
        &collection,
        Some(&open.token),
        Some(json!({ "requestId": id })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    let (status, response) = send(
        &router,
        "POST",
        &collection,
        Some(&receiver),
        Some(json!({ "requestId": id })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let response = response["data"]["sealed"]
        .as_str()
        .expect("sealed response");
    let (keys, memory) = transfer.finish(context(), response).expect("opened");
    assert_eq!(keys.kid(), open.keys.kid());
    assert_eq!(memory.epoch(), header.epoch);

    let (status, response) = send(
        &router,
        "POST",
        &collection,
        Some(&receiver),
        Some(json!({ "requestId": request.request_id })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");

    // A collected transfer is over: the next one starts, also from another session.
    let next = VaultTransfer::begin(&mut OsRandom, context()).expect("new offer");
    let offer = serde_json::to_value(next.request()).expect("offer");
    let (status, response) = send(&router, "POST", base, Some(&open.token), Some(offer)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_reloaded_page_starts_a_new_transfer_at_once(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config())
        .build()
        .await
        .expect("auth");
    let router = app(&auth);
    let (status, registered) = register(&router, "ann", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let account = registered["data"]["user"]["id"].as_str().expect("account");
    let open = sharing_person(&router, account, "ann", None).await;
    let receiver = token(&router, "ann", PASSWORD).await;
    let (status, response) = send(&router, "GET", "/api/auth/vault", Some(&receiver), None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let header: Header = sharing_data(&response);
    let local = Memory::new();
    let offer = || {
        let context = TransferContext {
            origin: SERVER,
            account,
            header: &header,
            memory: &local,
            retired: &[],
            now: i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("time")
                    .as_secs(),
            )
            .expect("seconds"),
        };
        let transfer = VaultTransfer::begin(&mut OsRandom, context).expect("new offer");
        serde_json::to_value(transfer.request()).expect("offer")
    };
    let base = "/api/auth/vault/transfer";
    let offer_path = format!("{base}/offer");
    let (first, second) = (offer(), offer());
    for body in [&first, &second] {
        let (status, response) =
            send(&router, "POST", base, Some(&receiver), Some(body.clone())).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
    }
    for (body, expected) in [(&first, StatusCode::NOT_FOUND), (&second, StatusCode::OK)] {
        let id = json!({ "requestId": body["requestId"] });
        let (status, response) =
            send(&router, "POST", &offer_path, Some(&open.token), Some(id)).await;
        assert_eq!(status, expected, "{response}");
    }

    // The same request again changes nothing.
    let (status, response) = send(&router, "POST", base, Some(&receiver), Some(second)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(response["code"], "VAULT_CONFLICT");
    // Another session waits until the open one is over.
    let (status, response) = send(&router, "POST", base, Some(&open.token), Some(offer())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(response["code"], "VAULT_TRANSFER_PENDING");
    let wait = response["details"]["retryAfterSecs"]
        .as_u64()
        .expect("wait");
    assert!((1..=301).contains(&wait), "{wait}");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_new_device_a_minute_ahead_of_the_server_can_start_a_transfer(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool)
        .config(config())
        .build()
        .await
        .expect("auth");
    let router = app(&auth);
    let (status, registered) = register(&router, "ann", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let account = registered["data"]["user"]["id"].as_str().expect("account");
    sharing_person(&router, account, "ann", None).await;
    let receiver = token(&router, "ann", PASSWORD).await;
    let (status, response) = send(&router, "GET", "/api/auth/vault", Some(&receiver), None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let header: Header = sharing_data(&response);
    let local = Memory::new();
    let server_now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs(),
    )
    .expect("seconds");
    let offer = |ahead: i64| {
        let context = TransferContext {
            origin: SERVER,
            account,
            header: &header,
            memory: &local,
            retired: &[],
            now: server_now + ahead,
        };
        let transfer = VaultTransfer::begin(&mut OsRandom, context).expect("new offer");
        serde_json::to_value(transfer.request()).expect("offer")
    };
    let base = "/api/auth/vault/transfer";

    let (status, response) = send(&router, "POST", base, Some(&receiver), Some(offer(70))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    let (status, response) = send(&router, "POST", base, Some(&receiver), Some(offer(59))).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn the_session_that_changed_the_password_takes_part_in_a_transfer(pool: PgPool) {
    const NEW: &str = "a brand new passphrase";
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("auth");
    let router = app(&auth);
    let (status, registered) = register(&router, "ann", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let account = registered["data"]["user"]["id"].as_str().expect("account");
    let open = sharing_person(&router, account, "ann", None).await;
    let other = token(&router, "ann", PASSWORD).await;
    let (status, response) = change(&router, &open.token, NEW).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let (status, response) = send(&router, "GET", "/api/auth/vault", Some(&open.token), None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let header: Header = sharing_data(&response);
    let local = Memory::new();
    let context = || TransferContext {
        origin: SERVER,
        account,
        header: &header,
        memory: &local,
        retired: &[],
        now: i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_secs(),
        )
        .expect("seconds"),
    };
    let base = "/api/auth/vault/transfer";
    let receiver = token(&router, "ann", NEW).await;
    // A changed password and a changed address both end the access, as here.
    for changed_address in [false, true] {
        if changed_address {
            sqlx::query("UPDATE auth.users SET access_ended_at = now()")
                .execute(&pool)
                .await
                .expect("access ended");
        }
        let transfer = VaultTransfer::begin(&mut OsRandom, context()).expect("new offer");
        let offer = serde_json::to_value(transfer.request()).expect("offer");
        // The session that the change signed out stays out.
        let (status, response) =
            send(&router, "POST", base, Some(&other), Some(offer.clone())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{response}");
        let (status, response) = send(&router, "POST", base, Some(&receiver), Some(offer)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
        let qr = transfer.qr();
        let id = transfer_request_id(&qr).expect("scan");
        let (status, response) = send(
            &router,
            "POST",
            &format!("{base}/offer"),
            Some(&open.token),
            Some(json!({ "requestId": id })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let request: TransferRequest = sharing_data(&response);
        let sealed = approve_transfer(&mut OsRandom, context(), &open.keys, &request, &qr)
            .expect("confirmed");
        let proof = open.keys.proof();
        let approval = json!({ "requestId": id, "proof": proof.as_str(), "sealed": sealed });
        let (status, response) = send(
            &router,
            "POST",
            &format!("{base}/approve"),
            Some(&open.token),
            Some(approval),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
        let (status, response) = send(
            &router,
            "POST",
            &format!("{base}/collect"),
            Some(&receiver),
            Some(json!({ "requestId": id })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
    }
}
