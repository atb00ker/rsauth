//! Opt-in browser acceptance. See docs/device-browser-test.md.

use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::Instant;

use axum::Router;
use axum::http::StatusCode;
use rsauth::base64url::encode;
use rsauth::contracts::{DeviceCodeResponse, DeviceErrorResponse, DeviceTokenResponse};
use rsauth::opaque::{Login, generate_setup};
use rsauth::{
    AuthConfig, AuthMethod, DeviceAuthorization, MfaConfig, NewAccounts, OidcConfig, RsAuth,
    WebAuthnConfig,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;

use crate::postgres::{
    ENCRYPTION_KEY, PASSWORD, SETUP, app, data, device_form, encryption, register, send,
};

const CLIENT: &str = "browser-fixture";
const PAGE: &str = "/device";

async fn password_step(router: &Router, origin: &str, token: Option<&str>) -> (StatusCode, Value) {
    let (client, request) = Login::start(PASSWORD).expect("starts");
    let (status, challenge) = send(
        router,
        "POST",
        "/api/auth/opaque/login/start",
        None,
        Some(json!({ "username": "root", "credentialRequest": encode(&request) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let logged = client
        .finish(PASSWORD, &data(&challenge, "credentialResponse"))
        .expect("finishes");
    let route = if token.is_some() {
        "/api/auth/opaque/confirm"
    } else {
        "/api/auth/opaque/login/finish"
    };
    send(
        router,
        "POST",
        route,
        token,
        Some(json!({
            "login": challenge["data"]["login"],
            "credentialFinalization": encode(&logged.finalization),
            "serverProof": rsauth::bind_to_server(origin, &encode(&logged.session_key)).expect("bound")
        })),
    )
    .await
}

async fn grant(router: &Router) -> (Instant, DeviceCodeResponse) {
    let issued = Instant::now();
    let (status, body) = device_form(router, "code", format!("client_id={CLIENT}")).await;
    assert_eq!(status, StatusCode::OK);
    (issued, serde_json::from_value(body).expect("device grant"))
}

/// The private client never gives the browser its device code or the resulting session.
async fn browser(project: &str, input: Value) {
    let project = project.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut process = Command::new("node")
            .arg(format!("{project}/examples/server/browser/device.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("start Chromium driver");
        process
            .stdin
            .take()
            .expect("private fixture input")
            .write_all(input.to_string().as_bytes())
            .expect("send fixture input");
        assert!(process.wait().expect("wait for Chromium").success());
    })
    .await
    .expect("Chromium driver ran");
}

#[sqlx::test]
#[ignore = "requires Postgres and the opt-in device browser fixture"]
async fn real_browser_device_approval(pool: PgPool) {
    let issuer = std::env::var("RSAUTH_TEST_DEVICE_ISSUER")
        .expect("run it through scripts/test-device-browser.sh");
    let project = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let port = std::env::var("RSAUTH_TEST_DEVICE_PORT").expect("fixture port");
    let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .expect("listen");
    rsauth::migrate(&pool).await.expect("migrate");
    let origin = format!(
        "http://localhost:{}",
        listener.local_addr().expect("address").port()
    );
    let keys = WebAuthnConfig::builder("localhost", vec![origin.clone()])
        .build()
        .expect("WebAuthn config");
    let config = AuthConfig::builder()
        .methods(vec![
            AuthMethod::Password,
            AuthMethod::Passkey,
            AuthMethod::Oidc,
        ])
        .public_url(&origin)
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .encryption(encryption())
        .oidc(
            OidcConfig::builder(&issuer, CLIENT)
                .new_accounts(NewAccounts::Active)
                .build()
                .expect("OIDC config"),
        )
        .mfa(
            MfaConfig::builder(ENCRYPTION_KEY)
                .webauthn(keys)
                .build()
                .expect("MFA config"),
        )
        .build()
        .expect("server config");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .device_client(CLIENT, PAGE)
        .build()
        .await
        .expect("server");
    let router = app(&auth);
    let password_router = router.clone();
    let password_origin = origin.clone();
    let page = router.clone()
    .route("/fixture/password", axum::routing::post(move || {
        let router = password_router.clone();
        let origin = password_origin.clone();
        async move {
            let (status, data) = password_step(&router, &origin, None).await;
            (status, axum::Json(data))
        }
    }))
    .route(PAGE, axum::routing::get(|| async {
        axum::response::Html(
            "<form><label>Device Code <input></label><button type=button>Approve Device</button></form>"
        )
    }));
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            page.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve browser fixture");
    });

    let (status, root) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED);
    let root = root["data"]["token"].as_str().expect("root token");
    assert_eq!(
        password_step(&router, &origin, Some(root)).await.0,
        StatusCode::NO_CONTENT
    );

    let (passkey_at, passkey) = grant(&router).await;
    let (mfa_at, mfa) = grant(&router).await;
    let (oidc_at, oidc) = grant(&router).await;
    let passkey = DeviceAuthorization::new(&origin, CLIENT, PAGE, passkey).expect("bound");
    let mfa = DeviceAuthorization::new(&origin, CLIENT, PAGE, mfa).expect("bound");
    let oidc = DeviceAuthorization::new(&origin, CLIENT, PAGE, oidc).expect("bound");

    browser(
        project,
        json!({
            "page": passkey.display().0,
            "codes": [passkey.display().1, mfa.display().1, oidc.display().1],
            "root": root,
            "issuer": issuer,
            "client": CLIENT,
            "password": std::env::var("RSAUTH_TEST_DEVICE_PASSWORD").expect("fixture IdP password")
        }),
    )
    .await;

    let sessions = auth.sessions().expect("sessions");
    for (client, issued, method) in [
        (passkey, passkey_at, AuthMethod::Passkey),
        (mfa, mfa_at, AuthMethod::Password),
        (oidc, oidc_at, AuthMethod::Oidc),
    ] {
        let token = exchange(&router, &origin, client, issued).await;
        let principal = sessions
            .verify(&token.token)
            .await
            .expect("valid private session");
        assert_eq!(principal.method, method);
        if method == AuthMethod::Oidc {
            assert_ne!(token.user.username, "root");
        } else {
            assert_eq!(token.user.username, "root");
            assert_eq!(principal.assurance, rsauth::Assurance::Aal2);
        }
        assert_eq!(
            send(
                &router,
                "POST",
                "/api/auth/logout",
                Some(&token.token),
                None
            )
            .await
            .0,
            StatusCode::NO_CONTENT,
        );
        assert!(sessions.verify(&token.token).await.is_err());
    }
    terminal_requests(&router, &origin, &pool, root).await;
    server.abort();
}

fn poll_form(request: &rsauth::contracts::DeviceTokenRequest) -> String {
    format!(
        "client_id={}&device_code={}&grant_type={}",
        request.client_id, request.device_code, request.grant_type
    )
}

async fn exchange(
    router: &Router,
    origin: &str,
    mut client: DeviceAuthorization,
    issued: Instant,
) -> rsauth::contracts::SignInResponse {
    let wait = client
        .wait(issued.elapsed().as_secs())
        .expect("wait for this check");
    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    let request = client
        .poll(origin, issued.elapsed().as_secs())
        .expect("poll");
    let (status, body) = device_form(router, "token", poll_form(&request)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "approved grant should produce a session"
    );
    let response: DeviceTokenResponse = serde_json::from_value(body).expect("token response");
    let result = client
        .finish(origin, issued.elapsed().as_secs(), response)
        .expect("correct server");
    assert_eq!(
        device_form(router, "token", poll_form(&request)).await.1["error"],
        "expired_token"
    );
    result
}

async fn terminal_requests(router: &Router, origin: &str, pool: &PgPool, browser: &str) {
    let (_, codes) = grant(router).await;
    let mut refused = DeviceAuthorization::new(origin, CLIENT, PAGE, codes).expect("bound");
    let (_, code) = refused.display();
    assert_eq!(
        send(
            router,
            "POST",
            "/api/auth/device/decision",
            Some(browser),
            Some(json!({ "userCode": code, "approve": false })),
        )
        .await
        .0,
        StatusCode::NO_CONTENT,
    );
    // The endpoint may still enforce its polling interval before returning a refusal.
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let poll = refused.poll(origin, 5).expect("otherwise valid request");
    let (status, body) = device_form(router, "token", poll_form(&poll)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let response: DeviceErrorResponse = serde_json::from_value(body).expect("OAuth error");
    assert_eq!(response.error, "access_denied");
    assert!(!refused.retry(&response, 5));

    let (_, codes) = grant(router).await;
    let mut wrong = DeviceAuthorization::new(origin, CLIENT, PAGE, codes.clone()).expect("bound");
    assert!(wrong.poll("https://different.example", 5).is_none());
    assert!(wrong.poll(origin, 6).is_none());
    let mut cancelled = DeviceAuthorization::new(origin, CLIENT, PAGE, codes).expect("bound");
    let poll = cancelled.poll(origin, 5).expect("otherwise valid request");
    let cancel = cancelled.cancel();
    let form = format!(
        "client_id={}&device_code={}",
        cancel.client_id, cancel.device_code
    );
    assert_eq!(
        device_form(router, "cancel", form.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        device_form(router, "cancel", form).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        device_form(router, "token", poll_form(&poll)).await.1["error"],
        "expired_token"
    );

    let (_, codes) = grant(router).await;
    let mut expired = DeviceAuthorization::new(origin, CLIENT, PAGE, codes.clone()).expect("bound");
    assert!(
        expired
            .poll(
                origin,
                u64::try_from(codes.expires_in).expect("positive TTL")
            )
            .is_none()
    );
    // Move the deadline without making the browser wait five minutes. This database is isolated
    // and only the just-created, otherwise valid grant remains.
    sqlx::query("UPDATE auth.device_requests SET expires_at = now() - interval '1 second'")
        .execute(pool)
        .await
        .expect("expire fixture grant");
    let mut stale = DeviceAuthorization::new(origin, CLIENT, PAGE, codes).expect("bound");
    let request = stale.poll(origin, 5).expect("otherwise valid request");
    let (status, body) = device_form(router, "token", poll_form(&request)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let response: DeviceErrorResponse = serde_json::from_value(body).expect("OAuth error");
    assert_eq!(response.error, "expired_token");
    assert!(!stale.retry(&response, 5));
}
