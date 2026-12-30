//! Bodies on every documented route that takes one. One that never arrives ends with the wait for
//! its answer, and by itself after a minute; a request whose body arrived runs to its end. One
//! account holds only its share of the memory, and every list has a maximum that ends the reading.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::http::{Method, Request, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use jiff::Timestamp;
use rsauth_core::entities::{Caller, Session, User};
use rsauth_core::ports::{DeviceClient, DevicePoll, DeviceRepository, DeviceTiming};
use rsauth_core::testing::{FAKE_ISSUER, FAKE_TENANT, FakeOpaque, SERVER};
use rsauth_core::values::TokenHash;
use rsauth_core::{
    AuthMethod, AuthResult, Background, DeviceService, Email, EmailConfig, MicrosoftConfig,
    OidcConfig, SignupConfig, Signups,
};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::support::{App, SETUP, encode, get, patch, post, send};

/// A body that never ends after its first part, and whether anything waits for the rest.
#[derive(Default)]
struct Unfinished {
    part: Bytes,
    waiting: Arc<AtomicBool>,
}

impl HttpBody for Unfinished {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let part = std::mem::take(&mut self.part);
        if !part.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(part))));
        }
        self.waiting.store(true, Ordering::Relaxed);
        Poll::Pending
    }
}

/// Device sign-in without storage: no request here gets as far as asking it.
struct NoDevices;

#[async_trait]
impl DeviceRepository for NoDevices {
    async fn issue(
        &self,
        _: &DeviceClient,
        _: TokenHash,
        _: TokenHash,
        _: DeviceTiming,
        _: Timestamp,
    ) -> AuthResult<bool> {
        unreachable!("no body arrives")
    }

    async fn decide(
        &self,
        _: &DeviceClient,
        _: TokenHash,
        _: &Caller,
        _: bool,
        _: Timestamp,
    ) -> AuthResult<bool> {
        unreachable!("no body arrives")
    }

    async fn poll(
        &self,
        _: &DeviceClient,
        _: TokenHash,
        _: Timestamp,
    ) -> AuthResult<DevicePoll<Box<(Session, User)>>> {
        unreachable!("no body arrives")
    }

    async fn exchange(
        &self,
        _: &DeviceClient,
        _: TokenHash,
        _: &Caller,
        _: &Session,
        _: Timestamp,
    ) -> AuthResult<bool> {
        unreachable!("no body arrives")
    }

    async fn cancel(&self, _: &DeviceClient, _: TokenHash) -> AuthResult<()> {
        unreachable!("no body arrives")
    }
}

/// An operation of the API description that takes a body.
struct Operation {
    method: Method,
    path: String,
    content_type: String,
    schema: Value,
}

impl Operation {
    fn describe(&self) -> String {
        format!("{} {}", self.method, self.path)
    }

    fn request(&self, token: &str, body: Body) -> Request<Body> {
        Request::builder()
            .method(self.method.clone())
            .uri(&self.path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", &self.content_type)
            .body(body)
            .expect("valid request")
    }
}

/// The router with every method and feature on, an administrator's token, the operations that
/// take a body, and the requests that run.
struct Everything {
    router: Router,
    token: String,
    operations: Vec<Operation>,
    /// The API description.
    api: Value,
    background: Background,
}

async fn everything() -> Everything {
    let email = EmailConfig::builder(
        "https://app.example/auth/email",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .recovery("https://app.example/auth/reset")
    .build()
    .expect("valid");
    let microsoft = MicrosoftConfig::builder(FAKE_TENANT, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        .build()
        .expect("valid");
    let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
        .build()
        .expect("valid");
    let signup = SignupConfig::builder("https://app.example/admin/signup")
        .notify(vec![Email::new("admin@example.com").expect("valid")])
        .build()
        .expect("valid");
    let app = App::with(
        crate::webauthn::on()
            .public_url(SERVER)
            .methods(vec![
                AuthMethod::Password,
                AuthMethod::Email,
                AuthMethod::Passkey,
                AuthMethod::Microsoft,
                AuthMethod::Oidc,
            ])
            .email(email)
            .microsoft(microsoft)
            .oidc(oidc)
            .registration(Signups::Pending)
            .signup(signup)
            .rate_limit_per_minute(1_000)
            .access_tokens(true),
    )
    .await;
    let token = app.root().await;
    let auth = app.state.auth();
    let devices = DeviceService::new(
        &app.fakes.ports().devices(Arc::new(NoDevices)),
        auth.config(),
        auth.session_service().expect("sessions").clone(),
        "cli".to_owned(),
        "/device",
    )
    .expect("device client");
    let background = Background::default();
    let state = app
        .state
        .clone()
        .with_devices(Some(Arc::new(devices)))
        .with_background(background.clone());
    let mut router = rsauth_axum::router::<()>(state);
    let api = serde_json::to_value(router.get_openapi_mut()).expect("serializes");
    let mut operations = Vec::new();
    for (path, item) in api["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("operations") {
            let Some(content) = operation["requestBody"]["content"].as_object() else {
                continue;
            };
            let (content_type, media) = content.iter().next().expect("a content type");
            operations.push(Operation {
                method: method.to_uppercase().parse().expect("a method"),
                path: path.replace("{id}", "00000000-0000-4000-8000-000000000001"),
                content_type: content_type.clone(),
                schema: media["schema"].clone(),
            });
        }
    }
    assert!(operations.len() > 40, "{} operations", operations.len());
    Everything {
        router: router.into(),
        token,
        operations,
        api,
        background,
    }
}

/// Lets other tasks run until `done`.
async fn settles(done: impl Fn() -> bool) -> bool {
    for _ in 0..1_000 {
        if done() {
            return true;
        }
        tokio::task::yield_now().await;
    }
    false
}

#[tokio::test]
async fn a_request_without_its_body_ends_with_the_wait_for_it() {
    let app = everything().await;
    for operation in &app.operations {
        let body = Unfinished::default();
        let read = body.waiting.clone();
        let request = operation.request(&app.token, Body::new(body));
        let answer = tokio::spawn(app.router.clone().oneshot(request));
        assert!(
            settles(|| read.load(Ordering::Relaxed)).await,
            "{} read no body",
            operation.describe()
        );
        assert_eq!(app.background.pending(), 1, "{}", operation.describe());
        answer.abort();
        assert!(
            settles(|| app.background.pending() == 0).await,
            "{} still runs",
            operation.describe()
        );
    }
}

/// Time is paused, so the deadline passes as soon as nothing else can happen.
#[tokio::test(start_paused = true)]
async fn a_body_that_never_arrives_is_given_up_on_every_route() {
    let app = everything().await;
    for operation in &app.operations {
        let body = Body::new(Unfinished::default());
        let answer = app
            .router
            .clone()
            .oneshot(operation.request(&app.token, body));
        let status = tokio::time::timeout(Duration::from_secs(61), answer)
            .await
            .unwrap_or_else(|_| panic!("{} waits on", operation.describe()))
            .expect("infallible")
            .status();
        assert_eq!(
            status,
            StatusCode::REQUEST_TIMEOUT,
            "{}",
            operation.describe()
        );
    }
}

#[tokio::test]
async fn a_strangers_body_is_small() {
    let app = App::start().await;
    let start = |length: usize| {
        post("/auth/opaque/login/start").json(json!({
            "username": "x".repeat(length),
            "credentialRequest": encode(&FakeOpaque::request()),
        }))
    };
    let reply = app.send(start(60 * 1024)).await;
    assert_ne!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    let reply = app.send(start(64 * 1024)).await;
    reply.assert_error(StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE");
}

/// A client that hangs up after its body arrived cannot cut off what follows the change.
#[tokio::test]
async fn a_request_whose_body_arrived_runs_to_its_end() {
    let app = App::start().await;
    let start = app
        .send(post("/auth/opaque/register/start").json(json!({
            "username": "root",
            "registrationRequest": encode(&FakeOpaque::request()),
        })))
        .await;
    let body: Value = json!({
        "registration": start.body["data"]["registration"],
        "displayName": "root",
        "setupToken": SETUP,
        "registrationRecord": encode(&FakeOpaque::upload(crate::support::PASSWORD)),
    });
    let request = Request::post("/auth/opaque/register/finish")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("valid request");
    let mut answer = Box::pin(app.router.clone().oneshot(request));
    // The body is read on the first turn of the request's own task.
    tokio::select! {
        biased;
        _ = &mut answer => {}
        () = async { tokio::task::yield_now().await } => {}
    }
    drop(answer);
    assert!(settles(|| app.fakes.store.all_users().len() == 1).await);
    let reply = send(&app.router, get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["needsSetup"], false);
}

#[tokio::test]
async fn one_account_reaches_its_limit_while_another_is_served() {
    const PART: usize = 11 * 1024 * 1024;
    let app = App::start().await;
    let root = app.root().await;
    app.create(&root, "jane", "user").await;
    let jane = app.login("jane").await;
    let changes = |body: Body| {
        Request::post("/auth/sharing/changes")
            .header("authorization", format!("Bearer {root}"))
            .header("content-type", "application/json")
            .body(body)
            .expect("valid request")
    };
    let full = || Body::from(vec![b' '; PART]);
    let mut held = Vec::new();
    for _ in 0..2 {
        let body = Unfinished {
            part: Bytes::from(vec![b' '; PART]),
            ..Unfinished::default()
        };
        let waiting = body.waiting.clone();
        held.push(tokio::spawn(
            app.router.clone().oneshot(changes(Body::new(body))),
        ));
        assert!(settles(|| waiting.load(Ordering::Relaxed)).await);
    }
    let answer = async |request| {
        let response = app.router.clone().oneshot(request).await;
        response.expect("infallible")
    };
    let refused = answer(changes(full())).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(refused.headers().contains_key("retry-after"));
    let small = json!({ "displayName": "Jane" });
    let reply = app
        .send(patch("/auth/me").token(&jane).json(small.clone()))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let reply = app.send(patch("/auth/me").token(&root).json(small)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);

    held.pop().expect("held").abort();
    tokio::task::yield_now().await;
    let mut status = StatusCode::TOO_MANY_REQUESTS;
    for _ in 0..100 {
        status = answer(changes(full())).await.status();
        if status != StatusCode::TOO_MANY_REQUESTS {
            break;
        }
    }
    assert_eq!(status, StatusCode::BAD_REQUEST, "read, and no JSON");
}

/// A value of `schema` with its lists empty, without what it does not require.
fn sample(api: &Value, schema: &Value) -> Value {
    let schema = resolve(api, schema);
    if let Some(first) = schema["enum"].get(0) {
        return first.clone();
    }
    match kind(schema) {
        "object" => {
            let required = schema["required"].as_array().cloned().unwrap_or_default();
            let properties = required.iter().filter_map(Value::as_str);
            properties
                .map(|name| (name.to_owned(), sample(api, &schema["properties"][name])))
                .collect()
        }
        "array" => json!([]),
        "boolean" => json!(false),
        "integer" | "number" => json!(1),
        _ => json!("a"),
    }
}

fn kind(schema: &Value) -> &str {
    let kind = &schema["type"];
    kind.as_str()
        .or_else(|| kind[0].as_str())
        .unwrap_or("string")
}

/// The schema that `schema` names, also as one of a value that may be null.
fn resolve<'a>(api: &'a Value, schema: &'a Value) -> &'a Value {
    let named = schema["oneOf"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|choice| choice.get("$ref").is_some())
        .unwrap_or(schema);
    match named["$ref"].as_str() {
        Some(name) => {
            let name = name.rsplit('/').next().expect("a name");
            &api["components"]["schemas"][name]
        }
        None => named,
    }
}

/// Every list in `schema`: its path, and a body in which it has one element too many.
fn overfull(api: &Value, schema: &Value, path: &str) -> Vec<(String, Value)> {
    let schema = resolve(api, schema);
    if kind(schema) == "array" {
        let maximum = schema["maxItems"].as_u64();
        let maximum = maximum.unwrap_or_else(|| panic!("{path} names no maximum"));
        let element = sample(api, &schema["items"]);
        let too_many = usize::try_from(maximum).expect("a small number") + 1;
        let mut lists = vec![(path.to_owned(), json!(vec![element; too_many]))];
        let inner = overfull(api, &schema["items"], &format!("{path}[]"));
        lists.extend(
            inner
                .into_iter()
                .map(|(path, value)| (path, json!([value]))),
        );
        return lists;
    }
    let mut lists = Vec::new();
    for (name, property) in schema["properties"].as_object().into_iter().flatten() {
        for (path, value) in overfull(api, property, &format!("{path}.{name}")) {
            let mut body = sample(api, schema);
            body[name] = value;
            lists.push((path, body));
        }
    }
    lists
}

#[tokio::test]
async fn the_reading_of_every_list_ends_at_its_maximum() {
    let app = everything().await;
    let mut lists = 0;
    for operation in &app.operations {
        for (path, body) in overfull(&app.api, &operation.schema, &operation.describe()) {
            let request = operation.request(&app.token, Body::from(body.to_string()));
            let response = app.router.clone().oneshot(request).await;
            let bytes = response.expect("infallible").into_body().collect().await;
            let answer = String::from_utf8_lossy(&bytes.expect("a body").to_bytes()).into_owned();
            assert!(answer.contains("a list has at most"), "{path}: {answer}");
            lists += 1;
        }
    }
    assert!(lists > 10, "{lists} lists");
}
