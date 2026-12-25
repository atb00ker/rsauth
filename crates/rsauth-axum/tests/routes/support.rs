//! The auth router over core's in-memory fakes, and a small request builder.

use rsauth_core::testing::SERVER;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Once};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use rsauth_axum::{AuthState, router};
use rsauth_core::testing::{FakeOpaque, Fakes};
use rsauth_core::values::base64;
use rsauth_core::{AdminService, AuthConfig, AuthConfigBuilder, AuthService, RateLimiter};
use serde_json::{Value, json};
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;

pub(crate) const SETUP: &str = "setup-token-for-tests";
pub(crate) const PASSWORD: &str = "correct horse battery";
pub(crate) const WRONG: &str = "wrong horse battery";
/// The client address of requests unless a test says otherwise.
pub(crate) const CLIENT: &str = "203.0.113.10";

pub(crate) struct App {
    pub fakes: Fakes,
    pub state: AuthState,
    pub router: Router,
}

impl App {
    /// The router on fresh fakes with `config` plus the test setup token and OPAQUE setup.
    pub(crate) async fn with(config: AuthConfigBuilder) -> Self {
        Self::on(Fakes::new(), config.opaque_setup(Fakes::SETUP)).await
    }

    /// The router on `fakes` with `config` (its own OPAQUE setup) plus the test setup token: a
    /// restart with other settings over the same storage.
    pub(crate) async fn on(fakes: Fakes, config: AuthConfigBuilder) -> Self {
        let config = config.setup_token(SETUP).build().expect("valid config");
        let limiter = RateLimiter::new(fakes.clock.clone(), config.rate_limit_per_minute());
        let admin = AdminService::new(fakes.ports(), &config);
        let auth = AuthService::new(fakes.ports(), config)
            .await
            .expect("service starts");
        let state = AuthState::new(Arc::new(auth), Arc::new(admin), Arc::new(limiter));
        let router = router::<()>(state.clone()).into();
        Self {
            fakes,
            state,
            router,
        }
    }

    pub(crate) async fn start() -> Self {
        Self::with(AuthConfig::builder().public_url(SERVER)).await
    }

    pub(crate) async fn send(&self, call: Call) -> Reply {
        send(&self.router, call).await
    }

    /// Registers `username` with [`PASSWORD`] over OPAQUE (the fake protocol's messages) and
    /// `setup`; the reply of the finish (or of the start when it fails).
    pub(crate) async fn register(&self, username: &str, setup: Option<&str>) -> Reply {
        let start = self
            .send(post("/auth/opaque/register/start").json(json!({
                "username": username,
                "registrationRequest": encode(&FakeOpaque::request()),
            })))
            .await;
        if start.status != StatusCode::OK {
            return start;
        }
        self.send(post("/auth/opaque/register/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "displayName": username,
            "setupToken": setup,
            "registrationRecord": encode(&FakeOpaque::upload(PASSWORD)),
        })))
        .await
    }

    /// Registers the first account (`root`, an administrator) and returns its token.
    pub(crate) async fn root(&self) -> String {
        let reply = self.register("root", Some(SETUP)).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        let token = reply.token();
        self.confirm(&token, "root").await;
        token
    }

    /// Invites an account through the admin route, enrolls [`PASSWORD`] for it, and returns its
    /// id.
    pub(crate) async fn create(&self, admin: &str, username: &str, role: &str) -> String {
        let reply = self
            .send(post("/admin/users/invite").token(admin).json(json!({
                "username": username,
                "displayName": username,
                "role": role,
            })))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        let enrolled = self
            .enroll(&reply.body["data"]["enrollment"], PASSWORD)
            .await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        reply.body["data"]["user"]["id"]
            .as_str()
            .expect("user id")
            .to_owned()
    }

    /// Sets `password` with an enrollment; the reply of the finish (or of the start when it
    /// fails).
    pub(crate) async fn enroll(&self, enrollment: &Value, password: &str) -> Reply {
        let start = self
            .send(post("/auth/opaque/enroll/start").json(json!({
                "enrollment": enrollment,
                "registrationRequest": encode(&FakeOpaque::request()),
            })))
            .await;
        if start.status != StatusCode::OK {
            return start;
        }
        self.send(post("/auth/opaque/enroll/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "registrationRecord": encode(&FakeOpaque::upload(password)),
        })))
        .await
    }

    /// Signs in with `password` over OPAQUE from [`CLIENT`]; the reply of the finish (or of the
    /// start when it fails).
    pub(crate) async fn sign_in(&self, username: &str, password: &str) -> Reply {
        self.sign_in_from(username, password, CLIENT).await
    }

    /// [`App::sign_in`] from the client address `peer`.
    pub(crate) async fn sign_in_from(&self, username: &str, password: &str, peer: &str) -> Reply {
        let start = self
            .send(
                post("/auth/opaque/login/start")
                    .peer(Some(peer))
                    .json(json!({
                        "username": username,
                        "credentialRequest": encode(&FakeOpaque::request()),
                    })),
            )
            .await;
        if start.status != StatusCode::OK {
            return start;
        }
        self.send(
            post("/auth/opaque/login/finish")
                .peer(Some(peer))
                .json(json!({
                    "login": start.body["data"]["login"],
                    "credentialFinalization": encode(&FakeOpaque::finalization(password)),
                    "serverProof": FakeOpaque::proof(SERVER, password),
                })),
        )
        .await
    }

    /// Signs in with [`PASSWORD`] and returns the token.
    pub(crate) async fn login(&self, username: &str) -> String {
        let reply = self.sign_in(username, PASSWORD).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let token = reply.token();
        self.confirm(&token, username).await;
        token
    }

    /// Confirms [`PASSWORD`] in the session of `token`, as the first second factor and every
    /// sign-in passkey ask.
    pub(crate) async fn confirm(&self, token: &str, username: &str) {
        // From an address of its own, so tests of the per-IP limits count their requests only.
        let start = self
            .send(
                post("/auth/opaque/login/start")
                    .peer(Some("198.51.100.200"))
                    .json(json!({
                        "username": username,
                        "credentialRequest": encode(&FakeOpaque::request()),
                    })),
            )
            .await;
        assert_eq!(start.status, StatusCode::OK, "{}", start.body);
        let reply = self
            .send(post("/auth/opaque/confirm").token(token).json(json!({
                "login": start.body["data"]["login"],
                "credentialFinalization": encode(&FakeOpaque::finalization(PASSWORD)),
                "serverProof": FakeOpaque::proof(SERVER, PASSWORD),
            })))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    }

    /// Changes the caller's password from `current` to `new` over OPAQUE; the reply of the
    /// finish (or of the start when it fails).
    pub(crate) async fn change(&self, token: &str, current: &str, new: &str) -> Reply {
        let start = self
            .send(
                post("/auth/opaque/password/start")
                    .token(token)
                    .json(json!({
                        "credentialRequest": encode(&FakeOpaque::request()),
                        "registrationRequest": encode(&FakeOpaque::request()),
                    })),
            )
            .await;
        if start.status != StatusCode::OK {
            return start;
        }
        self.send(
            post("/auth/opaque/password/finish")
                .token(token)
                .json(json!({
                    "change": start.body["data"]["change"],
                    "credentialFinalization": encode(&FakeOpaque::finalization(current)),
                    "serverProof": FakeOpaque::proof(SERVER, current),
                    "registrationRecord": encode(&FakeOpaque::upload(new)),
                })),
        )
        .await
    }
}

/// base64url without padding, the encoding of OPAQUE messages.
pub(crate) fn encode(bytes: &[u8]) -> String {
    base64::encode(bytes)
}

/// Sends `call` through any router.
pub(crate) async fn send(router: &Router, call: Call) -> Reply {
    let response = router
        .clone()
        .oneshot(call.build())
        .await
        .expect("infallible");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Reply {
        status,
        headers,
        body,
    }
}

pub(crate) struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Reply {
    /// The `code` of an error body.
    pub(crate) fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }

    /// The token of a sign-in body.
    pub(crate) fn token(&self) -> String {
        self.body["data"]["token"]
            .as_str()
            .expect("token in the body")
            .to_owned()
    }

    /// Asserts an error status and code.
    #[track_caller]
    pub(crate) fn assert_error(&self, status: StatusCode, code: &str) {
        assert_eq!(self.status, status, "{}", self.body);
        assert_eq!(self.code(), code, "{}", self.body);
    }
}

pub(crate) struct Call {
    method: Method,
    uri: String,
    token: Option<String>,
    body: Option<Body>,
    content_type: Option<&'static str>,
    peer: Option<IpAddr>,
    headers: Vec<(&'static str, String)>,
}

pub(crate) fn call(method: Method, uri: &str) -> Call {
    Call {
        method,
        uri: uri.to_owned(),
        token: None,
        body: None,
        content_type: None,
        peer: Some(CLIENT.parse().expect("valid address")),
        headers: Vec::new(),
    }
}

pub(crate) fn get(uri: &str) -> Call {
    call(Method::GET, uri)
}

pub(crate) fn post(uri: &str) -> Call {
    call(Method::POST, uri)
}

pub(crate) fn patch(uri: &str) -> Call {
    call(Method::PATCH, uri)
}

pub(crate) fn put(uri: &str) -> Call {
    call(Method::PUT, uri)
}

pub(crate) fn delete(uri: &str) -> Call {
    call(Method::DELETE, uri)
}

impl Call {
    /// `METHOD /path`, for assertion messages.
    pub(crate) fn describe(&self) -> String {
        format!("{} {}", self.method, self.uri)
    }

    pub(crate) fn token(mut self, token: &str) -> Self {
        self.token = Some(token.to_owned());
        self
    }

    pub(crate) fn json(mut self, body: Value) -> Self {
        self.body = Some(Body::from(body.to_string()));
        self.content_type = Some("application/json");
        self
    }

    /// A raw body with a content type.
    pub(crate) fn raw(mut self, content_type: &'static str, body: &'static str) -> Self {
        self.body = Some(Body::from(body));
        self.content_type = Some(content_type);
        self
    }

    /// The peer address (`ConnectInfo`); `None` as if the server ran without connect info.
    pub(crate) fn peer(mut self, peer: Option<&str>) -> Self {
        self.peer = peer.map(|value| value.parse().expect("valid address"));
        self
    }

    pub(crate) fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }

    fn build(self) -> Request<Body> {
        let mut builder = Request::builder().method(self.method).uri(self.uri);
        if let Some(token) = self.token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if let Some(content_type) = self.content_type {
            builder = builder.header("content-type", content_type);
        }
        for (name, value) in self.headers {
            builder = builder.header(name, value);
        }
        if let Some(peer) = self.peer {
            builder = builder.extension(ConnectInfo(SocketAddr::new(peer, 50_000)));
        }
        builder
            .body(self.body.unwrap_or_default())
            .expect("valid request")
    }
}

/// Log output captured by a test subscriber.
#[derive(Clone, Default)]
pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    /// An empty capture. The first one also installs a silent global subscriber. Without that, a test
    /// on another thread that reaches a log call first makes `tracing` cache the call as disabled, and
    /// the capturing subscriber never sees it.
    pub(crate) fn start() -> Self {
        static SILENT: Once = Once::new();
        SILENT.call_once(|| {
            let subscriber = tracing_subscriber::fmt().with_writer(io::sink).finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("the only global subscriber");
        });
        Self::default()
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("capture lock").clone()).expect("utf-8 logs")
    }
}

impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("capture lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}
