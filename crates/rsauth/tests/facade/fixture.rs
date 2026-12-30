//! Password sign-in for the facade's tests: OPAQUE played through core's transparent
//! `FakeOpaque`, so tests without the `opaque` feature still register and sign in.

use std::future::Future;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, Once};

use rsauth_core::testing::FakeOpaque;
use rsauth_core::testing::SERVER;

use rsauth::{ClientInfo, Principal, RsAuth, SignIn, SignedIn};
use tracing_subscriber::fmt::MakeWriter;

pub(crate) const SETUP: &str = "a-long-enough-setup-token";
pub(crate) const PASSWORD: &str = "correct horse battery";

/// Registers `username` with [`PASSWORD`] and the setup token, in two round trips.
pub(crate) async fn register(auth: &RsAuth, username: &str, client: &ClientInfo) -> SignedIn {
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await
        .expect("started");
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP),
            &FakeOpaque::upload(PASSWORD),
            client,
        )
        .await
        .expect("registered")
}

/// Signs in with `password`, in two round trips.
pub(crate) async fn sign_in(
    auth: &RsAuth,
    username: &str,
    password: &str,
    client: &ClientInfo,
) -> rsauth::AuthResult<SignIn> {
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .login_start(username, &FakeOpaque::request(), client)
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            &FakeOpaque::proof(SERVER, password),
            client,
        )
        .await
        .map(|signed| signed.outcome)
}

/// Signs in with [`PASSWORD`], expecting a session without a second step.
pub(crate) async fn login(auth: &RsAuth, username: &str, client: &ClientInfo) -> SignedIn {
    match sign_in(auth, username, PASSWORD, client)
        .await
        .expect("signed in")
    {
        SignIn::Session(signed) => *signed,
        _ => panic!("no second step expected"),
    }
}

/// Confirms [`PASSWORD`] in the caller's session, as the first second factor and every sign-in
/// passkey ask.
pub(crate) async fn confirm(auth: &RsAuth, principal: &Principal, client: &ClientInfo) {
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .login_start(principal.username.as_str(), &FakeOpaque::request(), client)
        .await
        .expect("started");
    opaque
        .confirm_finish(
            principal,
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            client,
        )
        .await
        .expect("confirmed");
}

/// Log output captured by a test subscriber.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    /// An empty capture. The first one also installs a silent global subscriber. Without that, a test
    /// on another thread that reaches a log call first makes `tracing` cache the call as disabled, and
    /// the capturing subscriber never sees it.
    fn start() -> Self {
        static SILENT: Once = Once::new();
        SILENT.call_once(|| {
            let subscriber = tracing_subscriber::fmt().with_writer(io::sink).finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("the only global subscriber");
        });
        Self::default()
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("capture lock").clone()).expect("utf-8 logs")
    }
}

impl Write for Capture {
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

pub(crate) async fn capture_logs<T>(work: impl Future<Output = T>) -> (T, String) {
    use tracing::instrument::WithSubscriber;

    let capture = Capture::start();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let result = work.with_subscriber(subscriber).await;
    (result, capture.text())
}
