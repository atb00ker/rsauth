//! Shared setup for the service tests: the services over one set of fakes, with password sign-in
//! played through OPAQUE and the transparent `FakeOpaque`.

use crate::testing::SERVER;
use std::sync::Arc;

use crate::config::{AuthConfig, AuthConfigBuilder};
use crate::entities::{Principal, User};
use crate::error::AuthResult;
#[cfg(feature = "email")]
use crate::services::EmailService;
use crate::services::{AdminService, AuthService, Invitee, OpaqueService, SignIn, SignedIn};
use crate::testing::{FakeOpaque, Fakes};
use crate::values::{ClientInfo, Role};

pub(crate) const SETUP: &str = "setup-token-for-tests";
pub(crate) const PASSWORD: &str = "correct horse battery";
pub(crate) const WRONG: &str = "wrong horse battery";

pub(crate) struct Harness {
    pub fakes: Fakes,
    pub auth: AuthService,
    pub opaque: Arc<OpaqueService>,
    pub admin: AdminService,
}

impl Harness {
    /// The services with `config` (which must enable password sign-in) plus the test setup
    /// token and OPAQUE setup.
    pub(super) async fn with(config: AuthConfigBuilder) -> Self {
        Self::on(Fakes::new(), config).await
    }

    /// The services with `config` over existing `fakes`: a restart with other settings over
    /// the same storage.
    pub(super) async fn on(fakes: Fakes, config: AuthConfigBuilder) -> Self {
        let config = config
            .setup_token(SETUP)
            .opaque_setup(Fakes::SETUP)
            .build()
            .expect("valid config");
        let admin = AdminService::new(fakes.ports(), &config);
        let auth = AuthService::new(fakes.ports(), config)
            .await
            .expect("service starts");
        let opaque = auth.opaque().expect("password sign-in").clone();
        Self {
            fakes,
            auth,
            opaque,
            admin,
        }
    }

    /// Both services with the default configuration.
    pub(super) async fn start() -> Self {
        Self::with(AuthConfig::builder().public_url(SERVER)).await
    }

    /// Self-registration with the setup token and [`PASSWORD`].
    pub(super) async fn register(&self, username: &str) -> AuthResult<SignedIn> {
        register(&self.opaque, username, PASSWORD).await
    }

    /// Registers the first account (`root`) and returns its principal.
    pub(super) async fn root(&self) -> Principal {
        let signed = self.register("root").await.expect("first registration");
        self.principal(&signed).await
    }

    /// An account invited by `actor` that enrolled [`PASSWORD`].
    pub(super) async fn create(&self, actor: &Principal, username: &str, role: Role) -> User {
        let invitee = Invitee::new(username, username, role).expect("valid invitee");
        let enrollment = self
            .admin
            .invite(actor, invitee)
            .await
            .expect("account invited");
        enroll(&self.opaque, enrollment.token.expose(), PASSWORD)
            .await
            .expect("enrolled");
        enrollment.user
    }

    pub(super) async fn login(&self, username: &str, password: &str) -> AuthResult<SignedIn> {
        self.login_from(username, password, &client()).await
    }

    pub(super) async fn login_from(
        &self,
        username: &str,
        password: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        login(&self.opaque, username, password, client).await
    }

    /// Signs in with a password, a second step answered as a value.
    pub(super) async fn sign_in(&self, username: &str, password: &str) -> AuthResult<SignIn> {
        sign_in(&self.opaque, username, password, &client()).await
    }

    /// The principal of `signed`, whose person has just confirmed their password, as the first
    /// second factor and every sign-in passkey ask.
    pub(super) async fn principal(&self, signed: &SignedIn) -> Principal {
        let principal = self
            .auth
            .verify(signed.token.expose())
            .await
            .expect("token verifies");
        self.auth
            .session_service()
            .expect("sessions")
            .vouch(&principal)
            .await
            .expect("confirmed");
        principal
    }

    pub(super) async fn verifies(&self, signed: &SignedIn) -> bool {
        self.auth.verify(signed.token.expose()).await.is_ok()
    }
}

/// Registers `username` with `password` and the setup token, in two round trips.
pub(crate) async fn register(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
) -> AuthResult<SignedIn> {
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await?;
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP),
            &FakeOpaque::upload(password),
            &client(),
        )
        .await
}

/// Signs in with `password` from `client`, in two round trips.
pub(crate) async fn sign_in(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
    client: &ClientInfo,
) -> AuthResult<SignIn> {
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

/// Signs in with `password` from `client`; panics when a second step is due.
pub(crate) async fn login(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
    client: &ClientInfo,
) -> AuthResult<SignedIn> {
    match sign_in(opaque, username, password, client).await? {
        SignIn::Session(signed) => Ok(*signed),
        _ => panic!("a second step is due"),
    }
}

/// Starts an email sign-in, without the captcha, and sends the mail; returns the handle.
#[cfg(feature = "email")]
pub(crate) async fn start_mail(email: &Arc<EmailService>, address: &str) -> String {
    let started = email.start(address, None, &client()).await;
    let delivery = started.expect("started");
    let request = delivery.request().expose().to_owned();
    delivery.send().await.expect("delivered");
    request
}

/// Redeems a mailed sign-in code of an account without a second step.
#[cfg(feature = "email")]
pub(crate) async fn by_code(
    email: &EmailService,
    address: &str,
    code: &str,
    request: &str,
    client: &ClientInfo,
) -> AuthResult<SignedIn> {
    let outcome = email.redeem_code(address, code, request, client).await?;
    Ok(outcome.session().expect("no second step"))
}

/// Redeems a mailed sign-in link of an account without a second step.
#[cfg(feature = "email")]
pub(crate) async fn by_token(
    email: &EmailService,
    token: &str,
    client: &ClientInfo,
) -> AuthResult<SignedIn> {
    let outcome = email.redeem_token(token, client).await?;
    Ok(outcome.session().expect("no second step"))
}

/// Changes the caller's password from `current` to `new`, in two round trips.
pub(crate) async fn change(
    opaque: &OpaqueService,
    principal: &Principal,
    current: &str,
    new: &str,
    client: &ClientInfo,
) -> AuthResult<()> {
    let step = opaque
        .change_start(
            principal,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            client,
        )
        .await?;
    opaque
        .change_finish(
            principal,
            step.token.expose(),
            &FakeOpaque::finalization(current),
            &FakeOpaque::proof(SERVER, current),
            &FakeOpaque::upload(new),
            client,
        )
        .await
        .map(drop)
}

/// Registers `password` with an administrator's enrollment token, in two round trips.
pub(crate) async fn enroll(opaque: &OpaqueService, token: &str, password: &str) -> AuthResult<()> {
    let step = opaque.enroll_start(token, &FakeOpaque::request()).await?;
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(password))
        .await
        .map(drop)
}

/// A client with a fixed documentation address.
pub(crate) fn client() -> ClientInfo {
    client_at("192.0.2.10")
}

pub(crate) fn client_at(ip: &str) -> ClientInfo {
    ClientInfo::new(Some(ip.parse().expect("valid address")), "test-agent/1.0")
}
