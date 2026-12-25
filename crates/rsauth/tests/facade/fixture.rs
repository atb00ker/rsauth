//! Password sign-in for the facade's tests: OPAQUE played through core's transparent
//! `FakeOpaque`, so tests without the `opaque` feature still register and sign in.

use rsauth_core::testing::FakeOpaque;
use rsauth_core::testing::SERVER;

use rsauth::{ClientInfo, Principal, RsAuth, SignIn, SignedIn};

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
