//! `Detached`: the mailer of notices. A notice tells a person that their account changed, so it
//! must go out also when the request that made the change is dropped (a client that hangs up),
//! and no request should wait for the mail server: each send runs on a task of its own.

use std::sync::Arc;

use async_trait::async_trait;
use rsauth_core::{AuthResult, Mail, Mailer};

pub(crate) struct Detached(pub(crate) Arc<dyn Mailer>);

#[async_trait]
impl Mailer for Detached {
    /// Queues `mail` and returns; a failure is logged (`rsauth.notice.failed`). Outside a Tokio
    /// runtime there is no task to run it on, so it is sent in place.
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return self.0.send(mail).await;
        };
        let (mailer, mail) = (self.0.clone(), mail.clone());
        runtime.spawn(async move {
            if let Err(error) = mailer.send(&mail).await {
                tracing::warn!(email = %mail.recipient(), error = %error, "rsauth.notice.failed");
            }
        });
        Ok(())
    }
}
