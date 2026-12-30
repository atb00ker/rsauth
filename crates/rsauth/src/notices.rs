//! `Tasks`: how notices are sent. A notice tells a person that their account changed, so it must
//! go out also when the request that made the change is dropped (a client that hangs up), and no
//! request should wait for the mail server: each send runs on a task of its own, counted so that
//! `RsAuth::drain` waits for it.

use async_trait::async_trait;
use rsauth_core::{Background, Spawner, Work};
use tracing::Instrument;
use tracing::instrument::WithSubscriber;

pub(crate) struct Tasks(pub(crate) Background);

#[async_trait]
impl Spawner for Tasks {
    /// Outside a Tokio runtime there is no task to run `work` on, so it runs in place.
    async fn spawn(&self, work: Work) {
        let work = self
            .0
            .track(work.in_current_span().with_current_subscriber());
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn(work)),
            Err(_) => work.await,
        }
    }
}
