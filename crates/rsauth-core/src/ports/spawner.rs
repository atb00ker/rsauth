use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;

/// Work that runs without the request that started it.
pub type Work = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Runs work apart from the request, on the application's async runtime.
#[async_trait]
pub trait Spawner: Send + Sync {
    /// Starts `work` and returns without waiting for it. An implementation that cannot start a
    /// task runs `work` in place.
    async fn spawn(&self, work: Work);
}
