//! `Background`: the work that no request waits for, such as the mails of a notice, counted so
//! that a program can wait for it before it stops.

use std::future::{Future, poll_fn};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

#[derive(Debug, Default)]
struct Open {
    count: usize,
    waiting: Vec<Waker>,
}

/// Counts tracked work on any async runtime. Clones count together.
#[derive(Clone, Debug, Default)]
pub struct Background(Arc<Mutex<Open>>);

/// Ends the count of one piece of work when it finishes or is dropped.
struct Tracked(Background);

impl Drop for Tracked {
    fn drop(&mut self) {
        let mut open = self.0.open();
        open.count -= 1;
        if open.count == 0 {
            open.waiting.drain(..).for_each(Waker::wake);
        }
    }
}

impl Background {
    /// `work`, counted from this call on until it finishes or is dropped. Spawn the result.
    pub fn track<F: Future>(&self, work: F) -> impl Future<Output = F::Output> + use<F> {
        self.open().count += 1;
        let tracked = Tracked(self.clone());
        async move {
            let _tracked = tracked;
            work.await
        }
    }

    /// The pieces of work that are not done.
    pub fn pending(&self) -> usize {
        self.open().count
    }

    /// Waits until no tracked work is left. It has no time limit of its own.
    pub async fn drained(&self) {
        poll_fn(|context| {
            let mut open = self.open();
            if open.count == 0 {
                return Poll::Ready(());
            }
            open.waiting.push(context.waker().clone());
            Poll::Pending
        })
        .await;
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
