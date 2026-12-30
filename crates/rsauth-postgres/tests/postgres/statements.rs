//! Counts the statements sqlx runs, so that a test can bound the work of a request without timing
//! it.

use std::cell::Cell;
use std::sync::Once;

use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

thread_local! {
    static STATEMENTS: Cell<usize> = const { Cell::new(0) };
}

/// Counts on the thread that runs the statement: a test's runtime has only its own.
struct Counter;

impl Subscriber for Counter {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == "sqlx::query"
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, _: &Event<'_>) {
        STATEMENTS.set(STATEMENTS.get() + 1);
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// What `work` returns, with the number of statements it ran.
pub(crate) async fn counted<T>(work: impl Future<Output = T>) -> (T, usize) {
    static COUNTER: Once = Once::new();
    COUNTER.call_once(|| {
        tracing::subscriber::set_global_default(Counter).expect("the only subscriber");
    });
    let before = STATEMENTS.get();
    let result = work.await;
    (result, STATEMENTS.get() - before)
}
