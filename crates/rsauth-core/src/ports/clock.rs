//! `Clock`: the current time, injectable so tests control expiry and lockout windows.

use jiff::Timestamp;

/// The current time, so tests control expiry and lockout windows.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}
