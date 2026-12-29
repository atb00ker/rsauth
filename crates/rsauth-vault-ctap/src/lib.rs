//! USB security keys for vault slots in native clients without a WebAuthn API (ADR-012, "USB
//! Security Keys on Linux"): [`SecurityKeys`] implements
//! [`Authenticator`](rsauth_vault::prf::native::Authenticator) by talking CTAP2 to the key, so
//! `enroll` and `unlock` of `rsauth_vault::prf::native` run on it. Slots open in browsers and
//! here alike.
//!
//! ```no_run
//! use rsauth_vault_ctap::{Prompt, SecurityKeys};
//!
//! struct Window;
//!
//! impl Prompt for Window {
//!     fn pin(&mut self, retries: u8, wrong: bool) -> Option<String> {
//!         // Ask the person; `None` cancels.
//!         None
//!     }
//!
//!     fn touch(&mut self) {
//!         // Show "Touch your security key".
//!     }
//! }
//!
//! # #[cfg(target_os = "linux")]
//! let mut keys = SecurityKeys::usb(Window);
//! // rsauth_vault::prf::native::unlock(&mut keys, ...)
//! ```
//!
//! The calls block: run them off the interface's thread. The person needs access to the key's
//! `/dev/hidraw*` node, which systemd's udev rules give the signed-in user.

mod authenticator;
mod ctap;
mod data;
mod hid;
mod pin;
#[cfg(target_os = "linux")]
mod usb;

pub use crate::authenticator::{Prompt, SecurityKeys};
pub use crate::hid::{REPORT_BYTES, Transport};
