//! RSAuth crypto adapters that implement `rsauth-core` ports.
//!
//! - [`RandomTokens`] (`TokenIssuer`): 256-bit session tokens from the OS RNG (base64url, no
//!   padding) and their SHA-256 hashes, which are the only form ever stored.
//! - [`HmacHasher`] (`KeyedHasher`): HMAC-SHA256 keyed by a server secret, for the codes and
//!   link tokens of email sign-in.
//! - [`MfaCipher`] (`MfaCrypto`): XChaCha20-Poly1305 for authenticator secrets, HMAC-SHA1 for
//!   TOTP codes, HMAC-SHA256 for recovery codes, and OS randomness, for two-factor
//!   authentication (`AUTH_MFA`).
//! - [`VaultBoxes`] (`KeyBoxes`): the data key of an account on its way between a device and the
//!   server, with the client library of the vault.
//!
//! This crate must not depend on HTTP or database crates (`pnpm boundaries`).

pub mod boxes;
pub mod digest;
pub mod keyed;
pub mod mfa;
pub mod tokens;

pub use crate::boxes::VaultBoxes;
pub use crate::digest::ShaDigest;
pub use crate::keyed::HmacHasher;
pub use crate::mfa::MfaCipher;
pub use crate::tokens::{RandomTokens, bind_to_server, code_for_server};
