//! Native authenticators for security key slots (ADR-012, "Native Authenticators"): the
//! [`Authenticator`] trait that a platform API implements outside this crate (the Windows
//! WebAuthn API, CTAP2 over HID, Android's Credential Manager, Apple's `ASAuthorization`), and
//! the two ceremonies every client runs on it, [`enroll`] and [`unlock`], with the rules of
//! ADR-012 applied once: user verification required, PRF asked for at creation, an assertion
//! when creation returned no output, and "unwrap before save" with a fresh assertion.
//!
//! The trait speaks the same WebAuthn JSON as a browser: options in
//! (`PublicKeyCredentialCreationOptionsJSON`, `PublicKeyCredentialRequestOptionsJSON`), the
//! credential's JSON out (`credential.toJSON()`, with `clientExtensionResults.prf` as a browser
//! reports it). An implementation that talks CTAP2 `hmac-secret` itself must hash each PRF input
//! the way browsers do ([`hmac_salt`]), or its outputs differ from the browser's for the same
//! credential and salt, and slots made in one place do not open in the other.
//!
//! No IO here: implementations live in the application or in a crate of their own, so this crate
//! keeps building for wasm32. Browsers do not need this module: `@rsauth/vault` wraps
//! `navigator.credentials`.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Random;
use crate::error::VaultError;
use crate::keys::{Header, Keys};
use crate::prf::{
    Asserted, CreationOptions, RequestOptions, Setup, Target, open, request_options, split,
};
use crate::slot::{Slot, new_id, new_prf_salt};

/// The prefix WebAuthn puts in front of a PRF input before CTAP2 `hmac-secret` sees it.
pub const PRF_CONTEXT: &[u8] = b"WebAuthn PRF\x00";

/// The `hmac-secret` salt a browser sends for the PRF input `salt`:
/// `SHA-256("WebAuthn PRF" || 0x00 || salt)` (WebAuthn Level 3, the `prf` extension). An
/// [`Authenticator`] that talks CTAP2 directly evaluates `hmac-secret` on this value, never on
/// `salt` itself.
pub fn hmac_salt(salt: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PRF_CONTEXT);
    hash.update(salt);
    hash.finalize().into()
}

/// A platform's WebAuthn API: the equivalent of `navigator.credentials.create` and `get`.
///
/// Implementations block until the person answers (touch, PIN, biometric) or the options'
/// `timeout` passes, ask for user verification as the options require, evaluate the `prf`
/// extension (with [`hmac_salt`] when they talk CTAP2 themselves), and return the credential's
/// JSON with `id`, `rawId`, `type`, and `clientExtensionResults` (`prf.enabled` and
/// `prf.results.first`, base64url, as browsers report them). A cancelled or failed ceremony is
/// [`VaultError::Authenticator`] with a message for people; an authenticator without PRF
/// returns its credential without a `prf` result, and the ceremonies here report
/// [`VaultError::NoPrf`].
pub trait Authenticator {
    /// Creates a credential with `options` ([`Setup::options`]).
    fn create(&mut self, options: &CreationOptions) -> Result<Value, VaultError>;

    /// Asserts with `options` ([`request_options`]): any credential of `allowCredentials`, with
    /// the salt that `prf.evalByCredential` maps to it.
    fn get(&mut self, options: &RequestOptions) -> Result<Value, VaultError>;
}

/// Registers a new credential on `authenticator` for `setup` and makes its security key slot,
/// labelled `label`, with a fresh id and salt. Runs the ceremonies ADR-012 asks for: creation
/// with PRF; an assertion when creation returned no output; then a second, fresh assertion that
/// must open the new slot before it is returned ([`Keys::confirm`]), so an authenticator whose
/// output changes after creation never becomes a slot. Send the slot with [`Keys::change`];
/// nothing here talks to the server.
pub fn enroll(
    authenticator: &mut dyn Authenticator,
    source: &mut dyn Random,
    keys: &Keys,
    setup: &Setup,
    label: &str,
) -> Result<Slot, VaultError> {
    let salt = new_prf_salt(source);
    let options = setup.options(source, &salt)?;
    let (_, credential) = split(authenticator.create(&options)?)?;
    let created = credential.created()?;
    let target = Target::new(&created.credential_id, &salt)?;
    let output = match created.output {
        Some(output) => output,
        None => evaluate(authenticator, source, &setup.rp_id, &target)?.output,
    };
    let id = new_id(source);
    let slot = keys.security_key(source, &id, label, &target, output.bytes(), &setup.rp_id)?;
    let fresh = evaluate(authenticator, source, &setup.rp_id, &target)?;
    keys.confirm(&slot, &fresh.output.secret())?;
    Ok(slot)
}

/// Unlocks `header` with any of its security key slots at `rp_id`: one assertion that allows
/// every such credential, then [`open`] with `seen` (the seal and rollback checks). Returns the
/// keys and the id of the slot that opened. [`VaultError::MissingSlot`] when no slot serves
/// `rp_id` or the touched credential holds none.
pub fn unlock(
    authenticator: &mut dyn Authenticator,
    source: &mut dyn Random,
    rp_id: &str,
    header: &Header,
    seen: Option<i64>,
) -> Result<(Keys, String), VaultError> {
    let targets = Target::slots(rp_id, &header.slots)?;
    let options = request_options(source, rp_id, &targets)?;
    let (_, credential) = split(authenticator.get(&options)?)?;
    open(header, &credential, seen)
}

/// One assertion on `target` alone; the answer must come from that credential.
fn evaluate(
    authenticator: &mut dyn Authenticator,
    source: &mut dyn Random,
    rp_id: &str,
    target: &Target,
) -> Result<Asserted, VaultError> {
    let options = request_options(source, rp_id, std::slice::from_ref(target))?;
    let (_, credential) = split(authenticator.get(&options)?)?;
    let asserted = credential.asserted()?;
    if asserted.credential_id != target.credential_id {
        return Err(VaultError::invalid(
            "the authenticator answered with another credential",
        ));
    }
    Ok(asserted)
}

#[cfg(test)]
mod tests;
