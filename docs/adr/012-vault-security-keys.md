# ADR-012: Security Keys and Passkeys as Vault Slots Through WebAuthn PRF

## Status

Accepted (the RSAuth side of issue #10: storage, the client library, the browser package, and the `Authenticator` trait that native platform APIs implement). The platform implementations (Windows WebAuthn, CTAP2 over HID, Apple `ASAuthorization`) and a manual test matrix on hardware follow. Since then, USB keys on Linux are built, as [below](#usb-security-keys-on-linux), and the accepted algorithms also hold ML-DSA-44, -65 and -87.

## Context

[ADR-007](./007-e2ee-vault.md) defined `security_key` slots: the data key wrapped under a key derived from the WebAuthn PRF output of a credential (CTAP2 `hmac-secret` underneath), with the slot's `credential_id` and `prf_salt`. It did not say how a client creates such a credential, which options it sends, how it finds the right salt at unlock, or what happens on platforms whose PRF support is partial. Each application writing that WebAuthn JSON itself would repeat the same mistakes (a PRF output under another user verification state, a slot saved before it was proven to open, the output sent to the server with the assertion).

Constraints:

- **The server never sees the PRF output.** It is the slot's secret. Unlocking needs the output, not a signed assertion, so verifying the ceremony on the server would prove nothing the wrap does not already prove.
- **A credential belongs to one relying party id** (RP id). A browser can use a credential only on its RP id; native apps can use any RP id they are entitled to. A client must know which slots it can use where.
- **Second factors exist** ([ADR-009](./009-security-keys.md)): a key registered there should be able to unlock the vault in the same touch.
- `rsauth-vault` stays pure: no IO, builds for wasm32, randomness passed in.

## Decision

### Vault-Only Credentials, Not Verified by the Server

A client registers a credential for the vault alone, with no sign-in passkey or second factor needed: it builds creation options itself (`rsauth_vault::prf::Setup::options`, `prfCreationOptions` in `@rsauth/vault`), calls the platform, reads the PRF output, wraps the data key, and adds the slot with `PATCH /auth/vault` under the proof of key possession. The server stores the slot as it stores every slot: it checks shapes, never a ceremony, and has no WebAuthn crate in this path. The challenges in vault options are random and never checked.

Options policy (fixed in the library so every client sends the same):

| Setting | Value | Why |
| --- | --- | --- |
| `pubKeyCredParams` | ES256, EdDSA, RS256, ML-DSA-44, -65, -87 | As for second factors; browsers refuse options without an algorithm they support, though no signature is checked |
| `userVerification` | `required` | CTAP2 `hmac-secret` derives two different secrets, one with and one without user verification, so the state must be the same at creation and at every unlock. It also means a lost key alone, without its PIN or biometric, opens nothing |
| `residentKey` | `preferred`; `discouraged` with `Attachment::SecurityKey` | Passkey providers and Android's Credential Manager need discoverable credentials for PRF; roaming keys get non-discoverable ones so vault credentials do not fill their resident storage. Unlock always names the credentials in `allowCredentials` |
| `hints`, `authenticatorAttachment` | none; `security-key` and `cross-platform`; `client-device` and `platform` | The three `Attachment` choices |
| `user.id` | `SHA-256(frame("rsauth/vault/user/v1", [account id]))` | Derived from the account id but different from the second factor's handle (an HMAC of the account id, [ADR-015](./015-passkey-sign-in.md)), so a platform that keeps one passkey per RP id and user handle never replaces a sign-in passkey with a vault one |
| `attestation` | `none` | Nothing is verified |
| `extensions` | `prf: { eval: { first: prf_salt } }`, `credProps: true` | Always ask for PRF at creation: some CTAP 2.0 and 2.1 keys only evaluate it later if it was requested then |

### Salts, Outputs, and the Key

- Each slot has its own random 32-byte `prf_salt` (`new_prf_salt`), sent as `eval.first`. Browsers hash it before it reaches the authenticator (`SHA-256("WebAuthn PRF" || 0x00 || salt)`), so a native client talking CTAP2 directly must apply the same hash to get the same output.
- The output must be exactly 32 bytes; anything else is refused when read and when unwrapping.
- The key-encryption key stays as ADR-007 fixed it: `HKDF-SHA256(output, salt prf_salt, info "rsauth/vault/kek/security_key/v1")`. Issue #10 suggested the info `rsauth/vault/kek/prf/v1`; the existing `<kind>` naming is kept so the format and its test vectors do not change.

### Unlock and One Touch

- `request_options` (`prfRequestOptions`) lists every security key slot usable at the client's RP id in `allowCredentials` and maps each credential id to its slot's salt in `prf.evalByCredential`, so whichever key the person touches evaluates its own salt. `prf::open` (`openWithSecurityKey`) finds the slot by the asserted credential id and unlocks, checking the seal and the rollback epoch as every unlock does.
- **One touch for sign-in and unlock.** With security keys as a second factor and a vault slot on the same credential and RP id, `extend_request` (`extendRequestOptions`) adds `prf.evalByCredential` to the request options the server issued for the second step or a step-up, for each allowed credential that holds a slot, and raises `userVerification` to `required` (a factor accepts a verified answer; the PRF needs one). `extend_creation` (`extendCreationOptions`) does the same for the second factor's registration, so one ceremony makes both the factor and a slot's credential. The server's verifier already parses the extension data an authenticator adds.
- **Server PRF inputs are ignored.** `extend_request` removes any `extensions.prf` the server put in its options before adding the vault's own, whatever the count, also when no allowed credential holds a slot; `extend_creation` replaces the whole `prf` object. Otherwise a hostile server could set `evalByCredential` to a real slot's salt (or `eval`) and collect the output from a client that forgot to strip it.
- **Slots from the cache, trust from the fresh header.** At the second step there is no session, so the slots come from the header the device cached at its last unlock. Nothing from it is trusted: after sign-in the client fetches the vault and opens the fresh header with the assertion (`prf::open`, `openWithSecurityKey`), which checks its seal and rollback epoch; a salt the server changed since then makes the unwrap fail.
- **The output never travels.** The credential is split before anything goes to the server (`prf::split`, `splitCredential`): the body without `clientExtensionResults.prf` for the server, the output for the client, so the stripped body is the only one an application holds. The server refuses a body that still carries PRF results (`400 VALIDATION_ERROR` on `credential.clientExtensionResults.prf`, core `check_prf` in the contracts' conversions) and never keeps them, so a leaking client fails in development instead of sending the secret through proxies and logs.

### Relying Party Id per Slot

- A slot stores `rpId`, the RP id its credential is bound to. Every security key slot has one: `Keys::security_key` and `securityKeySlot` require it, the server refuses a security key slot without it (`VALIDATION_ERROR` on `slots[i].rpId`; `auth.vault_slots.rp_id` and a `CHECK`), and the client refuses a header holding one without it (`Seal`). The client and the server check it with the rules of `AUTH_WEBAUTHN_RP_ID` (a lowercase domain with at least one dot, or `localhost`; no IP address, scheme, or port), and only security key slots may have one.
- A client offers a slot of the scheme `rsauth/v1` only where `rpId` equals its RP id (`Slot::serves`). A slot whose credential id or salt does not parse is skipped, not fatal to the others. The same hardware key registered at two RP ids is two credentials and so two slots; a settings page can group them by label.
- **Sealed.** The slot's frame in the seal gains `frame("rsauth/vault/slot/rp_id/v1", [rp_id])` as a ninth part, so a server that adds, drops, or changes an RP id breaks the seal. The part is framed under its own label so that no other optional part (the salt of a password slot, ADR-016) encodes alike: a server that moves the RP id into `salt` changes the frame, and the client refuses a security key slot without `rpId` or with `salt` before it checks the seal. It is not part of the wrap's associated data: it is no input of the key. Clients built before this change compute the old frame and report `Seal` for a header holding a slot with `rpId` (fail closed), so applications update their clients before letting people add such slots.
- RP id rules per platform: a web page uses its site's domain; Windows and Linux apps (native WebAuthn API, direct CTAP2) may use any RP id; Android apps any domain that publishes `assetlinks.json` for the app; Apple apps only the domains in their Associated Domains, so an application for self-hosted servers picks a fixed RP id it owns for its Apple apps.

### Failure Modes

| Case | Behavior |
| --- | --- |
| Browser or authenticator without PRF (no `prf` result, or `prf.enabled` false at creation) | `VaultError::NoPrf`; the client refuses to add the key and offers another |
| PRF enabled at creation but no output (some platforms and older keys) | `Created::output` is `None`; the client evaluates with an assertion (`Target::new`, `request_options`) before making the slot |
| Security keys over CTAP2 `hmac-secret` | Work through the browser's PRF mapping; user verification required keeps the output stable |
| An output that changes between creation and later (reported for some synced passkeys across Apple OS versions, open WebKit bugs for security keys on Apple platforms, third-party credential providers) | The "unwrap before save" rule: `Keys::confirm` (`confirmSlot`) with the output of a fresh assertion before the slot is sent (the creation's output made the wrap, so it would always pass); the "warn while only one slot exists" rule of ADR-007 keeps one broken authenticator from losing data |
| An output of another length | Refused (`Invalid`) |
| The touched credential holds no slot | `MissingSlot` |

### Platform Support

As reported in late 2026 (issue #10); not tested on hardware by this change, to be checked in the manual test matrix:

| Client | API | Hardware keys | Platform passkeys |
| --- | --- | --- | --- |
| Chromium (latest), desktop | `navigator.credentials` | Yes | Windows Hello (Windows 11 24H2 or later with the February 2026 update), iCloud Keychain, Google Password Manager; not the Chrome profile authenticator |
| Firefox (latest), desktop | `navigator.credentials` | Yes (Linux included) | Windows Hello (with the same update), macOS |
| Safari (latest) | `navigator.credentials` | Reported partial (WebKit bugs) | iCloud Keychain |
| Chromium and Firefox, Android | `navigator.credentials` | Yes | Google Password Manager and other providers |
| Native apps (Windows, macOS, Linux, Android) | Windows WebAuthn API, `ASAuthorization`, CTAP2 over HID, Credential Manager | Later | Later |

### Native Authenticators

`rsauth_vault::prf::native` holds what every native client needs, so a platform integration is only the call into its API:

- **`Authenticator`**, a trait of two blocking calls, `create(&CreationOptions)` and `get(&RequestOptions)`, that return the credential's JSON as a browser's `credential.toJSON()` does, with `clientExtensionResults.prf` as browsers report it. Failures and cancellations are `VaultError::Authenticator` with a message for people. The trait is synchronous because the platform APIs block (Windows WebAuthn, CTAP2 over HID) or are wrapped by the application's own runtime (Android, Apple), and this crate stays free of async and IO.
- **`hmac_salt`**: `SHA-256("WebAuthn PRF" || 0x00 || salt)`, the `hmac-secret` salt a browser sends. A CTAP2 implementation evaluates on it, so the same credential and slot salt give the same output in a browser and in a native app.
- **`enroll`**: a fresh salt and slot id, creation with PRF, one assertion when creation returned no output, the slot wrapped under that output, then a second, fresh assertion that must open it (`Keys::confirm`) before the slot is returned. An answer from another credential than the new one is refused.
- **`unlock`**: one assertion allowing every slot at the RP id (`Target::slots`, `request_options`), then `open` with the seal and rollback checks.

Tests run both ceremonies against a fake CTAP2 key (HMAC-SHA256 under a per-credential secret on `hmac_salt`), including a key whose output changes after creation, one without PRF, one that answers as another credential, and a cancelled ceremony. Platform implementations live in the application or a crate of their own, outside `rsauth-vault`, which keeps building for wasm32.

### USB Security Keys on Linux

WebKitGTK has no WebAuthn, so `rsauth-vault-ctap` (facade feature `vault-ctap`, `rsauth::vault::ctap::SecurityKeys`) implements the trait by talking CTAP2 to a USB security key through its `/dev/hidraw*` node, which systemd's udev rules give the signed-in user.

- **Ceremonies.** `create` makes a credential with `hmac-secret`, not discoverable for a security key. `get` sends `hmac-secret` the value of `hmac_salt`, so a slot opens here and in a browser alike.
- **User verification is always on**, with the key's fingerprint reader or else its PIN, through PIN/UV auth protocol two, or one for older keys. A key returns another `hmac-secret` output without it.
- **Prompts.** The application implements `Prompt`: ask for the PIN, say "touch your key", and give up. The calls block.
- **Several keys.** Adding one asks for it to be the only one plugged in. Unlocking finds, without a touch, the key that holds a slot, and leaves out keys that fail. A single key is asked before the PIN, and a no is only a hint, because some keys tell only after it.
- **One time limit** covers the whole ceremony. The time the person types the PIN does not count.
- **Crates.** The library speaks CTAP2 itself on `ring` (P-256, HKDF, HMAC, SHA-256), RustCrypto's `aes` and `cbc`, and `ciborium`. Mozilla's `authenticator` needs NSS or OpenSSL (its pure Rust backend keeps an older dependency generation), and `ctap-hid-fido2` needs `hidapi` with libudev.
- **Tests.** CI runs it against [soft-fido2](https://github.com/pando85/soft-fido2) in memory and as a USB device on uhid (`interop/soft-key`, a workspace of its own because soft-fido2 is AGPL-3.0). soft-fido2 pads protocol one against the specification, so that protocol is checked against a published AES vector only, until a real older key runs it.

### Threat Model

- **A lost or stolen key** still needs its PIN or biometric (user verification required). Removing its slot keeps it out of later vault versions only after a rotation, as for every slot: a copy of the old wrap still opens the old data key.
- **A hostile server** cannot unwrap (it lacks the output), cannot move a wrap to another salt or credential (both are in the wrap's associated data), and cannot add, drop, or change a slot's RP id unnoticed (sealed). It can withhold slots or serve an older header, which the seal and the rollback check already cover.
- **A hostile server and the output.** The PRF output stays on the client only because the library strips it from every credential it hands the server (`split`) and ignores every PRF input the server puts in its options (`extend_request`, `extend_creation`); the server's refusal of bodies with PRF results is a backstop that makes leaks visible, not the guarantee. For web clients the server serves the JavaScript anyway: a server that turns hostile can ship code that reads the output, so these rules protect against a curious or compromised API and its logs, not against the origin that serves the application. Native and installed clients, whose code does not come from the server, keep the full guarantee.
- **A malicious page on another origin** cannot evaluate the credential: WebAuthn binds it to its RP id.

## Consequences

### Positive

- Clients build every vault ceremony from the library: no hand-written WebAuthn JSON, the same policy in Rust and in the browser.
- One touch can sign in and unlock; a key can be registered once for both.
- The server stays free of ceremony verification for the vault; the only schema change is one nullable column.

### Negative

- Older clients report `Seal` for vaults holding a slot with `rpId` until they update.
- The PRF output passes through JavaScript as bytes, which cannot be wiped (see the package's "Secrets in JavaScript").
- Platform support is uneven and moving; the matrix must be re-checked on real hardware.

### Neutral

- `transports` are not stored yet: `allowCredentials` carries no transport hints, so a browser may show more choices than needed.
- Linux has a native implementation of `prf::native::Authenticator` (USB security keys, below); those of other platforms are left to later changes.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Verify vault ceremonies on the server | Proves possession of the key, which the wrap already proves at unlock; adds a WebAuthn path, state, and a second challenge store for nothing |
| User verification `preferred` | `hmac-secret` gives another output without user verification, so a key that gains or loses its PIN would stop opening its slot |
| The second factor's user handle for vault credentials | A platform keeping one credential per RP id and handle could replace the sign-in passkey with the vault one |
| `residentKey: "discouraged"` everywhere | Android and passkey providers then fall back to credentials without PRF |
| Leave the RP id out of the seal | A server could point a slot at another RP id, so clients offer it in the wrong place or hide it |
| Change the HKDF info to `rsauth/vault/kek/prf/v1` | A format change for a name; the existing info already separates the kinds |

## References

- [Issue #10](https://github.com/atb00ker/rsauth/issues/10)
- W3C Web Authentication Level 3 (the `prf` extension), CTAP 2.1 (`hmac-secret`)
- [ADR-007](./007-e2ee-vault.md), [ADR-009](./009-security-keys.md)
