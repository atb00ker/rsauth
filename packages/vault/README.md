# @rsauth/vault

The client side of the RSAuth end-to-end encryption key vault ([ADR-007](../../docs/adr/007-e2ee-vault.md)) for browsers, web views, and Node: the Rust crate `rsauth-vault` compiled to WebAssembly, with a typed wrapper. It makes the data key, wraps it into slots, seals the header, opens a slot or the server's answer, remembers what the device saw and refuses a server that offers less, builds the change, rotation, and switch bodies, builds the WebAuthn options of security key slots, and encrypts records. It does no network requests: the application calls the `/auth/vault` routes itself, with the types and schemas of `@rsauth/contracts`.

## Install

The package does not install from git: its WebAssembly module is built from the Rust sources of the whole repository. Check out RSAuth beside the application, at the commit the application pins, and build the module there:

```sh
git clone https://github.com/atb00ker/rsauth.git
git -C rsauth checkout <commit>
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <the wasm-bindgen version pinned in rsauth/Cargo.toml> --locked
make -C rsauth vault
```

Then depend on the directory in the application's `package.json` and install:

```json
"@rsauth/vault": "file:../rsauth/packages/vault"
```

The module lands in `packages/vault/pkg` (git-ignored) and the install copies it, so after a new commit build first and install again. A CI job or image build runs the same steps. In this repository `make vault` is enough.

## Use

Every account has a vault ([ADR-029](../../docs/adr/029-server-vault-slot.md)). By default the server can open it and nothing asks the person anything; a person can turn on "Enable End-to-End Encryption".

```ts
import {
  createVault,
  DeviceKey,
  generateIdentity,
  generateKeys,
  loadVault,
  memoryPlace,
  standing,
} from "@rsauth/vault";
import { keepUnlocked } from "@rsauth/vault/kept";

await loadVault(); // in Node: loadVault(readFileSync(".../rsauth_vault_wasm_bg.wasm"))

// What this device remembers of the account, kept as JSON at memoryPlace(server, typedUsername),
// outside of what a sign-out deletes. `null` the first time.
const place = memoryPlace(server, typedUsername);

// A browser that stays unlocked may hold a key from before (see Stay Unlocked).
const kept = await keepUnlocked(server, me.id, lock);

// On every read of the vault, before sending anything. `header`: the `data` of GET /auth/vault,
// `null` for VAULT_MISSING. `retired`: the `items` of GET /auth/vault/retired, all pages: after
// a page of 100, ask again with `?after=` its last epoch.
const state = standing(held, memory, header, retired);
switch (state.standing) {
  case "create": {
    // The first sign-in: the body of POST /auth/vault, without a question. A key this device
    // still holds stays the key, so that what it sealed stays readable.
    const keys = held ?? (await kept.load()) ?? generateKeys(); // `kid.key`: a secret
    const identity = generateIdentity(me.id);
    const start = Math.max(next.epoch, (memory?.epoch ?? 0) + 1); // GET /auth/vault/next
    const body = createVault(keys, identity, [], serverKey, start); // serverKey: GET /auth/vault/server
    break;
  }
  case "ask_server": {
    const device = new DeviceKey();
    // POST /auth/vault/open with { deviceKey: device.publicKey() } answers { kid, sealed }.
    const keys = device.open(memory, header, me.id, sealed);
    device.free();
    break;
  }
  case "locked": // only the person's devices open it: send nothing, ask the person to unlock
    break;
  case "ready": // store state.memory at `place`, then send envelopes only
    break;
}
// Errors (`Rollback`, `Unproven`, `Seal`, `MissingSlot`, `EndToEnd`): the server changed,
// withheld, or rolled back the vault. Send nothing and show it. `StartedOver`: the person started
// over, say so and forget the key.
```

For an account that only the person's devices open, `open(header, slotId, secret, seenEpoch)` unlocks a slot and `check(keys, header, seenEpoch)` checks each later read. `change` and `rotate` return the `PATCH /auth/vault` and `POST /auth/vault/rotate` bodies beside the header the server will store; `enableEndToEnd` makes the switch (a new data key and sharing key, then renew the groups and encrypt the records again). `rotate` and `enableEndToEnd` cannot carry the private groups of an account (collections that are not shared), so for an account that has one the server refuses the request with `SHARING_CONFLICT`. Rotate such an account with a native client. `change` with `{ openToServer: { server, account } }` switches back to an account that the server can open, without encrypting again. `repair` gives the server its copy again when it lost it (`SERVER_KEY_LOST`). `encrypt` and `decrypt` handle bytes: `encrypt` returns one `Uint8Array` to store whole (an algorithm id byte, the nonce, and the ciphertext), and `decrypt` throws `UnknownAlgorithm` for an id it does not know and `Damaged` for anything else that does not open. Headers carry their `scheme` (`rsauth/v1`); `open` and `check` throw `UnknownVaultScheme` for another. Failures throw an `Error` whose `name` is a `VaultErrorName` (`isVaultError(error, "WrongSecret")`). The steps are in the [integration guide](../../docs/integration.md#14-encrypting-application-data).

A passphrase slot runs Argon2id with the library's defaults (64 MiB, 10 passes), about half a second in Node and longer on phones. It blocks the thread, so run `passphraseSlot` and `open` with a passphrase in a worker or after the input handler returns. Passphrases are NFC-normalized before use, so the same words typed on another platform still unlock.

## Confirm a New Device

With end-to-end encryption on, a person can confirm a new device on one that is already open. Both must be signed in to the same account at the same server. Use a separate `TransferContext` on each device with the actual server origin, the signed-in account ID, the latest header and retired keys, and this device's own memory. Use `null` for the memory on a first visit.

1. On the new device, create `const transfer = new VaultTransfer(context)`. Send `transfer.request()` to the server. Display `transfer.qr()` as a QR code using a local renderer. The text is secret. Never put it in a URL, a log, storage or a network request.
2. On the open device, scan the new device's display locally. Use only `transferRequestId(scanned)` to fetch the request from the current server. After the person confirms, send `approveTransfer(context, keys, request, scanned)` to the server. This body includes the vault proof.
3. On the new device, wait for the sealed response. Call `transfer.finish(context, sealed)` once with current local state. Store the returned `memory` and give the returned `keys` to `kept.standing`. Call `transfer.free()` in a `finally` block, including on cancellation.

The request lasts four minutes, and clocks that differ by up to a minute still accept it. If it expires, start again. When no open device is available, use an existing recovery method. See [ADR-032](../../docs/adr/032-device-vault-transfer.md).

## Stay Unlocked

`@rsauth/vault/kept` keeps the data key across reloads and restarts until the sign-in ends ([ADR-030](../../docs/adr/030-browser-stays-unlocked.md)), in IndexedDB under a WebCrypto key that cannot be exported. Each account on each server has its own entry. This requires a browser in a secure context with usable storage.

```ts
import { forgetKept, keepUnlocked } from "@rsauth/vault/kept";

const account = me.id; // from GET /auth/me, saved with this session
const kept = await keepUnlocked(server, account, lock); // once signed in, at every start too
const state = await kept.standing(memory, header, retired); // `standing` with the kept key
await forgetKept(server, account); // when this account signs out or its session ends
```

Keep the account id available for cleanup if the browser starts without that session. In `lock`, drop only this account's key from memory. Other accounts on the same server stay unlocked. The calls and the limits are in the [integration guide](../../docs/integration.md#keep-a-browser-unlocked).

## Records, Files, and Key Changes

The formats and the rules behind them are in [ADR-023](../../docs/adr/023-shared-record-encryption.md).

```ts
import { generateKeys, openFile, openRetired, openValue, sealFile, sealValue } from "@rsauth/vault";

const envelope = sealValue(keys, "my-app/record/v1", "widgets", widget.id, widget); // { kid, sealed }
const value = openValue(keys, "my-app/record/v1", "widgets", widget.id, envelope); // check its shape
// OtherKey: the record is from before a rotation. openRetired(keys, entry) gives the key before.

const fileKeys = generateKeys();
const body = sealFile(fileKeys, "my-app/file/v1", file.id, blob); // a ReadableStream
await uploadFile(file.id, body);
const record = { name: file.name, size: blob.size, key: fileKeys };
const attachment = sealValue(keys, "my-app/record/v1", "attachments", file.id, record);
await saveAttachment(file.id, attachment);

// On read, parseAttachment is the application's check of the decrypted record's shape.
const stored = parseAttachment(openValue(keys, "my-app/record/v1", "attachments", file.id, attachment));
// `source(start, end)` reads that part of the sealed file, for example with a range request.
const part = await openFile(stored.key, "my-app/file/v1", file.id, source, sealedBytes, 0, 1024);
```

Use a fresh random key for every new file, independently of the group key and file id. Give replacements a new id and key, since readers of the old file may still have its key. Persist the key only inside the sealed attachment record and keep it out of logs and links.

Finish the upload before saving the record. Report missing files when reading, clean up uploads without a committed record, and delete the stored file when deleting its record. After a group key rotation or move, re-seal the attachment record under the current group key when the record next changes. The sealed file bytes stay the same.

## Security Keys and Passkeys

A hardware security key or a platform passkey unlocks the vault through the WebAuthn PRF extension ([ADR-012](../../docs/adr/012-vault-security-keys.md)): the authenticator returns a 32-byte secret for the slot's salt, and the slot wraps the data key under a key derived from it. The server verifies none of these ceremonies and never sees the PRF output. The helpers build the WebAuthn JSON, so the application only calls the browser:

```ts
import {
  change,
  confirmSlot,
  newPrfSalt,
  newSlotId,
  openWithSecurityKey,
  readAsserted,
  readCreated,
  prfCreationOptions,
  prfEvaluationOptions,
  prfRequestOptions,
  securityKeySlot,
} from "@rsauth/vault";

const rpId = location.hostname; // or the relying party id the application uses for keys

// Add a key (vault unlocked as `keys`, `header` from GET /auth/vault).
const salt = newPrfSalt();
const creation = prfCreationOptions(
  { rpId, rpName: "Example", account: me.id, name: me.username },
  salt,
  header.slots // excludes keys that already hold a slot
);
const made = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(creation),
});
const created = readCreated(made); // throws NoPrf: refuse this key, offer another
const evaluate = async () => {
  const options = prfEvaluationOptions(rpId, created.credentialId, salt);
  const asserted = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  return readAsserted(asserted).output;
};
// Some platforms give no PRF result at creation: evaluate it with an assertion.
const output = created.output ?? (await evaluate());
const slot = securityKeySlot(keys, newSlotId(), "Blue key", {
  credentialId: created.credentialId,
  prfSalt: salt,
  output,
  rpId,
});
// Unwrap before save, with a fresh touch: some platforms give another output later.
confirmSlot(keys, slot, { kind: "security_key", output: await evaluate() });
const { change: body } = change(keys, header, { insert: [slot] }, seenEpoch); // PATCH /auth/vault

// Unlock: one touch of any key that holds a slot for this relying party.
const request = prfRequestOptions(rpId, header.slots);
const assertion = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(request),
});
const { keys: unlocked, slot: used } = openWithSecurityKey(header, assertion, seenEpoch);
```

`readCreated`, `readAsserted`, `openWithSecurityKey`, and `splitCredential` take what `navigator.credentials.create` or `get` resolved to (`Credential | null`, no cast needed; `null` throws `NoPrf`) and read the PRF output through `getClientExtensionResults()`; they also take the JSON of `credential.toJSON()`. Security keys need user verification (a PIN or a biometric), because CTAP2 `hmac-secret` gives another output without it. Pass `attachment: "security_key"` to create a non-discoverable credential on a roaming key, or `"platform"` for the device's own authenticator. `securityKeySlot` requires the relying party id: every security key slot is bound to it, and `check` and `open` refuse a header holding one without it (`Seal`).

### One Touch for Sign-In and Unlock

With security keys as a second factor (`AUTH_MFA_WEBAUTHN`) and a vault slot on the same credential and relying party id, one touch signs in and unlocks. At the second step there is no session yet, so the slots come from the header this device cached at its last unlock (`cached`). Nothing read from it is trusted: after sign-in, fetch the vault again and open the fresh header, which checks its seal and rollback epoch.

```ts
import { bindToServer } from "@rsauth/contracts";
import { extendRequestOptions, openWithSecurityKey, splitCredential } from "@rsauth/vault";

// `begin`: the `data` of POST /auth/mfa/webauthn/begin (or a step-up's begin). `server`: the
// origin the requests go to.
const bound = { ...begin, challenge: await bindToServer(server, begin.challenge) };
const { options, count } = extendRequestOptions(bound, cached.slots);
const answer = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
});
// `body` has no PRF result, by construction; `prf` stays on the device.
const { body, prf } = splitCredential(answer);
await api.post("/auth/mfa/webauthn/finish", { challenge, credential: body }); // signs in
if (count > 0) {
  const fresh = await api.get("/auth/vault"); // with the new session
  // Opens the fresh header, not the cached one: seal and rollback are checked on what the
  // server serves now. Store `fresh.epoch` after.
  const { keys, slot } = openWithSecurityKey(fresh, prf, seenEpoch);
}
```

`extendRequestOptions` removes any `extensions.prf` the server put in its options, whatever `count` is, so a key only ever evaluates the vault's own salts. `extendCreationOptions(options, salt)` does the same for the second factor's registration (it replaces the whole `prf` object), so one ceremony makes both the factor and a slot's credential: `const { body, prf } = splitCredential(made)`, post `body` to `/auth/mfa/webauthn/register/finish`, and make the slot from `readCreated(prf)` as above (confirmed with a fresh assertion before it is saved). Never post `credential.toJSON()` itself: the PRF output is the slot's secret, and the server answers `VALIDATION_ERROR` to a body that carries it, so a leak shows in development.

## Sharing

Every account gets a sharing key with its first vault. Open it with the current vault key using `openSharing`. Use `sealFor` and `openFor` for values addressed to one account. When only the person's devices can open the account, ask the person to compare the recipient's key code before accepting an unfamiliar key. Use `POST /auth/sharing/people` to look up that key and `saveSharing` to persist any change to trust.

Applications that share collections use the native `rsauth-vault` key ring in their own WebAssembly module. The [integration guide](../../docs/integration.md#sharing-encrypted-data) covers synchronization, group changes and record admission.

## The Sign-In Password

With OPAQUE password sign-in, the password a person signs in with can unlock the vault ([ADR-016](../../docs/adr/016-vault-password-slots.md)). `@serenity-kit/opaque` returns a 64-byte `exportKey` from `finishLogin` and `finishRegistration` that the server never sees, as the base64url string these functions take; a `password` slot wraps the data key under `HKDF-SHA256(exportKey, salt, "rsauth/vault/kek/password/v1")`, with a random salt per slot.

```ts
import { change, findPasswordSlot, isVaultError, newSlotId, open, passwordSlot } from "@rsauth/vault";

// Add, after a sign-in (the vault must keep another slot: a password slot is never the only one).
const { change: body } = change(keys, header, {
  insert: [passwordSlot(keys, newSlotId(), "Password", login.exportKey)],
}, seenEpoch);

// Unlock, after each sign-in.
const slot = findPasswordSlot(header);
if (slot && !slot.stale) {
  const unlocked = open(header, slot.id, { kind: "password", exportKey: login.exportKey }, seenEpoch);
}

// Right after a password change: rewrap under the same id with the new export key.
const { change: rewrap } = change(keys, header, {
  replace: [passwordSlot(keys, slot.id, slot.label, changed.exportKey)],
}, seenEpoch);
```

A password change, a reset by an administrator, or a recovery by email registers the password again and gives another export key. The server then marks the slot `stale: true` (a hint it does not seal), and `open` throws `StalePassword` (`isVaultError(error, "StalePassword")`): unlock with another slot and replace the password slot.

## Secrets in JavaScript

The data key reaches JavaScript as the `kid.key` text of `generateKeys` and `open`, and passphrases, recovery keys, and OPAQUE export keys are strings too. JavaScript strings cannot be wiped, so they stay in memory until the garbage collector reuses it. The WebAssembly side wipes its working copies (keys, key-encryption keys, Argon2id output), but not every copy it made to hand a key to JavaScript. Keep the key text in one place (the platform's secret store or a worker), drop references to it when the vault locks, and never log or post it.

## Test

```sh
pnpm --filter @rsauth/vault test
CHROMIUM_PATH=/path/to/chromium pnpm --filter @rsauth/vault test:browser # without the variable: the installed Chrome
```

The tests check the module against the Rust crate's vectors (`crates/rsauth-vault/vectors.json` and `sharing-vectors.json`), round-trip every operation, and run the security key ceremonies against a fake authenticator.
