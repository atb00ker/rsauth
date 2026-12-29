# @rsauth/vault

The client side of the RSAuth end-to-end encryption key vault ([ADR-007](../../docs/adr/007-e2ee-vault.md)) for browsers, web views, and Node: the Rust crate `rsauth-vault` compiled to WebAssembly, with a typed wrapper. It makes the data key, wraps it into slots, seals the header, opens a slot or the server's answer, remembers what the device saw and refuses a server that offers less, builds the change, rotation, and switch bodies, builds the WebAuthn options of security key slots, and encrypts records. It does no network requests: the application calls the `/auth/vault` routes itself, with the types and schemas of `@rsauth/contracts`.

## Build

The package ships its sources, not a build. Build the WebAssembly module once per checkout or release:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <the wasm-bindgen version pinned in Cargo.toml>
make vault # or: pnpm --filter @rsauth/vault build
```

The module lands in `packages/vault/pkg` (git-ignored).

## Use

Every account has a vault ([ADR-029](../../docs/adr/029-server-vault-slot.md)). By default the server can open it ("The server can open my data") and nothing asks the person anything; a person can switch to "Only my devices can open it".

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

await loadVault(); // in Node: loadVault(readFileSync(".../rsauth_vault_wasm_bg.wasm"))

// What this device remembers of the account, kept as JSON at memoryPlace(server, typedUsername),
// outside of what a sign-out deletes. `null` the first time.
const place = memoryPlace(server, typedUsername);

// On every read of the vault, before sending anything. `header`: the `data` of GET /auth/vault,
// `null` for VAULT_MISSING. `retired`: the `items` of GET /auth/vault/retired.
const state = standing(held, memory, header, retired);
switch (state.standing) {
  case "create": {
    // The first sign-in: the body of POST /auth/vault, without a question.
    const keys = generateKeys(); // `kid.key`: a secret, keep it in the platform's secret store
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
// Errors (`Rollback`, `Unproven`, `Seal`, `MissingSlot`, `OnlyMyDevices`): the server changed,
// withheld, or rolled back the vault. Send nothing and show it. `StartedOver`: the person started
// over, say so and forget the key.
```

For an account that only the person's devices open, `open(header, slotId, secret, seenEpoch)` unlocks a slot and `check(keys, header, seenEpoch)` checks each later read. `change` and `rotate` return the `PATCH /auth/vault` and `POST /auth/vault/rotate` bodies beside the header the server will store; `onlyMyDevices` makes the switch (a new data key and sharing key, then renew the groups and encrypt the records again), and `change` with `{ openToServer: { server, account } }` switches back, without encrypting again. `repair` gives the server its copy again when it lost it (`SERVER_KEY_LOST`). `encrypt` and `decrypt` handle bytes: `encrypt` returns one `Uint8Array` to store whole (an algorithm id byte, the nonce, and the ciphertext), and `decrypt` throws `UnknownAlgorithm` for an id it does not know and `Damaged` for anything else that does not open. Headers carry their `scheme` (`rsauth/v1`); `open` and `check` throw `UnknownVaultScheme` for another. Failures throw an `Error` whose `name` is a `VaultErrorName` (`isVaultError(error, "WrongSecret")`). The steps are in the [integration guide](../../docs/integration.md#14-encrypting-application-data).

A passphrase slot runs Argon2id with the library's defaults (64 MiB, 10 passes), about half a second in Node and longer on phones. It blocks the thread, so run `passphraseSlot` and `open` with a passphrase in a worker or after the input handler returns. Passphrases are NFC-normalized before use, so the same words typed on another platform still unlock.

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
  securityKeyCreationOptions,
  securityKeyEvaluationOptions,
  securityKeyRequestOptions,
  securityKeySlot,
} from "@rsauth/vault";

const rpId = location.hostname; // or the relying party id the application uses for keys

// Add a key (vault unlocked as `keys`, `header` from GET /auth/vault).
const salt = newPrfSalt();
const creation = securityKeyCreationOptions(
  { rpId, rpName: "Example", account: me.id, name: me.username },
  salt,
  header.slots // excludes keys that already hold a slot
);
const made = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(creation),
});
const created = readCreated(made); // throws NoPrf: refuse this key, offer another
const evaluate = async () => {
  const options = securityKeyEvaluationOptions(rpId, created.credentialId, salt);
  const asserted = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  return readAsserted(asserted).output;
};
// Some platforms give no PRF result at creation: evaluate it with an assertion.
const output = created.output ?? (await evaluate());
const slot = securityKeySlot(keys, newSlotId(), "Blue key", created.credentialId, salt, output, rpId);
// Unwrap before save, with a fresh touch: some platforms give another output later.
confirmSlot(keys, slot, { kind: "security_key", output: await evaluate() });
const { change: body } = change(keys, header, { insert: [slot] }, seenEpoch); // PATCH /auth/vault

// Unlock: one touch of any key that holds a slot for this relying party.
const request = securityKeyRequestOptions(rpId, header.slots);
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

Accounts share records under the key of a group ([ADR-024](../../docs/adr/024-sharing-between-encrypted-accounts.md)). Every account has a sharing key from its first vault. Functions never change what they are given: they return the new `trust`, which goes back to the server with `saveSharing`. `access` is the account's setting (`"server"` with a server slot, else `"only_my_devices"`): key codes and acceptance are asked only for `"only_my_devices"`, so nothing asks the person anything while the server can open the account.

```ts
import {
  acceptKey, createGroup, familiarity, keyCode, newSlotId, openGroup, openSharing, publicKey,
  saveSharing, sealValue,
} from "@rsauth/vault";

// GET /auth/sharing, opened with the current keys.
let { identity, trust } = openSharing(sharing, keys, account, seenRevision, access); // seenRevision: 0 for none

// `key`: GET /auth/sharing/people/{id}. Accept it only when the person said so.
if (access === "only_my_devices" && familiarity(trust, person, key) !== "verified") {
  show(keyCode(person, key));
  trust = acceptKey(trust, person, key, compared);
}
const made = createGroup(identity, keys, trust, access, newSlotId(), [
  { account, key: publicKey(identity), manager: true },
  { account: person, key, manager: false },
]);
// POST /auth/sharing/groups with made.change, then:
trust = made.trust;
await put("/auth/sharing", saveSharing(identity, keys, trust, revision));

// The other person, after accepting the manager's key:
const { group } = openGroup(identity, trust, id, state, access); // GET /auth/sharing/groups/{id}
const envelope = sealValue(group.keys, "my-app/record/v1", "task", taskId, task);
```

`createGroup` and `changeGroup` take the account's own keys, whose proof the server asks for. `openSharing` takes the current keys only, never a retired one. `rotate` and `onlyMyDevices` carry the sharing state over to the new keys. A group's unsigned `members[].open` flags say which accounts the server can open. `needsRenewal` tells a manager that a member switched to "Only my devices" and the group key must be renewed (`changeGroup(..., true)`).

For sharing, fetch a page through `GET /auth/sharing/groups` and pass a shared group entry's state to `openGroup`. The same state is available from `GET /auth/sharing/groups/{id}`, which also returns all past keys. A group without a direct grant cannot be opened with `openGroup`. See [sharing encrypted data](../../docs/integration.md#sharing-encrypted-data).

`Untrusted` and `KeyChanged` errors carry the account they are about (`errorAccount(error)`). The steps, and what the application's server checks, are in the [integration guide](../../docs/integration.md#sharing-encrypted-data).

## The Sign-In Password

With OPAQUE password sign-in, the password a person signs in with can unlock the vault ([ADR-016](../../docs/adr/016-vault-password-slots.md)). `@serenity-kit/opaque` returns a 64-byte `exportKey` from `finishLogin` and `finishRegistration` that the server never sees; a `password` slot wraps the data key under `HKDF-SHA256(exportKey, salt, "rsauth/vault/kek/password/v1")`, with a random salt per slot.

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

The data key reaches JavaScript as the `kid.key` text of `generateKeys` and `open`, passphrases and recovery keys arrive as strings, and OPAQUE export keys as `Uint8Array`s that the application should `fill(0)` when it is done with them. JavaScript strings cannot be wiped, so they stay in memory until the garbage collector reuses it. The WebAssembly side wipes its own copies (keys, key-encryption keys, Argon2id output) when it is done with them. Keep the key text in one place (the platform's secret store or a worker), drop references to it when the vault locks, and never log or post it.

## Test

```sh
pnpm --filter @rsauth/vault test
CHROMIUM_PATH=/path/to/chromium pnpm --filter @rsauth/vault test:browser # without the variable: the installed Chrome
```

The tests check the module against the Rust crate's vectors (`crates/rsauth-vault/vectors.json` and `sharing-vectors.json`), round-trip every operation, and run the security key ceremonies against a fake authenticator.
