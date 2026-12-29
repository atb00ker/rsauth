// Typed entry point to the RsAuth key vault's client side (ADR-007), compiled to WebAssembly from
// `crates/rsauth-vault`. Call `loadVault()` once before any other function; every function after
// that is synchronous. Deriving a key from a passphrase (Argon2id, about a second) blocks the
// thread, so call `passphraseSlot` and `open` with a passphrase off the input handler. Password
// slots (ADR-016) take the OPAQUE export key of the sign-in instead: no stretching here.
//
// Keys travel as `Keys` text (`kid.key`, base64url): keep it in the platform's secret store and
// never log it. Failures throw an `Error` whose `name` is a `VaultErrorName`.

import type { InitInput } from "#pkg/rsauth_vault_wasm.js";
import init, * as wasm from "#pkg/rsauth_vault_wasm.js";

/** What `loadVault` accepts: nothing in the browser, or the module's bytes elsewhere. */
export type VaultSource = InitInput | Promise<InitInput>;

/** The data key and its key id, as `kid.key` in base64url. A secret. */
export type Keys = string;

/** The `name` of a thrown error. */
export type VaultErrorName =
  | "Invalid"
  | "WeakPassphrase"
  | "RecoveryTypo"
  | "WrongSecret"
  | "Seal"
  | "Rollback"
  | "Restored"
  | "UnknownScheme"
  | "UnknownVaultScheme"
  | "UnknownAlgorithm"
  | "Unproven"
  | "OtherKey"
  | "MissingSlot"
  | "Damaged"
  | "NoPrf"
  | "StalePassword"
  | "Untrusted"
  | "KeyChanged"
  | "StartedOver"
  | "OnlyMyDevices";

/**
 * `server`: the server keeps a copy of the data key (ADR-029). Its slot holds no wrap, and its seal
 * covers only its id and kind.
 */
export type SlotKind = "passphrase" | "recovery_key" | "security_key" | "password" | "server";

/**
 * Who can open an account: `server` ("The server can open my data", where nothing asks or warns)
 * or `only_my_devices` ("Only my devices can open it", where every check applies).
 */
export type Access = "server" | "only_my_devices";

export type KdfParams = { alg: string; m: number; t: number; p: number; salt: string };

/** A slot as the vault routes carry it. Server answers add timestamps, which are ignored. */
export type Slot = {
  id: string;
  kind: SlotKind;
  scheme: string;
  label: string;
  /** Empty for a server slot. */
  wrap: string;
  kdf?: KdfParams;
  prfSalt?: string;
  credentialId?: string;
  /** Security key slots: the relying party id of the credential (ADR-012). Sealed. */
  rpId?: string;
  /** Password slots: the HKDF salt of the key derived from the export key (ADR-016). Sealed. */
  salt?: string;
  /**
   * Server answers only: a password slot that no longer opens with the account's password (it was
   * changed or reset since the wrap). Not sealed and never sent back; `open` throwing
   * `StalePassword` is what counts. Unlock with another slot, then replace it.
   */
  stale?: boolean;
};

/** `GET /auth/vault` (`data`). */
export type Header = {
  /** `rsauth/v1`; `open` and `check` throw `UnknownVaultScheme` for another. */
  scheme: string;
  kid: string;
  epoch: number;
  verifier: string;
  seal: string;
  slots: Slot[];
};

/** The `POST /auth/vault` body. Holds the proof of key possession: keep it out of logs. */
export type NewVault = {
  scheme: string;
  kid: string;
  verifier: string;
  seal: string;
  slots: Slot[];
  epoch: number;
  /** The first sharing key, sealed under the new data key. */
  sharing: SaveSharing;
  /** The data key sealed to the server, exactly when `slots` has a server slot. */
  serverKey?: string;
};

/** The `PATCH /auth/vault` body. Holds the proof of key possession: keep it out of logs. */
export type Change = {
  epoch: number;
  proof: string;
  seal: string;
  add: Slot[];
  replace: Slot[];
  remove: string[];
  /** The data key sealed to the server, exactly when `add` has a server slot. */
  serverKey?: string;
};

/** The `POST /auth/vault/rotate` body. Holds the proof: keep it out of logs. */
export type Rotation = {
  epoch: number;
  proof: string;
  scheme: string;
  kid: string;
  verifier: string;
  seal: string;
  slots: Slot[];
  retiredSeal: string;
  retiredWrap: string;
  sharing: SaveSharing;
  own: [];
  /** The new data key sealed to the server, while the account keeps its server slot. */
  serverKey?: string;
};

/**
 * An item of `GET /auth/vault/retired`: a key the account's vaults no longer use (ADR-023).
 * Without `nextKid`, the person started over: nothing under that key opens again.
 */
export type RetiredKey = {
  kid: string;
  epoch: number;
  nextKid?: string;
  seal?: string;
  wrap?: string;
};

/**
 * What a device remembers of an account, also after signing out: the last header it checked and
 * who could open the account then. Keep it as JSON at `memoryPlace`, outside of what a sign-out or
 * the server can delete, and forget it only when the person says so on this device. `null` the
 * first time. It holds no secret.
 */
export type Memory = { kid: string; epoch: number; verifier: string; access: Access } | null;

/**
 * What a device does with the account's records (ADR-029): `create` makes the vault (the server
 * has none and the device never saw one), `ask_server` asks `POST /auth/vault/open`, `locked`
 * sends nothing and asks the person to unlock, `ready` sends envelopes only, after storing
 * `memory`.
 */
export type Standing =
  { standing: "create" | "ask_server" | "locked" } | { standing: "ready"; memory: Memory };

/** An encrypted record, stored in place of its JSON (ADR-023). */
export type Envelope = { kid: string; sealed: string };

/** What unlocks a slot. */
export type Secret =
  | { kind: "passphrase"; passphrase: string }
  | { kind: "recovery_key"; recovery: string }
  | { kind: "security_key"; output: Uint8Array }
  /** The 64-byte OPAQUE export key of the sign-in, registration, change, or enrollment. */
  | { kind: "password"; exportKey: Uint8Array };

/** What a change does to the slots. */
export type Edit = {
  insert?: Slot[];
  replace?: Slot[];
  remove?: string[];
  /** Lets the server open the account again: `GET /auth/vault/server` and the account id. */
  openToServer?: { server: string; account: string };
};

/**
 * What `encrypt` returns, one value to store: the algorithm id (one byte, 1 for XChaCha20-Poly1305),
 * the 24-byte nonce, and the ciphertext with its tag. `decrypt` throws `UnknownAlgorithm` for
 * another id.
 */
export type Sealed = Uint8Array;

/** Which authenticators a new vault credential may live on (ADR-012). */
export type Attachment = "any" | "security_key" | "platform";

/** Who a vault-only credential is for. */
export type KeySetup = {
  /** The relying party id the credential is bound to: the site's domain in a browser. */
  rpId: string;
  /** What the platform shows as the site. */
  rpName: string;
  /** The account id from `GET /auth/me`; only a hash of it reaches the authenticator. */
  account: string;
  /** What the authenticator shows as the account, such as the username. */
  name: string;
  displayName?: string;
  /** `any` (default), `security_key` (roaming, non-discoverable), or `platform`. */
  attachment?: Attachment;
};

/** WebAuthn's requirement levels (`ResidentKeyRequirement`, `UserVerificationRequirement`). */
export type Requirement = "discouraged" | "preferred" | "required";

/** A credential descriptor of WebAuthn options. */
export type CredentialDescriptorJson = { type: "public-key"; id: string; transports?: string[] };

/** `PublicKeyCredentialCreationOptionsJSON` for `PublicKeyCredential.parseCreationOptionsFromJSON`. */
export type CreationOptionsJson = {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: { type: "public-key"; alg: number }[];
  timeout: number;
  excludeCredentials: CredentialDescriptorJson[];
  authenticatorSelection: {
    authenticatorAttachment?: "platform" | "cross-platform";
    residentKey: Requirement;
    requireResidentKey: boolean;
    userVerification: Requirement;
  };
  hints?: ("security-key" | "client-device" | "hybrid")[];
  attestation: "none";
  extensions: { credProps: boolean; prf: { eval: { first: string } } };
};

/** `PublicKeyCredentialRequestOptionsJSON` for `PublicKeyCredential.parseRequestOptionsFromJSON`. */
export type RequestOptionsJson = {
  challenge: string;
  timeout: number;
  rpId: string;
  allowCredentials: CredentialDescriptorJson[];
  userVerification: Requirement;
  extensions: { prf: { evalByCredential: Record<string, { first: string }> } };
};

/** Binary data as WebAuthn returns it. */
type Binary = ArrayBuffer | ArrayBufferView;

/** A credential as `credential.toJSON()` returns it, PRF results in base64url. */
export type CredentialJson = {
  id: string;
  rawId: string;
  type: string;
  clientExtensionResults?: {
    prf?: { enabled?: boolean; results?: { first: string; second?: string } };
    credProps?: { rk?: boolean };
  };
  [field: string]: unknown;
};

/** The parts of a `PublicKeyCredential` this package reads. */
export type CredentialObject = {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  getClientExtensionResults(): {
    prf?: { enabled?: boolean; results?: { first: Binary; second?: Binary } };
    credProps?: { rk?: boolean };
  };
};

/** A `PublicKeyCredential` or its JSON. */
export type CredentialInput = CredentialJson | CredentialObject;

/**
 * What `navigator.credentials.create` or `get` resolved to (`Credential | null`, no cast needed),
 * a `PublicKeyCredential`, or its JSON. `null` or a credential of another type throws `NoPrf`.
 */
export type CredentialSource =
  CredentialInput | { readonly id: string; readonly type: string } | null;

/** What `splitCredential` gives: the body for the server and what the client keeps. */
export type SplitCredential = {
  /** `credential.toJSON()` without `clientExtensionResults.prf`: post this, and only this. */
  body: Record<string, unknown>;
  /**
   * The credential id, type, and extension results (PRF output included) for `readCreated`,
   * `readAsserted`, and `openWithSecurityKey`. A secret: keep it on the client.
   */
  prf: CredentialJson;
};

/** What a credential gave: its id and, when evaluated, the PRF output (a secret). */
export type PrfResult = { credentialId: Uint8Array; output?: Uint8Array; discoverable?: boolean };

let loading: Promise<unknown> | undefined;

/** Loads the WebAssembly module (once). A failed load is not kept, so a later call tries again. */
export function loadVault(source?: VaultSource): Promise<unknown> {
  if (loading === undefined) {
    loading = init(source === undefined ? undefined : { module_or_path: source }).catch(
      (error: unknown) => {
        loading = undefined;
        throw error;
      }
    );
  }
  return loading;
}

/** True when `error` is a vault failure with that name. */
export function isVaultError(error: unknown, name: VaultErrorName): boolean {
  return error instanceof Error && error.name === name;
}

/** Passphrases are compared as Unicode NFC, so every device derives the same key. */
function normal(passphrase: string): string {
  return passphrase.normalize("NFC");
}

/** A secret as the module reads it: a normalized passphrase, a PRF output as a plain array. */
function toSecret(secret: Secret): unknown {
  switch (secret.kind) {
    case "passphrase":
      return { ...secret, passphrase: normal(secret.passphrase) };
    case "security_key":
      return { ...secret, output: Array.from(secret.output) };
    case "password":
      return { ...secret, exportKey: Array.from(secret.exportKey) };
    default:
      return secret;
  }
}

/** A new data key and key id. */
export function generateKeys(): Keys {
  return wasm.generateKeys();
}

/** The key id of `keys`. */
export function keyId(keys: Keys): string {
  return wasm.keyId(keys);
}

/** A new slot id (a random UUID). */
export function newSlotId(): string {
  return wasm.newSlotId();
}

/** A new recovery key, formatted for the user to write down. Show it once. */
export function newRecoveryKey(): string {
  return wasm.newRecoveryKey();
}

/** A new PRF salt for a security key slot. */
export function newPrfSalt(): Uint8Array {
  return wasm.newPrfSalt();
}

/** A passphrase slot (at least 12 characters, default Argon2id parameters). */
export function passphraseSlot(keys: Keys, id: string, label: string, passphrase: string): Slot {
  return wasm.passphraseSlot(keys, id, label, normal(passphrase));
}

/** A recovery key slot. */
export function recoverySlot(keys: Keys, id: string, label: string, recovery: string): Slot {
  return wasm.recoverySlot(keys, id, label, recovery);
}

/**
 * A security key slot: `output` is the credential's WebAuthn PRF output on `prfSalt` (32 bytes),
 * bound to `rpId`, the relying party id of the credential (required; sealed with the slot).
 */
export function securityKeySlot(
  keys: Keys,
  id: string,
  label: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array,
  output: Uint8Array,
  rpId: string
): Slot {
  if (typeof rpId !== "string") {
    throw failure("Invalid", "rpId is required: the relying party id of the credential.");
  }
  return wasm.securityKeySlot(keys, id, label, credentialId, prfSalt, output, rpId);
}

/**
 * A password slot (ADR-016): the data key wrapped under a key derived from `exportKey`, the 64-byte
 * OPAQUE export key of the registration, password change, enrollment, or sign-in that just
 * finished (`exportKey` of `@serenity-kit/opaque`'s `finishRegistration` and `finishLogin`). After a
 * password change, make it with the old slot's `id` and `label` and send it as a replacement at
 * once: the old slot opens only with the old password's export key. A vault never holds a
 * password slot alone.
 */
export function passwordSlot(keys: Keys, id: string, label: string, exportKey: Uint8Array): Slot {
  return wasm.passwordSlot(keys, id, label, exportKey);
}

/** The vault's password slot, if it has one. */
export function findPasswordSlot(header: Header): Slot | undefined {
  return header.slots.find((slot) => slot.kind === "password");
}

/** Bytes as base64url without padding. */
function base64url(data: Binary): string {
  const bytes =
    data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  let text = "";
  for (const byte of bytes) {
    text += String.fromCharCode(byte);
  }
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function isObject(credential: object): credential is CredentialObject {
  return typeof (credential as CredentialObject).getClientExtensionResults === "function";
}

/** A thrown error with a `VaultErrorName`, as the module throws them. */
function failure(name: VaultErrorName, message: string): Error {
  const error = new Error(message);
  error.name = name;
  return error;
}

/** The credential behind a `CredentialSource`; throws `NoPrf` for `null` or another type. */
function toCredential(credential: CredentialSource): CredentialInput {
  if (credential === null || credential === undefined) {
    throw failure("NoPrf", "The browser returned no credential.");
  }
  if (isObject(credential) || typeof (credential as CredentialJson).rawId === "string") {
    return credential as CredentialInput;
  }
  throw failure("NoPrf", "The credential is not a public key credential.");
}

/**
 * The parts of a credential this package reads, as JSON: id, type, and extension results, with
 * the PRF results of a `PublicKeyCredential` read through `getClientExtensionResults()`.
 */
function toJson(source: CredentialSource): CredentialJson {
  const credential = toCredential(source);
  if (!isObject(credential)) {
    const results = credential.clientExtensionResults;
    return {
      id: credential.id,
      rawId: credential.rawId,
      type: credential.type,
      clientExtensionResults: {
        ...(results?.prf === undefined ? {} : { prf: results.prf }),
        ...(results?.credProps === undefined ? {} : { credProps: results.credProps }),
      },
    };
  }
  const results = credential.getClientExtensionResults();
  const prf = results.prf;
  return {
    id: credential.id,
    rawId: base64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: {
      ...(prf === undefined
        ? {}
        : {
            prf: {
              ...(prf.enabled === undefined ? {} : { enabled: prf.enabled }),
              ...(prf.results === undefined
                ? {}
                : { results: { first: base64url(prf.results.first) } }),
            },
          }),
      ...(results.credProps === undefined ? {} : { credProps: results.credProps }),
    },
  };
}

/** Byte arrays come back from the module as plain arrays of numbers. */
function toResult(value: { credentialId: number[]; output?: number[]; discoverable?: boolean }) {
  const result: PrfResult = { credentialId: Uint8Array.from(value.credentialId) };
  if (value.output !== undefined) {
    result.output = Uint8Array.from(value.output);
  }
  if (value.discoverable !== undefined) {
    result.discoverable = value.discoverable;
  }
  return result;
}

/**
 * Creation options for a vault-only security key or passkey (ADR-012): user verification
 * required, `prf` evaluated on `prfSalt` (from `newPrfSalt`, kept for the slot), and the
 * credentials of `slots` at the same relying party excluded.
 */
export function securityKeyCreationOptions(
  setup: KeySetup,
  prfSalt: Uint8Array,
  slots: Slot[] | null = null
): CreationOptionsJson {
  return wasm.securityKeyCreationOptions(setup, prfSalt, slots);
}

/**
 * Request options that unlock with any security key slot of `slots` usable at `rpId`: each
 * credential is allowed and evaluated on its own slot's salt. Throws `MissingSlot` when none is.
 */
export function securityKeyRequestOptions(rpId: string, slots: Slot[]): RequestOptionsJson {
  return wasm.securityKeyRequestOptions(rpId, slots);
}

/**
 * Request options that evaluate PRF on `prfSalt` with a credential that has no slot yet: after a
 * creation that returned no PRF result, and for the fresh unlock before a new slot is saved.
 */
export function securityKeyEvaluationOptions(
  rpId: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array
): RequestOptionsJson {
  return wasm.securityKeyEvaluationOptions(rpId, credentialId, prfSalt);
}

/**
 * The server's second-factor creation options (`/auth/mfa/webauthn/register/begin`) with the PRF
 * input `prfSalt` and user verification required, so one registration also makes a vault slot's
 * credential. The whole `extensions.prf` is replaced, so no PRF input the server set survives.
 * Send the server the `body` of `splitCredential`.
 */
export function extendCreationOptions<T extends object>(options: T, prfSalt: Uint8Array): T {
  return wasm.extendCreationOptions(options, prfSalt);
}

/**
 * The server's second-factor or step-up request options with `prf.evalByCredential` for each
 * allowed credential that holds one of `slots` at the options' `rpId`, and user verification
 * required: one touch signs in and unlocks. `count` is how many credentials got a salt. Any
 * `extensions.prf` the server set is removed whatever the count, so only the vault's own salts
 * are ever evaluated; with 0 the options are otherwise as they were. Send the server the `body`
 * of `splitCredential`.
 */
export function extendRequestOptions<T extends object>(
  options: T,
  slots: Slot[]
): { options: T; count: number } {
  return wasm.extendRequestOptions(options, slots);
}

/** A credential's JSON without its PRF result: the output is a secret the server never needs. */
export function withoutPrf<T extends object>(credential: T): T {
  return wasm.withoutPrf(credential);
}

/**
 * Splits what `navigator.credentials.create` or `get` returned into the `body` for the server
 * (`credential.toJSON()` without the PRF result, stripped by construction) and the `prf` parts the
 * client keeps for `readCreated`, `readAsserted`, and `openWithSecurityKey`. Use it for every
 * credential that goes to the server after `extendRequestOptions` or `extendCreationOptions`.
 */
export function splitCredential(credential: CredentialSource): SplitCredential {
  const input = toCredential(credential);
  const prf = toJson(input);
  let json: unknown = input;
  if (isObject(input)) {
    const serializable = input as CredentialObject & { toJSON?: () => unknown };
    if (typeof serializable.toJSON !== "function") {
      throw failure("Invalid", "The credential has no toJSON(): pass its JSON instead.");
    }
    json = serializable.toJSON();
  }
  return { body: wasm.withoutPrf(json), prf };
}

/**
 * The credential id and, when the platform evaluated it at creation, the PRF output of a new
 * credential. Throws `NoPrf` when the browser or authenticator has no PRF: refuse that key. Without
 * `output`, evaluate it with `securityKeyEvaluationOptions` before making the slot.
 */
export function readCreated(credential: CredentialSource): PrfResult {
  return toResult(wasm.readCreated(toJson(credential)));
}

/** The credential id and PRF output of an assertion. Throws `NoPrf` without a PRF result. */
export function readAsserted(credential: CredentialSource): PrfResult & { output: Uint8Array } {
  const result = toResult(wasm.readAsserted(toJson(credential)));
  if (result.output === undefined) {
    throw failure("NoPrf", "The assertion has no PRF output.");
  }
  return { ...result, output: result.output };
}

/**
 * The keys from the security key slot of an assertion's credential, after the header's seal
 * checked (`seen` as for `open`), and the slot's id for `POST /auth/vault/slots/{id}/used`.
 */
export function openWithSecurityKey(
  header: Header,
  credential: CredentialSource,
  seen: number | null
): { keys: Keys; slot: string } {
  return wasm.openWithSecurityKey(header, toJson(credential), seen ?? undefined);
}

/**
 * Throws `WrongSecret` unless `secret` opens `slot` to `keys`. Check a new security key slot with
 * the output of a fresh assertion before sending it: some authenticators give another output at
 * creation than later.
 */
export function confirmSlot(keys: Keys, slot: Slot, secret: Secret): void {
  wasm.confirmSlot(keys, slot, toSecret(secret));
}

/**
 * The `POST /auth/vault` body that creates a vault with `slots` and the sharing key `identity`,
 * sealed for `epoch`: the higher of `GET /auth/vault/next` and one above the epoch in the device's
 * memory, so the rollback check never starts over for a new vault. With `server`, the public key of
 * `GET /auth/vault/server`, the server can open the account and `slots` may be empty: the default,
 * made at the first sign-in without a question.
 */
export function createVault(
  keys: Keys,
  identity: Identity,
  slots: Slot[],
  server: string | null,
  epoch: number
): NewVault {
  return wasm.createVault(keys, identity, slots, server ?? undefined, epoch);
}

/**
 * The keys from slot `id`, after the header's seal checked and its epoch is not below `seen`,
 * the highest epoch the application stored for the account (`Rollback`). Pass `null` only when
 * the device has never read this account's vault. Store `header.epoch` after. A password slot
 * made with an earlier password throws `StalePassword`.
 */
export function open(header: Header, id: string, secret: Secret, seen: number | null): Keys {
  return wasm.open(header, id, toSecret(secret), seen ?? undefined);
}

/**
 * Throws `Seal` unless the header is sealed with `keys`, and `Rollback` when its epoch is below
 * `seen`, the highest epoch the application stored for the account. Store `header.epoch` after.
 */
export function check(keys: Keys, header: Header, seen: number): void {
  wasm.check(keys, header, seen);
}

/** A sealed change of the slots, and the header the server will store (`seen` as for `open`). */
export function change(
  keys: Keys,
  header: Header,
  edit: Edit,
  seen: number | null
): { change: Change; header: Header } {
  return wasm.change(keys, header, edit, seen ?? undefined);
}

/** The account's sharing state that a new data key carries over: `openSharing` and its revision. */
export type SharingState = { identity: Identity; trust: Trust; revision: number };

/**
 * Replaces `current`'s vault with `next` and `slots` made with `next` (`seen` as for `open`), and
 * the header the server will store (one epoch above `header`). The sharing key moves to `next` in
 * the same request. Pass `server` (`GET /auth/vault/server`) while the account has a server slot,
 * and only then: the new key goes to the server too. Applications with groups use
 * `rsauth-vault` from their own WebAssembly module.
 */
export function rotate(
  next: Keys,
  current: Keys,
  header: Header,
  slots: Slot[],
  seen: number | null,
  state: SharingState,
  server: string | null
): { rotation: Rotation; header: Header } {
  return wasm.rotate(next, current, header, slots, seen ?? undefined, state, server ?? undefined);
}

/**
 * The switch to "Only my devices can open it" (ADR-029). `slots` (made with `next`, at least one
 * the person can unlock without the server) replace the server slot; the data key and the sharing
 * key are both new, since the server had the old ones. Send `rotation`, then keep `identity` and
 * `trust` and encrypt the account's records again under `next`. Say that the setting protects what
 * is written from now on. Applications with groups use `rsauth-vault` from their own WebAssembly
 * module.
 */
export function onlyMyDevices(
  next: Keys,
  current: Keys,
  header: Header,
  slots: Slot[],
  seen: number | null,
  state: SharingState
): { rotation: Rotation; header: Header; identity: Identity; trust: Trust } {
  return wasm.onlyMyDevices(next, current, header, slots, seen ?? undefined, state);
}

/** The data key sealed to the server's public key `server`, for `account`. */
export function deposit(keys: Keys, server: string, account: string): string {
  return wasm.deposit(keys, server, account);
}

/**
 * The `PUT /auth/vault/server` body for a `stale` server slot: the server lost its copy, for
 * example with its secret. Throws unless `keys` sealed `header` with a server slot in it. Nothing
 * else changes, so other devices notice nothing.
 */
export function repair(
  keys: Keys,
  header: Header,
  server: string,
  account: string
): { proof: string; serverKey: string } {
  return wasm.repair(keys, header, server, account);
}

/**
 * Where to keep the device's `Memory` of an account: the server's address and the username as the
 * person typed it, never anything the server answers.
 */
export function memoryPlace(server: string, username: string): string {
  return wasm.memoryPlace(server, username);
}

/**
 * A key pair for one `POST /auth/vault/open`: send `publicKey()` as `deviceKey`, then `open` the
 * answer. `free()` it after.
 */
export class DeviceKey {
  readonly #inner: InstanceType<typeof wasm.DeviceKey>;

  constructor() {
    this.#inner = new wasm.DeviceKey();
  }

  publicKey(): string {
    return this.#inner.publicKey();
  }

  /**
   * The keys in the server's answer, checked against `header`. Throws `OnlyMyDevices` when
   * `memory` says that this device saw the account closed to the server: a server never gets the
   * account back on its own word.
   */
  open(memory: Memory, header: Header, account: string, sealed: string): Keys {
    return this.#inner.open(memory, header, account, sealed);
  }

  free(): void {
    this.#inner.free();
  }
}

/** Encrypts `message` under the data key, bound to the application's `label` and `fields`. */
export function encrypt(keys: Keys, label: string, fields: string[], message: Uint8Array): Sealed {
  return wasm.encrypt(keys, label, fields, message);
}

/**
 * Decrypts what `encrypt` made with the same label and fields. Throws `Damaged`, or
 * `UnknownAlgorithm` for an algorithm id this version does not know.
 */
export function decrypt(keys: Keys, label: string, fields: string[], sealed: Sealed): Uint8Array {
  return wasm.decrypt(keys, label, fields, sealed);
}

/**
 * What the account's vault means to this device. Ask on every read of the vault, before sending a
 * record. `held` is the key it keeps (`null` while locked), `memory` what it remembers, `header`
 * the vault (`null` for `VAULT_MISSING`), and `retired` the `items` of `GET /auth/vault/retired`,
 * needed only when `held` is not the header's key.
 *
 * While the server can open the account, nothing here asks the person anything. Once the device
 * saw the account closed to the server, a server that offers its own slot again, a missing vault,
 * an older header, or a header the held key did not seal throws (`Rollback`, `Unproven`, `Seal`,
 * `MissingSlot`); send nothing then. `StartedOver`: the person started over, say so and stop.
 */
export function standing(
  held: Keys | null,
  memory: Memory,
  header: Header | null,
  retired: RetiredKey[] = []
): Standing {
  return wasm.standing(held ?? undefined, memory, header, retired) as Standing;
}

/**
 * The key that `keys` replaced, for records not encrypted again since. After several rotations,
 * repeat it with each key it returns. Throws `OtherKey` when `keys` did not replace that one.
 */
export function openRetired(keys: Keys, retired: RetiredKey): Keys {
  return wasm.openRetired(keys, retired);
}

/**
 * Encrypts a record as JSON, padded to hide its size. `label` names the application's format
 * (`my-app/record/v1`); the envelope opens only with the same label, `kind`, and `id`.
 */
export function sealValue(
  keys: Keys,
  label: string,
  kind: string,
  id: string,
  value: unknown
): Envelope {
  const json: string | undefined = JSON.stringify(value);
  if (json === undefined) {
    throw failure("Invalid", "The record has no JSON form.");
  }
  return wasm.sealJson(keys, label, kind, id, json);
}

/**
 * The value of an envelope: check its shape before use. Throws `OtherKey` for a record under
 * another key (open it with a retired one) and `Damaged` for anything that does not open.
 */
export function openValue(
  keys: Keys,
  label: string,
  kind: string,
  id: string,
  envelope: Envelope
): unknown {
  return JSON.parse(wasm.openJson(keys, label, kind, id, envelope));
}

/** Plaintext bytes of a file chunk; the last one may be shorter. */
export const FILE_CHUNK_BYTES = 64 * 1024;
/** Bytes of a sealed full chunk. */
export const SEALED_CHUNK_BYTES = FILE_CHUNK_BYTES + 16;
/** Bytes in front of a sealed file's first chunk. */
export const FILE_HEADER_BYTES = 36;

/** The size of a file of `size` bytes once sealed. */
export function sealedSize(size: number): number {
  return size + FILE_HEADER_BYTES + Math.max(1, Math.ceil(size / FILE_CHUNK_BYTES)) * 16;
}

/**
 * Encrypts file `id` in chunks of 64 KiB, without holding it in memory. `label` names the
 * application's format (`my-app/file/v1`).
 */
export function sealFile(
  keys: Keys,
  label: string,
  id: string,
  file: Blob
): ReadableStream<Uint8Array> {
  const sealer = new wasm.FileSealer(keys, label, id);
  let start = -1;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (start < 0) {
        start = 0;
        controller.enqueue(sealer.header());
        return;
      }
      const end = Math.min(start + FILE_CHUNK_BYTES, file.size);
      const chunk = new Uint8Array(await file.slice(start, end).arrayBuffer());
      const last = end === file.size;
      controller.enqueue(sealer.seal(chunk, last));
      start = end;
      if (last) {
        sealer.free();
        controller.close();
      }
    },
    cancel() {
      sealer.free();
    },
  });
}

/** Reads the bytes from `start` up to `end` of a sealed file: a slice of a Blob, a range request. */
export type FileSource = (start: number, end: number) => Promise<Uint8Array>;

/**
 * Opens the bytes from `start` up to `end` of file `id`, by default all of it, reading only the
 * chunks that hold them. `size` is the size of the sealed file. Throws `Damaged` for a file that
 * was changed; one that was cut off or extended fails at its last chunk, so only reading to the
 * end proves the whole file.
 */
export async function openFile(
  keys: Keys,
  label: string,
  id: string,
  source: FileSource,
  size: number,
  start = 0,
  end = Number.MAX_SAFE_INTEGER
): Promise<Uint8Array> {
  const opener = new wasm.FileOpener(keys, label, id, await source(0, FILE_HEADER_BYTES), size);
  try {
    const stop = Math.min(end, opener.size());
    const opened = new Uint8Array(Math.max(0, stop - start));
    const first = Math.floor(start / FILE_CHUNK_BYTES);
    // An empty file still has one chunk, which proves that it is empty.
    const last = Math.max(first, Math.ceil(stop / FILE_CHUNK_BYTES) - 1);
    for (let index = first; index <= last && index < opener.chunks(); index += 1) {
      const from = FILE_HEADER_BYTES + index * SEALED_CHUNK_BYTES;
      const sealed = await source(from, Math.min(from + SEALED_CHUNK_BYTES, size));
      const chunk = opener.open(index, sealed);
      const offset = index * FILE_CHUNK_BYTES;
      const part = chunk.subarray(Math.max(0, start - offset), Math.max(0, stop - offset));
      opened.set(part, Math.max(0, offset - start));
    }
    return opened;
  } finally {
    opener.free();
  }
}

/** The private half of an account's sharing key, as `account.seed` (ADR-024). A secret. */
export type Identity = string;

/** An account's public sharing key: `GET /auth/sharing/people/{id}` (`data`). */
export type PublicKey = { scheme: string; encryption: string; signing: string };

/**
 * What an account knows about others: accepted keys, the last header of each group, and its own
 * earlier sharing keys. A secret. It goes to the server only through `saveSharing`: save it
 * whenever a function here returns a new one.
 */
export type Trust = {
  readonly people: Record<string, { fingerprint: string; signing: string; verified: boolean }>;
  readonly groups: Record<string, { epoch: number; digest: string }>;
  readonly earlier: string[];
  readonly position: number;
};

/** `new`: ask the person to accept the key. `changed`: warn that it is not the accepted one. */
export type Familiarity = "new" | "accepted" | "verified" | "changed";

/** The `PUT /auth/sharing` body. Holds the proof of key possession: keep it out of logs. */
export type SaveSharing = {
  revision: number;
  proof: string;
  kid: string;
  publicKey: PublicKey;
  sealed: string;
  trust: string;
};

/** `GET /auth/sharing` (`data`). */
export type Sharing = {
  revision: number;
  /** The data key that seals it: the vault's current one. */
  kid: string;
  publicKey: PublicKey;
  sealed: string;
  trust: string;
};

/** Somebody a group should have as a member. */
export type Seat = { account: string; key: PublicKey; manager: boolean };

/** The content of a group header. */
export type GroupHeader = {
  scheme: string;
  group: string;
  epoch: number;
  kid: string;
  check: string;
  previous?: string;
  parent?: { group: string; kid: string };
  signer: string;
  members: {
    account: string;
    fingerprint: string;
    signing: string;
    manager: boolean;
    inherited: boolean;
  }[];
};

/**
 * The body of `POST /auth/sharing/groups` and `PUT /auth/sharing/groups/{id}`. Holds the proof of
 * key possession: keep it out of logs.
 */
export type GroupChange = {
  header: string;
  signature: string;
  proof: string;
  grants: { account: string; sealed: string }[];
  wrap?: string;
};

/** The part of a group response that `openGroup` reads. */
export type GroupState = {
  headers: { header: string; signature: string }[];
  grant?: string;
  past: { kid: string; nextKid: string; wrap: string }[];
  members: { account: string; accepted: boolean; open: boolean; signing: string }[];
};

/** An opened group. A secret: `keys` seals and opens what the group shares. */
export type Group = {
  /** Use it with `sealValue`, `openValue`, `sealFile`, `openFile`, `encrypt`, and `decrypt`. */
  readonly keys: Keys;
  readonly header: GroupHeader;
  readonly digest: string;
  readonly past: GroupState["past"];
  /** Who is in the group now. */
  readonly members: string[];
};

/** The account an `Untrusted` or `KeyChanged` error is about, `undefined` for other errors. */
export function errorAccount(error: unknown): string | undefined {
  const account = error instanceof Error ? (error as { account?: unknown }).account : undefined;
  return typeof account === "string" ? account : undefined;
}

/** What an account that just turned on sharing knows: nobody. */
export function newTrust(): Trust {
  return { people: {}, groups: {}, earlier: [], position: 0 };
}

/** A new sharing key for `account`, the id from `GET /auth/me`. Save it with `saveSharing`. */
export function generateIdentity(account: string): Identity {
  return wasm.generateIdentity(account);
}

/** What other accounts get. */
export function publicKey(identity: Identity): PublicKey {
  return wasm.publicKey(identity);
}

/**
 * Six groups of five digits that name `key` of `account`. Show each person their own code
 * (`publicKey`) and the other's, and let them compare over a call or in person.
 */
export function keyCode(account: string, key: PublicKey): string {
  return wasm.keyCode(account, key);
}

/**
 * The body of `PUT /auth/sharing`. `revision` is the stored one; the first sharing key comes with
 * the vault (`createVault`), at revision 0. On `409 SHARING_CONFLICT`, read `GET /auth/sharing`
 * again and repeat the change on it.
 */
export function saveSharing(
  identity: Identity,
  keys: Keys,
  trust: Trust,
  revision: number
): SaveSharing {
  return wasm.saveSharing(identity, keys, trust, revision);
}

/**
 * The sharing key and trust of `account`, who can be opened as `access` says (the header's). With
 * `only_my_devices`, `seen` is the highest revision this device stored, 0 for none: an older answer
 * throws `Rollback`. Throws `OtherKey` when `sharing.kid` is not the id of `keys`. Pass the vault's
 * current keys only: whoever holds a replaced key can seal a state under it, so never open one with
 * a retired key.
 */
export function openSharing(
  sharing: Sharing,
  keys: Keys,
  account: string,
  seen: number,
  access: Access
): { identity: Identity; trust: Trust } {
  return wasm.openSharing(sharing, keys, account, seen, access);
}

/**
 * The people whose key nobody compared. Show them to a person whose account only their devices
 * open; while the server can open it, everyone is in the list and nothing asks.
 */
export function uncompared(trust: Trust): string[] {
  return wasm.uncompared(trust);
}

/** What the account knows about `key`, which the server says is `account`'s. */
export function familiarity(trust: Trust, account: string, key: PublicKey): Familiarity {
  return wasm.familiarity(trust, account, key) as Familiarity;
}

/**
 * Accepts `key` as `account`'s, in place of an earlier one: only when the person said so.
 * `verified` says that they compared the code.
 */
export function acceptKey(trust: Trust, account: string, key: PublicKey, verified: boolean): Trust {
  return wasm.acceptKey(trust, account, key, verified);
}

/** The members of a group whose key is not the accepted one. Tell the person. */
export function changedMembers(trust: Trust, header: GroupHeader): string[] {
  return wasm.changedMembers(trust, header);
}

/** Forgets a group the account left or that was deleted. */
export function forgetGroup(trust: Trust, group: string): Trust {
  return wasm.forgetGroup(trust, group);
}

/**
 * A new sharing key, for after a device was stolen. Groups the account knows under the old one
 * still open, so open every group first (`openGroup`): one that the old key signed and `trust` does
 * not know is refused afterwards. Save both, then change every group the account manages
 * (`changeGroup` with the new key in its seat).
 */
export function replaceIdentity(
  trust: Trust,
  identity: Identity
): { identity: Identity; trust: Trust } {
  return wasm.replaceIdentity(trust, identity);
}

/**
 * A new group with the id `id` (a new UUID) and `seats`, the caller among them as a manager.
 * `keys` are the account's own, whose proof the server asks for, and `access` who can open the
 * account. Once the server took `change`, keep `group` and save `trust`. While the server can open
 * the account, the server's keys are taken as they are. Otherwise throws `Untrusted` or
 * `KeyChanged` for a member whose key the person has to accept first (`errorAccount`).
 */
export function createGroup(
  identity: Identity,
  keys: Keys,
  trust: Trust,
  access: Access,
  id: string,
  seats: Seat[]
): { group: Group; change: GroupChange; trust: Trust } {
  return wasm.createGroup(identity, keys, trust, access, id, seats);
}

/**
 * Opens a group after checking that managers signed every header. Ask the server for the headers
 * from `trust.groups[id]?.epoch` on, and save `trust` after. Throws `Untrusted` or `KeyChanged`
 * when the person has to accept the manager who signed (`errorAccount`); `Seal`, `Rollback`, or
 * `Unproven` when the server changed, turned back, or withheld something: write nothing then.
 */
export function openGroup(
  identity: Identity,
  trust: Trust,
  id: string,
  state: GroupState,
  access: Access
): { group: Group; trust: Trust } {
  return wasm.openGroup(identity, trust, id, state, access);
}

/**
 * Makes `seats` the members of a group the caller manages. The group gets a new key when somebody
 * is gone, when a member's key changed, or with `renew`. Errors as for `createGroup`. On
 * `409 SHARING_CONFLICT`, open the group again and repeat the change on it.
 */
export function changeGroup(
  group: Group,
  identity: Identity,
  keys: Keys,
  trust: Trust,
  access: Access,
  seats: Seat[],
  renew = false
): { group: Group; change: GroupChange; trust: Trust } {
  return wasm.changeGroup(group, identity, keys, trust, access, seats, renew);
}

/**
 * Whether the group needs a new key before anything more goes into it: a member left, or the
 * caller's sharing key `identity` replaced one the server had.
 */
export function needsRenewal(group: Group, identity: Identity): boolean {
  return wasm.needsRenewal(group, identity);
}

/**
 * The group's key with the id `kid`, for a record that an earlier key sealed. Throws `OtherKey`
 * when the group never had it.
 */
export function groupKeys(group: Group, kid: string): Keys {
  return wasm.groupKeys(group, kid);
}

/**
 * The members who left or whose account is gone since the last header. While there are any, a
 * manager's device calls `changeGroup` without them, which replaces the key they know.
 */
export function departedMembers(group: Group): string[] {
  return wasm.departedMembers(group);
}

/**
 * Encrypts `message` so that only `account`, whose key `key` is, can open it, also on a server
 * that receives data for a person. It does not say who sent it.
 */
export function sealFor(
  key: PublicKey,
  account: string,
  label: string,
  fields: string[],
  message: Uint8Array
): Sealed {
  return wasm.sealFor(key, account, label, fields, message);
}

/** Opens what `sealFor` made for this account with the same label and fields. */
export function openFor(
  identity: Identity,
  label: string,
  fields: string[],
  sealed: Sealed
): Uint8Array {
  return wasm.openFor(identity, label, fields, sealed);
}
