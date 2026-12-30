// The WebAuthn side of security key vault slots (ADR-012): the options for
// `navigator.credentials`, and what comes back from it.

import { failure } from "#failure";
import * as wasm from "#pkg/rsauth_vault_wasm.js";
import type { Slot } from "#vault";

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
export function toJson(source: CredentialSource): CredentialJson {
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
export function prfCreationOptions(
  setup: KeySetup,
  prfSalt: Uint8Array,
  slots: Slot[] | null = null
): CreationOptionsJson {
  return wasm.prfCreationOptions(setup, prfSalt, slots);
}

/**
 * Request options that unlock with any security key slot of `slots` usable at `rpId`: each
 * credential is allowed and evaluated on its own slot's salt. Throws `MissingSlot` when none is.
 */
export function prfRequestOptions(rpId: string, slots: Slot[]): RequestOptionsJson {
  return wasm.prfRequestOptions(rpId, slots);
}

/**
 * Request options that evaluate PRF on `prfSalt` with a credential that has no slot yet: after a
 * creation that returned no PRF result, and for the fresh unlock before a new slot is saved.
 */
export function prfEvaluationOptions(
  rpId: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array
): RequestOptionsJson {
  return wasm.prfEvaluationOptions(rpId, credentialId, prfSalt);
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
 * `output`, evaluate it with `prfEvaluationOptions` before making the slot.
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
