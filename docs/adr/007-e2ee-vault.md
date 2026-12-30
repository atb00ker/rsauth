# ADR-007: End-to-End Encryption Key Vault

## Status

Accepted. Amended by [ADR-023](./023-shared-record-encryption.md): records and files have one shared format, and a replaced key leaves a retired key record. Amended by [ADR-029](./029-server-vault-slot.md): every account has a vault, made at the first sign-in without a question; a `server` slot lets the server open it; the switch and disable are gone, and a person who lost every way to unlock starts over.

## Context

Applications on RSAuth want optional end-to-end encryption (E2EE): their clients encrypt records before upload, and the server stores ciphertext it cannot read (issues #8 and #9). Each application building its own key management means each one gets the hard parts (key wrapping, recovery, rollback, two devices racing) separately and slightly wrong. The shape follows GoAuth's E2EE design (a client-made data key, one key-encryption key per slot, opaque wraps on the server), adapted to RSAuth:

- **The server sees sign-in passwords.** A password the client sends to the server cannot protect data the server must not read, and SSO accounts have no password at all. A slot unlocked by the sign-in password needs OPAQUE: [ADR-016](./016-vault-password-slots.md) adds it as the `password` kind, keyed by OPAQUE's export key, which the server never sees.
- **Functions first.** Every operation is a service call; the routes only translate HTTP. Since [ADR-029](./029-server-vault-slot.md), the vault is always on.
- **Generic.** RSAuth knows nothing about the application's records. It stores keys; the application stores its encrypted records in its own tables and asks RSAuth whether encryption is on and which key is current.
- **Hostile server.** The vault must stay safe against a reader of the database, and must let a client that holds the key detect a server that changes or drops its slots, and, with its own memory of the epoch, one that rolls them back.
- **A stolen session token** must not be enough to turn encryption off or remove a user's way back in.

## Decision

### Key Hierarchy

- The **data key (DEK)** is 32 random bytes made on a client, with a **key id** (`kid`, 16 random bytes). The application encrypts its records with the DEK.
- A **slot** holds the DEK wrapped (encrypted) under a **key-encryption key (KEK)** derived from that slot's secret. Any one slot unlocks the vault; a user may hold many at once (a passphrase, two security keys, a recovery key). Adding or removing a slot never touches the data.
- The server stores the vault **header** (`kid`, `epoch`, `verifier`, `seal`) and its slots. It never sees a DEK, a KEK, or a slot secret.

| `kind` | Secret | KEK | Per user |
| --- | --- | --- | --- |
| `passphrase` | Encryption passphrase, Unicode NFC, at least 12 characters | Argon2id with the slot's stored parameters, then HKDF-SHA256 | 0 or 1 |
| `recovery_key` | 32 random bytes shown once | HKDF-SHA256 | 0 to 10 |
| `security_key` | WebAuthn PRF output (FIDO2 `hmac-secret`, 32 bytes) of a hardware key or passkey, evaluated on the slot's `prf_salt`; the ceremonies, the slot's relying party id, and platform support are in [ADR-012](./012-vault-security-keys.md) | HKDF-SHA256 salted with `prf_salt` | 0 to 10, one per credential |
| `password` | OPAQUE export key (64 bytes) of the account's current password registration, which the client gets at registration, sign-in, and change; only while password sign-in is enabled ([ADR-016](./016-vault-password-slots.md)) | HKDF-SHA256 salted with the slot's `salt` | 0 or 1, never the only slot |
| `server` | None: no wrap and no label. The server keeps its copy of the DEK beside the header, outside the seal ([ADR-029](./029-server-vault-slot.md)) | None | 0 or 1, may be the only slot |

A vault has at least one slot and at most 24; the last slot cannot be removed, and a set of slots that are all `password` slots is refused, since a password reset makes that slot stale for good ([ADR-016](./016-vault-password-slots.md)).

### Formats (Scheme `rsauth/v1`)

Binary values travel as base64url without padding. Associated data and MAC input are **framed**: a label naming the purpose and version, then each field, each part as a 4-byte big-endian length and its bytes. An optional field is empty when absent and `0x01` followed by its bytes when present.

- **KEK:** `HKDF-SHA256(ikm, salt, info)` with `info` `rsauth/vault/kek/<kind>/v1`; `ikm` is the 32-byte Argon2id output, the recovery key, the PRF output, or the OPAQUE export key; `salt` is `prf_salt` for security keys, the slot's `salt` (16 to 64 bytes, 32 from the client) for password slots, and empty otherwise. Argon2id defaults: m = 64 MiB, t = 10, p = 1 (about one second in a laptop browser); clients and the server refuse m outside 19456 to 131072 KiB (19 to 128 MiB), t outside 1 to 16, p outside 1 to 4, and salts other than 16 to 64 bytes, so a server cannot make a client hang. Both also refuse any passphrase slot below OWASP's weakest Argon2id settings: t = 1 needs m of at least 47104 KiB (46 MiB), otherwise t is at least 2.
- **Wrap:** XChaCha20-Poly1305 of the DEK under the KEK with a random 24-byte nonce, written `nonce.ciphertext`. Associated data: `rsauth/vault/wrap/v1`, the vault scheme (`rsauth/v1`), `kid`, slot `id`, `kind`, `scheme`, and the KEK inputs (`alg`, `m`, `t`, `p`, `salt` for a passphrase; `credential_id`, `prf_salt` for a security key; `salt` for a password slot). A wrap moved to another vault scheme, slot, kind, key, or parameter set fails to open.
- **Seal:** `HMAC-SHA256(seal_key, frame("rsauth/vault/seal/v1", parts))` with `seal_key = HKDF-SHA256(DEK, salt empty, info "rsauth/vault/seal/v1")`. `frame(label, parts)` writes the label and then every part, each as a 4-byte big-endian length and its bytes. The parts are, in order:
  1. `kid`, the 16 raw bytes.
  2. `epoch` as an unsigned 64-bit big-endian integer (8 bytes; at least 1).
  3. `verifier`, the raw 32 bytes (decoded from base64url).
  4. The slot count as an unsigned 32-bit big-endian integer (4 bytes).
  5. One part per slot, sorted by `id` (byte order of the lowercase UUID text), each `frame("rsauth/vault/slot/v1", [id, kind, scheme, label, optional(kdf), optional(prf_salt), optional(credential_id), wrap])`, followed by the optional parts of its kind, each framed under its own label so one can never pass for another: `frame("rsauth/vault/slot/rp_id/v1", [rp_id])` (the UTF-8 text) on a security key slot ([ADR-012](./012-vault-security-keys.md)), and `frame("rsauth/vault/slot/salt/v1", [salt])` (the raw bytes) on a password slot ([ADR-016](./016-vault-password-slots.md)). Other kinds add nothing.

  Inside a slot part, `id`, `kind`, `scheme`, `label`, and `wrap` are the UTF-8 text as stored (`wrap` is the `nonce.ciphertext` text, not decoded). `kdf` is present only for a passphrase slot and is itself `frame("rsauth/vault/kdf/v1", [alg, m, t, p, salt])`, with `alg` as text, `m`, `t`, and `p` as 4-byte big-endian integers, and `salt` as raw bytes. `prf_salt` and `credential_id` are raw bytes (decoded from base64url) and present only for a security key slot. `optional(x)` is empty when `x` is absent and `0x01` followed by the bytes of `x` when present, so an absent field and an empty one differ. `last_used_at` and timestamps are not sealed.

  A client that holds the DEK checks every header it reads (`Keys::check`): each slot must carry exactly the optional fields of its kind (`kdf` on a passphrase slot; `prfSalt`, `credentialId`, and `rpId` on a security key slot; `salt` on a password slot; none on a recovery key slot), as the server stores them, and the seal must match. So a server that changes, adds, drops, swaps, relabels, or downgrades slots, or serves another key, is noticed. The seal alone cannot show that a header is old: see Rollback below.
- **Proof of possession:** `proof = HKDF(DEK, salt kid, info frame("rsauth/vault/proof/v1", [vault scheme]))` (32 bytes) and `verifier = SHA-256(proof)`. The client sends the verifier when it creates the vault and the proof with every later change; the server hashes the proof and compares in constant time. The proof shows the caller holds the DEK without revealing it.
- **Header scheme:** every header names its scheme (`scheme`, stored in `auth.vaults.scheme`, [ADR-018](./018-crypto-baseline.md)): `rsauth/v1` is the key id, the verifier, and the seal above. Clients send it on create and rotate; the server accepts only `rsauth/v1` (a `CHECK` on the column, and `Validation` on `scheme`), and the client library refuses a header of any other scheme before it opens a slot (`UnknownVaultScheme`). The scheme is not a seal part: it is bound into every slot wrap and into the proof, so under another scheme no wrap opens and the proof no longer matches the stored verifier. A later scheme comes beside this one, and a vault moves to it by rotation.
- **Record encryption** (`Keys::encrypt`, `Keys::seal_record`): XChaCha20-Poly1305 under the DEK with a random 24-byte nonce, the associated data framed from the algorithm id, the application's label, and its fields. The output is one value: an algorithm id byte (`1` for this AEAD), the nonce, and the ciphertext with its tag. `decrypt` and `open_record` refuse any other id (`UnknownAlgorithm`) and treat a value too short for a nonce and a tag as `Damaged`, so a later algorithm can come beside this one and records move one at a time.

Every slot names its scheme too, and both the server and the client library accept only `rsauth/v1`. The field stays in the slot so that a later format can be told apart.

Clients fail closed on a slot kind they do not know (`SlotKind` is `#[non_exhaustive]`): a header that holds one fails to parse, so they do not guess and they refuse it. The server does the same in the other direction: when the core holds a slot kind the contract cannot name yet, the route answers an internal error (`rsauth.vault.kind-unknown`) rather than label it as another kind, which would break every client's seal check.

### Rules

- **Create** (`POST /auth/vault`, `VaultService::create`): the client sends `scheme`, `kid`, `verifier`, `seal`, at least one slot, `epoch`, the start epoch the seal covers, the first sharing key ([ADR-024](./024-sharing-between-encrypted-accounts.md)), and with a server slot the server's copy ([ADR-029](./029-server-vault-slot.md)). The start epoch must be above the epoch of the account's last vault (`VAULT_CONFLICT` otherwise); `GET /auth/vault/next` (`VaultService::next`) names it, and clients take the higher of it and one above the epoch they remember, so epochs rise for the life of the account and a client keeps its rollback check across a new vault instead of starting over at a new key id. The first vault of an account needs only a sign-in, so that every method gets one without a question; a later one, after starting over, needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED` otherwise). `VAULT_EXISTS` when the user already has one.
- **Change** (`PATCH /auth/vault`, `VaultService::change`): adds, replaces (rewraps or relabels), and removes slots in one atomic step, with the vault's current `epoch`, the `proof`, and the `seal` of the result. Removing a slot does not revoke a copy of its wrap that someone already holds: with the old secret, that copy still opens the same DEK. Only rotation, which makes a new DEK, revokes it.
- **Labels** must be sent already trimmed: the server refuses a label with leading or trailing whitespace (and one over 64 characters or with control characters) instead of trimming it, because the seal covers the label and the client could not reproduce a changed one.
- **Rotate** (`POST /auth/vault/rotate`): a new `scheme`, `kid`, `verifier`, and full slot set under a new DEK, with the old proof. The old key stays reachable through its retired key record ([ADR-023](./023-shared-record-encryption.md)) while the application re-encrypts its records under the new one.
- **Start over** (`POST /auth/vault/start-over`): for a person who lost every way to unlock; see [ADR-029](./029-server-vault-slot.md). Encryption cannot be turned off.
- **Stale password slots.** Every slot answer carries `stale`, which the server computes on read and does not seal: `true` for a password slot whose wrap was made under an earlier registration of the account's password (a change without the rewrap, a reset, a new OPAQUE setup), for an account without a password, or while password sign-in is off; `false` for every other kind. The client's unwrap is the proof (`VaultError::StalePassword`); see [ADR-016](./016-vault-password-slots.md).
- **Used** (`POST /auth/vault/slots/{id}/used`): sets a slot's `last_used_at`, so the settings page can show stale keys. No proof: it changes nothing a client relies on.
- **Epoch.** Every write that changes the header carries the epoch it read; the server stores `epoch + 1` only when the stored epoch still matches, otherwise `VAULT_CONFLICT` (409) and the client reads the vault again. Two devices cannot replace each other's slots.
- **Rollback.** The server cannot be trusted with epochs: it can serve an old header whose seal is genuine. A client therefore remembers the last header it checked for the account and reads the vault with `Keys::current(header, seen)`, which does everything `Keys::check` does and fails with `VaultError::Rollback` when `header.epoch` is lower than `seen`. The client stores what it checked (`Memory`, [ADR-029](./029-server-vault-slot.md)). A client that has no memory (a new device, a wiped store) cannot detect a rollback. While the server can open the account the check protects nothing, so nothing asks the person about it.
- **Proof.** Every write after creation needs a valid proof (`PROOF_INVALID`, 403). While only the person's devices open the account, a stolen session token can read the opaque header, but cannot remove slots, add a slot of its own, or rotate. While the server can open the account ([ADR-029](./029-server-vault-slot.md)), every full sign-in gets the key and so the proof. A session can then change the other slots, but not remove the server slot, which stays the person's way in, and a rotation also needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED`). Proofs are 256-bit values, so they are not rate limited.
- **Plaintext secrets** never travel: request bodies refuse unknown fields, so a body with a `passphrase` or `recoveryKey` field fails validation.
- **Status** (`VaultService::status`): `{ kid, epoch }` or none. Application servers use it to refuse plaintext always and envelopes of any other `kid`.
- Account deletion cascades to the vault. Administrators can neither read nor reset a vault: a password reset restores sign-in, and the data only while the server can open the account; it leaves a password slot stale.

### Offline Holders

The client side also works with no server in between: a holder that keeps the vault itself (a local file with the header and its sealed records) uses the same library. `Keys::create` gives the first header (`NewVault::header`), and `Changes::finish` and `Keys::rotate` return the next header beside their request, so the holder never applies the epoch rule by hand. The `verifier` and the `proof` go unused, since nobody else checks a write. The holder still remembers the highest epoch it has seen and passes it as `seen`, so a restored older copy of the file fails with `VaultError::Rollback`.

### Always On

Every server has the vault, its routes, and its storage ([ADR-029](./029-server-vault-slot.md)). `AUTH_VAULT` is gone.

### Web Clients

The npm package `@rsauth/vault` is `rsauth-vault` compiled to WebAssembly (crate `rsauth-vault-wasm`), so browsers run the same code and test vectors as native clients instead of a second implementation. With the release build, the default Argon2id passphrase slot (64 MiB, 10 passes, one lane) takes about half a second in Node on a 2.1 GHz server core; phones and older laptops take longer.

## Consequences

- **Trust on first use.** A client that has never held the DEK cannot tell a genuine vault from one the server made up, or tell "no vault" from the truth. Applications should show each account's encryption state, and a client that knows a key must refuse a header that changes the key, or a missing vault, without a valid seal.
- **Starting over needs a new sign-in from everybody**, within `AUTH_RECENT_SIGNIN_MINUTES`, and so do every vault created after it and a rotation while the server can open the account. A session's sign-in or step-up counts. A Microsoft sign-in counts by the `auth_time` claim of the access token, which the app registration has to add; without it those callers can create only the first vault, cannot rotate its key, and cannot turn on end-to-end encryption.
- **The proof is a long-lived bearer value.** Anyone who records it (the server itself, a TLS-terminating proxy) can make changes until the next rotation, though still not read data. Rotation replaces it.
- **Rollback of records, deletion, and metadata** stay outside the vault's protection; they belong to the application's format.
- **Data loss is final** for an account that only its devices open. Losing every slot secret makes the data unreadable for everyone; clients should urge at least two slots of different kinds.

## Alternatives Considered

- **The sign-in password itself as a slot key.** Rejected: a password sent to the server is one the server sees, and SSO accounts have none. [ADR-016](./016-vault-password-slots.md) keys the `password` slot with OPAQUE's export key instead; SSO accounts still have none.
- **Server-assigned slot ids.** Rejected: the client could not seal the header before sending it.
- **Separate routes per slot operation** (`POST`, `PUT`, `DELETE /auth/vault/slots/{id}`). Rejected for one atomic `PATCH`: a migration or a passphrase change often replaces one slot and adds another, which must happen together under one seal, and `DELETE` bodies are dropped by some proxies.
- **A server-side copy when an application migrates its own key storage into the vault.** Rejected for a client-side one: the server cannot compute the verifier or the seal, so the first session to write after the copy could claim them.
