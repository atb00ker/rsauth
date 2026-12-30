# ADR-020: Display Names Sealed at Rest

## Status

Accepted. The format and the key derivation are replaced by [ADR-028](./028-server-side-encryption.md), which also adds key replacement; the reasons for sealing display names stand.

## Context

`auth.users.display_name` holds a person's real name more often than not: provider sign-in fills it from the ID token's `name` claim, invitations and self-signup from what an administrator or the person typed. A database dump, a stolen backup, or a read-only SQL injection would show who every account belongs to. The findings of #76 ([name-encryption.md](../product/name-encryption.md)) checked whether names can be encrypted end to end and concluded they should not be: usernames are looked up before anyone has proved anything, administrators need to read names (user list, approval mail of a self-signup), and provider sign-in hands the server the name in plain text anyway. What remains worth doing is keeping the stored copy unreadable without a key the database never sees (#82).

Usernames stay in plain text: the server finds the account by username at every password sign-in and keeps lockout state for usernames without an account. Email addresses stay in plain text too: recovery and approval mail need them, and lookups by address need an index.

## Decision

**Postgres storage seals every display name with XChaCha20-Poly1305 under a key derived from `AUTH_ENCRYPTION_KEY`**, the pattern of the authenticator secrets ([ADR-008](./008-two-factor-authentication.md), [ADR-018](./018-crypto-baseline.md)):

- **Root key.** A new setting, `AUTH_ENCRYPTION_KEY`: 32 random bytes as base64url, the same on every instance, kept in the secret store. It is the server key for everything RSAuth encrypts at rest, so a later encrypted field needs no new setting (#100). It is not derived from another key: none is always configured (`AUTH_MFA_KEY` exists only with two-factor authentication, the OPAQUE setup only with password sign-in). The facade refuses to build on Postgres storage without it (`BuildError::MissingEncryptionKey`). Custom storage may seal names with the same type (`rsauth::ports::Names`) or not; that is its call.
- **One key per purpose.** Nothing uses the root key directly. Each use derives its own key with `HMAC-SHA256(root, "rsauth.encryption.<purpose>")`; display names use `rsauth.encryption.names`. HMAC under a uniformly random key is a pseudorandom function, so the derived keys are independent: a ciphertext of one purpose never opens under another, and a later field adds a label, not a secret. Password authentication (the OPAQUE setup), two-factor secrets (`AUTH_MFA_KEY`), and client vault keys stay separate and are never derived from it.
- **Format.** The column is `bytea`: a version byte (`1`), the 8-byte key id (`HMAC-SHA256(names key, "rsauth.names.key-id")`), then the nonce and ciphertext. The associated data is the header and `rsauth/users/display-name/v1:<account id>`, so a name copied onto another account, or a changed header, does not open. An unknown version or key id is refused, never guessed.
- **Where it happens.** The repositories seal on every write and open on every read, so services, routes, and responses see the name as before. The cipher is the two-factor port (`MfaCrypto`), which the facade's `crypto` feature supplies.
- **No rotation, no plain-text names.** The baseline creates the column as `bytea`, so a database never holds a name in plain text and nothing seals names at startup. There is one key; a name sealed under another is refused (`rsauth.users.name-key-unknown`). Key rotation is left for later: the key id in the header lets a second key be added without a new format.
- **What operators keep.** Reading names, and restoring a backup, needs the database and the `AUTH_ENCRYPTION_KEY` that was set when the names were written; the derivation labels are fixed in the code. Back the key up apart from the database (a backup that holds both protects nothing), keep it as long as any backup written under it, and set the same key before restoring.
- **Sorting and search.** No query reads the name: the administrator's user list already sorts by lowercase username, and nothing searches by name. A later feature that needs either must sort or search in the application after opening, or by another column.

## Consequences

### Positive

- A dump, a backup, or a read-only SQL injection shows no display names.
- Every feature keeps working: provider sign-in, the user list, the approval mail, WebAuthn `user.displayName`.
- The format names its version and key, so a later algorithm or key is a new version, not a guess.

### Negative

- A new required setting for every application on Postgres storage, and losing it loses every value encrypted under it, today every name. Accounts still work, and a name that does not open shows as the username ([ADR-028](./028-server-side-encryption.md#a-lost-key)).
- It does not protect against an attacker who holds the running server or its key: the server opens names to serve them. End-to-end encryption would not fully fix that either, since provider sign-in hands the server the name.
- Usernames and email addresses still identify people in a dump when applications use real names or addresses as usernames; applications that care can ask people for a handle.
- The key cannot be rotated yet; a leaked key means sealing every name again by hand.

### Neutral

- In-memory fakes keep names in plain text; they never persist anything.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| End-to-end encryption with the vault's data key | Optional per person, hides names from administrators, and the server sees provider names anyway ([findings](../product/name-encryption.md)) |
| Derive the key from `AUTH_MFA_KEY` | That key exists only with two-factor authentication, and one key for two purposes rotates both together |
| A setting per encrypted field (`AUTH_NAME_KEY`) | Every new field would add a secret operators must generate, distribute, and back up; per-purpose derivation keeps the keys apart with one secret |
| HKDF instead of HMAC for the derivation | The root key is already 32 uniformly random bytes, so HKDF's extract step adds nothing, and single-block HKDF-Expand is this same HMAC with a counter byte; the two-factor port already provides HMAC-SHA256 |
| Optional key, plain names without it | An insecure default that nobody notices; pre-1.0 a new required setting costs one line |
| Seal in the services instead of the repositories | Several ports create and return accounts (OPAQUE, email, identities, sessions); the repositories are the one place every read and write passes |
| A blind index for usernames too | A second key for little gain while the username is a handle people choose |

## References

- [Name encryption findings](../product/name-encryption.md)
- [ADR-008: Two-Factor Authentication](./008-two-factor-authentication.md)
- [ADR-018: Cryptography Baseline](./018-crypto-baseline.md)
