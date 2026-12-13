# ADR-020: Display Names Sealed at Rest

## Status

Accepted

## Context

`auth.users.display_name` holds a person's real name more often than not: provider sign-in fills it from the ID token's `name` claim, invitations and self-signup from what an administrator or the person typed. A database dump, a stolen backup, or a read-only SQL injection would show who every account belongs to. The findings of #76 ([name-encryption.md](../product/name-encryption.md)) checked whether names can be encrypted end to end and concluded they should not be: usernames are looked up before anyone has proved anything, administrators need to read names (user list, approval mail of a self-signup), and provider sign-in hands the server the name in plain text anyway. What remains worth doing is keeping the stored copy unreadable without a key the database never sees (#82).

Usernames stay in plain text: the server finds the account by username at every password sign-in and keeps lockout state for usernames without an account. Email addresses stay in plain text too: recovery and approval mail need them, and lookups by address need an index.

## Decision

**Postgres storage seals every display name with XChaCha20-Poly1305 under `AUTH_NAME_KEY`**, the pattern of the authenticator secrets ([ADR-008](./008-two-factor-authentication.md), [ADR-018](./018-crypto-baseline.md)):

- **Key.** A new setting, `AUTH_NAME_KEY`: 32 random bytes as base64url, the same on every instance, kept in the secret store. It is not derived from another key: none is always configured (`AUTH_MFA_KEY` exists only with two-factor authentication, the OPAQUE setup only with password sign-in), and a key of its own rotates on its own. The facade refuses to build on Postgres storage without it (`BuildError::MissingNameKey`). Custom storage may seal names with the same type (`rsauth::ports::Names`) or not; that is its call.
- **Format.** The column is `bytea`: a version byte (`1`), the 8-byte key id (`HMAC-SHA256(key, "rsauth.names.key-id")`), then the nonce and ciphertext. The associated data is the header and `rsauth/users/display-name/v1:<account id>`, so a name copied onto another account, or a changed header, does not open. An unknown version or key id is refused, never guessed.
- **Where it happens.** The repositories seal on every write and open on every read, so services, routes, and responses see the name as before. The cipher is the two-factor port (`MfaCrypto`), which the facade's `crypto` feature supplies.
- **Rotation.** `AUTH_NAME_KEY_PREVIOUS` still opens names sealed under the key before. At every start on Postgres storage, `build()` seals again every name that is not under the current key (`rsauth::seal_names`, in batches, each write only while the name is still what was read), so after one restart of every instance the previous key can go.
- **Existing databases.** SQL cannot seal (the key is not in the database), so the migration keeps each name stored before it as version `0`: plain UTF-8 behind a zero byte. The same startup pass seals those; reads refuse version `0`, so no service ever handles an unsealed name. Version `0` is written only by that migration and goes away with the history when it is squashed into one baseline.
- **Sorting and search.** No query reads the name: the administrator's user list already sorts by lowercase username, and nothing searches by name. A later feature that needs either must sort or search in the application after opening, or by another column.

## Consequences

### Positive

- A dump, a backup, or a read-only SQL injection shows no display names.
- Every feature keeps working: provider sign-in, the user list, the approval mail, WebAuthn `user.displayName`.
- The format names its version and key, so a later algorithm or key is a new version, not a guess.

### Negative

- A new required setting for every application on Postgres storage, and losing it loses every name (accounts still work; names fail to open, and requests that read the account answer `500` until the key is back).
- It does not protect against an attacker who holds the running server or its key: the server opens names to serve them. End-to-end encryption would not fully fix that either, since provider sign-in hands the server the name.
- Usernames and email addresses still identify people in a dump when applications use real names or addresses as usernames; applications that care can ask people for a handle.
- Each start scans the users table for names not under the current key (a comparison of the first 9 bytes, no index); cheap at the sizes this library serves.
- The down migration cannot open sealed names: it keeps names still in version `0` and puts the username in place of the others.

### Neutral

- In-memory fakes keep names in plain text; they never persist anything.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| End-to-end encryption with the vault's data key | Optional per person, hides names from administrators, and the server sees provider names anyway ([findings](../product/name-encryption.md)) |
| Derive the key from `AUTH_MFA_KEY` | That key exists only with two-factor authentication, and one key for two purposes rotates both together |
| Optional key, plain names without it | An insecure default that nobody notices; pre-1.0 a new required setting costs one line |
| Seal in the services instead of the repositories | Several ports create and return accounts (OPAQUE, email, identities, sessions); the repositories are the one place every read and write passes |
| A blind index for usernames too | A second key for little gain while the username is a handle people choose |

## References

- [Name encryption findings](../product/name-encryption.md)
- [ADR-008: Two-Factor Authentication](./008-two-factor-authentication.md)
- [ADR-018: Cryptography Baseline](./018-crypto-baseline.md)
