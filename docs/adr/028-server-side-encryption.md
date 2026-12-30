# ADR-028: Encryption at Rest for What the Server Reads, With a Replaceable Key

## Status

Accepted ([#194](https://github.com/atb00ker/rsauth/issues/194)). Replaces the format and the "no rotation" part of [ADR-020](./020-sealed-display-names.md), whose reasons for sealing display names stand.

## Context

Some data a server has to read itself: tokens it hands to other services, secrets of connected accounts, content it sends in mail or notifications, and RSAuth's own display names. End-to-end encryption ([ADR-007](./007-e2ee-vault.md)) does not fit them. RSAuth sealed display names under `AUTH_ENCRYPTION_KEY` and offered nothing else, so applications wrote their own copies with different ciphers, formats, and settings. The key could not be replaced: after a leak every value stayed readable to whoever had it.

This protects a copied database or backup, and a database that several applications share. It does not protect against somebody who controls the running server.

## Decision

### One Module, One Format

The core offers a `Sealer` on the `MfaCrypto` port (XChaCha20-Poly1305 and HMAC-SHA256, the primitives of [ADR-018](./018-crypto-baseline.md)). An application makes one with a fixed name of its own (`rsauth::sealer(&encryption, "my-app")`); RSAuth's own display names use one without a name, which no application name can reach.

- **Keys.** Nothing uses `AUTH_ENCRYPTION_KEY` directly. Each value is encrypted under `HMAC-SHA256(server key, frame("rsauth/sealed/key/v1", application, purpose, account))`, so applications, purposes, and accounts never share a key. HMAC under a uniformly random key is a pseudorandom function, as ADR-020 argued for HKDF.
- **Place.** A value is bound to its place: the application, the purpose, the account (or none), the table, the column, and the row's primary key, all in the associated data. A value copied to another row, column, account, purpose, or application does not open. The parts are framed with their lengths, so no two places encode alike.
- **Format.** `version (1) || key id (8) || nonce (24) || ciphertext and tag`. The key id is the start of `HMAC-SHA256(server key, "rsauth/sealed/key-id/v1")`: it names the server key, so the first nine bytes tell which values still need the previous key. The header is part of the associated data. An unknown version or key id is refused, never guessed.
- **Lookup hashes.** For exact lookups, such as a code somebody types, `Sealer::hash` stores `version || key id || HMAC-SHA256` under a key per application and purpose, over the table, the column, and the value. Equal values in one column have equal hashes: whoever reads the database sees which rows share a value and how often, also across accounts. A hash is not bound to its row, so somebody who can write the database can copy one onto another row; the application checks that the row it finds is one the caller may reach. A hash cannot be made again without the value, so after a replacement the application looks up with both keys (`Sealer::hashes`) until the old hashes are replaced or expire.

### Replacing the Key

`AUTH_ENCRYPTION_KEY_PREVIOUS` holds the key before a replacement, as `AUTH_OPAQUE_SETUP_PREVIOUS` does for the OPAQUE setup ([ADR-017](./017-opaque-setup-rotation.md)). New values use the current key; values under either open. Startup refuses a previous key that does not parse, equals the current one, or is set without a current one.

`rsauth::reseal(&pool, &sealer, &columns)` encrypts the display names and the application's columns again under the current key. It takes plain tables only (no partitions, inherited children, or views, where a row's place is not unique), searches the table a range of blocks at a time, and opens, seals, and writes at most 100 rows per transaction, holding their row locks (`FOR NO KEY UPDATE SKIP LOCKED`). A row that somebody else is changing is left for the next run, so a write is never replaced by an older value. It reports how many values it resealed, how many opened under no configured key (each logged, left alone), and how many still need the previous key, lookup hashes included. The previous key can go when every application that uses the key reports nothing remaining, after every instance runs with the new key.

### What Operators Keep

The key is kept apart from the database and its backups: a backup that holds both protects nothing. Losing the key loses every value sealed under it, except a data key that a device still has and can send again. Keep a replaced key as long as a backup written under it.

### A Lost Key

Accounts keep working without the key, on purpose: a display name that does not open would otherwise fail every read of its account and stop every sign-in. The owner chose on 29 December 2026 to avoid that complete outage.

- A display name that does not open shows as the username and is logged (`rsauth.sealed.key-unknown`). A change of the name seals it under the current key.
- A server copy of a data key that does not open makes the server slot stale. `server_can_open` and `contentNeedsKey` test the copy, and an unlocked device gives the server a new one.
- What else was sealed with the key stays lost.

This covers `AUTH_ENCRYPTION_KEY` alone. Without `AUTH_OPAQUE_SETUP` every password fails, so that value needs a backup of its own.

## Consequences

### Positive

- Applications encrypt what their server reads with one tested module, and write no cryptography.
- A leaked key can be replaced while the application runs, and the database tells when the old key is no longer needed.
- A value moved to another place fails to open instead of being read as somebody else's.

### Negative

- A value's length stays visible, and lookup hashes show which rows share a value.
- Whoever controls the running server or has the key reads everything.
- A replacement needs a run of `reseal` per application, and lookup hashes need the value again or their expiry.

### Neutral

- Display names keep their column; their stored format changes, so databases are recreated (before 1.0.0).

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| A setting per application or field | Every field would add a secret to generate, distribute, and back up; derivation keeps the keys apart with one secret |
| Try every key instead of a key id | Costs a decryption per key and cannot tell which rows still need the old key |
| Reseal on read, like authenticator secrets | Values nobody reads would keep the old key forever, and reads would write |
| A server-wide key-encryption key with a data key per row (envelope) | One more stored key per row for no gain here: the derived keys already differ per account, and a replacement still reseals every row |
| Deterministic encryption for lookups | Leaks the same equality as a keyed hash and also lets the stored value be compared across columns |

## References

- [ADR-020: Display Names Sealed at Rest](./020-sealed-display-names.md)
- [ADR-018: Cryptography Baseline](./018-crypto-baseline.md)
- [ADR-017: Rotating the OPAQUE Server Setup](./017-opaque-setup-rotation.md)
