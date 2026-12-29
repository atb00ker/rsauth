# ADR-023: Shared Record Encryption and Key Lifecycle

## Status

Accepted. Amends [ADR-007](./007-e2ee-vault.md), which left the format of records and the end of a key to applications. Amended by [ADR-024](./024-sharing-between-encrypted-accounts.md): encrypted accounts share through groups with a key of their own. Amended by [ADR-029](./029-server-vault-slot.md): every account is encrypted, encryption cannot be turned off, and a key ends only when the person starts over. Amended by [ADR-031](./031-own-keys-and-slots.md), which gives private groups their own keys and introduces nested groups and atomic sharing changes.

The record and file formats, key retirement, and separate file keys still apply. [ADR-031](./031-own-keys-and-slots.md) assigns a group key to every shareable collection at creation, including private collections, and adds a device record mark for rejecting new arrivals under older group keys.

## Context

The vault ([ADR-007](./007-e2ee-vault.md)) keeps an account's data key. Everything after it was the application's job: the format of an encrypted record, files, what the server refuses, what a device does when the key changes, and where it keeps the key. Every application needs the same answers, and a mistake in any of them leaks data or loses it.

Two problems could not be solved outside the vault:

- **A replaced key was gone.** A device that stopped halfway through encrypting its records again left records that nothing could open.
- **A missing vault proved nothing.** A device that holds a key could not tell an account whose owner turned encryption off from a server that hides the vault to receive plaintext.

## Decision

### Encryption belongs to the account

Every account is encrypted ([ADR-029](./029-server-vault-slot.md); this ADR first made it a choice of the owner, off by default). Every record that holds content is encrypted, on every device. An application may refuse to open an encrypted account in a client that cannot serve it, for example in a browser when the data is too large or a feature needs the operating system.

### Records

- An encrypted record is the envelope `{ kid, sealed }`. Nothing else may stand beside them: an unknown field is refused, so plaintext cannot slip in.
- `sealed` is the record format of [ADR-018](./018-crypto-baseline.md): the algorithm id, a random nonce, and XChaCha20-Poly1305 under the data key. The application's label, the key id, the record's kind, and its id are authenticated, so the server cannot serve one record as another.
- The plaintext is JSON, padded with spaces to a multiple of 256 bytes.
- What the server needs stays outside: the record's kind, id, owner, version, and times. Applications list these fields for their users.

### Files

- A file is `RSF1`, a random 32-byte salt, and chunks of 64 KiB, each with its own tag. The file's key is HKDF-SHA256 of the data key supplied to the file sealer with that salt, and the application's label, the key id, and the file's id are authenticated with every chunk.
- The nonce of a chunk is its index and whether it is the last one. Chunks cannot be moved, repeated, or cut off, and a client can read from the middle of a file without the rest.
- Reading a part proves that part. Only the last chunk proves that the file is complete.
- The application supplies a fresh random key for each new file and stores it only inside the sealed attachment record. A group move or key rotation re-seals that record and keeps the file bytes as they are.

### The End of a Key

- A client that replaces the key leaves a **retired key** record: the old key id, the epoch of its last header, the key id that replaced it, and a MAC over them made with the old key. A person who starts over ([ADR-029](./029-server-vault-slot.md)) leaves one without a successor and without a MAC: nobody can prove it, so it only makes devices stop.
- After a rotation the record also holds the old key wrapped under the new one. Records that are still under the old key open through it, over any number of rotations, so an interrupted rotation loses nothing. Rotation protects what is written from then on: someone who already had the old key keeps what it opens.
- The server stores the record in the transaction that changes the vault, lists the records at `GET /auth/vault/retired`, and refuses a key id that the account used before.
- A device that saw the account closed to the server accepts a new key only through that chain of MACs back to the key it remembers. Without it the device stops and says so. A device whose key ended in a start over stops and says that the person started over (`StartedOver`).

### What a Device Does

On every read of the vault, a client asks one function (`standing`) what to do with the account's records, from the key it holds, what it remembers of the account ([ADR-029](./029-server-vault-slot.md)), the vault, and the retired keys:

| Answer | Meaning |
| --- | --- |
| Create | No vault, and the device never saw one: make it, without a question |
| Ask server | The server can open the account: get the key with `POST /auth/vault/open` |
| Locked | Send nothing. Ask the person to unlock |
| Ready | Store the memory it returns, then send envelopes under the current key only |
| An error | The server went back in time, changed the vault, or cannot prove a new key, for an account the device saw closed; or the person started over. Send nothing |

A device that finds a record under a retired key encrypts it under the current key and sends it back. This also repairs a record that another device sent in the moment the key changed.

### What a Server Does

For every record a client sends, the application's server compares its key id with the account's vault (`admit`): it takes only envelopes under the current key, and never a readable record. The refusals have stable codes, after which the client reads the vault again.

Work that needs plaintext (search, totals, rules, imports, scheduled jobs, an assistant, integrations) runs on the server only while the account is open to it, through `VaultService::open_for` ([ADR-029](./029-server-vault-slot.md)); for an account that only its devices open, it runs on those devices, or is off.

### Search

Clients search on the device. They keep the encrypted records or an encrypted local database, and download only changes after the first time. Measured on a server-class CPU with small records of a few hundred bytes:

| Client | Records | Ready | Search |
| --- | --- | --- | --- |
| Browser, index in memory | 100,000 | 0.4 s, 1.4 s with the CPU slowed four times | under 50 ms |
| Browser, index in memory | 2,000,000 | 6 s at every start, 2 GB of memory | 0.1 to 0.3 s |
| Native, encrypted SQLite with a trigram index | 2,000,000 | 35 s once | 1 to 30 ms, 0.6 s at worst |

Phones and the first download were not measured. Searchable encryption on the server was rejected: it tells the server which records share a word and how often.

### Where a device keeps the key

- **Native applications** store the text of `Keys::export` in the platform's secret store: the Secret Service on Linux, the Android Keystore, the Keychain on Apple platforms, and the Credential Manager on Windows. The `keyring` crate covers them. The entry is named by the application, the server's address, and the account.
- Without a secret store (a headless machine, a locked keyring) the application keeps the key in memory only and asks to unlock at each start. It never falls back to a file without the person's explicit choice.
- The entry is excluded from backups and removed at sign-out. A local database is encrypted with a key of its own that is stored the same way, or holds only envelopes.
- **Browsers** keep the key until the sign-in ends, in IndexedDB under a WebCrypto key that cannot be exported ([ADR-030](./030-browser-stays-unlocked.md)).
- **Plugins and helper programs** on the device that need the key read the same entry or keep their own, never one that a server holds.

### Sharing

One data key belongs to one account. Records that several accounts share are encrypted under the key of a group instead ([ADR-024](./024-sharing-between-encrypted-accounts.md)).

## Consequences

### Positive

- Applications write no cryptography: records, files, key changes, and the server's check come from one library with one set of test vectors.
- Rotation can stop at any point and continue on any device.
- A server cannot replace the vault of a device that holds the key, or turn its account back to plaintext without the person asking for it on this device or confirming it.

### Negative

- Features that need plaintext on the server move to the device or are lost for encrypted accounts.
- Retired keys stay for the life of the account.

### Limits

- The server still sees how many records exist, their kinds, sizes in steps of 256 bytes, and when they change.
- It can withhold a record or serve an older version of it. Applications that need more keep versions inside the encrypted record.
- In a browser, the server delivers the code that handles the key. End-to-end encryption there protects against a stolen database, not against a server that turns hostile. Native applications do not have this limit.
- Losing every slot loses the data.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Each application defines its own records | The same decisions and mistakes in every application |
| Deleting the old key at rotation | An interrupted rotation loses records. The wrap reveals nothing to anyone without the new key |
| A signed "encryption is off" record kept by each application | Works only per application, and does not cover rotation |
| A key for each record, wrapped by the data key | Useful for sharing single records, at the cost of a second decryption and 72 bytes for each |
| Sealing a file as one value | A large file must fit in memory, and nothing can be read before all of it arrived |
| Running the server's jobs with a key it holds for a while | Then the server can read everything, which is what encryption is meant to prevent |

## References

- [ADR-007: End-to-End Encryption Key Vault](./007-e2ee-vault.md)
- [ADR-018: Cryptography Baseline and Post-Quantum Readiness](./018-crypto-baseline.md)
- [Encrypting Application Data](../integration.md#14-encrypting-application-data)
