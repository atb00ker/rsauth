# ADR-023: Shared Record Encryption and Key Lifecycle

## Status

Accepted. Amends [ADR-007](./007-e2ee-vault.md), which left the format of records and the end of a key to applications. Amended by [ADR-024](./024-sharing-between-encrypted-accounts.md): encrypted accounts share through groups with a key of their own.

## Context

The vault ([ADR-007](./007-e2ee-vault.md)) keeps an account's data key. Everything after it was the application's job: the format of an encrypted record, files, what the server refuses, what a device does when the key changes, and where it keeps the key. Every application needs the same answers, and a mistake in any of them leaks data or loses it.

Two problems could not be solved outside the vault:

- **A replaced key was gone.** A device that stopped halfway through encrypting its records again left records that nothing could open.
- **A missing vault proved nothing.** A device that holds a key could not tell an account whose owner turned encryption off from a server that hides the vault to receive plaintext.

## Decision

### Encryption belongs to the account

An account is encrypted or it is not. Its owner turns encryption on in the application, and it is off by default. While it is on, every record that holds content is encrypted, on every device. An application may refuse to open an encrypted account in a client that cannot serve it, for example in a browser when the data is too large or a feature needs the operating system.

### Records

- An encrypted record is the envelope `{ kid, sealed }`. Nothing else may stand beside them: an unknown field is refused, so plaintext cannot slip in.
- `sealed` is the record format of [ADR-018](./018-crypto-baseline.md): the algorithm id, a random nonce, and XChaCha20-Poly1305 under the data key. The application's label, the key id, the record's kind, and its id are authenticated, so the server cannot serve one record as another.
- The plaintext is JSON, padded with spaces to a multiple of 256 bytes.
- What the server needs stays outside: the record's kind, id, owner, version, and times. Applications list these fields for their users.

### Files

- A file is `RSF1`, a random 32-byte salt, and chunks of 64 KiB, each with its own tag. The file's key is HKDF-SHA256 of the data key with that salt, and the application's label, the key id, and the file's id are authenticated with every chunk.
- The nonce of a chunk is its index and whether it is the last one. Chunks cannot be moved, repeated, or cut off, and a client can read from the middle of a file without the rest.
- Reading a part proves that part. Only the last chunk proves that the file is complete.

### The end of a key

- A client that replaces the key or turns encryption off leaves a **retired key** record: the old key id, the epoch of its last header, the key id that replaced it (if any), and a MAC over them made with the old key.
- After a rotation the record also holds the old key wrapped under the new one. Records that are still under the old key open through it, over any number of rotations, so an interrupted rotation loses nothing. Rotation protects what is written from then on: someone who already had the old key keeps what it opens.
- The server stores the record in the transaction that changes the vault, lists the records at `GET /auth/vault/retired`, and refuses a key id that the account used before.
- A device that holds a key accepts its end only with that MAC. Without it the device stops and says so.
- A signed end cannot be taken back. The server gets it with the request and keeps it also when it refuses the request (`SharingActive`, `VaultInUse`, `VaultConflict`), and the epoch does not tell a refused end from an accepted one: it is the vault's own until the vault changes, and a device stores a higher one only after a new vault. So the MAC proves that a key holder once asked for the end, not that it happened. A client signs an end only because the person asked, after `GET /auth/vault/disable` said that the server would accept it, and a device believes an end without asking only while it is turning encryption off itself.

### What a device does

On every read of the vault, a client asks one function (`standing`) what to do with the account's records, from the key it holds, the highest epoch it stored, the vault, the retired keys, and whether the person is turning encryption off on this device right now:

| Answer | Meaning |
| --- | --- |
| Off | Records are plaintext |
| Ended | There is a signed end of the key. Send nothing. Ask the person, and forget the key and the epoch only when they confirm it |
| Locked | Send nothing. Ask the person to unlock |
| Unlocked | Send envelopes under the current key only |
| An error | The server went back in time, changed the vault, or cannot prove that the key ended. Send nothing |

A device that finds a record under a retired key, or plaintext in an encrypted account, encrypts it under the current key and sends it back. This also repairs a record that another device sent in the moment the key changed.

Turning encryption off runs in the other direction: the client first writes every record back in plaintext, through a route that is only for this, then asks the server whether it would accept the end (`GET /auth/vault/disable`, which signs nothing), and disables the vault last. It asks before the first step too, to learn about sharing groups; `VAULT_IN_USE` may then only mean the encrypted records themselves. The slots are deleted only when no record needs them, so an interruption loses nothing.

A device that is locked cannot check a proof. When encryption was turned off elsewhere in the meantime, it asks the person to confirm this and then forgets its key and epoch.

### What a server does

For every record a client sends, the application's server compares its key id with the account's vault (`admit`): an encrypted account takes only envelopes under its current key, any other account only plaintext. The refusals have stable codes, after which the client reads the vault again.

Work that needs plaintext (search, totals, rules, imports, scheduled jobs, an assistant, integrations) runs on the owner's devices for an encrypted account, or is off. The server never receives the key for it.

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
- **Browsers** keep the key in memory. Storing it is the person's choice for each device.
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
- After encryption is turned off, each other device that holds the key asks the person once.
- A device that was away while the key was replaced and encryption then turned off cannot check the second step, and has to ask the person.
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
