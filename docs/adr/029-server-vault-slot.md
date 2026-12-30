# ADR-029: Every Account Encrypted, and a Server Slot for Accounts the Server Can Open

## Status

Accepted ([#195](https://github.com/atb00ker/rsauth/issues/195)). Amends [ADR-007](./007-e2ee-vault.md) (no switch, the first vault without a recent sign-in, no disable), [ADR-023](./023-shared-record-encryption.md) (the end of a key is starting over) and [ADR-024](./024-sharing-between-encrypted-accounts.md) (the sharing key comes with the vault, and checks follow who can open the account). Amended by [ADR-031](./031-own-keys-and-slots.md), which gives private groups their own keys and introduces nested groups and atomic sharing changes.

The server slot, device memory, and access setting still apply. [ADR-031](./031-own-keys-and-slots.md) makes account rotation carry every private group slot and makes closing the account record shared headers from the completed key ring before it replaces the sharing key.

## Context

End-to-end encryption was a switch: `AUTH_VAULT` on the server, and per person a vault they had to make, a passphrase or recovery key they had to keep, codes they had to compare, and warnings they had to understand. Most people never turn such a thing on, and every application had two engines for its records, one readable and one encrypted. Lost keys meant lost data, also for people who never chose that risk.

The owner's requirement is that encryption is invisible and optional: every account is encrypted in one format, nobody is asked anything to get it, and each person decides whether the server can open their account. The setting is one switch, "Enable End-to-End Encryption", off by default.

The server must be able to open an account for its own jobs (search, exports, reminders, an assistant), for a new device that has no key, and after a password reset, while the account is open to it. Once a person closes it, a server that lies must get nothing new, and a device that saw the account closed must not be talked back into trusting the server.

## Decision

### One Format for Every Account

Every account gets a vault and a sharing key at its first sign-in, for every sign-in method, without a question. Creating the first vault needs a sign-in, not a recent one: nothing exists yet that a stolen session could take, sessions may be old, and a Microsoft token may not say when its person signed in. Starting over, every later vault, and a new key for an account that the server can open need a recent sign-in ([ADR-007](./007-e2ee-vault.md#consequences)). `AUTH_VAULT` and turning encryption off are gone; the vault routes and the sharing routes are always there. `admit` refuses a readable record always, since no account stores plaintext.

The application chooses the setting for new accounts. The default is a vault whose only slot is the server's.

### The Server Slot

Who can open an account is a fact of the sealed header, never a field the server sends: an account is open to the server exactly while its header has a slot of kind `server`.

- **What is sealed.** A server slot has an id, the kind, and the scheme; no wrap and no label. The seal covers those like any other slot (ADR-007). The copy of the key lives beside the header, outside the seal, in `auth.vault_server_keys`. So replacing the server's secret changes the copy and nothing that any device checks.
- **How the key travels.** Never in the clear in a request or an answer, so a TLS proxy and its logs do not see it. A device seals the data key to the server's X-Wing public key (`GET /auth/vault/server`), derived from `AUTH_ENCRYPTION_KEY`, bound to the direction, the receiving key, the account, and the key id. The server opens it, checks it against the vault's verifier, and stores it under the encryption-at-rest module of [ADR-028](./028-server-side-encryption.md), bound to the account. A new device makes a key pair for one request; the server seals the key to it the same way, and the device checks the key against the header.
- **Changes.** Adding or removing a server slot needs the proof of the data key, as every change does (ADR-007). A server slot may be the only slot. A slot comes with its copy in the same request (`serverKey`), and a rotation of an open account brings the new key's copy.
- **Jobs.** `VaultService::open_for(user, reason, job)` opens an account for one job and logs why (`rsauth.vault.opened-for-job`), with a fixed text and nothing of the content. The key is overwritten when it is dropped. A disabled or pending account is refused. Without a server slot it fails (`VaultClosed`), which a job treats as an account to leave out. Jobs that share use `open_for_job`, which issues a borrowed account capability only for an active, approved account and its current server-readable vault. See [group sharing](./024-sharing-between-encrypted-accounts.md#what-the-server-does).
- **A new device.** `POST /auth/vault/open` hands the key to a full sign-in only: no personal access token, no pending account, and nobody who still owes a second factor. Command-line clients and plugins use the same call.
- **Losing the secret.** An account whose copy no longer opens shows a `stale` server slot. Any unlocked device can give the server its copy again (`PUT /auth/vault/server`) with the proof, without changing the header, so no device notices.

### What a Device Remembers

A device keeps, for each server address and username as the person typed them (for a sign-in without a typed name, the method for its first account and a local name for each further one), the last header it checked and who could open the account then (`Memory`). It holds no secret and outlives a sign-out. `standing` reads it before anything is written:

- While the memory says that the server can open the account, or is empty, the device follows the server. Nothing asks, warns, or compares.
- Once the device saw the account closed, every check of ADR-007, 023, and 024 applies: an older header is a rollback, a missing vault or a key that no holder of the remembered one put in its place is unproven, and a server slot is accepted only in a header that a key the device holds sealed. `DeviceKey::open` refuses a key that the server offers for such an account (`EndToEnd`).

### Turning On End-to-End Encryption

The switch is one rotation (`enableEndToEnd`): a new data key and a new sharing key, since the server had both, and slots that the person can unlock without the server, in place of the server slot. The server refuses a closing rotation that keeps the old sharing key. It deletes its copy in the same transaction. Then the device renews every group the account manages, and encrypts the account's records again under the new key; until that is done, the setting says so. The application says that the setting protects what is written from then on.

### Starting With End-to-End Encryption

`AUTH_END_TO_END_BY_DEFAULT=true` starts new accounts with it: the server refuses a first vault with a server slot, so it never holds the first key, and no friend later sees a changed sharing key because of the switch. It applies once, at the first vault. Nothing turns an account's end-to-end encryption off because the server says so, also not after starting over. The facade refuses the setting until the application declares that its clients show the recovery key at sign-up. A dishonest server can still tell a new client that the setting is off; the device reads the state from the vault itself.

### Switching Back

A change that adds a server slot with its copy, proven with the data key. Nothing is encrypted again.

### Starting Over

A person who lost every way to unlock confirms the key id they saw, after a recent sign-in (and a step-up while two-factor authentication covers them). `POST /auth/vault/start-over` deletes the vault, the sharing key, their place in every group, and the groups nobody else is in. Records in tables that reference the vault go with it (`ON DELETE CASCADE`), and `VaultService::started_over` lists the accounts for content kept elsewhere, such as files. The retired key stays without a successor, so the next vault starts above its epoch, and every device that holds the old key stops and says why (`StartedOver`).

### Sharing

While the account is open to the server, keys of other people and their changes are accepted without a question, since the server could open the content anyway. Once it is closed, the person sees which keys nobody compared and a notice for every change ([ADR-024](./024-sharing-between-encrypted-accounts.md)). Turning on end-to-end encryption gives the account a new sharing key, so the people it shares with get such a notice. Applications learn which group members the server can open, from the stored slots (`members[].open` in the group response), and show it only to members whose own account is closed. It is not signed: a server that lies can hide it.

## Consequences

### Positive

- Nobody sees a passphrase, recovery key, or code unless they enable end-to-end encryption.
- One record format and one engine per application.
- A password reset keeps the data while the server can open the account, and says plainly when it cannot (`contentNeedsKey`).
- Replacing the server's secret keeps every account open, and no device reports a changed vault.

### Negative

- **Trust on first use.** A new device cannot tell a genuine first vault from one the server made up.
- **From then on.** The switch protects what is written after it. The server had the old data key and sharing key: it keeps what it read, can forge records under the old key until they are encrypted again, and can extend a group with the old sharing key until the group is renewed. A device that did not see the switch keeps writing under the old key until it reads the new header.
- **Groups.** A shared group is closed to the server only while every member's account is, and nobody can prove that: the server's list of members it can open is unsigned.
- **Guessable slots.** A passphrase slot can be guessed with a copy of the database; a password slot with the database and `AUTH_OPAQUE_KEY`.
- **Losing the server's secret** loses the accounts that only the server slot opens, unless an unlocked device gives the server its copy again. Operators back up `AUTH_ENCRYPTION_KEY` apart from the database.
- **An active attacker on the connection** who can replace the server's public key gets the key a device sends. TLS is what prevents that.
- A refused switch back already gave the server the key; rotate again to take it back.
- Copies of the server's keys stay in old backups.

### Neutral

- Databases are recreated (before 1.0.0): the baseline migration changes.
- `AUTH_ENCRYPTION_KEY` is required by every server, since every account can have a server slot.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Keep the switch, readable accounts by default | Two engines per application, and encryption only for the few who turn it on |
| End-to-end encryption always on | Every person keeps a recovery secret or loses data; the owner wants encryption invisible |
| The server slot's copy inside the seal | Replacing the server's secret would break every seal, and every device would report a changed vault |
| The setting as a server field | A server that lies could say the account is open; the sealed header cannot lie to a key holder |
| A signed statement of who can open an account | A server that can open an account can sign for it, so it proves nothing for the accounts that matter |
| The key in the clear over TLS | A TLS-terminating proxy and its logs would read every key |

## References

- [ADR-007](./007-e2ee-vault.md), [ADR-023](./023-shared-record-encryption.md), [ADR-024](./024-sharing-between-encrypted-accounts.md), [ADR-028](./028-server-side-encryption.md)
- [Integration guide](../integration.md)
