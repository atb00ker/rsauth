# Data on the Server

What RSAuth stores in the `auth` schema, field by field, and who can read it. This page follows the migrations and the code as of December 2026. An application documents its own tables itself and links here for accounts.

| Term | Meaning |
| --- | --- |
| Readable | Anybody with the database, a backup or the running server can read it |
| Sealed by the server | Encrypted in the database with a key that the server has. It protects a copied database, not against whoever runs the server |
| Hashed | The server can compare a value but cannot read it back |
| End to end | Encrypted on the person's device. The server never has the key |

## Why Accounts Are Not Encrypted End to End

The server decides who may sign in, and it has to do that before anybody has unlocked anything. It looks a person up by username or email address, counts failed attempts, ends sessions, sends recovery mail and lets administrators manage people. None of that works with a key that only the person has. RSAuth therefore keeps account data to what those jobs need, and stores secrets hashed or sealed.

The [vault](adr/007-e2ee-vault.md) is the part that is end to end. It holds the keys for the data of the application.

## Accounts and Sign-In

| Table | Fields | Protection | Why |
| --- | --- | --- | --- |
| `users` | `username`, `email`, `email_verified_at` | Readable | Looked up before sign-in, and used for recovery and approval mail |
| `users` | `display_name` | Sealed by the server with `AUTH_ENCRYPTION_KEY` | Identity providers supply it and administrators read it, so it cannot be end to end ([ADR-020](adr/020-sealed-display-names.md)) |
| `users` | `role`, created, changed, disabled, pending and access-ended times | Readable | Authorization |
| `users` | Failed sign-ins, lockouts and their times | Readable | Brute-force protection |
| `login_failures` | Usernames that were tried and have no account, with their lockout | Readable | An unknown name must behave like a known one |
| `identities` | Provider, tenant and subject | Readable | Finds the account of a provider's sign-in |
| `sessions` | Token | Hashed (SHA-256) | |
| `sessions` | IP address, user agent, methods, assurance, times, `via_device` | Readable | People recognize and end their own sessions. `via_device` marks a session that a device got through browser approval |
| `devices` | Token of a device that signed in with the password, identifier of the password record | Token hashed, identifier readable | A known device is not locked out by strangers. Kept until the account is deleted or 20 devices used later push it out |
| `device_requests` | Device code and user code | Hashed | [Browser approval for a device](integration.md#browser-approval-for-a-device). Lasts 5 minutes; expired rows go when the next request starts, and a successful exchange or a cancel removes the row at once |
| `device_requests` | Client id, verification address, approving session, decision, polling times | Readable, short-lived | |
| `access_tokens` | Token | Hashed | |
| `access_tokens` | Name, scopes, times | Readable | People recognize and end their own tokens |
| `opaque_credentials` | OPAQUE record, identifier, server key, suite | The password never reaches the server | With the database and `AUTH_OPAQUE_KEY` together, somebody can still guess weak passwords |
| `opaque_states` | Username, IP address and state of a sign-in under way | Readable, short-lived | Two steps of one exchange |
| `opaque_enrollments` | Token | Hashed | |
| `email_challenges` | Email address, purpose, attempts, id of a known device | Readable, short-lived | Sends and checks a code, and counts requests |
| `email_challenges` | Code, token and request handle | Hashed | |
| `replays` | OpenID Connect token, captcha answer | Hashed, short-lived | Refuses a second use |
| `signup_requests` | Email address, the person's note, method | Readable until somebody decides, then deleted | An administrator reads it to decide |

## Second Factors

| Table | Fields | Protection | Why |
| --- | --- | --- | --- |
| `totp_factors` | Secret | Sealed by the server with `AUTH_MFA_KEY` | The server has to calculate the same code |
| `recovery_codes` | Code | Hashed with a key (HMAC) | |
| `passkeys` | Public key, credential id, counter, model of the authenticator, transports, flags | Readable | Public by design. The private key stays in the authenticator |
| `passkeys` | `label` | Readable | People tell their keys apart before unlocking |
| `mfa_challenges`, `mfa_failures`, `webauthn_challenges`, `passkey_challenges` | State of a check under way | Readable, short-lived | |

## Vault and Sharing

The server stores these for data that the application encrypts end to end. It cannot open any of it, except the accounts whose person lets it (end-to-end encryption off, [ADR-029](adr/029-server-vault-slot.md)): for those it keeps a copy of the key, sealed under `AUTH_ENCRYPTION_KEY`.

| Table | End to end | Readable |
| --- | --- | --- |
| `vaults` | The key itself, which is only there wrapped in the slots | Key id, version of the vault, scheme, and the value that checks the proof of a change |
| `vault_slots` | The wrapped key | Kind of the slot (passphrase, recovery key, security key, password, server), its `label`, key derivation settings and salts, credential id and site of a security key, last use |
| `vault_server_keys` | | The server's copy of the key of an account it can open, sealed at rest (not end to end) |
| `vault_transfers` | The key that an open device sealed to a waiting device | Public keys of the waiting device, key id, server address, the two sessions, attempts. A request lasts 5 minutes and there is one per account. An expired row goes when the account starts the next one or with the session of the waiting device |
| `vault_retired_keys` | Earlier keys, wrapped under the next one | Key ids and versions, and when a person started over |
| `sharing_keys` | Private sharing key, and the list of accepted people | Public keys, their fingerprint and revision |
| `sharing_groups`, `sharing_headers` | Private own slots and shared parent slots hold sealed group keys | Group IDs, private owners, parent and child relationships, change positions, and the signed shared membership |
| `sharing_members`, `sharing_past_keys` | The group's key, wrapped for each member | Who is in or invited to the group, who accepted, who sent an open invitation, who manages it, and since when |
| `sharing_departures` | | Who left which group, and when |
| `sharing_clock`, `sharing_gone` | | Database history, the current sharing position, and whose access ended at each position |

Application rows reveal which records belong to a collection even when the collection is private. The server can connect that collection ID to group placement and membership. Records and files that an application seals with the [record format](adr/023-shared-record-encryption.md) show the id of their key and their size. Records are padded in steps of 256 bytes. Files are not padded, so their size is exact within the known overhead.

## What Encryption Does Not Hide

- That an account has a vault, whether the server can open it, which ways to unlock it has, how they are labeled and when each was last used.
- Which records belong to each collection, which collections are nested, who shares them, and when those relationships changed.
- Which key sealed a record, and so when a key was replaced.
- Sign-in times, IP addresses and devices.

## Limits

- **A password slot can be guessed.** Whoever has the database and `AUTH_OPAQUE_KEY` can try passwords without the server noticing. A recovery key, a long passphrase or a security key does not have this weakness.
- **First contact is trust on first use.** A server can hand out a wrong sharing key until two people compare their codes.
- **Deletion and withholding** cannot be prevented by encryption. Devices notice some of it ([ADR-023](adr/023-shared-record-encryption.md), [ADR-024](adr/024-sharing-between-encrypted-accounts.md)).
- **`AUTH_ENCRYPTION_KEY` protects copies, not the running server.** Whoever has it and the database reads display names and what applications sealed with it. Losing it makes them unreadable. It can be replaced ([ADR-028](adr/028-server-side-encryption.md)).
- **Backups** hold everything above as it was on that day, until they are deleted.

## Logs

RSAuth never logs passwords, tokens or hashes, with one exception: while no active administrator exists and `AUTH_SETUP_TOKEN` is unset, the start logs the setup token it generates. It logs events with ids under `rsauth.*` keys. What a request log holds is up to the application.
