# ADR-030: A Browser Stays Unlocked Until Sign-Out

## Status

Accepted ([#196](https://github.com/atb00ker/rsauth/issues/196)), updated for multiple accounts ([#201](https://github.com/atb00ker/rsauth/issues/201)). Amends [ADR-023](./023-shared-record-encryption.md#where-a-device-keeps-the-key).

## Context

Browsers kept the data key in memory only, so every reload asked for it again. For an account that only the person's devices open ([ADR-029](./029-server-vault-slot.md)), that was a passphrase or recovery key at every visit. An account that the server can open gets the key again, but not offline. Browsers have no secret store like the one of an operating system.

## Decision

A browser keeps the data key, for every account, until the sign-in ends. There is no option: a person on a shared computer signs out.

- **How it rests.** In IndexedDB, encrypted under a WebCrypto key that cannot be exported, bound to the server's address and the account. Each entry is indexed by the pair of the normalized server address and the account id from `GET /auth/me`.
- **When it goes.** At sign-out, when the server ends that account's session, at a start without that session, or when the key is replaced. Signing in to another account on the same server leaves this one unlocked.
- **Tabs.** A sign-in has an identity of its own. When it ends, only tabs watching that account on that server are told to drop its key from memory. A tab of a sign-in that ended cannot store the key again.

## Consequences

### Positive

- A person unlocks a browser once. A reload and a restart of the browser ask nothing.
- An account that the server can open opens offline.

### Negative

- A script that runs in the page can use the key, and can read it, while the person is signed in, as it can while the page is open today. It no longer has to wait until the person unlocks.
- Whoever copies the disk, or uses the browser profile, may get both keys. A deleted entry can stay on the disk until the browser compacts its storage.
- A session that ended while the browser was away, or offline, deletes nothing until the application hears of it.
- The application must keep the account id available for cleanup even after the session ends.

### Neutral

- The browser has no XChaCha20-Poly1305, and only a WebCrypto key can be kept without being exported, so this one use is AES-256-GCM, with a new key for every value it encrypts ([ADR-018](./018-crypto-baseline.md)).
- Without usable storage, the key stays in memory, as before.
- IndexedDB version 2 moves each version 1 entry from its server address to the pair of that address and its stored account id. The sealed value was already bound to both, so it stays unchanged.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Ask whether to stay unlocked | One more setting to understand; signing out says the same |
| Wrap the key under a WebAuthn PRF output at each start | A touch at every reload, and not every authenticator has PRF |
| `localStorage` or `sessionStorage` | The key would rest in clear |
| A shared worker that holds the key in memory | Ends with the last tab, so a closed browser asks again |

## References

- [ADR-023](./023-shared-record-encryption.md), [ADR-029](./029-server-vault-slot.md)
