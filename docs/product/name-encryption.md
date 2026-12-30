# End-to-End Encryption of Names

Findings of #76: can the names in the RSAuth tables be encrypted end to end, so a leaked database does not show who the users are? Email addresses are out of scope: recovery and approval mail need them ([ADR-013](../adr/013-smtp-mailer.md), [ADR-014](../adr/014-self-signup.md)). Checked against the code on 2026-12-13.

## Where Names Live

| Column | What the Server Does With It |
| --- | --- |
| `auth.users.username` | Looks it up at every password sign-in (unique, case-insensitive index on `lower(username)`); keys the lockout state of unknown usernames in `auth.login_failures`; names the OPAQUE login state in `auth.opaque_states`; sorts the administrator's user list; labels the authenticator app entry (`issuer:username`); sends it as the WebAuthn `user.name` |
| `auth.users.display_name` | Fills it from the provider's `name` or `email` claim at Microsoft and OpenID Connect sign-in, from the address at email sign-in, and from the invitation or registration request; prints it in the administrator's approval mail of a self-signup; sends it as the WebAuthn `user.displayName`; returns it in user and admin responses |

No other table stores a person's name. Passkey and vault slot labels are text the person types (for example "Laptop"), and `auth.identities` holds the provider's issuer and subject, not names.

## Can They Be End-to-End Encrypted

End to end means only the person's own devices hold the key, as with the vault ([ADR-007](../adr/007-e2ee-vault.md)).

- **Username: no.** The server must find the account from the username before the person has proved anything, and keep lockout state for names with no account. A value only the client can decrypt cannot be looked up. A keyed hash (a blind index) would allow lookup, but the key then sits on the server, so that is server-side encryption, not end to end. The username is also the sign-in name people type, so it is the wrong place for a real name: applications that care can tell people to pick a handle.
- **Display name: only in the person's own view.** A client that holds the vault's data key could seal the name as a record and the server would store ciphertext. But:
  - Every account has a vault ([ADR-029](../adr/029-server-vault-slot.md)), and by default the server can open it, so sealing with it is not end to end there.
  - Administrators are other people. They would see no name in the user list or in the approval mail of a self-signup, which defeats the purpose of both.
  - At Microsoft, Google, Apple, Okta, Auth0, and OpenID Connect sign-in the server reads the name from the ID token itself, so it sees the name in plain text there anyway; encrypting it end to end afterwards protects only the stored copy, which server-side encryption also does.
  - WebAuthn registration sends the name to the authenticator; the client would have to fill it in after decrypting.

So end-to-end encryption of names gives little that a cheaper design does not, and costs the administrator features.

## What the Server Still Needs in Plain Text

- The username, or a keyed hash of it, at every password sign-in and lockout check.
- A readable display name for administrators (user list, approval mail) and at provider sign-in, unless the application gives up those features.
- Email addresses (out of scope, see above).

## Recommendation

The goal, a leaked database that does not show who the users are, is met by **server-side encryption of `display_name`** under a key kept out of the database, the same pattern as the authenticator secrets (`AUTH_MFA_KEY`: XChaCha20-Poly1305 with the account id as associated data, key ids, and a previous key for rotation; [ADR-008](../adr/008-two-factor-authentication.md), [ADR-018](../adr/018-crypto-baseline.md)). A database dump, a backup, or a read-only SQL injection then shows no names, while the running server keeps every feature. It does not protect against an attacker who holds the server and its key; end-to-end encryption would not fully fix that either, because provider sign-in hands the server the name.

Usernames stay in plain text; the admin list would sort by username or creation time instead of by name. A keyed blind index for usernames is possible later but adds a second key for little gain while the username is a handle.

Applications that want a name nobody but the person can read can already store it as their own vault record next to their other encrypted data; that needs no change in RSAuth.

The owner approved the server-side encryption (#82); it is built as [ADR-020](../adr/020-sealed-display-names.md), with the key derived from `AUTH_ENCRYPTION_KEY`.
