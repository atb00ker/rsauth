# ADR-025: What Applications May Rely On When Access Ends

## Status

Accepted

## Context

Applications keep things of their own that should end with a session or with an account's access: push registrations, passwords for other programs, device keys. They also refer to accounts inside their own transactions. The only database contract was `auth.users (id)`, and nothing told an application that a password was recovered ([#154](https://github.com/atb00ker/rsauth/issues/154)). Applications then left credentials working after a break-in, or read `auth` tables that may change in any release.

## Decision

- **An account tells when its access ended.** `User::access_ended_at` is the last time a password change or recovery, a change or removal of the verified email address ([ADR-006](./006-email-sign-in.md)), an administrator's change of the account or password reset, or an administrator's reset of second factors ended the account's personal access tokens ([ADR-022](./022-personal-access-tokens.md)). The [cleanup after a restore](../integration.md#after-restoring-a-database-backup) sets it for every account. It is kept whether or not access tokens are on. `User::admits(created_at)` is the check for an application's own lasting credential: the account is active, and the credential is newer than that time. The application asks on each use, so there is nothing to subscribe to and nothing to miss.
- **The database contract grows by four parts**, and no release renames, retypes, or drops them:
  - `auth.sessions (id)`, for `REFERENCES ... ON DELETE CASCADE` only. The row goes when the session is signed out, revoked, or purged after its end.
  - `auth.vaults (user_id)`, for `REFERENCES` only. Records that reference it with `ON DELETE CASCADE` go when the person starts over ([ADR-029](./029-server-vault-slot.md)); without it, `VaultService::start_over` fails with `VaultInUse` (`409 VAULT_IN_USE`).
  - `auth.accounts_named(usernames text[])`, which returns `id` and `is_active` of the accounts with these usernames, compared case-insensitively, for a query or transaction of the application.
  - `auth.unlock_account(account uuid)`, which lifts the lock of an account and of its devices and returns whether there is such an account, for an operator at the database.
- Every other column and table stays private, and `scripts/check-integration.sh` fails on it.

## Consequences

### Positive

- A stolen application password ends with the recovery of the account, as a stolen access token does.
- Applications need no SQL on private tables for the cases seen so far.

### Negative

- Any administrator's change of an account, also of its display name, ends these credentials, as it ends access tokens.
- A credential made in the same instant as the end is refused.
- After a restore, people make every lasting credential of an application again: the backup does not know which of them had ended since.
- Four parts of the schema can no longer change freely.

### Neutral

- Signing out and revoking sessions do not set the time. What should end with one session references the session or keeps its token.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| A callback or event when access ends | Lost when the process stops between the change and the callback, and each instance needs it. A time that is read on use cannot be missed |
| A table of ended accounts to poll | The same information later, with a purge of its own |
| `auth.users (username)` as part of the contract | Applications would copy the rule for comparing names, and could not tell disabled accounts without more columns |
| A service call for several usernames | Cannot run inside the application's own transaction, where mentions are resolved |

## References

- [ADR-001: Layered Crates and Storage in the `auth` Schema](./001-architecture.md)
- [ADR-022: Personal Access Tokens for Service Clients](./022-personal-access-tokens.md)
- [Integration review](../integration-review.md)
