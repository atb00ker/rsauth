# ADR-022: Personal Access Tokens for Service Clients

## Status

Accepted

## Context

Applications on RSAuth want clients that are not a person at a browser: an MCP client, a script, a scheduled job on another machine. Such a client cannot run a sign-in method, and handing it a session token is wrong: a session can manage the account (sessions, second factors, the vault, the password), slides for months, and carries no limit on what it may do. The guard verifies only sessions and identity provider tokens, and exposes no audience or scope a route could require.

The forces:

- **One-time display, hashed storage.** The token is a bearer secret like a session token: shown once, stored only as a hash, never logged.
- **Bounded life.** Every token expires on a fixed date; it does not slide with use.
- **Revocation and the account's current state** take effect on the next request, as for sessions: a revoked token, an expired one, or one of a disabled, pending, or deleted account is refused.
- **Typed scopes.** A route names what it needs; the token names what it may do. The application keeps its own rules about which projects or records an account may reach.
- **No credential confusion.** A browser session must not satisfy a route meant for service clients, and a token must not reach the routes that manage the account.
- **Method isolation and functions first** ([ADR-003](./003-sign-in-methods.md), [ADR-004](./004-functions-first.md)): off by default, nothing read while off, every rule in the core on plain types.

## Decision

### The Feature

- `AUTH_ACCESS_TOKENS=true` turns personal access tokens on (default `false`). While off, `/auth/tokens` is absent and personal tokens are refused before lookup. `AUTH_ACCESS_TOKEN_MAX_DAYS` (1 to 3650, default 365) caps the lifetime a new token may ask for. `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` (default `true`) decides what a changed second factor does with them. The factor setting is read only while personal tokens are on. The lifetime setting is read while either personal tokens or read credentials are on.
- Tokens are a credential, not a sign-in method: no entry in `AUTH_METHODS`, no session, no second step. A verified token's caller is a `Principal` with `method` `access_token`, no session, no sign-in time, and `access` naming the token and its scopes.

### Tokens

- **Format.** `rsauth_pat_` followed by 32 random bytes in base64url (the session token issuer's randomness). The prefix routes the token: `AuthService::identify` and `verify` refuse it before the session lookup, and secret scanners can recognize a leaked one.
- **Storage.** `auth.access_tokens` keeps the SHA-256 of the whole token, its name (1 to 64 characters), its scopes (`text[]`, at least one, `read` and `write` only), `created_at`, `expires_at`, and `last_used_at` (written at most once per touch interval, an hour). Deleting the account deletes its tokens.
- **Scopes.** `read` and `write`, typed as `Scope` (`#[non_exhaustive]`). `write` does not include `read`; a token that needs both holds both. An application maps them to its own operations.
- **Creation.** `POST /auth/tokens` with a name, scopes, and `expiresInDays`; the answer holds the token once. Only a signed-in session may create one, of an approved account, signed in or stepped up within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED`), past the step-up check while `AUTH_MFA` is on. An account holds at most 50 unexpired tokens, counted under a lock on its row; expired ones wait for `purge` but do not count.
- **Revocation with the account's credentials.** A password change or recovery, an administrator's password reset or change of the account, and an administrator's reset of its second factors delete the account's tokens in the same step that revokes its sessions. Deleting the account deletes them too.
- **A changed second factor.** Adding or removing one ends all of the account's tokens, in the transaction that changes the factor and ends the other sessions ([ADR-008](./008-two-factor-authentication.md#changes-and-sessions)). A change is a confirmed or removed authenticator and an added or removed security key or passkey ([ADR-009](./009-security-keys.md), [ADR-015](./015-passkey-sign-in.md)), signed in or through the challenge of a sign-in. New, used, and deleted recovery codes are none: they stand in for a factor and end no sessions either. The time for an application's own credentials (`User::access_ended_at`, [ADR-025](./025-what-applications-may-rely-on.md)) stays.
- **The person's choice.** With `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE=false` each of these requests says whether the tokens end or keep working (`accessTokens`: `end` or `keep`, `AccessTokenChoice` in Rust). One without the choice is refused (`422 ACCESS_TOKEN_CHOICE_REQUIRED`) before anything is spent, and nothing is preselected. `GET /auth/setup` answers `accessTokenChoice`, so a client knows whether to ask. While the server decides, a request with a choice is refused (`VALIDATION_ERROR` on `accessTokens`) rather than ignored, since a person who chose to keep the tokens would lose them without a word.
- **Listing and revocation.** `GET /auth/tokens` lists the caller's unexpired tokens without the secret; `DELETE /auth/tokens/{id}` revokes one. Both need a session, so a leaked token cannot list, extend, or replace itself. `AuthService::purge` deletes expired tokens.

### Delegated Read Credentials

`AUTH_READ_CREDENTIALS=true` enables [read credentials](../integration.md#read-credentials) independently. The same store, scope checks, expiry and reset rules apply. `POST /auth/read-credentials` accepts a recent session that meets the MFA policy and requires exactly the `read` scope. The resulting bearer has a `rsauth_read_` prefix. `DELETE /auth/read-credentials/current` revokes the presented read credential. It accepts no token ID. The client can end its temporary interactive session after issuance.

### Routes That Require a Scope

- `AccessTokenService::verify(bearer, scope)` hashes the token, loads it with its account, and refuses (`401`) anything that is not a live access token or belongs to a disabled or deleted account; a pending account gets `ACCOUNT_PENDING`, and a token without the scope `403`. The role in the `Principal` is the account's current one.
- With axum, `auth.guard().scope(Scope::Read)` puts that check in front of the application's service routes. A guard with a scope admits only access tokens; a guard without one refuses them, also when an outer guard verified the request first. So a session never satisfies a scoped route and a token never reaches a session route.
- Without axum, the application calls `auth.service().verify_scoped(token, scope)` for its service routes and `auth.verify(token)` for the others. `Principal::require_scope` checks a caller it already holds.
- The core keeps the two apart too, not only the guard: every RSAuth operation on a caller (its account, sessions, password, second factors, vault, identity links, administration) starts with `Principal::require_sign_in` and answers a token caller with `401`. A service route that hands its token caller to an RSAuth service by mistake reaches nothing, also for an administrator's token and also while `AUTH_MFA` is on, whose step-up does not cover tokens.

## Consequences

### Positive

- Service clients get a credential that is easy to revoke, cannot outlive its date, and can only do what its scopes say, while browsers keep sessions.
- The credential type is part of the route, not a convention: the guard keeps the two apart.

### Negative

- Tokens do not inherit a second factor: a token made by an account with two-factor authentication is a single bearer secret until it expires or is revoked. Creation needs a recent sign-in and the step-up check, and the lifetime is capped. A changed factor ends the tokens by default, so a person with many scripts makes new tokens after each change; a deployment that finds that too costly turns the setting off and asks.
- A reset of the account's credentials ends its tokens with its sessions: a password change or recovery, an administrator's password reset, any administrator's change of the account (display name, role, disabled state), and an administrator's reset of its second factors. A token made by someone who held the old password must not outlive the reset, and a disabled account's tokens do not come back when it is enabled again. Signing out, revoking one session, and revoking the other sessions leave tokens alone: the token list revokes those.

### Neutral

- Scopes are coarse on purpose. Project-level access stays in the application, which reads `Principal::access` when it needs the token id.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Hand service clients a session token | Sessions manage the account and slide; no scope, no fixed expiry |
| Let sessions also satisfy scoped routes | A browser session would pass every service route, which the issue rules out |
| OAuth client credentials or token exchange | A full authorization server is out of scope for a library; personal tokens cover one person's own clients |
| Store tokens with Argon2 or HMAC | The token has 256 bits of randomness, so SHA-256 of it is enough, as for sessions; one indexed lookup per request |
| Keep the tokens on a changed factor unless the person says otherwise | A person who adds a factor after a break-in expects everything older to end; a forgotten answer must not leave a stranger's token working |
| `write` implies `read` | Hides what a token can do; explicit sets are easier to read in the list |

## References

- [ADR-001: Architecture](./001-architecture.md)
- [ADR-004: Functions First](./004-functions-first.md)
- [Integration guide: Personal Access Tokens](../integration.md#personal-access-tokens)
