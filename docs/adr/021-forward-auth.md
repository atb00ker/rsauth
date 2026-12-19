# ADR-021: Forward-Auth Sign-In Behind a Trusted Reverse Proxy

## Status

Accepted

## Context

Home lab operators often put a single sign-on portal (Authelia, and others) in front of their applications at the reverse proxy: the proxy asks the portal whether a request is signed in (forward auth), sends the person to the portal's login page when it is not, and passes the signed-in user to the application in headers such as `Remote-User`, `Remote-Name`, and `Remote-Groups`. OpenID Connect sign-in ([ADR-005](./005-openid-connect.md)) already covers these portals as identity providers, but it needs a client registration at the portal and a code flow in every client. Operators who protect the web app with forward auth already want the person signed in once they pass the proxy.

ADR-005 left forward auth for later because trusting a header is only safe when every request provably passed the proxy. The forces:

- **Headers are client input.** Anyone who reaches the application without the proxy, or through a proxy that passes headers on, can write `Remote-User: admin`. Only the proxy that just asked the portal can vouch for the value, and only when it replaced whatever the client sent.
- **`X-Forwarded-For` is not proof.** The client address behind trusted proxies (`AUTH_TRUSTED_PROXIES`) is read from a header too, and it serves rate limits, not identity.
- **Account policy stays in RSAuth.** Approval of new accounts, roles, sessions, revocation, and first-run setup must work as for the other methods, so a forward-auth user is one more account, not a parallel user model.
- **Web only.** Desktop and mobile clients and API clients do not pass the portal's browser login; they keep their own sign-in methods.
- **Method isolation** and **functions first** ([ADR-003](./003-sign-in-methods.md), [ADR-004](./004-functions-first.md)): a method that is off reads no header, and the rules run on plain types without axum.

## Decision

### The Method

- A new sign-in method `forward` (Cargo feature `forward`, off by default; `AUTH_METHODS`). With it off there is no `ForwardService`, no route under `/auth/forward`, no identity header is read anywhere, and sessions established with `forward` no longer verify.
- **Exchange once, then sessions**, as for OpenID Connect: the web client sends `POST /auth/forward/session` through the proxy, RSAuth reads the asserted identity on that one route, and answers with a normal session token (`methods` `{forward}`). Every other request uses `Authorization: Bearer`; identity headers on any other route mean nothing. Sessions are listed, revoked, and signed out like the others.
- `POST /auth/forward/setup` with the setup token makes a forward-auth caller the first administrator, under the same lock as the other setup paths.

### Trust

- **The connection's peer, not a header.** The identity is believed only when the peer address of the connection itself (`ConnectInfo`, or what the application passes) lies in `AUTH_FORWARD_PROXIES`, a list of its own (1 to 16 ranges, never a whole address family). `X-Forwarded-For` and `AUTH_TRUSTED_PROXIES` play no part, so a proxy trusted for client addresses cannot assert identities, and a client cannot name the proxy. Without a known peer the request is refused.
- **The proxy replaces the headers.** The deployment must have the proxy overwrite (or strip) the identity headers on every request it passes, and the application must not be reachable around the proxy. RSAuth cannot check either; the integration guide says so, and the method is off by default.
- **One unambiguous assertion.** Exactly one user header line whose value is UTF-8, 1 to 255 characters, with no control characters, no comma (a list), and no surrounding whitespace; at most one name header line of the same form. Anything else is refused with `401` before any account is read. The headers are `AUTH_FORWARD_USER_HEADER` (default `Remote-User`) and `AUTH_FORWARD_NAME_HEADER` (default `Remote-Name`); names that carry something else (`Authorization`, `Cookie`, `Host`, `X-Forwarded-For`, and the like) are refused at startup.

### Accounts

- **A stable provider-scoped subject.** `auth.identities` links (`forward`, `AUTH_FORWARD_PROVIDER`, user) to an account. The provider name (for example `authelia`) is required, so a deployment names its portal deliberately; changing it links everyone to new accounts. The display name only seeds a new account.
- The first sign-in creates an account with role `user`, pending unless `AUTH_FORWARD_NEW_ACCOUNTS=active`, exactly as Microsoft and OpenID Connect sign-in do; disabled accounts are refused. Groups (`Remote-Groups`) are not read: roles stay in RSAuth.
- Two-factor authentication is the portal's, as for the other provider methods: forward-auth sessions get no second step.

## Consequences

### Positive

- An operator who already runs Authelia (or another forward-auth portal) at the proxy signs people in to the web app without a client registration or a code flow, and approval, roles, and sessions stay in RSAuth.
- The trust check runs on the connection's peer and one route only, so a header from anywhere else never selects an account.

### Negative

- Safety depends on the deployment: a proxy that passes client headers on, or a path around the proxy, would let anyone assert any user. RSAuth can check only the peer address.
- A web client behind the proxy needs one extra request after the portal's login to get its session.

### Neutral

- Accounts linked by forward auth and by OpenID Connect at the same portal are different identities; an operator picks one method per portal.
- Sign-out of the portal does not end RSAuth sessions; signing out of the application does not end the portal's session.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Read the identity headers on every request, without RSAuth sessions | Every route would trust headers, there would be no session list or revocation, and non-web clients would share the header path |
| Reuse `AUTH_TRUSTED_PROXIES` and the client address from `X-Forwarded-For` | That list exists for rate limits; a proxy trusted for addresses is not trusted for identities, and the client address is itself read from a header |
| Default `AUTH_FORWARD_PROVIDER` to `authelia` | Ties the library to one product and lets a silent default decide how accounts are keyed |
| Map `Remote-Groups` to roles | Roles stay in RSAuth; a portal group change would silently grant administrator rights |
| A shared secret header from the proxy | Adds a secret to every proxy configuration without replacing the peer check; may come later if a deployment cannot pin the proxy's address |

## References

- [ADR-003: Sign-In Methods Chosen at Startup, and Microsoft Sign-In](./003-sign-in-methods.md)
- [ADR-004: Functions First](./004-functions-first.md)
- [ADR-005: OpenID Connect Sign-In](./005-openid-connect.md)
- [Integration guide: Forward Auth Behind a Reverse Proxy](../integration.md#forward-auth-behind-a-reverse-proxy)
- [Authelia: Proxy Integration](https://www.authelia.com/integration/proxies/introduction/)
