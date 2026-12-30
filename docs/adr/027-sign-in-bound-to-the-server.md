# ADR-027: A Sign-In Is Made for One Server

## Status

Accepted on 2026-12-25 for [#171](https://github.com/atb00ker/rsauth/issues/171).

## Context

An application whose client can connect to servers of other people can be connected to a dishonest one. That server starts a sign-in at the person's real server and passes the questions and answers on. The provider nonce, the passkey challenge, and the OPAQUE messages say nothing about the server they are meant for, so the real server accepts the result and the dishonest one holds the session. A browser binds a passkey answer to the origin of the page, not to the server that receives it.

## Decision

The server knows its own address from `AUTH_PUBLIC_URL` (`AuthConfigBuilder::public_url`): an origin in lowercase, `https://` or `http://` to the loopback host. It is never taken from the `Host` header, and the server never tells it to clients. `build` requires it unless the only methods are `microsoft` and `forward`, without security keys and self-signup.

A client binds what it sends to the address it sends its requests to, with one function (`bindToServer` in `@rsauth/contracts`, `rsauth::bind_to_server` in Rust). Both read the origin as a browser does and refuse an address without an `http` or `https` one:

```text
base64url(SHA-256(origin || "\n" || value))
```

The server computes the same with `AUTH_PUBLIC_URL` and refuses anything else.

| Sign-in | `value` | What the client does with the result |
| --- | --- | --- |
| `oidc`, `google`, `apple`, `okta`, `auth0` | a fresh random value | gives it to the provider as `nonce`, and sends `value` to RSAuth as `nonce` |
| Passkeys and security keys (sign-in, second step, step-up, registration) | `options.challenge`, as received | puts it in `options.challenge` before the browser call |
| OPAQUE (sign-in, confirmation, password change) | the session key of `finishLogin`, as base64url | sends it as `serverProof` with the finish |
| A mailed code (sign-in, address change, password recovery) | the code | checks the tag after the code against its server and sends the code alone, or nothing |

Every mail with a code or a link names the address.

### Mailed Codes

A code is typed, so the client cannot turn it into something bound without a password-authenticated exchange. Instead the mail carries the proof: after the 8-character code it shows a tag of 4 more, the first symbols of `SHA-256(origin || "\n" || code)`. The client computes the same with the address it talks to (`codeForServer`, `rsauth::code_for_server`) and sends nothing when the two differ. The server accepts only the 8 characters, so a client has to take the tag off, and the check is in the function that does it.

A server in the middle does not know a code before the person types it, so it cannot choose an address whose tag matches: it is right by chance, once in 2^20. Running the code through OPAQUE as a password would not leave that chance, but would make every client of every application that mails a code run the OPAQUE client and library, also without password sign-in, and the server make a record for every code.

### The Password Proof

RFC 9807 offers two places for the address. The identifiers are part of the stored record, so a new address would make every password useless. The context is not, but `@serenity-kit/opaque` 1.1.0, the browser client of this design, cannot set it. Both sides of a login share the session key and a relaying server does not learn it, so a hash of the address and the session key proves the same as the context would, with every client library and without changing a record.

### Apple and Auth0

Their SDKs may make the nonce themselves, and each was decided on its own. Both are bound like the other providers, with no exception.

- **Apple.** `ASAuthorizationOpenIDRequest.nonce` (native) and the `nonce` of Sign in with Apple JS take the string the application gives, and the token's claim holds it. An application that used to pass the SHA-256 of a random value now passes the bound value.
- **Auth0.** `Auth0.swift` (`nonce(_:)`) and `Auth0.Android` (`withNonce`) take the application's nonce. `@auth0/auth0-spa-js` (2.32.0) always makes its own and overwrites one given in `authorizationParams`, so a web application cannot use it to sign in at RSAuth: it runs the authorization code flow with PKCE itself, or with a library that takes a nonce ([integration guide](../integration.md#sign-in-from-the-web-app)). Accepting an unbound nonce for `auth0` would have left the relay open.

## Consequences

### Positive

- A sign-in that a dishonest server passes on is refused by the real one.

### Negative

- Operators set one more variable, and every client that signs in changes.
- A server has one address. An application that is reached under several names picks one, and its clients bind to that one.

### Neutral

- A wrong `AUTH_PUBLIC_URL` fails every sign-in, logged as `rsauth.opaque.server-mismatch` for passwords.

### What This Does Not Cover

- **A client that skips the tag check.** The check runs on the person's device, and the server cannot see whether it did.
- **A page the other party serves.** It is their code, so it can take a typed code and use it elsewhere.
- **Microsoft.** The client sends a Microsoft access token with every request, not a sign-in made for RSAuth. An application that connects to servers of other people must not get a token for an API it was not configured for by itself.
- **Authenticator and recovery codes**, which an authenticator app or an earlier list gives out, so they carry no tag. They are only a second step or a step-up: without a first step, which is bound, a server in the middle has nothing to use them on.
- **A pasted secret**, such as the setup token or an enrollment token. Whoever gets it can use it.
- **Servers that share an origin.** The address is an origin, without a path, so two servers under different paths of one host accept each other's sign-ins. Give each server a host or port of its own.
- **The client.** The binding protects only a client that takes the address from where it sends its requests. A client that reaches the server under a private address needs the public one from its own configuration.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| The address in the OPAQUE identifiers | They are part of the stored record, so a new address would make every password useless |
| The address in the OPAQUE context | The browser client of this design cannot set it |
| A mailed code run through OPAQUE | Every client of an application that mails a code would need the OPAQUE library, and the server a record for every code |

## References

- [#171](https://github.com/atb00ker/rsauth/issues/171)
