# ADR-004: Functions First, Axum Opt-In, and the Name RSAuth

## Status

Accepted. Amends [ADR-001](./001-architecture.md): the facade's default features and where HTTP status codes are decided. Amended by [ADR-011](./011-opaque-password-authentication.md) and the records of the other methods: registration, sign-in, sessions and passwords are in the method services and `SessionService`, not in `AuthService`.

## Context

The business logic lives in a crate without HTTP (`rsauth-core`), and an axum adapter can sit on top of it. Whether axum is the expected way in decides how much an application on another stack must write itself:

- If the facade's default features include `axum`, an application that adds the crate without choosing features compiles axum, tower, and utoipa.
- If the README, the design, and the integration guide only show an axum application, nothing else looks supported.
- Request handling that is security code rather than business logic (reading the bearer token, resolving the client address behind trusted proxies, and mapping `AuthError` to a status code and a message safe to show) would live only in the axum crate, and an application on another framework would write its own copies.

Applications may use axum, another HTTP framework, gRPC, a desktop shell, or no server at all. The cost of changing the library's shape grows with every application that adopts it, so the shape is settled early.

## Decision

### Functions First

- The product is the set of services: `AuthService` and `AdminService` hold every operation (register, sign in, verify, sign out, sessions, password, account administration, purge), reached through the facade (`auth.service()`, `auth.admin()`). Applications on any framework call them directly.
- The request helpers live in the core and take plain strings and addresses: `bearer` reads the token of an `Authorization` header value, and `client_ip` resolves the client address from the peer address, the `X-Forwarded-For` values, and the trusted proxies. Every application, with or without axum, applies the same rules.
- `AuthError` gives its HTTP status code as a plain number (`status`) and a message safe to show clients (`public_message`). The core depends on no HTTP crate; the numbers are part of the library's contract, so every adapter answers the same way.
- The facade's default features hold no HTTP crate. The Microsoft sign-in verifier ([ADR-003](./003-sign-in-methods.md)), which brings an HTTPS client, is the opt-in `microsoft` feature like the axum adapter. The axum adapter (routes, guard layer, extractors, `HttpError`) is the opt-in `axum` feature, so axum applications share one tested implementation of the routes and of the HTTP contract that `@rsauth/contracts` describes.

### The Name RSAuth

The product is RSAuth. The repository, the crates (`rsauth`, `rsauth-core`, and so on), the facade type (`RsAuth`), the npm packages (`@rsauth/*`), log and error keys (`rsauth.*`), and OpenAPI schema names, tags, and operation ids all carry it.

In prose, package descriptions, and the brand kit the name is written RSAuth. Identifiers keep their language's casing: the facade type is `RsAuth` (Rust `UpperCamelCase`), and crate, package, and key names are lowercase `rsauth`.

## Consequences

### Positive

- An application that is not on axum compiles no axum, tower, or utoipa, and gets the same token parsing, proxy handling, and error codes as the axum adapter, with nothing security-relevant to rewrite.
- Axum applications get ready routes and a guard, and the web package describes real routes.
- One name everywhere: the repository, the crates, the packages, the logs, and the OpenAPI document.

### Negative

- Axum applications must ask for the `axum` feature explicitly.
- The core holds the status code of each error. A new error variant has to pick one there, not in the adapter.

### Neutral

- The guard, the extractors, and the routes are axum-specific. An adapter for another framework would be a new crate beside `rsauth-axum`, built on the same core helpers.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| No axum adapter, all HTTP left to applications | Every axum application would copy about 1,800 lines of routes, guard, and error mapping, and the web package would not describe routes the library ships. An opt-in feature costs applications that leave it off nothing |
| `axum` in the default features | Applications that never asked for axum would still compile it |
| A separate framework-free HTTP crate for the helpers | A crate of its own for three functions and two error methods; the helpers need only standard types and `IpRange`, which the core already has |

## References

- [ADR-001: Layered Crates and Storage in the `auth` Schema](./001-architecture.md)
- [RSAuth design spec](../design/rsauth.md)
- [Integration guide](../integration.md)
