# ADR-019: Google and Apple Sign-In

## Status

Accepted

## Context

Applications want "Sign in with Google" and "Sign in with Apple" buttons next to Microsoft and their own OpenID Connect provider. Both are OpenID Connect providers, but as the `oidc` method each would take the single provider slot of a deployment, need settings copied by hand (issuer, alias, key set URL, name), and accept only one client id, while mobile apps present tokens for other client ids: Google's Android and iOS tokens name the web client in `aud` and their own client in `azp`, and Apple's tokens name the bundle id of an app or the Services ID of the web.

Operators also require that a provider is never contacted unless they asked for it: not built in, or not enabled, means no request to that provider.

## Decision

- `google` and `apple` are sign-in methods of their own: Cargo features of the core, the axum adapter, and the facade (off by default), and values of `AUTH_METHODS` (not in the default). They can run next to `oidc` and next to each other.
- They reuse the ID token exchange of `oidc`: the same service type with one instance and one verifier port per method, the same verifier crate (`rsauth-oidc`) and key cache, and the same record of exchanged tokens. Each provider's issuer, key set, and algorithm (RS256) are fixed in `OidcConfig::google` and `OidcConfig::apple` (Google adds the alias `accounts.google.com` and its key set URL on another origin); operators set only client ids, Google's hosted domains, and what a first sign-in creates (`AUTH_GOOGLE_*`, `AUTH_APPLE_*`).
- The verifier accepts more than one client id (`clients`): `aud` must contain one of them, and `azp`, when present, must be one of them. `oidc` gets the same option (`AUTH_OIDC_CLIENTS`).
- Accounts are linked under the provider (`google`, `apple`), the issuer, and `sub`, apart from each other and from `oidc` links. A verifier must name an identity of its own provider, so no method can select another's accounts.
- The facade builds a provider's verifier only for a method that is compiled in and enabled, and the verifier fetches nothing before the first token. This holds for Microsoft, OpenID Connect, Google, and Apple alike.

## Consequences

### Positive

- One to three settings per provider instead of seven, with the error-prone ones fixed, and several providers in one deployment.
- Mobile apps sign in with their platform SDKs without a second server configuration.
- No new crate and no new outbound code: the HTTPS fetch and key cache are the ones `oidc` already uses.

### Negative

- `scripts/check-methods.sh` must allow `rsauth-oidc` in the `oidc`, `google`, and `apple` builds.
- Testing against Google or Apple itself needs the operator's Google Cloud OAuth clients or Apple Developer identifiers; the tests use fixed key sets.
- Apple's tokens carry no name and often a private relay email, so new accounts get generated usernames.

### Neutral

- The session request and response bodies are the ones of `oidc` (`OidcSessionRequest`, `OidcSetupRequest`, `OidcProviderResponse`).

## Alternatives Considered

- **Keep Google and Apple on `oidc` only.** Rejected: one provider per deployment, and no way to accept mobile client ids.
- **Separate `rsauth-google` and `rsauth-apple` crates.** Rejected: they would copy the verifier, the discovery and key fetch, and the cache for no difference in rules.
