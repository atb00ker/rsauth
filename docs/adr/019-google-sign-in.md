# ADR-019: Google Sign-In

## Status

Accepted

## Context

Applications want a "Sign in with Google" button next to Microsoft and their own OpenID Connect provider. Google is a standards-compliant OpenID Connect provider, but as the `oidc` method it takes the single provider slot of a deployment, needs four settings copied by hand (issuer, alias, key set URL, name), and accepts only one client id, while Android and iOS tokens name the web client in `aud` and their own client in `azp`.

Operators also require that a provider is never contacted unless they asked for it: not built in, or not enabled, means no request to that provider.

## Decision

- `google` is a sign-in method of its own: a Cargo feature of the core, the axum adapter, and the facade (off by default), and a value of `AUTH_METHODS` (not in the default). It can run next to `oidc`.
- It reuses the ID token exchange of `oidc`: the same service type with its own instance and verifier port, the same verifier crate (`rsauth-oidc`) and key cache, and the same record of exchanged tokens. Google's issuer, its alias `accounts.google.com`, the pinned key set URL, and RS256 are fixed in `OidcConfig::google`; operators set only client ids, hosted domains, and what a first sign-in creates (`AUTH_GOOGLE_*`).
- The verifier accepts more than one client id (`clients`): `aud` must contain one of them, and `azp`, when present, must be one of them. `oidc` gets the same option (`AUTH_OIDC_CLIENTS`).
- Accounts are linked under the provider `google`, the issuer, and `sub`, apart from `oidc` links. A verifier must name an identity of its own provider, so neither method can select the other's accounts.
- The facade builds a provider's verifier only for a method that is compiled in and enabled, and the verifier fetches nothing before the first token. This holds for Microsoft, OpenID Connect, and Google alike.

## Consequences

### Positive

- Three settings instead of seven, with the error-prone ones fixed, and Google and another provider in one deployment.
- Mobile apps sign in with their platform SDKs without a second server configuration.
- No new crate and no new outbound code: the HTTPS fetch and key cache are the ones `oidc` already uses.

### Negative

- `scripts/check-methods.sh` must allow `rsauth-oidc` in both the `oidc` and the `google` builds.
- Testing against Google itself needs the operator's Google Cloud OAuth clients; the tests use fixed key sets.

### Neutral

- The session request and response bodies are the ones of `oidc` (`OidcSessionRequest`, `OidcSetupRequest`, `OidcProviderResponse`).

## Alternatives Considered

- **Keep Google on `oidc` only.** Rejected: one provider per deployment, and no way to accept Android and iOS client ids.
- **A separate `rsauth-google` crate.** Rejected: it would copy the verifier, the discovery and key fetch, and the cache for no difference in rules.
