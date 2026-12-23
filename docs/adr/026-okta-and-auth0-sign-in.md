# ADR-026: Okta and Auth0 Sign-In

## Status

Accepted

## Context

Applications want "Sign in with Okta" and "Sign in with Auth0" next to Google, Apple, Microsoft, and their own OpenID Connect provider. Both are OpenID Connect providers, so the `oidc` method already accepts either. It serves one provider per deployment, though, and leaves the operator to get the details right:

- **Okta.** The issuer is the organization (`https://example.okta.com`, or its custom domain) or one of its custom authorization servers (`https://example.okta.com/oauth2/default`). The key set is on the same origin, and ID tokens are signed with RS256.
- **Auth0.** The issuer is the tenant's domain with a trailing slash (`https://example.eu.auth0.com/`), a detail that breaks sign-in when it is left out. The key set is on the same origin. ID tokens are signed with RS256 unless the application is set to HS256, whose key is the client secret.

## Decision

- `okta` and `auth0` are sign-in methods of their own, built like `google` and `apple` ([ADR-019](./019-google-and-apple-sign-in.md)): Cargo features that are off by default, values of `AUTH_METHODS`, one `OidcService` instance and verifier port each, the `rsauth-oidc` verifier, and the shared record of exchanged tokens. They run next to every other method and next to each other.
- `OidcConfig::okta(issuer, client_id)` takes the issuer (`AUTH_OKTA_ISSUER`), since only the operator knows which authorization server the client uses. The issuer is compared exactly, so a token of another authorization server of the same organization is refused.
- `OidcConfig::auth0(domain, client_id)` takes the domain as Auth0's settings show it (`AUTH_AUTH0_DOMAIN`) and derives the issuer. Anything but a domain name (a scheme, a port, a path) is a configuration error.
- RS256 is the only algorithm for both. An Auth0 application set to HS256 cannot sign in: RSAuth never holds a client secret, and a public client has none.
- The key set must be on the issuer's origin, as for `oidc`; neither method has a setting for another one.
- Accounts are linked under the provider (`okta`, `auth0`), the issuer, and `sub`, apart from every other method's links. Each identity must name the method's own provider and issuer.

## Consequences

### Positive

- Two required settings per provider, with the error-prone ones fixed, and several providers in one deployment.
- No new crate and no new outbound code.

### Negative

- One Okta organization (or authorization server) and one Auth0 tenant per deployment. Another one can use `oidc`.
- Moving to another Okta issuer or Auth0 domain, such as a new custom domain, changes the identity key: people get new accounts on their next sign-in.
- Testing against Okta or Auth0 itself needs the operator's own organization or tenant; the tests use fixed key sets.

### Neutral

- The check of `auth.identities.provider` and `auth.signup_requests.method` allows `okta` and `auth0`.
- The request and response bodies are the ones of `oidc`.
- Okta groups, Auth0 roles, and Auth0 Organizations (`org_id`) are not read. An application that needs them decides after the sign-in.

## Alternatives Considered

- **Document Okta and Auth0 on `oidc` only.** Rejected: one provider per deployment, so neither could run next to the other or next to a self-hosted provider.
- **Several providers under `oidc`, each with a name.** Rejected for now: it needs named settings, routes with a provider in the path, and another identity key, for providers nobody asked for yet.
- **An Auth0 issuer setting instead of the domain.** Rejected: Auth0 shows the domain, and the trailing slash is easy to lose.

## References

- [ADR-005: OpenID Connect Sign-In by Issuer URL](./005-openid-connect.md)
- [ADR-019: Google and Apple Sign-In](./019-google-and-apple-sign-in.md)
- [Integration guide: Sign In With Okta](../integration.md#sign-in-with-okta)
- [Integration guide: Sign In With Auth0](../integration.md#sign-in-with-auth0)
