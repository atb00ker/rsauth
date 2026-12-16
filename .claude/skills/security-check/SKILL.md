---
name: security-check
description: Runs a security check of a repo or a change (dependencies, secrets, auth, input handling, outbound requests, data isolation, crypto, config) and files or fixes the findings. Use when asked for a security check, audit, or review, or when working a security issue.
---

# Security Check

A security check looks for ways the code can be misused, ranks what it finds, and turns every finding into a fix or an issue. It is a review, not a rewrite.

## Scope

1. Read the repo's `CLAUDE.md`, its design docs and ADRs about auth, encryption, and privacy, and the issue. Note what the app protects: accounts, sessions, user data, secrets, other users' data.
2. Pick the scope: the whole repo for a security issue, otherwise the change or area named. For a whole repo, go crate by crate (`rsauth-core`, `rsauth-crypto`, `rsauth-https`, the provider adapters, `rsauth-webauthn`, `rsauth-opaque`, `rsauth-smtp`, `rsauth-vault` and its wasm bindings, `rsauth-postgres`, `rsauth-contracts`, `rsauth-axum`, the facade, the npm packages, `examples/server`, CI) and keep notes per area. RSAuth is a library: review it against `docs/design/rsauth.md` and the cryptography baseline (ADR-018), and remember every application inherits its defaults.
3. Use the strongest model tier the `/agent-workflows` skill allows for security review. Never hand a security review to a smaller model than the code's author.

## Automated Checks

Run what the environment allows and record what could not run:

- Rust dependencies: `cargo audit` (install with `cargo install cargo-audit --locked`) or `cargo deny check advisories`.
- npm dependencies: `pnpm audit --prod`.
- Both ecosystems at once: `osv-scanner` on the lockfiles when available.
- Static patterns: `semgrep --config auto` when available.
- Secrets: search the tree and git history for keys, tokens, passwords, private keys, and `.env` files that were committed.
- The repo's own checks: `make check`, and `make test-db` when Postgres is available.

## Manual Review

Work through each area and note file and line for anything found:

- **Authentication and sessions.** Every route the axum adapter mounts that needs a user goes through the guard, and the same checks are reachable through the core's request helpers without axum; tokens are random, hashed at rest, expire, and are revoked on sign-out; lockout and rate limits (`LoginGuard`, `RateLimiter`) hold for every sign-in method; a method left out of the build or `AUTH_METHODS` has no code path.
- **Authorization and data isolation.** Every query that reads or writes user data is scoped to the signed-in user; IDs from the client are never trusted alone; administrator operations check the role, and the last administrator cannot be removed.
- **Input handling.** Inputs are validated at the edge (typed contracts, Zod in `@rsauth/contracts`); token and header parsing lives in the core on plain types; SQL is parameterized (sqlx macros or binds, never string formatting); file paths, sizes, and counts are bounded.
- **Outbound requests.** Only `rsauth-https` makes them (provider keys and discovery documents): `https` only, TLS verified with the hybrid post-quantum provider (ADR-010), timeouts and size limits set, no URL a user can influence.
- **Secrets and config.** Secrets come from env, never from code or logs; sample env files hold placeholders only; errors and logs never include passwords, tokens, hashes, or personal data.
- **Crypto.** Audited libraries only, no home-made primitives; random values from a CSPRNG; keys sized and rotated as ADR-018 says; constant-time comparison for secrets; OPAQUE, WebAuthn, vault, and MFA flows match their ADRs.
- **Defaults.** The facade's default features and settings are the safe choice; anything risky is opt-in and documented in `docs/reference.md`.
- **Mail.** `rsauth-smtp` uses TLS, and recovery and signup links are single-use, expire, and reveal nothing about whether an account exists.
- **Errors.** `AuthError::public_message` is human-readable and leaks no internals or account existence; infrastructure errors stay in logs, and logs never hold passwords, tokens, or hashes.
- **CI and supply chain.** Workflow permissions are minimal; third-party actions are pinned to a commit; no secrets exposed to pull requests from forks.
- **Denial of service.** Rate limits on sign-in, recovery, and other costly operations; Argon2id and OPAQUE cost bounded; request body limits in the axum adapter; limits on anything unbounded.

## Findings

Rank each finding:

| Severity | Meaning |
| --- | --- |
| Critical | Exploitable now: account takeover, data of one user readable by another, secret exposed |
| High | Exploitable with some effort or a likely misconfiguration |
| Medium | Weakens a defense or needs another bug to matter |
| Low | Hardening, hygiene, defense in depth |

- Critical and High: fix in this work, each with a test that fails before the fix.
- Medium and Low: fix when small; otherwise file an issue per finding with the file, the risk, and a suggested fix.
- Fixes follow the always-on `no-backward-compat` and `code-quality` rules: no compatibility paths kept for the vulnerable behavior.
- Name any finding that applications must act on under "Unreleased" in `CHANGELOG.md`.
- Do not publish exploit details for an unfixed Critical or High finding in a public issue. Tell the owner and fix it first.

## Done When

- Every automated check ran or is named as not run, with the reason.
- Every manual area was reviewed for the scope, and the PR or report lists findings by severity (or "nothing found" per area).
- Fixes pass `make check` (or the repo's full check).
