# Architecture

This page is the short map of how RSAuth is built to serve [the idea](./IDEA.md). Its choices are engineering choices. Details live in the [design](./design/rsauth.md), the [decision records](./adr/README.md) and the [development guide](./dev.md). The [feature specification](./FEATURE.md) defines observable behavior and approved requirements.

## Priorities

1. Security, since every application's accounts depend on this code.
2. Ease for ordinary people, so protection adds no obscure step or noticeable delay.
3. Generic and reusable, so one foundation serves any application.
4. Clean, maintainable code with boundaries that a script checks.

## Constraints

- The [project rules](../CLAUDE.md) on generic naming, isolated sign-in methods, the facade as only supported Rust surface, and dependencies.
- The [cryptography baseline](./adr/018-crypto-baseline.md) and [compatibility before 1.0.0](./design/rsauth.md#upgrades-and-compatibility).

## Context

An application links the `rsauth` crate into its own server and passes it a Postgres pool. Its web clients use the npm packages. Outside the process are Postgres, the identity providers of the enabled methods (signing keys and discovery documents over HTTPS), an SMTP server when the built-in mailer is on, and a trusted reverse proxy for forward-auth. RSAuth runs no service of its own.

## Domain Model

Accounts have roles, lockout state and linked provider identities. Sessions and access tokens stand for a sign-in and end when access ends. Second factors and passkeys belong to an account. Each account has at most one vault with its key slots, and each shareable collection has a group with the same ID and its own key, even while private. Groups can nest through three levels total: a root, child and grandchild. Signed membership and verified parent slots carry inherited access through the tree. A direct grant can give access to a child without exposing its parent. The rules of records, ports and services are in the [design](./design/rsauth.md#domain-model-rsauth-core). What applications may rely on in the database is in [ADR-025](./adr/025-what-applications-may-rely-on.md).

## Apps and Packages

This is a library workspace, so there is no `apps/` folder. Rust crates are in `crates/`, npm packages in `packages/`, and one example application in `examples/server`. Roles are described in the [package map](./dev.md#package-map), and what each crate may depend on in [`boundaries.config.mjs`](../boundaries.config.mjs).

| Part | Reason to Exist | RSAuth Parts It Depends On |
| --- | --- | --- |
| `rsauth-core` | Rules, services and ports without IO | None |
| `rsauth` | Facade, composition root, and the job that renews shared groups | Every crate below except `rsauth-https` and `rsauth-vault-wasm` |
| `rsauth-postgres` | Keeps sqlx and migrations out of the core | core |
| `rsauth-crypto` | Keeps cryptographic libraries behind core ports | core, vault |
| `rsauth-https` | The one place that makes outbound HTTP requests | None |
| `rsauth-microsoft` | Optional Microsoft token verifier | core, https |
| `rsauth-oidc` | Optional ID token verifier for OpenID Connect providers | core, https |
| `rsauth-webauthn` | Optional, pure WebAuthn verifier | core |
| `rsauth-opaque` | Password protocol, server side and Rust client | core |
| `rsauth-smtp` | Optional mailer, keeps the mail library out | core |
| `rsauth-vault` | Client cryptography that also builds for WebAssembly | None |
| `rsauth-vault-wasm` | Separate build target for browsers | vault |
| `rsauth-vault-ctap` | Optional USB security keys for native clients | vault |
| `rsauth-contracts` | Request and response shapes | core |
| `rsauth-axum` | Optional HTTP adapter | core, contracts |
| `packages/contracts` (`@rsauth/contracts`) | Types, schemas and routes for TypeScript clients | Types generated from the Rust shapes |
| `packages/vault` (`@rsauth/vault`) | Vault for browsers | Build output of `rsauth-vault-wasm` |
| `examples/server` | Shows and smoke tests the supported integration | `rsauth` |
| `interop/soft-key` | Tests `rsauth-vault-ctap` against a software security key, in a workspace of its own for its license | vault, vault-ctap |

## Data

RSAuth tables are in the Postgres schema `auth`, with embedded migrations tracked apart from the application's. Applications reference the few stable columns and use the services for everything else. Tables are defined in the [migrations](../crates/rsauth-postgres/migrations), and what is readable, sealed, hashed or end to end in [data on the server](./server-data.md). Expired rows are removed by the services' `purge` operations. Deleting an account removes its link to a provider, and application rows follow their own foreign keys. Applications commit collection rows and sharing changes in the same caller-owned transaction. Backup and restore belong to the application that owns the database. After restoring, `end_restored_access` ends temporary access and advances the account cutoff for app credentials that the host checks, and gives the sharing state a new history, so devices read their groups again. The server encryption key needs its own backup, apart from the database ([ADR-028](./adr/028-server-side-encryption.md)).

## Interfaces

- The Rust facade, with its [features](./reference.md) chosen at build time.
- Optional HTTP routes and a guard layer for axum ([routes](./reference.md#http-api-axum-adapter)). Other frameworks use the core's [request helpers](./design/rsauth.md#request-helpers).
- Sign-in gives opaque bearer tokens that are stored as hashes. Device clients get theirs through a [browser approval](./integration.md#browser-approval-for-a-device).
- Contracts are generated from Rust DTOs to TypeScript and checked for drift in CI.
- A new device can get the key from an open one ([ADR-032](./adr/032-device-vault-transfer.md)), and a server job can tie its vault check to the application's transaction with `RsAuth::check_job_on`.

## Shared Concerns

| Concern | Where |
| --- | --- |
| Security | [Security policy](../SECURITY.md), [security notes](./design/rsauth.md#security-notes), [brute-force protection](./design/rsauth.md#brute-force-protection) |
| Privacy | [Data on the server](./server-data.md) |
| Logs | Dotted `rsauth.*` keys and no secrets ([rule](../.claude/rules/structured-logging.md)); the application installs the subscriber |
| Errors | `AuthError` with stable codes, status and safe message in the core ([errors](./design/rsauth.md#errors)) |
| Performance | Signing keys are cached ([ADR-005](./adr/005-openid-connect.md)) and password stretching runs on the client ([ADR-011](./adr/011-opaque-password-authentication.md)) |
| Tests | [Testing](./design/rsauth.md#testing) |
| Languages and accessibility | No screens of its own; both belong to applications |

## Deployment

The library ships inside each application's server. Applications pin a commit until a release tag exists, run `rsauth::migrate` before their own migrations, and fail at startup on a schema mismatch. The contracts package is installed from git, and the vault package is built as its [README](../packages/vault/README.md) says. GitHub Actions runs the lint, Rust, Postgres and security workflows. There is nothing to deploy from this repository.

## Decisions

The records hold the reasons and rejected options. This table was written from them and no version or project status was rechecked on the web.

| Number | Decision | Record |
| --- | --- | --- |
| 1 | Layered crates, storage in the `auth` schema | [ADR-001](./adr/001-architecture.md) |
| 2 | Functions first, axum optional | [ADR-004](./adr/004-functions-first.md) |
| 3 | Sign-in methods chosen at build time and startup | [ADR-003](./adr/003-sign-in-methods.md) |
| 4 | OPAQUE as the only password protocol | [ADR-011](./adr/011-opaque-password-authentication.md) |
| 5 | Every account has a vault, with an optional server slot | [ADR-007](./adr/007-e2ee-vault.md), [ADR-029](./adr/029-server-vault-slot.md) |
| 6 | Server-side encryption for what the server must read | [ADR-028](./adr/028-server-side-encryption.md) |
| 7 | A sign-in is made for one server | [ADR-027](./adr/027-sign-in-bound-to-the-server.md) |

The [index](./adr/README.md) has the rest.

## Risks

- Before 1.0.0 any release may break applications, and a changed baseline migration means recreating the `auth` schema.
- Losing the server encryption key keeps accounts working but loses what was sealed with it, including the data of accounts that only the server can open ([ADR-028](./adr/028-server-side-encryption.md#a-lost-key)).
- Per-IP limits are kept in memory for each instance.
- Security key slots are not yet tested on a manual hardware matrix ([#57](https://github.com/atb00ker/rsauth/issues/57)).
- Moving to a newer OPAQUE library waits for its stable release ([#134](https://github.com/atb00ker/rsauth/issues/134)).
