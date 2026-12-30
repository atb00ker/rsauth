<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

<img src="docs/brand/logo/svg/rsauth-icon.svg" width="88" height="88" alt="" />

# RSAuth

[![Code quality](https://github.com/atb00ker/rsauth/actions/workflows/code-quality.yml/badge.svg)](https://github.com/atb00ker/rsauth/actions/workflows/code-quality.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-E07A5F)](./LICENSE)
![Rust 1.94 or newer](https://img.shields.io/badge/rust-1.94%2B-E07A5F)

</div>

**Sign-in, sessions, and roles for Rust applications.**

One library for authentication and authorization on sqlx and Postgres, so security fixes and new sign-in methods land once for every application that uses it.

## Features

- **Sign in your way**: username and password over OPAQUE (the server never sees the password), passwordless email codes and links, Microsoft Entra ID, Google, Apple, Okta, Auth0, any OpenID Connect provider (for example Authelia), and passkeys. Provider sign-in is off by default and never contacts a provider unless built in and turned on.
- **Only what you build**: each sign-in method is a Cargo feature. A method left out of the build has no code in the binary, and one turned off at startup has no routes, no service, and no token checks.
- **Sessions you can revoke**: opaque bearer tokens stored only as hashes, so a sign-out, a disabled account, or a revoked device loses access at once. People can list and revoke their own sessions.
- **Roles and administration**: administrator, manager, and user roles; invitations, approvals of new accounts, password resets, lockouts, and a guard against removing the last administrator.
- **Two-factor authentication**: authenticator apps (TOTP), recovery codes, security keys and passkeys, and step-up for sensitive operations.
- **Encrypted accounts**: every account has a key vault. By default the server keeps a copy of its key and can open the data. A person who turns on end-to-end encryption keeps the server out, and unlocks with a passphrase, a recovery key, a security key or the sign-in password.
- **Email built in**: password recovery and sign-in mail through your own mailer or the optional SMTP mailer.
- **Brute-force protection**: account lockout, per-IP failure limits, and rate limits on public operations, with trusted-proxy handling.
- **Any framework**: call the services from axum, another HTTP framework, or no server at all. Axum applications can turn on ready routes and a guard layer.
- **Web clients included**: `@rsauth/contracts` brings TypeScript types, Zod schemas, routes, and error codes, and `@rsauth/vault` the vault's cryptography as WebAssembly.
- **Its own schema**: every table lives in the `auth` schema of your Postgres database, with its own migrations and a check at startup.

## Get Started

Storage needs PostgreSQL 16 or later.

Add the crate, pinned to a commit until the first release tag exists:

```toml
[dependencies]
rsauth = { git = "https://github.com/atb00ker/rsauth", rev = "<commit>" }
```

Run `rsauth::migrate` before your own migrations, build `RsAuth` from your pool and the `AUTH_*` settings, and call its services from your handlers. The [reference](docs/reference.md) has a complete first integration for any framework and for axum, and the [integration guide](docs/integration.md) walks through every step, from configuration to the web client. To try it, [`examples/server`](examples/server/src/main.rs) is a small axum application built on it.

**Working on RSAuth itself?** See [docs/dev.md](docs/dev.md).

<h2 align="center">Documentation</h2>

<table align="center">
  <tr><th>Need</th><th>Read</th></tr>
  <tr><td>Features, first integration, HTTP routes, and settings</td><td><a href="docs/reference.md">docs/reference.md</a></td></tr>
  <tr><td>Adopting RSAuth in an application, step by step</td><td><a href="docs/integration.md">docs/integration.md</a></td></tr>
  <tr><td>Checking that an application uses RSAuth safely</td><td><a href="docs/integration-review.md">docs/integration-review.md</a></td></tr>
  <tr><td>What it is for and what it must do</td><td><a href="docs/IDEA.md">docs/IDEA.md</a></td></tr>
  <tr><td>Short map of how it is built</td><td><a href="docs/ARCHITECTURE.md">docs/ARCHITECTURE.md</a></td></tr>
  <tr><td>Design, storage, and every setting's rules</td><td><a href="docs/design/rsauth.md">docs/design/rsauth.md</a></td></tr>
  <tr><td>What is stored on the server, field by field, and who can read it</td><td><a href="docs/server-data.md">docs/server-data.md</a></td></tr>
  <tr><td>Development setup and repository layout</td><td><a href="docs/dev.md">docs/dev.md</a></td></tr>
  <tr><td>Web client packages</td><td><a href="packages/contracts/README.md">packages/contracts</a>, <a href="packages/vault/README.md">packages/vault</a></td></tr>
  <tr><td>Architecture decisions</td><td><a href="docs/adr/README.md">docs/adr</a></td></tr>
  <tr><td>Changes and upgrade notes</td><td><a href="CHANGELOG.md">CHANGELOG.md</a></td></tr>
  <tr><td>Brand and logo</td><td><a href="docs/brand/README.md">docs/brand/README.md</a></td></tr>
  <tr><td>Roadmap</td><td><a href="https://github.com/atb00ker/rsauth/issues">GitHub issues</a></td></tr>
</table>

## License

[MIT](LICENSE).

See [SECURITY.md](SECURITY.md) for the recommended ways to sign in, what end-to-end encryption changes, and how to report a vulnerability.

See [BRANDING.md](BRANDING.md) for logo and icon reuse, including in forks.
