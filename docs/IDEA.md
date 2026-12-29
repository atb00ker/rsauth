# Idea

## The Idea

RSAuth is one shared authentication and authorization foundation for the owner's host39 apps, so that sign-in, access decisions and, where appropriate, end-to-end encryption are built once instead of reimplemented in each repository. Every application becomes a client of one library, and security fixes and new sign-in methods land once. It serves the person who uses an app and the maintainer who integrates it. Encryption is a feature for ordinary users. It must bring no significant slowdown, no obscure workflow and not many extra passwords. The code stays clean and maintainable. The detailed intent is in [requirements](./product/requirements.md).

## Who Uses It

| Role | What They May Do |
| --- | --- |
| Person using an app | Sign in, manage their own sessions and second factors, and decide whether the server can open their encrypted data |
| Manager | Hold a role between user and administrator; what it allows is each application's choice |
| Administrator | Invite, approve, disable, reset, delete and change the role of accounts. The first account becomes an administrator with a setup token |
| Maintainer or integrator | Choose the sign-in methods, configure and deploy an app, and see which data and permissions it gets |
| Application | Call the library and keep what its own features mean, including permissions beyond the three roles |

## What It Does

1. An application must be able to add the library, run its migrations and call it from any HTTP framework or none, with ready routes as an option for axum.
2. A maintainer must be able to choose which sign-in methods exist in a build and which run, from passwords, mail, passkeys, identity providers and a trusted reverse proxy. The list is in the [design](./design/rsauth.md#scope).
3. An owner who runs Authelia in a home lab must be able to keep it as identity provider.
4. A person must be able to sign in, stay signed in, list their sessions and end them.
5. A person must be able to add a second factor, and a role can be made to require one.
6. A person must be able to recover access in the ways the deployment supports, and the product must explain in plain words what happens when a credential is lost ([guide](./product/lost-credentials.md)).
7. A person must be able to unlock protected data on a normal day without having to understand the vault, on a second device too.
8. An application must be able to encrypt records and share collections without rewriting their contents on first share. The application stores its own collection and record rows, and RSAuth manages the group keys and access.
9. A terminal or other device client must be able to sign in through an approval in the browser.
10. An administrator must be able to manage accounts without ever removing the last administrator.

## Rules

- RSAuth is generic. It knows no application, and application data stays in the application's own tables.
- Each application has its own `auth` schema, so sharing the foundation does not let one app see another's data.
- Each app stays responsible for what its features mean.
- It must be clear which information is protected end to end and what the server needs to read ([data on the server](./server-data.md)).
- Email addresses stay readable so that mail can be delivered. Display names are encrypted on the server, not end to end ([findings](./product/name-encryption.md)).
- Passwords never reach the server.
- A method that is off has no code path, and no provider is contacted unless its method is built in and turned on.
- Until 1.0.0 there is no backward compatibility, and each release says what an application must change. The owner decides every version.
- Limits and lifetimes are settings with defaults that the maintainer can change. They are listed in the [design](./design/rsauth.md#configuration).

## Platforms and Constraints

- The library is for Rust applications on sqlx and Postgres, self-hosted by the application's owner, with TypeScript packages for web clients.
- The intended stack of the owner's apps is Rust backends, Flutter where native capabilities are needed, and Tauri 2 for web-oriented apps.
- Vault code must also run in browsers as WebAssembly.
- Cryptography follows the [baseline](./adr/018-crypto-baseline.md).
- The repository is public under the MIT license.

## Not Doing

- Per-application features, profile fields, settings or permissions inside the library.
- End-to-end encryption of usernames or email addresses.
- A Node bridge or Node build of the library.

## Later

- Hardware authenticators for vault security key slots outside the browser ([#54](https://github.com/atb00ker/rsauth/issues/54), [#55](https://github.com/atb00ker/rsauth/issues/55), [#56](https://github.com/atb00ker/rsauth/issues/56), [#57](https://github.com/atb00ker/rsauth/issues/57)).
- Post-quantum and stronger options as standards and libraries allow ([#58](https://github.com/atb00ker/rsauth/issues/58), [#59](https://github.com/atb00ker/rsauth/issues/59), [#60](https://github.com/atb00ker/rsauth/issues/60), [#62](https://github.com/atb00ker/rsauth/issues/62)).
- A security analysis before the first stable release ([#135](https://github.com/atb00ker/rsauth/issues/135)).
- The upgrade policy for 1.0.0 and after ([ADR-002](./adr/002-lockout-and-upgrades.md#decided-for-100)).
- Fine-grained permissions, several OpenID Connect providers at once, and tokens that other services can verify ([design](./design/rsauth.md#later-designed-for-not-built)).

## Assumptions

- Because the repository is public and generic, developers other than the owner may use the library. The sources design for the owner's apps first.
- The library has no screens of its own, so accessibility and translation belong to each application. Messages from the library are in English.

## Open Questions

- Should a person be able to open a new device by confirming on one that is already open ([#197](https://github.com/atb00ker/rsauth/issues/197))? It waits for the owner's go-ahead.
- Should a server job be able to hold its vault check until the application's own transaction commits ([#215](https://github.com/atb00ker/rsauth/issues/215))?

## Words

| Term | Meaning |
| --- | --- |
| Application | A program that uses RSAuth as a dependency |
| Sign-in method | A way to prove who you are, chosen at build time and at startup |
| Session | A signed-in period that the server can end at any time |
| Step-up | Proving a second factor again before a sensitive change |
| Vault | The per-account store of the wrapped data key |
| Data key | The key, made on a device, that encrypts a person's records |
| Slot | One way to unlock the data key, such as a passphrase, recovery key or security key |
| Server slot | The setting that lets the server open the account's data too |

## What to Validate

1. An existing Authelia user adopts a second app without duplicating the identity setup.
2. A nontechnical person signs in and reaches their protected data on a normal day, loses a credential, and learns from the product what happens and how to get back.
3. A maintainer adds RSAuth to a new app and can tell which data and permissions it gets.
