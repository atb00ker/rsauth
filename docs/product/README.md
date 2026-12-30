# Product

The product documents for RSAuth: the [idea](../IDEA.md), the [architecture map](../ARCHITECTURE.md) and [requirements.md](./requirements.md). The requirements are the project's document as written, with three deliberate changes: a top-level heading (markdownlint `MD041`), headings in title case (the `markdown-title-case` rule), and the name spelled RSAuth instead of "RS Auth" (the product name in prose).

[lost-credentials.md](./lost-credentials.md) is the plain-language guide to losing a password, passkey, or recovery key, for apps to link or copy.

## Requirements Coverage

Each requirement mapped to the behavior that already ships, an issue, or a decision to leave it out of this repository. Checked against the code, the docs, and the issues on 2026-12-30.

| Requirement | Status | Where |
| --- | --- | --- |
| One shared foundation for sign-in and access decisions, used as a dependency | Ships | The `rsauth` crate and `@rsauth/contracts`; [integration guide](../integration.md) |
| Preserve Authelia as the home-lab identity provider | Ships | `oidc` sign-in method (#3, [ADR-005](../adr/005-openid-connect.md)); Authelia client setup in the [integration guide](../integration.md#register-the-client-at-the-provider) |
| An existing Authelia user adopts a second app without a new identity setup | Ships | Each app registers one more client at Authelia; accounts are linked by issuer and subject on first sign-in, pending until approved (`AUTH_OIDC_NEW_ACCOUNTS`) |
| Sharing the foundation does not mean apps see each other's data | Ships | Each application runs RSAuth in its own Postgres `auth` schema and keeps its own data in its own tables; RSAuth is generic and knows no application |
| Each app stays responsible for what its features mean | Ships | RSAuth gives roles (administrator, manager, user) and the caller; permissions beyond roles stay in the application |
| A maintainer can tell which data and permissions a new app gets | Ships | The [integration guide](../integration.md) names the provider scopes (`openid profile email`) and the roles; [data on the server](../server-data.md) lists every `auth` table |
| Encryption without many extra passwords or slower routine actions | Ships | A key vault for every account (#8, #9, [ADR-029](../adr/029-server-vault-slot.md)); the sign-in password can unlock it through OPAQUE (#12, [ADR-016](../adr/016-vault-password-slots.md)); passkeys and security keys as slots (#10, [ADR-012](../adr/012-vault-security-keys.md)) |
| Passkey-only unlock compared with passwords and passphrases; one credential for sign-in and unlock | Ships, researched | #75: passkey and security key slots (#10), OPAQUE password slots (#12); any one slot unlocks |
| Unlock on a second device and after losing a credential | Ships | Several slots per vault, recovery keys, and the rule that a password slot is never the only slot ([ADR-007](../adr/007-e2ee-vault.md), [ADR-016](../adr/016-vault-password-slots.md)) |
| The product explains in plain words what happens when a credential is lost | Ships | [lost-credentials.md](./lost-credentials.md): a guide for people who use an app on RSAuth, to link or copy |
| Platform authenticators for security key slots outside the browser | Partly ships | USB keys on Linux ship (#55). Windows (#54) and the hardware test matrix (#57) wait for hardware. Apple's was turned down (#56) |
| Which apps adopt the vault (Taskies, Rolodex, Copilot, Fairshare) | Out of scope here | Decided per app in its own repository (#74): host39/taskies#47, host39/rolodex#4, host39/fairshare#36 |
| End-to-end encryption of names in the auth tables | Decided | Display names are sealed by the server, not end to end (#76, [ADR-020](../adr/020-sealed-display-names.md)) |
| Email addresses stay readable so mail still goes out | Decided | Out of scope for end-to-end encryption: recovery and approval mail need the address (#17, #18, #76) |
| Integrate the Rust port of NetworthDB, no Node bridge | Out of scope here | host39/networthdb#4; RSAuth stays generic and Rust only (a Node build was declined in #52) |
