# Architecture Decision Records

This directory captures significant technical decisions for RSAuth. Each ADR records **why** a choice was made, not how it is implemented today. The working spec is [docs/design/rsauth.md](../design/rsauth.md).

To add a new ADR:

1. Copy `000-template.md` to a new file with the next number in sequence (for example `002-my-decision.md`).
2. Fill in the sections and set the status.
3. Update the status of any ADRs this one supersedes.

## Index

- [001 - Layered Crates and Storage in the `auth` Schema](./001-architecture.md)
- [002 - Brute-Force Protection and Upgrade Policy](./002-lockout-and-upgrades.md)
- [003 - Sign-In Methods Chosen at Startup, and Microsoft Sign-In](./003-sign-in-methods.md)
- [004 - Functions First, Axum Opt-In, and the Name RSAuth](./004-functions-first.md)
- [005 - OpenID Connect Sign-In by Issuer URL](./005-openid-connect.md)
- [006 - Passwordless Email Sign-In with a Code and a Link](./006-email-sign-in.md)
- [007 - End-to-End Encryption Key Vault](./007-e2ee-vault.md)
- [008 - Two-Factor Authentication with Authenticator Apps and Recovery Codes](./008-two-factor-authentication.md)
- [009 - Security Keys and Passkeys as a Second Factor](./009-security-keys.md)
- [010 - Hybrid Post-Quantum TLS for the Outbound Fetches](./010-post-quantum-tls.md)
- [011 - OPAQUE Password Authentication](./011-opaque-password-authentication.md)
- [012 - Security Keys and Passkeys as Vault Slots Through WebAuthn PRF](./012-vault-security-keys.md)
- [013 - Built-In SMTP Mailer and Password Recovery by Email](./013-smtp-mailer.md)
- [014 - Self-Signup With Administrator Approval](./014-self-signup.md)
- [015 - Passkey Sign-In and Administrator Reset of Second Factors](./015-passkey-sign-in.md)
- [016 - The OPAQUE Password as a Vault Slot](./016-vault-password-slots.md)
- [017 - Rotating the OPAQUE Server Setup](./017-opaque-setup-rotation.md)
- [018 - Cryptography Baseline and Post-Quantum Readiness](./018-crypto-baseline.md)
- [019 - Google and Apple Sign-In](./019-google-and-apple-sign-in.md)
- [020 - Display Names Sealed at Rest](./020-sealed-display-names.md)
- [021 - Forward-Auth Sign-In Behind a Trusted Reverse Proxy](./021-forward-auth.md)
- [022 - Personal Access Tokens for Service Clients](./022-personal-access-tokens.md)
- [023 - Shared Record Encryption and Key Lifecycle](./023-shared-record-encryption.md)
- [024 - Sharing Between Encrypted Accounts](./024-sharing-between-encrypted-accounts.md)
- [025 - What Applications May Rely On When Access Ends](./025-what-applications-may-rely-on.md)
- [026 - Okta and Auth0 Sign-In](./026-okta-and-auth0-sign-in.md)
- [027 - A Sign-In Is Made for One Server](./027-sign-in-bound-to-the-server.md)
- [028 - Encryption at Rest for What the Server Reads, With a Replaceable Key](./028-server-side-encryption.md)
- [029 - Every Account Encrypted, and a Server Slot for Accounts the Server Can Open](./029-server-vault-slot.md)
- [030 - A Browser Stays Unlocked Until Sign-Out](./030-browser-stays-unlocked.md)
- [031 - Own Keys and Slots for Everything That Can Be Shared](./031-own-keys-and-slots.md)
- [032 - Confirm a Vault Transfer on an Open Device](./032-device-vault-transfer.md)
