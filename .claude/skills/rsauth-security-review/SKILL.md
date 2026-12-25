---
name: rsauth-security-review
description: Review RSAuth-specific security boundaries when changing or reviewing sensitive behavior.
---

# RSAuth Security Review

Use the [DotMCP security review](https://github.com/atb00ker/dotmcp/blob/main/development/skills/security-check/SKILL.md) for scope, common checks, severity and follow-up. Apply these checks to the affected areas.

- Review the affected crates against the [design](../../../docs/design/rsauth.md) and [cryptography baseline](../../../docs/adr/018-crypto-baseline.md). Account for defaults inherited by applications using the facade.
- Verify that the same identity and access checks are reachable through the core helpers and the optional axum router. Check that omitted or disabled sign-in methods have no reachable service or routes, and that the last administrator cannot be removed.
- Test a request held open: send the headers over a real connection, end the access (sign-out, password reset, demotion), then send the body and expect `401`. In-process tests do not show this. A sensitive write takes a `Caller` and checks it, and any password or address it proved earlier, inside its own transaction; a new password, a password reset or recovery, and an administrator's change of the account or reset of its second factors end the old access in that same transaction.
- A way in that outlives a password (a sign-in passkey, a second factor) is never added by a session alone, and a password change or reset ends what signs in on its own ([ADR-015](../../../docs/adr/015-passkey-sign-in.md#adding-factors-and-passkeys)). Test each of the four: change, enrollment, recovery, administrator reset.
- A mail address is a way in that a reset keeps. Test a planted address: the owner or an administrator removes it, the password is reset, and no code, link, or recovery mail for it works, also none sent before. Answers to a password change and a reset name it ([ADR-006](../../../docs/adr/006-email-sign-in.md)).
- Play a second, dishonest server that the client is connected to and that passes everything on. A new or changed sign-in step must be refused at the real server: the client binds it to the address it talks to and the server compares with `AUTH_PUBLIC_URL`, never with `Host` ([ADR-027](../../../docs/adr/027-sign-in-bound-to-the-server.md)). A test per method does this with `rsauth::testing::bind` and another address. Mails with a code or a link name the server, and a typed code carries the server tag the client checks. Keep [SECURITY.md](../../../SECURITY.md) true.
- Review the affected provider adapters against the [outbound TLS decision](../../../docs/adr/010-post-quantum-tls.md). For mail changes, check [SMTP and password recovery](../../../docs/adr/013-smtp-mailer.md) and [signup approval](../../../docs/adr/014-self-signup.md), including the expiry and single-use behavior of links.
- A value that a client signs stays valid when the server refuses the request. For vault changes, check that a refused or replayed end of a key never makes `standing` answer `Off` on its own ([ADR-023](../../../docs/adr/023-shared-record-encryption.md#the-end-of-a-key)).
- A replaced key must write nothing that counts ([ADR-024](../../../docs/adr/024-sharing-between-encrypted-accounts.md#a-stolen-device)). Check that everything a device trusts is sealed under the current data key and stored again by the rotation itself, that an earlier sharing key introduces no group, and that a write which changes whom others trust or what they can open asks for the current proof, not only a session.
- To review an application that uses RSAuth, follow the [integration review](../../../docs/integration-review.md). When a change here gives applications a new duty, add it there.
- For behavior changes, record application-facing upgrade actions under Unreleased. Exercise the affected build features and use the disposable database checks listed in [CLAUDE.md](../../../CLAUDE.md).
