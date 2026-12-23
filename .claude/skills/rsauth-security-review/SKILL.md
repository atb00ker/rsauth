---
name: rsauth-security-review
description: Review RSAuth-specific security boundaries when changing or reviewing sensitive behavior.
---

# RSAuth Security Review

Use the [DotMCP security review](https://github.com/atb00ker/dotmcp/blob/main/development/skills/security-check/SKILL.md) for scope, common checks, severity and follow-up. Apply these checks to the affected areas.

- Review the affected crates against the [design](../../../docs/design/rsauth.md) and [cryptography baseline](../../../docs/adr/018-crypto-baseline.md). Account for defaults inherited by applications using the facade.
- Verify that the same identity and access checks are reachable through the core helpers and the optional axum router. Check that omitted or disabled sign-in methods have no reachable service or routes, and that the last administrator cannot be removed.
- Review the affected provider adapters against the [outbound TLS decision](../../../docs/adr/010-post-quantum-tls.md). For mail changes, check [SMTP and password recovery](../../../docs/adr/013-smtp-mailer.md) and [signup approval](../../../docs/adr/014-self-signup.md), including the expiry and single-use behavior of links.
- To review an application that uses RSAuth, follow the [integration review](../../../docs/integration-review.md). When a change here gives applications a new duty, add it there.
- For behavior changes, record application-facing upgrade actions under Unreleased. Exercise the affected build features and use the disposable database checks listed in [CLAUDE.md](../../../CLAUDE.md).
