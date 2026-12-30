# Security

## Reporting a Vulnerability

Report it privately with **Report a vulnerability** on the repository's Security tab. If the button is missing, open an issue that asks for a private contact and holds no details.

## Ways to Sign In, Strongest First

An application chooses its methods (`AUTH_METHODS`). A person with a choice should take them in this order.

1. **Passkeys and security keys** (`passkey`, `AUTH_MFA_WEBAUTHN`). Recommended. Nothing is typed, the private key never leaves the device, the browser offers a key only to its own site, and RSAuth also binds each answer to the server the client talks to.
2. **A password with a security key or passkey as the second step** (`password`). The server never sees the password (OPAQUE).
3. **A provider** (`oidc`, `google`, `apple`, `okta`, `auth0`, `microsoft`). As strong as the account at the provider.
4. **A mailed code or link** (`email`). As strong as the mailbox.

An authenticator app and recovery codes are optional second steps. They are typed codes, so a person can be talked into typing one into the wrong place. Someone who has a passkey or a security key can turn the authenticator app off (`MfaService::remove`), unless their role needs a second factor and no other one is usable. Keeping it on means accepting that risk.

## A Dishonest Server in the Middle

A client that lets people add a server can be connected to a dishonest one, which passes everything on to the real server ([ADR-027](docs/adr/027-sign-in-bound-to-the-server.md)).

| What passes through | Why it gains nothing |
| --- | --- |
| A password | OPAQUE: the server in the middle never learns it, and cannot make the proof the real server asks for |
| A passkey, a security key, or a provider sign-in | the client binds it to the server it talks to, and the real server refuses another address |
| A mailed code | the mail shows a tag made from the real server's address (`ABCD-EFGH-JKMN`); the client checks it before sending (`codeForServer`, `rsauth::code_for_server`) and sends nothing when it does not match |
| An authenticator or recovery code | it is only a second step or a step-up, and the first step above cannot be relayed |

## What Stays Open

- A client that does not check the tag, or takes the server's address from a server's answer. The check runs on the person's device, so RSAuth cannot enforce more than that a client sends the code without its tag.
- A web page that the dishonest party serves itself. It is their code, so it can ask for a code, a password, or an authenticator code and use them elsewhere. Only passkeys and security keys resist this.
- A code tag is 20 bits: a wrong server passes the check once in about a million codes.
- `microsoft` sends an access token with every request. An application that connects to servers of other people must not get a token for an API it was not configured for.
- A pasted secret (setup or enrollment token), and two servers under paths of one origin.

## End-to-End Encryption

What changes for an account with end-to-end encryption, and what the setting can and cannot promise. Every account is encrypted. By default the server holds a copy of the key and can open the account ([ADR-029](docs/adr/029-server-vault-slot.md)). With "Enable End-to-End Encryption" only the person's own devices and secrets can open it.

### New Accounts

`AUTH_END_TO_END_BY_DEFAULT=true` starts every new account with end-to-end encryption, so the server never holds its key. It is off by default and changes no account that already has a vault. The [integration guide](docs/integration.md#start-new-accounts-with-end-to-end-encryption) has the steps for an application.

### What Stops Working

| Without the server's key | What happens |
| --- | --- |
| Forgotten password | A new password opens the account again, but not the data. That needs the recovery key or a device that is still open. Without both, the data is lost |
| New device | Signing in is not enough. The person needs a way of their own to unlock, such as a passphrase, a security key or the recovery key, or a device that is already open |
| Work on the server | Everything that the server does with the data stops, such as search, exports, reminders and links to other applications |
| Command-line clients and plugins | The server gives them no key, so they need a way to unlock as well |

### Limits of the Setting

- A dishonest server can tell a new sign-up that the setting is off. The account then starts as every account does by default. The application reads from the vault itself whether end-to-end encryption is on, and shows it.
- The setting is a default and no rule. People can open their account to the server later.
- Turning end-to-end encryption on later protects only what is written from then on, because the server had the earlier keys.
- A shared list is closed to the server only while everybody in it has end-to-end encryption on.

## For Reviewers

- Every new sign-in step must be refused when it arrives through another server. A new mail with a typed code carries the tag, and every screen that takes one calls `codeForServer`.
- Play the dishonest server: see the [security review skill](.claude/skills/rsauth-security-review/SKILL.md) and the [integration review](docs/integration-review.md).
- Limits worth checking: [brute force](docs/adr/002-lockout-and-upgrades.md), [second factors](docs/adr/008-two-factor-authentication.md), [passkeys](docs/adr/015-passkey-sign-in.md), and the [cryptography baseline](docs/adr/018-crypto-baseline.md).
