# Account Recovery Contract

RSAuth decides what recovery operations a deployment supports, validates proof, and changes credentials and sessions. Mount its routes or call its services through the `rsauth` facade. A client can ask what the person lost to find the right screen. That answer does not identify an account or authorize any change. [If You Lose a Password, Passkey, or Recovery Key](./product/lost-credentials.md) is the user-facing guide.

## Discover Available Paths

Use `GET /auth/setup` (`authRoutes.setup`, `setupStatusBodySchema`). Its capabilities apply to the entire deployment. The same setup request is used before the person enters an identifier. Use the actual sign-in challenge and, after sign-in, `GET /auth/me` for account-specific MFA state.

| Setup response | What the client can offer |
| --- | --- |
| `passwordRecovery: true` | “Forgot password?” for local password sign-in. Requires `password` and `email` in `AUTH_METHODS`, a working mailer, and a trusted `AUTH_PASSWORD_RECOVERY_URL`. Mail is sent only to a currently verified address of an eligible account with a password. |
| `methods` includes `email` | Passwordless email sign-in. `POST /auth/email/start` and `/verify` use a separate challenge and apply the configured sign-in and MFA policy. This is the email-only deployment's sign-in path. |
| `methods` includes `passkey` | Sign in with an existing user-verifying passkey through `/auth/passkey/begin` and `/finish`. No public passkey replacement operation. |
| `methods` includes an external or forwarded sign-in provider | Use the configured provider for sign-in and for recovery of its credentials. A provider-only deployment has no local password recovery routes. |
| `administratorPasswordEnrollment: true` | Operator documentation may direct a person to an administrator for local password enrollment. `POST /admin/users/{id}/enroll` requires the existing administrator authorization and step-up policy. |
| `administratorMfaReset: true` | Operator documentation may tell a person that an administrator can help with lost factors. `DELETE /admin/users/{id}/mfa` requires `AUTH_MFA_ADMIN_RESET=true` and an active administrator for another account with the required step-up. |

When a method is disabled, omit its action. Axum leaves its routes unmounted, so a call to a disabled path gets the host router's unknown-path response. When mail delivery is unavailable, an enabled `forgot` can still return the generic response. Show the same retry and documented help for everyone. Neither a capability flag nor a generic `202` promises that a particular account can recover.

## Which Proof Is Needed

| Lost | Available path | Proof required and when to stop |
| --- | --- | --- |
| Password | Email password recovery or administrator-issued enrollment for a local password. Another configured sign-in method can be used independently. | Redeem mail for the account's verified address, or present the enrollment issued after the operator verifies identity through a trusted process. If removing sign-in passkeys would clear all enrolled MFA, password enrollment is refused. Complete any required MFA at the next normal sign-in. |
| Passkey or device | Use a remaining passkey or another configured sign-in path. After sign-in, remove the lost key and register a replacement from the account's security settings. | The alternate method must satisfy the existing sign-in policy. Removing a key requires the existing proof and step-up checks. Registering a sign-in passkey also requires recent confirmation in the session. With no remaining sign-in path, direct the person to applicable administrator or provider guidance. |
| Second factor | Continue the normal sign-in challenge with an enrolled factor or a single-use MFA recovery code. A configured administrator can reset another account's MFA separately. | First complete the sign-in's first step. `POST /auth/mfa/verify` accepts the challenge and a recovery code. Generating new codes requires a signed-in session, recent step-up, and fresh proof. Without a factor, recovery code, or approved administrative reset, the person cannot complete the challenge. |
| More than one sign-in credential | Combine available first-factor recovery or alternate sign-in with the existing second step where required. | Prove each required step independently. Redeeming a password recovery mail does not clear a required factor or satisfy the second step. If any required step has no supported proof, use an applicable administrator or provider path or report that recovery is unavailable. |
| All supported proofs | Explain the deployment's administrator or provider route where applicable. | If neither can establish identity through an approved process, recovery is unavailable. The identifier and the person's report of their loss grant no access. |

Administrator password enrollment removes the old password before the person enrolls. Administrator MFA reset clears the enrolled factors, codes, and challenges and revokes sessions. Treat both as distinct privileged actions, with their existing audit events. A fresh sign-in after the MFA reset follows the deployment's remaining sign-in and MFA enrollment policy. See [Invitations and Password Resets](./integration.md#invitations-and-password-resets) and [Two-Factor Authentication](./integration.md#15-two-factor-authentication).

If the account's only enrolled MFA factors are sign-in passkeys, RSAuth refuses email recovery, administrator password enrollment, and enrollment finish with `403 FORBIDDEN`. Those operations would otherwise remove every enrolled factor. Offer sign-in with a remaining registered passkey or another available method, subject to the normal sign-in policy. Where enabled, an administrator who independently verifies the person can perform the separate MFA reset. If neither path is available, show that recovery is unavailable. A signed-in password change with the current password uses its own authorization and step-up checks.

## Email Password Recovery

All paths below are relative to the router mount. Successful HTTP bodies are wrapped in `{ data }`. Parse the supplied Zod schemas or the matching Rust types.

| Request | Successful response | Failures and retry |
| --- | --- | --- |
| `POST /auth/password/forgot` with `{ email, captcha?, device? }` | `202`, `EmailStartResponse` with `expiresInSecs` and `request`, for every well-formed address within the client limit. Address-dependent work happens after the response. | Malformed input is `400 VALIDATION_ERROR`. A missing, wrong, expired, or used captcha answer is `400 INVALID_CAPTCHA` while `emailCaptcha` of `GET /auth/setup` is `true`; get a new challenge. Respect `429 RATE_LIMITED` and `Retry-After`. A resend is subject to mailbox, device, and client limits. Earlier mails keep working, so keep every `request` until one is redeemed. |
| `POST /auth/password/reset` with `{ email, code, request }` or `{ token }` | `200`, `EnrollmentResponse`. The recovery mail is single use across both forms. The account receives a short-lived `enrollment` and its `expiresAt`. | `401 INVALID_CODE` covers an unknown, incorrect, expired, or used proof. Offer a new mail without inferring why it failed. `403 FORBIDDEN` can follow valid proof if the account is disabled or all enrolled factors would be removed. Malformed input gives `400 VALIDATION_ERROR` and throttling gives `429 RATE_LIMITED`. |
| `POST /auth/opaque/enroll/start` with `{ enrollment, registrationRequest }` | `200`, `OpaqueEnrollStartResponse` with the registration challenge and response. The registration request is created by the OPAQUE client on the device. | An invalid, expired, spent, or replaced enrollment yields `400 VALIDATION_ERROR` on `enrollment`. Return to recovery for a fresh enrollment. |
| `POST /auth/opaque/enroll/finish` with `{ registration, registrationRecord }` | `200`, `PasswordSetResponse`. The server consumes the enrollment, replaces the password, and returns to normal sign-in. It issues no session. | An expired, replaced, or spent challenge or enrollment gives `400 VALIDATION_ERROR`. If only registration expired, restart with the still-valid enrollment. `403 FORBIDDEN` applies when the current factor state prevents enrollment. If the finish response was interrupted, try normal sign-in before requesting another recovery. |

Bind a typed code to the trusted server via `codeForServer` in TypeScript or `rsauth::code_for_server` in Rust. Send nothing if the helper rejects it. For a mailed link, read the token from the fragment into memory and clear the fragment immediately. Confirm that the landing origin and path match trusted application configuration and send the token only to its configured API. Use `Referrer-Policy: no-referrer` and redeem on an explicit continuation so a mail scanner opening the page cannot use the token. Use the same trusted-server check in a native handoff. Keep the token, enrollment, and password out of logs, query strings, analytics, caches, and persistent storage.

Redemption ends existing sessions, access tokens, and open MFA challenges, clears the lockout, and removes sign-in passkeys. If enrollment is interrupted, the original password still works, with those access revocations already in effect. Successful enrollment revokes access again and preserves the remaining MFA policy. Review both responses for `passkeysEnded`, since passkeys removed on redemption may leave a zero count on enrollment. Show `signInEmail` when present. It names the verified address that remains usable for email sign-in.

## Account Access and Encrypted Data

Recovery leaves vault contents and vault slots in place. When the server can open the vault, use the normal server-slot flow after sign-in. When `contentNeedsKey` is `true`, guide the person to an existing device or another valid unlock method. An old password slot may read `stale` after the password is replaced. Refresh it only after unlocking with another slot. A device-only vault without any remaining unlock material stays inaccessible, including to administrators. Never invoke the separate start-over action from sign-in recovery. See [Encrypting Application Data](./integration.md#14-encrypting-application-data).

## Client Compatibility

Pin the server, contracts, and clients to the same verified release tag or immutable commit, and record the pin in conformance results. Select a revision whose `GET /auth/setup` includes the administrator capabilities in this contract. The Cargo version alone does not identify this contract during unreleased development.

| Component | Compatible pin and interface |
| --- | --- |
| Server | `rsauth` facade at the chosen ref, with `axum` for the HTTP routes. Other frameworks use the same facade services and `AuthError` mapping. |
| Browser | `@rsauth/contracts` from `packages/contracts` at that ref. Use `startPasswordRecovery`, `redeemPasswordRecovery`, and `enrollPassword`, a trusted API transport, `passwordMinLength` of `GET /auth/setup`, `codeForServer` for typed codes, and the OPAQUE client version in the [browser integration guide](./integration.md#browsers). |
| Rust and native | `rsauth` at that ref with `contracts` for DTOs, `opaque` for client-side enrollment, and `crypto` for `code_for_server`. Use the `vault` client or `@rsauth/vault` from that ref for vault actions. |

Exercise the mounted contract with an eligible address and an unknown one, both code and clean-browser link redemption, an expired or used challenge, a missing or used captcha answer, the code of an earlier mail, interrupted and successful enrollment, and a fresh sign-in. Also exercise disabled methods, existing session revocation, retention of required MFA, refusal to clear the last enrolled MFA factor, and both vault modes. [The integration review](./integration-review.md) covers the host's route and client boundary.
